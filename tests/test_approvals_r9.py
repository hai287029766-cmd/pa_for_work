"""M4a 按类长期授权（R9）单元测试：匹配、弹确认、以后不再问、撤销、收紧、权限/依据核对、不可逆告知与看板页。"""
import io
import json
import os
import urllib.error
import urllib.request
from pathlib import Path

from dudu_core.approvals import ApprovalError, ApprovalsStore, validate_match
from dudu_core.cli import main as cli_main
from dudu_core.loop import Kernel
from tests.helpers import IsolatedDuduTestCase, wait_until, write_executable


def _dm_msg(msg_id, text, *, sender="ou_owner_test", chat_id="oc_dm_test", ts_ms=1765870000000):
    return {
        "type": "im.message.receive_v1",
        "message_id": msg_id,
        "chat_id": chat_id,
        "chat_type": "p2p",
        "sender_id": sender,
        "message_type": "text",
        "content": json.dumps({"text": text}, ensure_ascii=False),
        "create_time": str(ts_ms),
    }


def _sent_items(store):
    out = []
    for item in store.get("sent_messages") or []:
        data = item.get("data") or {}
        mtype = data.get("msg_type")
        raw = data.get("content") or ""
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = {"raw": raw}
        out.append({"msg_type": mtype, "content": parsed, "raw": raw})
    return out


class TestApprovalsR9(IsolatedDuduTestCase):
    def test_match_validation_and_tightening_monotonicity(self):
        """校验禁止空条件/全部放行、路径前缀防越界、重复参数防覆盖绕过，以及 tighten 只收紧不放宽。"""
        # 空条件或通配符全部放行必须拒收
        for bad in (
            {},
            {"tool": ""},
            {"tool": "*"},
            {"tool": "all"},
            {"tool": "any"},
            {"tool": "gitlab-mr", "prefixes": {"repo": "*"}},
            {"tool": "gitlab-mr", "params": {"chat_id": ""}},
            {"tool": "gitlab-mr", "args_prefix": []},
        ):
            with self.assertRaises(ApprovalError, msg=f"应拒绝无效条件：{bad}"):
                validate_match(bad)

        store = ApprovalsStore(self.state_dir)
        ev = {"message_id": "om_ev_1", "sender_id": "ou_owner_test", "excerpt": "org/design 仓库回帖不用问我"}
        rule = store.add(
            "在 org/design 仓库回帖",
            {"tool": "gitlab-mr", "args_prefix": ["comment"], "prefixes": {"repo": "org/design"}},
            evidence=ev,
            irreversible_notify=False,
        )
        self.assertEqual(rule["id"], 1)

        # 精确命中与路径前缀命中
        self.assertIsNotNone(store.find_match("gitlab-mr", ["comment", "--repo", "org/design", "!12"]))
        self.assertIsNotNone(store.find_match("gitlab-mr", ["comment", "--repo=org/design/sub", "!12"]))
        # 路径边界防越界：org/design-evil 不能命中 org/design
        self.assertIsNone(store.find_match("gitlab-mr", ["comment", "--repo", "org/design-evil", "!12"]))
        # 防重复参数覆盖绕过：先合法后越界必须被拒绝
        self.assertIsNone(store.find_match("gitlab-mr", ["comment", "--repo", "org/design", "--repo", "other/secret"]))
        # 子命令不匹配
        self.assertIsNone(store.find_match("gitlab-mr", ["merge", "--repo", "org/design", "!12"]))

        # 合法收紧：拉长 args_prefix、收窄 repo 前缀、限定角色、开启 irreversible_notify
        tightened, _ = store.tighten(
            1,
            patch={
                "args_prefix": ["comment", "--draft"],
                "prefixes": {"repo": "org/design/specs"},
                "roles": ["主理", "研发部"],
            },
            irreversible_notify=True,
        )
        self.assertEqual(tightened["match"]["prefixes"]["repo"], "org/design/specs")
        self.assertTrue(tightened["irreversible_notify"])
        self.assertIsNone(store.find_match("gitlab-mr", ["comment", "--repo", "org/design"], caller_role="主理"))
        self.assertIsNotNone(store.find_match("gitlab-mr", ["comment", "--draft", "--repo", "org/design/specs"], caller_role="研发部"))
        self.assertIsNone(store.find_match("gitlab-mr", ["comment", "--draft", "--repo", "org/design/specs"], caller_role="外部部"))

        # 合法收紧：前缀升级为精确值 + 缩小角色集合
        tightened2, _ = store.tighten(
            1,
            new_match={
                "tool": "gitlab-mr",
                "args_prefix": ["comment", "--draft"],
                "params": {"repo": "org/design/specs/v2"},
                "roles": ["主理"],
            },
            irreversible_notify=True,
        )
        self.assertEqual(tightened2["match"]["params"]["repo"], "org/design/specs/v2")
        self.assertEqual(tightened2["match"]["roles"], ["主理"])

        # 各种放宽企图必须全部拒绝
        # 1) 扩大角色集合
        with self.assertRaises(ApprovalError):
            store.tighten(1, patch={"roles": ["主理", "研发部"]})
        # 2) 关闭 irreversible_notify
        with self.assertRaises(ApprovalError):
            store.tighten(1, irreversible_notify=False)
        # 3) 缩短 args_prefix
        with self.assertRaises(ApprovalError):
            store.tighten(1, new_match={"tool": "gitlab-mr", "args_prefix": ["comment"], "params": {"repo": "org/design/specs/v2"}, "roles": ["主理"]})
        # 4) 更改 tool
        with self.assertRaises(ApprovalError):
            store.tighten(1, new_match={"tool": "other-tool", "args_prefix": ["comment", "--draft"], "params": {"repo": "org/design/specs/v2"}, "roles": ["主理"]})
        # 5) 删除 params
        with self.assertRaises(ApprovalError):
            store.tighten(1, new_match={"tool": "gitlab-mr", "args_prefix": ["comment", "--draft"], "roles": ["主理"]})

    def test_outward_card_always_approve_lead_draft_direct_exec_and_revoke(self):
        """端到端：不匹配弹 3 按钮确认卡 → 回复「以后这类不再问」主理起草授权并复述 → 第二次直接执行计数+1 → 撤销后又弹确认。"""
        call_log = self.root / "outward_calls.jsonl"
        fake_tool = write_executable(
            self.root / "fake_feishu_send",
            f"""
            import json, sys
            from pathlib import Path
            with Path({json.dumps(str(call_log))}).open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({{"args": sys.argv[1:]}}, ensure_ascii=False) + "\\n")
            print("SENT_OK:" + " ".join(sys.argv[1:]))
            """,
        )

        # G1：内核直接建规则，不应派主理起草授权
        lead_prompts = self.root / "lead_prompts_r9.jsonl"
        write_executable(
            self.fake_bin / "fake_agy",
            f"""
            import json, os, sys
            from pathlib import Path
            prompt = next((a[3:] for a in sys.argv[1:] if a.startswith("-p=")), "")
            if os.environ.get("DUDU_ROLE") == "主理":
                with Path({json.dumps(str(lead_prompts))}).open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps({{"prompt": prompt}}, ensure_ascii=False) + "\\n")
            print(json.dumps({{"event": "result", "result": {{"status": "SUCCESS", "conversation_id": "c-r9", "response": "ok"}}}}, ensure_ascii=False))
            """,
        )
        write_executable(
            self.fake_bin / "fake_codex",
            """
            import json
            print(json.dumps({"type": "thread.started", "thread_id": "th-r9"}))
            print(json.dumps({"type": "item.completed", "item": {"id": "m1", "type": "agent_message", "text": "已收到工具执行回执"}}))
            print(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 10, "output_tokens": 5}}))
            """,
        )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            kernel.roles.add_role("外联部", backend="codex", duty="对外通知。")
            kernel.tools.add_tool(
                "send-msg",
                command=[str(fake_tool)],
                description="以本人身份发飞书消息",
                outward=True,
                params=["chat_id", "category"],
            )

            dept_tok = kernel.tokens.issue(role="外联部", lead=False, letter_id="m-dept-1", run_id="r-dept-1")
            try:
                os.environ["DUDU_ROLE"] = "外联部"
                os.environ["DUDU_TOKEN"] = dept_tok

                # 第 1 次调用：无匹配授权 → 弹纯展示确认卡（不含交互按钮），未执行
                out1 = io.StringIO()
                self.assertEqual(
                    cli_main(["tool", "send-msg", "--chat-id", "oc_group_1", "--category", "schedule", "明天开会"],
                             state_base=self.state_dir, stdout=out1),
                    0,
                )
                self.assertIn("需本人确认", out1.getvalue())
                self.assertFalse(call_log.exists())
                self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))

                sent1 = _sent_items(self.read_lark_store())
                card = sent1[-1]["content"]
                self.assertEqual(sent1[-1]["msg_type"], "interactive")
                self.assertFalse(any(el.get("tag") == "action" for el in card.get("elements") or []))
                card_text = json.dumps(card, ensure_ascii=False)
                self.assertIn("/同意", card_text)
                self.assertIn("/拒绝", card_text)
                self.assertIn("以后这类不再问", card_text)

                # 本人私聊回复「以后这类不再问」→ 内核立即同步生成第 1 条长期授权（无需跑一轮主理）
                msg = kernel.feishu.accept_raw(_dm_msg("om_always_1", "以后这类不再问", ts_ms=1765870001000))
                kernel.route_inbound(msg)
                self.assertEqual(len(kernel.approvals.list_rules()), 1)

                # 等待：第 1 次动作执行完成（含状态落盘与后台空闲）
                apr1_id = kernel.tools.list_approvals(statuses=("pending", "approved", "done"))[0]["id"]
                self.assertTrue(wait_until(
                    lambda: (
                        call_log.is_file()
                        and len(call_log.read_text(encoding="utf-8").splitlines()) == 1
                        and (kernel.tools.get_approval(apr1_id) or {}).get("status") == "done"
                        and not any(t.is_alive() for t in kernel._outward_threads)
                        and kernel.active_count() == 0
                        and not kernel.mailbox.list_letters("主理", statuses=("queued", "running"))
                        and not kernel.mailbox.list_letters("外联部", statuses=("queued", "running"))
                    ),
                    timeout=8.0, on_tick=kernel.step,
                ))
                self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
                if lead_prompts.exists():
                    prompts = [json.loads(ln)["prompt"] for ln in lead_prompts.read_text("utf-8").splitlines() if ln.strip()]
                    self.assertFalse(any("起草长期授权" in p for p in prompts), msg=prompts)

                rule = kernel.approvals.get(1)
                self.assertEqual(rule["match"]["tool"], "send-msg")
                self.assertEqual(rule["match"]["params"]["chat_id"], "oc_group_1")
                self.assertEqual(rule["match"]["params"]["category"], "schedule")
                self.assertEqual(rule["evidence"]["message_id"], "om_always_1")
                self.assertEqual(rule["used_count"], 0)

                # 内核应在私聊复述「已记下第 1 条长期授权」
                all_texts = [x["content"].get("text", "") for x in _sent_items(self.read_lark_store()) if x["msg_type"] == "text"]
                self.assertTrue(any("已记下第 1 条长期授权" in t for t in all_texts), msg=all_texts)

                # 第 2 次同类调用：直接执行，不弹确认，used_count 加 1，普通非不可逆不发「已按第 1 条授权执行」
                before_sent_cnt = len(self.read_lark_store().get("sent_messages") or [])
                out2 = io.StringIO()
                self.assertEqual(
                    cli_main(["tool", "send-msg", "--chat-id", "oc_group_1", "--category", "schedule", "后天复盘"],
                             state_base=self.state_dir, stdout=out2),
                    0,
                )
                self.assertIn("SENT_OK:--chat-id oc_group_1 --category schedule 后天复盘", out2.getvalue())
                self.assertEqual(kernel.approvals.get(1)["used_count"], 1)
                self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
                self.assertEqual(len(self.read_lark_store().get("sent_messages") or []), before_sent_cnt)

                # 参数不同（另一群号）：不匹配，必须弹确认卡！
                out_diff = io.StringIO()
                self.assertEqual(
                    cli_main(["tool", "send-msg", "--chat-id", "oc_group_other", "--category", "schedule", "别群消息"],
                             state_base=self.state_dir, stdout=out_diff),
                    0,
                )
                self.assertIn("需本人确认", out_diff.getvalue())

                # 私聊 /授权 列出有效授权
                msg_ls = kernel.feishu.accept_raw(_dm_msg("om_ls_1", "/授权", ts_ms=1765870002000))
                kernel.route_inbound(msg_ls)
                self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
                ls_text = _sent_items(self.read_lark_store())[-1]["content"]["text"]
                self.assertIn("#1", ls_text)
                self.assertIn("send-msg", ls_text)

                # 本人私聊「撤销第 1 条」
                msg_rev = kernel.feishu.accept_raw(_dm_msg("om_rev_1", "撤销第 1 条", ts_ms=1765870003000))
                kernel.route_inbound(msg_rev)
                self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
                self.assertTrue(kernel.approvals.get(1)["revoked"])

                # 撤销后再调用同类动作：必须重新弹确认卡
                out3 = io.StringIO()
                self.assertEqual(
                    cli_main(["tool", "send-msg", "--chat-id", "oc_group_1", "--category", "schedule", "撤销后试发"],
                             state_base=self.state_dir, stdout=out3),
                    0,
                )
                self.assertIn("需本人确认", out3.getvalue())
                self.assertEqual(len(call_log.read_text(encoding="utf-8").splitlines()), 2)

                # 通过私聊文字「/同意并以后不再问」由内核直接建第 2 条长期授权（仍不经主理）
                apr_latest = kernel.tools.list_approvals(statuses=("pending",))[0]["id"]
                kernel.route_inbound({
                    "message_id": "om_always_msg_2",
                    "chat_id": "oc_dm_test",
                    "sender_id": "ou_owner_test",
                    "msg_type": "text",
                    "text": f"/同意并以后不再问 {apr_latest}",
                    "attachments": [],
                    "create_time_ms": 1765870002000,
                })
                self.assertTrue(wait_until(
                    lambda: (
                        len(call_log.read_text(encoding="utf-8").splitlines()) == 3
                        and len(kernel.approvals.list_rules()) == 1
                        and kernel.approvals.get(2) is not None
                    ),
                    timeout=8.0, on_tick=kernel.step,
                ))
                self.assertEqual(kernel.approvals.get(2)["evidence"]["message_id"], "om_always_msg_2")
                if lead_prompts.exists():
                    prompts = [json.loads(ln)["prompt"] for ln in lead_prompts.read_text("utf-8").splitlines() if ln.strip()]
                    self.assertFalse(any("起草长期授权" in p for p in prompts), msg=prompts)
            finally:
                os.environ.pop("DUDU_ROLE", None)
                os.environ.pop("DUDU_TOKEN", None)
                kernel.tokens.revoke(dept_tok)

    def test_department_denied_evidence_verification_irreversible_notify_and_board_page(self):
        """部门不能新增授权；伪造/非本人消息号被拒；不可逆动作命中授权每次告知；看板 /approvals 页展示授权清单。"""
        merge_log = self.root / "merge.log"
        merge_tool = write_executable(
            self.root / "fake_gitlab_merge",
            f"""
            import sys
            from pathlib import Path
            with Path({json.dumps(str(merge_log))}).open("a", encoding="utf-8") as fh:
                fh.write(" ".join(sys.argv[1:]) + "\\n")
            print("MERGED:" + " ".join(sys.argv[1:]))
            """,
        )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            kernel.roles.add_role("研发部", backend="codex", duty="开发。")
            kernel.tools.add_tool(
                "gitlab-merge",
                command=[str(merge_tool)],
                description="GitLab 合并 MR",
                outward=True,
                irreversible=True,
                params=["repo"],
                path_params=["repo"],
            )

            # 普通私聊消息不可冒充长期授权依据（G1）；仅绑定到「同一工具 + 同意并以后不再问」的依据才有效
            owner_msg = kernel.feishu.accept_raw(_dm_msg("om_owner_plain_99", "今天天气不错"))
            self.assertIsNotNone(owner_msg)
            stranger_msg = kernel.feishu.accept_raw(_dm_msg("om_stranger_88", "我也同意", sender="ou_stranger"))
            self.assertIsNone(stranger_msg)
            kernel.feishu.record_approval_evidence(
                "om_owner_real_99",
                tool="gitlab-merge",
                sender_id="ou_owner_test",
                excerpt="org/design 仓库合并直接做，每次告诉我",
            )

            # 1) 部门调用 approvals add 必须被拒绝
            dept_tok = kernel.tokens.issue(role="研发部", lead=False, letter_id="m-d", run_id="r-d")
            try:
                os.environ["DUDU_ROLE"] = "研发部"
                os.environ["DUDU_TOKEN"] = dept_tok
                err_dept = io.StringIO()
                rc_dept = cli_main(
                    ["approvals", "add", "--evidence", "om_owner_real_99", "--scope", "越权新增", "--tool", "gitlab-merge"],
                    state_base=self.state_dir, stderr=err_dept,
                )
                self.assertEqual(rc_dept, 1)
                self.assertIn("部门不能新增", err_dept.getvalue())
            finally:
                os.environ.pop("DUDU_ROLE", None)
                os.environ.pop("DUDU_TOKEN", None)
                kernel.tokens.revoke(dept_tok)

            # 2) 主理使用伪造/路人/普通私聊消息号做依据必须被核对拒绝
            lead_tok = kernel.tokens.issue(role="主理", lead=True, letter_id="m-l", run_id="r-l")
            try:
                os.environ["DUDU_ROLE"] = "主理"
                os.environ["DUDU_TOKEN"] = lead_tok

                for bad_ev in ("om_forged_123", "om_stranger_88", "om_owner_plain_99"):
                    err_ev = io.StringIO()
                    rc_bad = cli_main(
                        ["approvals", "add", "--evidence", bad_ev, "--scope", "伪造依据测试", "--tool", "gitlab-merge"],
                        state_base=self.state_dir, stderr=err_ev,
                    )
                    self.assertEqual(rc_bad, 1)
                    self.assertIn("依据核对失败", err_ev.getvalue())

                # 3) 主理用经过核验的本人针对同一工具的长期授权依据新增授权（自动置 irreversible_notify=True）
                out_add = io.StringIO()
                rc_ok = cli_main(
                    [
                        "approvals", "add",
                        "--evidence", "om_owner_real_99",
                        "--scope", "合并 org/design 仓库 MR",
                        "--tool", "gitlab-merge",
                        "--repo-prefix", "org/design",
                    ],
                    state_base=self.state_dir, stdout=out_add,
                )
                self.assertEqual(rc_ok, 0)
                self.assertIn("已记下第 1 条长期授权", out_add.getvalue())
                rule = kernel.approvals.get(1)
                self.assertTrue(rule["irreversible_notify"])
                self.assertEqual(rule["evidence"]["excerpt"], "org/design 仓库合并直接做，每次告诉我")

                # 4) 命中不可逆长期授权：直接执行、used_count+1、并且每次都在私聊发「已按第 1 条授权执行：……」
                out_exec = io.StringIO()
                rc_exec = cli_main(
                    ["tool", "gitlab-merge", "--repo", "org/design", "!77"],
                    state_base=self.state_dir, stdout=out_exec,
                )
                self.assertEqual(rc_exec, 0)
                self.assertIn("MERGED:--repo org/design !77", out_exec.getvalue())
                self.assertEqual(kernel.approvals.get(1)["used_count"], 1)
                self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))

                sent_texts = [x["content"].get("text", "") for x in _sent_items(self.read_lark_store()) if x["msg_type"] == "text"]
                self.assertTrue(any("已按第 1 条授权执行：gitlab-merge" in t for t in sent_texts), msg=sent_texts)

                # 5) approvals show / tighten CLI 验证
                out_show = io.StringIO()
                self.assertEqual(cli_main(["approvals", "show", "1"], state_base=self.state_dir, stdout=out_show), 0)
                self.assertIn("om_owner_real_99", out_show.getvalue())
                self.assertIn("已用次数：1", out_show.getvalue())

                out_tight = io.StringIO()
                self.assertEqual(
                    cli_main(["approvals", "tighten", "1", "--repo-prefix", "org/design/core"],
                             state_base=self.state_dir, stdout=out_tight),
                    0,
                )
                self.assertIn("已收紧第 1 条长期授权", out_tight.getvalue())

                # 放宽（改回更短前缀）必须失败
                err_widen = io.StringIO()
                self.assertEqual(
                    cli_main(["approvals", "tighten", "1", "--repo-prefix", "org"],
                             state_base=self.state_dir, stderr=err_widen),
                    1,
                )
                self.assertIn("更宽", err_widen.getvalue())

                # 6) 看板 /approvals 页：带令牌可访问且展示授权清单，无令牌被拒
                base_url = kernel.board.url()
                token = base_url.split("token=", 1)[1]
                host_port = base_url.split("/?")[0]
                with urllib.request.urlopen(f"{host_port}/approvals?token={token}", timeout=3) as resp:
                    html_body = resp.read().decode("utf-8")
                    self.assertEqual(resp.status, 200)
                    self.assertIn("Dudu 指挥台", html_body)
                    self.assertIn("授权与工具", html_body)
                    self.assertIn("approvals.json", html_body)
                    self.assertNotIn(token, html_body)

                api_req = urllib.request.Request(f"{host_port}/api/board", headers={"X-Dudu-Token": token})
                with urllib.request.urlopen(api_req, timeout=3) as api_resp:
                    api_body = api_resp.read().decode("utf-8")
                    self.assertEqual(api_resp.status, 200)
                    self.assertIn("合并 org/design 仓库 MR", api_body)
                    self.assertIn("org/design/core", api_body)
                    self.assertIn("om_owner_real_99", api_body)

                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"{host_port}/approvals", timeout=3)
                self.assertEqual(ctx.exception.code, 401)
            finally:
                os.environ.pop("DUDU_ROLE", None)
                os.environ.pop("DUDU_TOKEN", None)
                kernel.tokens.revoke(lead_tok)

    def test_pending_approval_auto_expires_after_24h(self):
        from dudu_core.tools_reg import PENDING_APPROVAL_TTL_SECONDS, ToolStore

        clock = [100000.0]
        ts = ToolStore(self.state_dir, clock=lambda: clock[0])
        ts.add_tool("demo-out", command=["/bin/echo"], description="演示对外工具", outward=True)
        res = ts.plan_call("demo-out", ["hello"], caller_role="主理")
        apr_id = res["approval"]["id"]

        clock[0] += PENDING_APPROVAL_TTL_SECONDS - 1.0
        self.assertEqual(len(ts.list_approvals(statuses=("pending",))), 1)
        self.assertEqual(ts.get_approval(apr_id)["status"], "pending")

        clock[0] += 2.0
        self.assertEqual(ts.list_approvals(statuses=("pending",)), [])
        self.assertEqual(ts.get_approval(apr_id)["status"], "expired")
        rec, changed = ts.decide_approval(apr_id, approve=True)
        self.assertFalse(changed)
        self.assertEqual(rec["status"], "expired")

        # TOCTOU: clock jumps past TTL inside decide_approval exclusive lock -> must expire, never approve
        res2 = ts.plan_call("demo-out", ["toctou"], caller_role="主理")
        apr2 = res2["approval"]["id"]
        orig_clock = ts.clock
        calls = [0]
        def jumping_clock():
            calls[0] += 1
            return clock[0] + (PENDING_APPROVAL_TTL_SECONDS + 5.0 if calls[0] >= 1 else 0.0)
        ts.clock = jumping_clock
        rec2, ch2 = ts.decide_approval(apr2, approve=True)
        ts.clock = orig_clock
        self.assertFalse(ch2)
        self.assertEqual(rec2["status"], "expired")

        # Non-numeric / nan / inf / bool created_at fail-closed as expired
        for bad_val in ("2026-12-22T00:00:00Z", float("nan"), float("inf"), True):
            r_bad = ts.plan_call("demo-out", [str(bad_val)], caller_role="主理")
            aid_bad = r_bad["approval"]["id"]
            data = json.loads(ts.pending_path.read_text(encoding="utf-8"))
            data[aid_bad]["created_at"] = bad_val
            ts.pending_path.write_text(json.dumps(data), encoding="utf-8")
            self.assertEqual(ts.get_approval(aid_bad)["status"], "expired")
            self.assertEqual(ts.list_approvals(statuses=("pending",)), [])


if __name__ == "__main__":
    import unittest
    unittest.main()
