"""M4a 按类长期授权（R9）单元测试：匹配、弹确认、以后不再问、撤销、收紧、权限/依据核对、不可逆告知与看板页。"""
import io
import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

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
            allowed_bool_params=["draft"],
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
                apr1_id = kernel.tools.list_approvals(statuses=("pending", "approved", "executing", "done"))[0]["id"]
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

    def test_slashless_misapproval_guard_and_multi_pending_requires_id(self):
        """无斜杠短回复「同意/批准/通过/拒绝」绝不误批待确认申请；多条待批缺编号时须拒批并列清单。"""
        hit_log = self.root / "misapprove_hits.log"
        tool_bin = write_executable(
            self.root / "fake_out",
            f"""
            import sys
            from pathlib import Path
            with Path({json.dumps(str(hit_log))}).open("a", encoding="utf-8") as fh:
                fh.write(" ".join(sys.argv[1:]) + "\\n")
            print("RAN:" + " ".join(sys.argv[1:]))
            """,
        )
        write_executable(
            self.fake_bin / "fake_agy",
            'import json; print(json.dumps({"event": "result", "result": {"status": "SUCCESS", "conversation_id": "c-sl", "response": "ok"}}))',
        )
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            kernel.tools.add_tool("demo-redline", command=[str(tool_bin)], description="红线测试工具", outward=True)
            p1 = kernel.tools.plan_call("demo-redline", ["one"], caller_role="主理")
            a1 = p1["approval"]["id"]
            for idx, txt in enumerate(("同意", "批准", "通过", "拒绝"), 1):
                msg = kernel.feishu.accept_raw(_dm_msg(f"om_sl_{idx}", txt, ts_ms=1765871000000 + idx * 1000))
                kernel.route_inbound(msg)
                self.assertEqual(kernel.tools.get_approval(a1)["status"], "pending", msg=txt)
            self.assertFalse(hit_log.exists())

            p2 = kernel.tools.plan_call("demo-redline", ["two"], caller_role="主理")
            a2 = p2["approval"]["id"]
            for idx, txt in enumerate(("/同意", "/拒绝", "以后这类不再问"), 10):
                msg = kernel.feishu.accept_raw(_dm_msg(f"om_mp_{idx}", txt, ts_ms=1765871000000 + idx * 1000))
                kernel.route_inbound(msg)
                self.assertEqual(kernel.tools.get_approval(a1)["status"], "pending", msg=txt)
                self.assertEqual(kernel.tools.get_approval(a2)["status"], "pending", msg=txt)
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            texts = [x["content"].get("text", "") for x in _sent_items(self.read_lark_store()) if x["msg_type"] == "text"]
            self.assertTrue(any("当前有 2 条待确认申请" in t and a1 in t and a2 in t for t in texts), msg=texts)
            self.assertFalse(hit_log.exists())

    def test_perception_readonly_split_four_standing_rules_tighten_and_bounds(self):
        """校验感知只读拆工具/免审子命令、宿主机 owner.key 写入 4 条长期授权、全部越界拦截与单调收紧。"""
        echo_env = write_executable(
            self.root / "fake_perc_tool",
            """
            import json, os, sys
            print(json.dumps({
                "args": sys.argv[1:],
                "proxy": {k: os.environ.get(k) for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")},
            }))
            """,
        )
        proxy_vars = {k: "http://127.0.0.1:7897" for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")}
        old_env = {k: os.environ.get(k) for k in proxy_vars}
        os.environ.update(proxy_vars)
        try:
            with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
                kernel.roles.add_role("只读调度", backend="codex", duty="只读。", read_only=True)
                # 1) 注册工具（含纯只读拆分工具、混合免审工具、非感知保留代理工具）
                for argv in (
                    ["tools", "add", "perception-factory-status", "--cmd", str(echo_env), "status", "--needs-credentials", "--strip-proxy", "--param-name", "pool", "--bool-param", "apply,dry_run"],
                    ["tools", "add", "perception-factory-ops", "--cmd", str(echo_env), "--needs-credentials", "--outward", "--strip-proxy", "--readonly-action", "status", "--readonly-param", "pool,apply,dry_run", "--param-name", "pool,limit", "--bool-param", "apply,dry_run"],
                    ["tools", "add", "perception-batch-run", "--cmd", str(echo_env), "--needs-credentials", "--outward", "--strip-proxy", "--bool-param", "apply,dry_run"],
                    ["tools", "add", "perception-pages-publish", "--cmd", str(echo_env), "--needs-credentials", "--outward", "--strip-proxy", "--bool-param", "apply,dry_run"],
                    ["tools", "add", "perception-ledger-record", "--cmd", str(echo_env), "--needs-credentials", "--outward", "--strip-proxy", "--bool-param", "apply,dry_run,write"],
                    ["tools", "add", "plain-proxy-keep", "--cmd", str(echo_env), "--needs-credentials"],
                ):
                    self.assertEqual(cli_main(argv, state_base=self.state_dir, stdout=io.StringIO()), 0, msg=argv)

                # 2) 纯只读拆分工具 & readonly_actions=status 零审批（含 read_only 角色），且 --limit 10 不可免审
                out_st = io.StringIO()
                self.assertEqual(cli_main(["tool", "perception-factory-status", "--pool", "warm", "--apply"], state_base=self.state_dir, stdout=out_st), 0)
                st_data = json.loads(out_st.getvalue())
                self.assertEqual(st_data["args"], ["status", "--pool", "warm", "--apply"])
                self.assertTrue(all(v is None for v in st_data["proxy"].values()))

                ro_tok = kernel.tokens.issue(role="只读调度", lead=False, role_read_only=True, letter_id="m-ro", run_id="r-ro")
                try:
                    os.environ["DUDU_ROLE"] = "只读调度"
                    os.environ["DUDU_TOKEN"] = ro_tok
                    for pool in ("warm", "ma"):
                        out_ro = io.StringIO()
                        self.assertEqual(cli_main(["tool", "perception-factory-ops", "status", "--pool", pool, "--apply"], state_base=self.state_dir, stdout=out_ro), 0)
                        self.assertEqual(json.loads(out_ro.getvalue())["args"], ["status", "--pool", pool, "--apply"])
                    err_ro = io.StringIO()
                    self.assertEqual(cli_main(["tool", "perception-factory-ops", "status", "--pool", "warm", "--limit", "10"], state_base=self.state_dir, stderr=err_ro), 1)
                    self.assertIn("只读角色禁止", err_ro.getvalue())
                finally:
                    os.environ.pop("DUDU_ROLE", None)
                    os.environ.pop("DUDU_TOKEN", None)
                    kernel.tokens.revoke(ro_tok)

                # 非感知且未标 strip_proxy 的工具应保留 HTTP_PROXY
                out_keep = io.StringIO()
                self.assertEqual(cli_main(["tool", "plain-proxy-keep"], state_base=self.state_dir, stdout=out_keep), 0)
                self.assertEqual(json.loads(out_keep.getvalue())["proxy"]["HTTP_PROXY"], "http://127.0.0.1:7897")

                # 3) 主理令牌伪造依据仍拒；宿主机 owner.key 本人直写 4 条规则成功
                lead_tok = kernel.tokens.issue(role="主理", lead=True, letter_id="m-ld", run_id="r-ld")
                try:
                    os.environ["DUDU_ROLE"] = "主理"
                    os.environ["DUDU_TOKEN"] = lead_tok
                    err_ld = io.StringIO()
                    rc_ld = cli_main(
                        ["approvals", "add", "--scope", "越权测试", "--evidence", "host-fake-1", "--match-json", json.dumps({"tool": "perception-pages-publish", "forbid_positional": True})],
                        state_base=self.state_dir, stderr=err_ld,
                    )
                    self.assertEqual(rc_ld, 1)
                    self.assertIn("依据核对失败", err_ld.getvalue())
                finally:
                    os.environ.pop("DUDU_ROLE", None)
                    os.environ.pop("DUDU_TOKEN", None)
                    kernel.tokens.revoke(lead_tok)

                rules_spec = [
                    ("owner-ev-1", "感知预热池扩池", {"tool": "perception-factory-ops", "args_prefix": ["expand"], "params": {"pool": "warm"}, "int_ranges": {"limit": [1, 300]}, "forbid_positional": True}),
                    ("owner-ev-2", "感知跑批白名单", {"tool": "perception-batch-run", "subcommands": ["formal", "sampling", "ma", "evening", "rerun", "retention"], "forbid_positional": True}),
                    ("owner-ev-3", "感知看板发布", {"tool": "perception-pages-publish", "forbid_positional": True}),
                    ("owner-ev-4", "感知复测台账回写", {"tool": "perception-ledger-record", "forbid_positional": True}),
                ]
                for ev_id, scope, mobj in rules_spec:
                    self.assertEqual(
                        cli_main(["approvals", "add", "--scope", scope, "--evidence", ev_id, "--excerpt", "本人确认", "--match-json", json.dumps(mobj)],
                                 state_base=self.state_dir, stdout=io.StringIO()),
                        0,
                    )
                self.assertEqual(len(kernel.approvals.list_rules()), 4)

                # 4) 正向命中（含 outward_standing 去代理验真）
                for name, argv in (
                    ("perception-factory-ops", ["expand", "--pool", "warm", "--limit", "1", "--apply"]),
                    ("perception-factory-ops", ["expand", "--pool", "warm", "--limit", "300", "--apply"]),
                    ("perception-batch-run", ["formal", "--apply"]),
                    ("perception-batch-run", ["sampling", "--apply"]),
                    ("perception-batch-run", ["ma", "--apply"]),
                    ("perception-batch-run", ["evening", "--dry-run"]),
                    ("perception-batch-run", ["rerun", "--apply"]),
                    ("perception-batch-run", ["retention", "--apply"]),
                    ("perception-pages-publish", ["--apply"]),
                    ("perception-pages-publish", ["--dry-run"]),
                    ("perception-ledger-record", ["--apply"]),
                    ("perception-ledger-record", ["--apply", "--write"]),
                ):
                    out_ok = io.StringIO()
                    self.assertEqual(cli_main(["tool", name, *argv], state_base=self.state_dir, stdout=out_ok), 0, msg=(name, argv))
                    payload = json.loads(out_ok.getvalue())
                    self.assertEqual(payload["args"], argv)
                    self.assertTrue(all(v is None for v in payload["proxy"].values()), msg=payload["proxy"])

                # 5) 越界调用全部拦截（pending_approval，不自动执行）
                for name, argv in (
                    ("perception-factory-ops", ["status", "--pool", "warm", "--limit", "10"]),
                    ("perception-factory-ops", ["expand", "--pool", "warm", "--limit", "301", "--apply"]),
                    ("perception-factory-ops", ["expand", "--pool", "warm", "--limit", "0", "--apply"]),
                    ("perception-factory-ops", ["expand", "--pool", "ma", "--limit", "50", "--apply"]),
                    ("perception-factory-ops", ["expand", "--pool", "warm", "--apply"]),
                    ("perception-factory-ops", ["expand", "--pool", "warm", "--limit", "10", "extra"]),
                    ("perception-factory-ops", ["expand", "--pool", "warm", "--limit", "10", "--foo", "bar"]),
                    ("perception-batch-run", ["prepare", "--apply"]),
                    ("perception-batch-run", ["confirm", "--apply"]),
                    ("perception-batch-run", ["unknown", "--apply"]),
                    ("perception-batch-run", ["--apply"]),
                    ("perception-batch-run", ["formal", "--sha", "123"]),
                    ("perception-pages-publish", ["extra"]),
                    ("perception-pages-publish", ["--site", "/tmp"]),
                    ("perception-ledger-record", ["--close"]),
                    ("perception-ledger-record", ["close"]),
                ):
                    plan = kernel.tools.plan_call(name, argv, caller_role="主理")
                    self.assertEqual(plan["mode"], "pending_approval", msg=(name, argv, plan))

                # 6) 人工批准后 execute_approved 也必须剥离 6 个代理环境变量
                oob_apr = kernel.tools.list_approvals(statuses=("pending",))[0]
                res_app = kernel.tools.execute_approved(oob_apr)
                self.assertEqual(res_app["returncode"], 0)
                self.assertTrue(all(v is None for v in json.loads(res_app["stdout"])["proxy"].values()))

                # 7) 单调收紧校验（subcommands / int_ranges / forbid_positional）
                self.assertEqual(kernel.approvals.tighten(1, patch={"int_ranges": {"limit": [1, 200]}})[0]["match"]["int_ranges"]["limit"], [1, 200])
                with self.assertRaises(ApprovalError):
                    kernel.approvals.tighten(1, patch={"int_ranges": {"limit": [1, 250]}})
                with self.assertRaises(ApprovalError):
                    kernel.approvals.tighten(1, patch={"forbid_positional": False})
                self.assertEqual(kernel.approvals.tighten(2, patch={"subcommands": ["formal", "sampling"]})[0]["match"]["subcommands"], ["formal", "sampling"])
                with self.assertRaises(ApprovalError):
                    kernel.approvals.tighten(2, patch={"subcommands": ["formal", "prepare"]})
                with self.assertRaises(ApprovalError):
                    kernel.approvals.tighten(2, patch={"args_prefix": ["formal", "--bad"]})
                self.assertEqual(kernel.approvals.tighten(2, patch={"args_prefix": ["formal"]})[0]["match"]["args_prefix"], ["formal"])
                with self.assertRaises(ApprovalError):
                    validate_match({"tool": "x", "args_prefix": ["a"], "subcommands": ["b"]})

                # Round 2 审计补测：tighten args_prefix 防偷渡与两步绕过、merge 重复归一化键拦截
                for smuggle in (["expand", "--limit=99999"], ["expand", "--limit"], ["expand", "extra"]):
                    with self.assertRaises(ApprovalError, msg=smuggle):
                        kernel.approvals.tighten(1, patch={"args_prefix": smuggle})
                with self.assertRaises(ApprovalError):
                    kernel.approvals.tighten(2, patch={"args_prefix": ["formal", "--sha=deadbeef"]})
                with self.assertRaises(ApprovalError):
                    kernel.approvals.tighten(1, patch={"int_ranges": {"limit": [1, 10], "--limit": [1, 200]}})
                for bad_ap in (["."], [".."], ["a/../b"], ["expand", "--limit=999"]):
                    with self.assertRaises(ApprovalError, msg=bad_ap):
                        validate_match({"tool": "x", "args_prefix": bad_ap, "forbid_positional": True})
                with self.assertRaises(ApprovalError):
                    validate_match({"tool": "x", "args_prefix": [".."]})
                with self.assertRaises(ApprovalError):
                    validate_match({"tool": "x", "args_prefix": ["a/../b"]})

                # Round 3 S1：原规则无 args_prefix/subcommands 时禁止 tighten 新增
                with self.assertRaises(ApprovalError):
                    kernel.approvals.tighten(4, patch={"args_prefix": ["close"]})
                with self.assertRaises(ApprovalError):
                    kernel.approvals.tighten(4, patch={"subcommands": ["close"]})
                s1_rule = kernel.approvals.add("无子命令整数规则", {"tool": "demo-s1", "int_ranges": {"limit": [1, 10]}}, evidence={"message_id": "ev-s1", "sender_id": "ou_owner_test", "excerpt": "ok"})
                with self.assertRaises(ApprovalError):
                    kernel.approvals.tighten(s1_rule["id"], patch={"args_prefix": ["--limit", "99999"]})
                with self.assertRaises(ApprovalError):
                    kernel.approvals.tighten(s1_rule["id"], patch={"subcommands": ["close"]})

                # Round 3 S2：无 forbid_positional 的 tighten 禁短参数、禁未声明布尔/选项值、禁两步冲突（显式声明 allowed_bool_params=["draft"] 后合法 --draft 仍通）
                s2_rule = kernel.approvals.add("无fp评论规则", {"tool": "gitlab-mr", "args_prefix": ["comment"], "prefixes": {"repo": "org/design"}}, evidence={"message_id": "ev-s2", "sender_id": "ou_owner_test", "excerpt": "ok"})
                with self.assertRaises(ApprovalError):
                    kernel.approvals.tighten(s2_rule["id"], patch={"args_prefix": ["comment", "-r"]})
                with self.assertRaises(ApprovalError):
                    kernel.approvals.tighten(s2_rule["id"], patch={"args_prefix": ["comment", "--limit", "999"]})
                with self.assertRaises(ApprovalError):
                    kernel.approvals.tighten(s2_rule["id"], patch={"args_prefix": ["comment", "--force"]})
                with self.assertRaises(ApprovalError):
                    kernel.approvals.tighten(s2_rule["id"], patch={"args_prefix": ["comment", "--draft"]})
                self.assertEqual(
                    kernel.approvals.tighten(s2_rule["id"], patch={"args_prefix": ["comment", "--draft"]}, allowed_bool_params=["draft"])[0]["match"]["args_prefix"],
                    ["comment", "--draft"],
                )
                with self.assertRaises(ApprovalError):
                    kernel.approvals.tighten(s2_rule["id"], patch={"params": {"draft": "false"}})

                # 8) RoutineManager 对 perception-* 例行及显式 strip_proxy=True 的非感知例行剥离代理环境变量
                from dudu_core.routines import RoutineError, _command_env, validate_row
                env_perc = _command_env({"id": "perception-canary"})
                row_sp = validate_row({"id": "custom-tts-job", "to": "主理", "schedule": {"every_minutes": 60}, "task": "测试", "strip_proxy": True})
                self.assertTrue(row_sp.get("strip_proxy"))
                for bad_sp in ("true", 1, None):
                    with self.assertRaises(RoutineError, msg=bad_sp):
                        validate_row({"id": "bad-sp", "to": "主理", "schedule": {"every_minutes": 60}, "task": "测试", "strip_proxy": bad_sp})
                env_sp = _command_env(row_sp)
                env_norm = _command_env(validate_row({"id": "writing-daily-article", "to": "主理", "schedule": {"every_minutes": 60}, "task": "写作"}))
                for pk in proxy_vars:
                    self.assertNotIn(pk, env_perc)
                    self.assertNotIn(pk, env_sp)
                    self.assertIn(pk, env_norm)

                # tools_reg 严格校验 strip_proxy 布尔值 + timeout 参数透传
                from dudu_core.tools_reg import ToolError
                for bad_sp in ("false", 1, None):
                    with self.assertRaises(ToolError, msg=bad_sp):
                        kernel.tools.add_tool("bad-strip-tool", command=["/bin/echo"], needs_credentials=True, strip_proxy=bad_sp)
                self.assertEqual(
                    cli_main(
                        ["tools", "add", "long-job-test", "--cmd", "/bin/echo", "--needs-credentials", "--timeout", "14400"],
                        state_base=self.state_dir, stdout=io.StringIO(),
                    ),
                    0,
                )
                self.assertEqual(kernel.tools.get_tool("long-job-test")["timeout_seconds"], 14400)
                # G3：DUDU_TOOL_IPC_TIMEOUT 非法值拦截与按工具动态推导默认值
                from dudu_core.cli import _resolve_tool_ipc_timeout
                from dudu_core.ipc import IPCError, request as ipc_request
                for bad_to in ("abc", "inf", "nan", "-5", "0"):
                    os.environ["DUDU_TOOL_IPC_TIMEOUT"] = bad_to
                    try:
                        err_to = io.StringIO()
                        self.assertEqual(cli_main(["tool", "long-job-test"], state_base=self.state_dir, stderr=err_to), 1, msg=bad_to)
                        self.assertIn("DUDU_TOOL_IPC_TIMEOUT", err_to.getvalue(), msg=bad_to)
                    finally:
                        os.environ.pop("DUDU_TOOL_IPC_TIMEOUT", None)
                self.assertEqual(_resolve_tool_ipc_timeout("long-job-test", self.state_dir), 14415.0)
                self.assertEqual(_resolve_tool_ipc_timeout("perception-factory-status", self.state_dir), 195.0)
                # 沙箱场景下禁止客户端线程直读 state_dir/tools.json，必须经 tool_meta IPC 获取超时
                import threading as _th
                _orig_read_text = Path.read_text
                def _deny_client_tools_read(self_p, *a, **kw):
                    if _th.current_thread() is _th.main_thread() and self_p.name == "tools.json":
                        raise PermissionError("sandbox blocked client read of tools.json")
                    return _orig_read_text(self_p, *a, **kw)
                with mock.patch.object(Path, "read_text", _deny_client_tools_read):
                    self.assertEqual(_resolve_tool_ipc_timeout("long-job-test", self.state_dir), 14415.0)
                # IPC tools_add 同样严格拒收非布尔 strip_proxy（带 owner_key 验真真实校验错误）
                from dudu_core.config import read_owner_key
                with self.assertRaises(IPCError) as ctx_sp:
                    ipc_request(
                        "tools_add", state_base=self.state_dir, owner_key=read_owner_key(self.config_path),
                        name="bad-ipc-sp", command=["/bin/echo"], needs_credentials=True, strip_proxy="false",
                    )
                self.assertIn("strip_proxy", str(ctx_sp.exception))
                # IPC tools_add 同样严格拒收非布尔 host_internal / host_readonly 及非 dict int_ranges
                for bad_kw, expect_sub in (
                    ({"host_internal": "false"}, "host_internal"),
                    ({"host_readonly": "false"}, "host_readonly"),
                    ({"sandbox_ok": "false"}, "sandbox_ok"),
                    ({"needs_credentials": "false"}, "needs_credentials"),
                    ({"outward": "false"}, "outward"),
                    ({"irreversible": "false"}, "irreversible"),
                    ({"host_internal": True, "int_ranges": "ack_mail=1..10"}, "int_ranges"),
                ):
                    with self.assertRaises(IPCError, msg=str(bad_kw)) as ctx_bad:
                        ipc_request(
                            "tools_add", state_base=self.state_dir, owner_key=read_owner_key(self.config_path),
                            name="bad-ipc-hi", command=["/bin/echo"], **{"needs_credentials": True, **bad_kw},
                        )
                    self.assertIn(expect_sub, str(ctx_bad.exception))

                # 9) 补齐审计缺口：bool_params 防放大、ASCII/超长 int_ranges、args_prefix 夹带参数拒绝、重复键拒绝、is_social/department 拦截
                from dudu_core.approvals import build_rule_from_approval
                with self.assertRaises(ApprovalError):
                    build_rule_from_approval({"tool": "perception-ledger-record", "args": ["--dry-run"]}, bool_params=["apply", "dry_run", "write"])
                with self.assertRaises(ApprovalError):
                    build_rule_from_approval({"tool": "perception-ledger-record", "args": ["--apply"]}, bool_params=["apply", "dry_run", "write"])
                rule_exact_b = build_rule_from_approval({"tool": "one-flag", "args": ["--apply"]}, bool_params=["apply"])
                self.assertEqual(rule_exact_b["match"]["params"], {"apply": "true"})
                self.assertTrue(rule_exact_b["match"]["forbid_positional"])
                # bool_params 含位置参数或 -- 时必须拒建规则，不能静默丢弃位置参数
                with self.assertRaises(ApprovalError):
                    build_rule_from_approval({"tool": "one-flag", "args": ["--apply", "staging"]}, bool_params=["apply"])
                with self.assertRaises(ApprovalError):
                    build_rule_from_approval({"tool": "one-flag", "args": ["--apply", "--"]}, bool_params=["apply"])

                # /同意并以后不再问 遇实时工具 bool_params 更新时拒建规则
                kernel.tools.add_tool(
                    "evolving-bool-tool", command=[str(echo_env)], outward=True, bool_params=["apply"],
                )
                ev_plan = kernel.tools.plan_call("evolving-bool-tool", ["--apply"], caller_role="主理")
                self.assertEqual(ev_plan["mode"], "pending_approval")
                ev_apr = ev_plan["approval"]
                kernel.tools.add_tool(
                    "evolving-bool-tool", command=[str(echo_env)], outward=True, bool_params=["apply", "write"],
                )
                before_cnt = len(kernel.approvals.list_rules())
                kernel._handle_outward_decision(ev_apr["id"], approve=True, reply_key="rk-stale-bool", always=True, sender_id="ou_owner_test", chat_id="oc_dm_test", evidence_id="ev-stale-bool")
                kernel.feishu.flush_outbox()
                kernel.feishu.wait_outbox(timeout=2.0)
                for _t in list(kernel._outward_threads):
                    _t.join(timeout=5.0)
                self.assertEqual(len(kernel.approvals.list_rules()), before_cnt)
                self.assertTrue(any("布尔开关定义已更新" in m["raw"] for m in _sent_items(self.read_lark_store())))
                # G1：校验失败不得残留未消费本人依据
                self.assertIsNone(kernel.feishu.verify_owner_evidence("ev-stale-bool", tool="evolving-bool-tool", consume=False))

                # G2：free_params 扩张不得静默丢弃原应锁定参数，且不残留未消费依据
                kernel.tools.add_tool("evolving-free-tool", command=[str(echo_env)], outward=True, params=["chat_id"])
                ef_apr = kernel.tools.plan_call("evolving-free-tool", ["--chat-id", "oc_1"], caller_role="主理")["approval"]
                kernel.tools.add_tool("evolving-free-tool", command=[str(echo_env)], outward=True, free_params=["chat_id"])
                kernel._handle_outward_decision(ef_apr["id"], approve=True, reply_key="rk-stale-free", always=True, sender_id="ou_owner_test", chat_id="oc_dm_test", evidence_id="ev-stale-free")
                kernel.feishu.flush_outbox()
                kernel.feishu.wait_outbox(timeout=2.0)
                for _t in list(kernel._outward_threads):
                    _t.join(timeout=5.0)
                self.assertEqual(len(kernel.approvals.list_rules()), before_cnt)
                self.assertTrue(any("自由参数定义已更新" in m["raw"] for m in _sent_items(self.read_lark_store())))
                self.assertIsNone(kernel.feishu.verify_owner_evidence("ev-stale-free", tool="evolving-free-tool", consume=False))

                # 真实 _execute_proxied 子进程运行期间 has_active_calls() 为 True、完成后回落 False
                import threading, time as _time
                sleeper = write_executable(self.root / "sleep_tool", "import time; time.sleep(0.35); print('done')")
                kernel.tools.add_tool("sleep-check", command=[str(sleeper)], needs_credentials=True)
                t_call = threading.Thread(target=lambda: kernel.tools.plan_call("sleep-check", [], caller_role="主理"))
                t_call.start()
                wait_until(kernel.tools.has_active_calls, timeout=2.0)
                self.assertTrue(kernel.tools.has_active_calls())
                with kernel._active_lock:
                    kernel._pending_restart_keys.append("during_tool")
                self.assertFalse(kernel._maybe_restart_when_idle())
                t_call.join(timeout=3.0)
                self.assertFalse(kernel.tools.has_active_calls())
                with kernel._active_lock:
                    kernel._pending_restart_keys.clear()

                for bad_args in (
                    ["expand", "--pool", "warm", "--limit", "10", "--limit", "301"],
                    ["expand", "--pool", "warm", "--limit=301"],
                    ["expand", "--pool", "warm", "--limit=-1"],
                    ["expand", "--pool", "warm", "--limit=1e2"],
                    ["expand", "--pool", "warm", "--limit=１０"],
                    ["expand", "--pool", "warm", "--limit=" + ("9" * 5000)],
                    ["expand", "--pool", "warm", "--limit", "10", "--"],
                    ["expand", "--pool", "warm", "--limit", "10", "--apply=true"],
                    ["expand", "--pool", "warm", "--limit", "10", "--apply=false"],
                ):
                    self.assertEqual(kernel.tools.plan_call("perception-factory-ops", bad_args, caller_role="主理")["mode"], "pending_approval", msg=bad_args)
                with self.assertRaises(ApprovalError):
                    validate_match({"tool": "x", "int_ranges": {"limit": [1, 10], "--limit": [1, 300]}})
                with self.assertRaises(ApprovalError):
                    validate_match({"tool": "x", "subcommands": [".."]})

                # is_social 调带 readonly_actions 的对外工具仍须严拦
                soc_tok = kernel.tokens.issue(role="只读调度", lead=False, is_social=True, social_policy={"allowed_tools": ["perception-factory-ops"]}, letter_id="m-s", run_id="r-s")
                try:
                    os.environ["DUDU_ROLE"] = "只读调度"
                    os.environ["DUDU_TOKEN"] = soc_tok
                    err_soc = io.StringIO()
                    self.assertEqual(cli_main(["tool", "perception-factory-ops", "status", "--pool", "warm", "--apply"], state_base=self.state_dir, stderr=err_soc), 1)
                    self.assertIn("外部普通群禁止", err_soc.getvalue())
                finally:
                    os.environ.pop("DUDU_ROLE", None)
                    os.environ.pop("DUDU_TOKEN", None)
                    kernel.tokens.revoke(soc_tok)

                # kernel_proxied_readonly 路径同样剥离 6 个代理环境变量
                out_ro_env = io.StringIO()
                self.assertEqual(cli_main(["tool", "perception-factory-ops", "status", "--pool", "warm", "--apply"], state_base=self.state_dir, stdout=out_ro_env), 0)
                self.assertTrue(all(v is None for v in json.loads(out_ro_env.getvalue())["proxy"].values()))
                kernel.approvals.get(1)
                self.assertIn("host_owner_cli", kernel.approvals.format_show(1))

                # 非法 match 或空 scope 时不消费飞书本人依据，随后合法调用仍可用
                kernel.feishu.record_approval_evidence("ev-keep-alive", tool="one-flag", sender_id="ou_owner_test", excerpt="同意", kind="message")
                lead_tok2 = kernel.tokens.issue(role="主理", lead=True, letter_id="m-ev", run_id="r-ev")
                try:
                    os.environ["DUDU_ROLE"] = "主理"
                    os.environ["DUDU_TOKEN"] = lead_tok2
                    self.assertEqual(cli_main(["approvals", "add", "--scope", "x", "--evidence", "ev-keep-alive", "--match-json", json.dumps({"tool": "one-flag", "args_prefix": ["a"], "subcommands": ["b"]})], state_base=self.state_dir, stderr=io.StringIO()), 1)
                    self.assertEqual(cli_main(["approvals", "add", "--scope", "   ", "--evidence", "ev-keep-alive", "--match-json", json.dumps({"tool": "one-flag", "params": {"apply": "true"}, "forbid_positional": True})], state_base=self.state_dir, stderr=io.StringIO()), 1)
                    self.assertEqual(cli_main(["approvals", "add", "--scope", "合法复用依据", "--evidence", "ev-keep-alive", "--match-json", json.dumps({"tool": "one-flag", "params": {"apply": "true"}, "forbid_positional": True})], state_base=self.state_dir, stdout=io.StringIO()), 0)
                finally:
                    os.environ.pop("DUDU_ROLE", None)
                    os.environ.pop("DUDU_TOKEN", None)
                    kernel.tokens.revoke(lead_tok2)

                # _pending_restart_keys 期间 kernel.step() 实际跳过到期例行与排队信件调度；has_active_calls 阻止空闲重启
                kernel.routines.upsert_row({"id": "restart-guard-job", "to": "主理", "schedule": {"every_minutes": 1}, "task": "测试暂停"}, enable=True)
                queued_lt = kernel.mailbox.enqueue("主理", "重启排空期间不应启动", sender="user")
                with kernel._active_lock:
                    kernel._pending_restart_keys.append("test_key")
                kernel.step()
                self.assertEqual(kernel.mailbox.get_letter("主理", queued_lt["id"])["status"], "queued")
                st_rt = json.loads(kernel.routines.state_path.read_text(encoding="utf-8")) if kernel.routines.state_path.is_file() else {}
                self.assertIsNone(((st_rt.get("routines") or {}).get("restart-guard-job") or {}).get("last_run"))
                with kernel.tools._active_lock:
                    kernel.tools._active_calls = 1
                self.assertFalse(kernel._maybe_restart_when_idle())
                with kernel.tools._active_lock:
                    kernel.tools._active_calls = 0
                with self.assertLogs(level="INFO"):
                    self.assertTrue(kernel._maybe_restart_when_idle())
                kernel.stop_event.clear()
                kernel.restart_requested = False
        finally:
            for k, old_v in old_env.items():
                if old_v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = old_v

    def test_reject_all_pending_clears_queue_logs_audit_and_blocks_bulk_approve(self):
        """校验 /拒绝全部 与 /拒绝 全部 批量清废单、写 rejected 审计、聚合通知角色，并严禁群聊误触或批量同意。"""
        from dudu_core.tools_reg import PENDING_APPROVAL_TTL_SECONDS

        hit_log = self.root / "bulk_reject_hits.log"
        tool_bin = write_executable(
            self.root / "fake_bulk_out",
            f"""
            import sys
            from pathlib import Path
            with Path({json.dumps(str(hit_log))}).open("a", encoding="utf-8") as fh:
                fh.write(" ".join(sys.argv[1:]) + "\\n")
            """,
        )
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            kernel.roles.add_role("研发部", backend="codex", duty="研发测试")
            kernel.tools.add_tool("bulk-out", command=[str(tool_bin)], description="批量拒批测试工具", outward=True)

            # 1) 创建有效 pending（主理 x2 跨项目、研发部 x1、已不存在角色 x1、user x1）+ 1 条超 24h 超期旧单
            a1 = kernel.tools.plan_call("bulk-out", ["--token", "customtok123456", "m1"], caller_role="主理", project="proj-a")["approval"]["id"]
            a2 = kernel.tools.plan_call("bulk-out", ["--password", "MyPass99!", "m2"], caller_role="主理", project="proj-b")["approval"]["id"]
            a3 = kernel.tools.plan_call("bulk-out", ["d1"], caller_role="研发部", project="proj-c")["approval"]["id"]
            a_ghost = kernel.tools.plan_call("bulk-out", ["g1"], caller_role="已删除角色")["approval"]["id"]
            a_user = kernel.tools.plan_call("bulk-out", ["u1"], caller_role="user")["approval"]["id"]
            a_old = kernel.tools.plan_call("bulk-out", ["stale"], caller_role="主理")["approval"]["id"]
            raw_p = json.loads(kernel.tools.pending_path.read_text(encoding="utf-8"))
            raw_p[a_old]["created_at"] = raw_p[a_old]["created_at"] - PENDING_APPROVAL_TTL_SECONDS - 60.0
            kernel.tools.pending_path.write_text(json.dumps(raw_p, ensure_ascii=False), encoding="utf-8")

            # 2) 团队群 / 普通群 / 非本人私聊 / 无斜杠 / 带多余参数 / 批量同意 均不得触发
            team_msg = {
                "message_id": "om_team_bulk_rej",
                "chat_id": "oc_team_test",
                "chat_type": "group",
                "is_team": True,
                "sender_id": "ou_owner_test",
                "text": "/拒绝全部",
                "attachments": [],
                "reply_target_id": "om_team_bulk_rej",
            }
            kernel.route_inbound(team_msg)
            non_owner_dm = {
                "message_id": "om_other_owner",
                "chat_id": "oc_dm_test",
                "chat_type": "p2p",
                "is_team": False,
                "is_social": False,
                "sender_id": "ou_stranger",
                "text": "/拒绝全部",
                "attachments": [],
            }
            kernel.route_inbound(non_owner_dm)
            for idx, txt in enumerate(("拒绝全部", "/拒绝全部 extra", "/拒绝 全部 extra", "/同意全部", "/同意 全部", "/同意 all"), 1):
                msg = kernel.feishu.accept_raw(_dm_msg(f"om_guard_{idx}", txt, ts_ms=1765872000000 + idx * 1000))
                kernel.route_inbound(msg)
            self.assertEqual(len(kernel.tools.list_approvals(statuses=("pending",))), 5)
            self.assertFalse(hit_log.exists())

            # 3) 多条待批缺编号提示含 /拒绝全部 快捷提示
            msg_hint = kernel.feishu.accept_raw(_dm_msg("om_mp_hint", "/拒绝", ts_ms=1765872010000))
            kernel.route_inbound(msg_hint)
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            hint_texts = [x["content"].get("text", "") for x in _sent_items(self.read_lark_store()) if x["msg_type"] == "text"]
            self.assertTrue(any("/拒绝全部" in t for t in hint_texts), msg=hint_texts)

            # 4) 私聊 /拒绝全部：清空 5 条 pending、清理 1 条超期旧单、写 5 条 rejected 审计、跨项目聚合 project=None、脱敏空格分隔密钥
            raw_p2 = json.loads(kernel.tools.pending_path.read_text(encoding="utf-8"))
            raw_p2[a_old]["status"] = "pending"
            raw_p2[a_old]["decided_at"] = None
            kernel.tools.pending_path.write_text(json.dumps(raw_p2, ensure_ascii=False), encoding="utf-8")

            msg_clear = kernel.feishu.accept_raw(_dm_msg("om_bulk_rej_1", "/拒绝全部", ts_ms=1765872020000))
            kernel.route_inbound(msg_clear)
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))

            self.assertEqual(kernel.tools.list_approvals(statuses=("pending",)), [])
            for aid in (a1, a2, a3, a_ghost, a_user):
                self.assertEqual(kernel.tools.get_approval(aid)["status"], "rejected")
            self.assertEqual(kernel.tools.get_approval(a_old)["status"], "expired")
            self.assertFalse(hit_log.exists())

            audit_rows = [
                json.loads(line) for line in kernel.tools.calls_path.read_text(encoding="utf-8").splitlines() if line.strip()
            ]
            rej_rows = [r for r in audit_rows if r.get("status") == "rejected"]
            self.assertEqual({r.get("approval_id") for r in rej_rows}, {a1, a2, a3, a_ghost, a_user})

            lead_letters = [lt for lt in kernel.mailbox.list_letters("主理") if lt.get("kind") == "tool_result"]
            dev_letters = [lt for lt in kernel.mailbox.list_letters("研发部") if lt.get("kind") == "tool_result"]
            self.assertEqual(len(lead_letters), 1)
            self.assertIsNone(lead_letters[0].get("project"))
            self.assertIn(a1, lead_letters[0]["text"])
            self.assertIn("proj-a", lead_letters[0]["text"])
            self.assertIn(a2, lead_letters[0]["text"])
            self.assertIn("proj-b", lead_letters[0]["text"])
            self.assertEqual(len(dev_letters), 1)
            self.assertEqual(dev_letters[0].get("project"), "proj-c")
            self.assertIn(a3, dev_letters[0]["text"])
            self.assertIsNone(kernel.roles.get_role("已删除角色"))

            sent_texts = [x["content"].get("text", "") for x in _sent_items(self.read_lark_store()) if x["msg_type"] == "text"]
            last_msg = sent_texts[-1]
            self.assertIn("批量拒绝 5 条待确认申请", last_msg)
            self.assertIn("另有 1 条超期旧单", last_msg)
            self.assertNotIn("customtok123456", last_msg)
            self.assertNotIn("MyPass99!", last_msg)
            self.assertIn("[REDACTED]", last_msg)

            # 5) 仅剩超期旧单（有效待审 0 条）时 /拒绝全部 明确提示已清理超期单
            a_only_exp = kernel.tools.plan_call("bulk-out", ["exp"], caller_role="主理")["approval"]["id"]
            raw_p3 = json.loads(kernel.tools.pending_path.read_text(encoding="utf-8"))
            raw_p3[a_only_exp]["created_at"] = raw_p3[a_only_exp]["created_at"] - PENDING_APPROVAL_TTL_SECONDS - 60.0
            kernel.tools.pending_path.write_text(json.dumps(raw_p3, ensure_ascii=False), encoding="utf-8")
            kernel.route_inbound(kernel.feishu.accept_raw(_dm_msg("om_bulk_rej_only_exp", "/拒绝全部", ts_ms=1765872025000)))
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            only_exp_msg = [x["content"].get("text", "") for x in _sent_items(self.read_lark_store()) if x["msg_type"] == "text"][-1]
            self.assertIn("已顺带清理 1 条超期旧单", only_exp_msg)

            # 6) 队列为空时再次 /拒绝 全部 幂等回复
            kernel.route_inbound(kernel.feishu.accept_raw(_dm_msg("om_bulk_rej_empty", "/拒绝 全部", ts_ms=1765872030000)))
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            empty_msg = [x["content"].get("text", "") for x in _sent_items(self.read_lark_store()) if x["msg_type"] == "text"][-1]
            self.assertIn("审批队列已为空", empty_msg)

            # 7) 全部别名（/拒绝 全部、/拒绝所有、/清空审批、/拒绝 --all、/拒绝 *）与 >10 条截断
            for idx, cmd in enumerate(("/拒绝 全部", "/拒绝所有", "/清空审批", "/拒绝 --all", "/拒绝 *"), 1):
                cid = kernel.tools.plan_call("bulk-out", [f"alias-{idx}"], caller_role="主理")["approval"]["id"]
                kernel.route_inbound(kernel.feishu.accept_raw(_dm_msg(f"om_alias_{idx}", cmd, ts_ms=1765872040000 + idx * 1000)))
                self.assertEqual(kernel.tools.get_approval(cid)["status"], "rejected", msg=cmd)
            many_ids = [kernel.tools.plan_call("bulk-out", [f"m-{i}"], caller_role="主理")["approval"]["id"] for i in range(12)]
            kernel.route_inbound(kernel.feishu.accept_raw(_dm_msg("om_bulk_many", "/拒绝全部", ts_ms=1765872060000)))
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            self.assertTrue(all(kernel.tools.get_approval(mid)["status"] == "rejected" for mid in many_ids))
            many_msg = [x["content"].get("text", "") for x in _sent_items(self.read_lark_store()) if x["msg_type"] == "text"][-1]
            self.assertIn("批量拒绝 12 条待确认申请", many_msg)
            self.assertIn("其余 2 条已一并拒绝", many_msg)
            self.assertEqual(kernel.tools.list_approvals(statuses=("pending",)), [])
            self.assertFalse(hit_log.exists())


if __name__ == "__main__":
    import unittest
    unittest.main()
