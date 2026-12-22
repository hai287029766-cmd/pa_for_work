"""M5b 单元测试：团队群话题路由、原话题回复、敏感指令拦截、置顶名册自动刷新与断线补拉去重。"""
import copy
import io
import json
import os
import time
from pathlib import Path

from unittest.mock import patch

from dudu_core.board import format_roster_text
from dudu_core.cli import main as cli_main
from dudu_core.config import ConfigError, PROTECTED_EXACT_KEYS, load_config, set_config_value, validate_config
from dudu_core.feishu import FeishuChannel, Lark, normalize_inbound_message
from dudu_core.loop import Kernel, _parse_team_mention
from tests.helpers import FakeClock, IsolatedDuduTestCase, wait_until, write_executable


def _group_event(msg_id, text, *, sender="ou_owner_test", chat_id="oc_team_test",
                 root_id="", parent_id="", thread_id="", ts_ms=1765890000000):
    ev = {
        "type": "im.message.receive_v1",
        "message_id": msg_id,
        "chat_id": chat_id,
        "chat_type": "group",
        "sender_id": sender,
        "sender_type": "user",
        "message_type": "text",
        "content": json.dumps({"text": text}, ensure_ascii=False),
        "create_time": str(ts_ms),
    }
    if root_id:
        ev["root_id"] = root_id
    if parent_id:
        ev["parent_id"] = parent_id
    if thread_id:
        ev["thread_id"] = thread_id
    return ev


def _dm_event(msg_id, text, *, sender="ou_owner_test", chat_id="oc_dm_test", ts_ms=1765890000000):
    return {
        "type": "im.message.receive_v1",
        "message_id": msg_id,
        "chat_id": chat_id,
        "chat_type": "p2p",
        "sender_id": sender,
        "sender_type": "user",
        "message_type": "text",
        "content": json.dumps({"text": text}, ensure_ascii=False),
        "create_time": str(ts_ms),
    }


def _poll_item(msg_id, text, *, sender="ou_owner_test", chat_id="oc_team_test", root_id="", ts_ms=1765890000000):
    item = {
        "message_id": msg_id,
        "chat_id": chat_id,
        "create_time": str(ts_ms),
        "msg_type": "text",
        "sender": {"sender_type": "user", "id": sender},
        "body": {"content": json.dumps({"text": text}, ensure_ascii=False)},
    }
    if root_id:
        item["root_id"] = root_id
    return item


def _reply_text_of(item):
    data = item.get("data") or {}
    mtype = data.get("msg_type")
    if mtype == "text":
        return json.loads(data["content"])["text"]
    if mtype == "post":
        parsed = json.loads(data["content"])
        return ((parsed.get("zh_cn") or {}).get("content") or [[{}]])[0][0].get("text", "")
    return ""


class TestM5bTeamAndRoster(IsolatedDuduTestCase):
    def _enable_team_chat(self, team_chat_id="oc_team_test", *, auto_pin_roster=True):
        cfg = copy.deepcopy(self.default_cfg)
        cfg["feishu"]["team_chat_id"] = team_chat_id
        cfg["feishu"]["auto_pin_roster"] = auto_pin_roster
        self.write_config(cfg)

    def test_config_protection_validation_and_ignore_when_unconfigured(self):
        """未配 team_chat_id 时忽略群消息；feishu.team_chat_id 受保护禁止 config set，校验规则生效。"""
        cfg = load_config(self.config_path)
        self.assertEqual(cfg["feishu"]["team_chat_id"], "")
        self.assertTrue(cfg["feishu"]["auto_pin_roster"])
        self.assertIn("feishu.team_chat_id", PROTECTED_EXACT_KEYS)

        with self.assertRaises(ConfigError):
            set_config_value("feishu.team_chat_id", "oc_evil", path=self.config_path)
        with self.assertRaises(ConfigError):
            set_config_value("feishu.auto_pin_roster", "not-bool", path=self.config_path)
        bad_cfg = copy.deepcopy(cfg)
        bad_cfg["feishu"]["team_chat_id"] = 12345
        with self.assertRaises(ConfigError):
            validate_config(bad_cfg)

        # 未配置 team_chat_id 时，normalize 与 Kernel 均静默忽略群消息
        raw = _group_event("om_grp_unconf", "研发部，查一下")
        self.assertIsNone(normalize_inbound_message(
            raw, owner_open_id="ou_owner_test", dm_chat_id="oc_dm_test", team_chat_id="",
        ))
        self.update_lark_store(lambda st: st.update(stream_events=[raw]))
        with Kernel(self.state_dir, config_override=self.config_path) as kernel:
            for _ in range(8):
                kernel.step()
                time.sleep(0.03)
            self.assertEqual(kernel.mailbox.list_letters("主理"), [])

        store = self.read_lark_store()
        self.assertEqual(store.get("sent_messages") or [], [])
        self.assertEqual(store.get("replied_messages") or [], [])
        self.assertEqual(store.get("reactions") or [], [])

    def test_team_owner_only_and_never_rebind_in_group(self):
        """已配 team_chat_id 时只响应本人；群内其他成员与其他群静默忽略；群消息绝不触发重绑。"""
        self._enable_team_chat("oc_team_test")
        other_member = _group_event("om_other_member", "帮我看看", sender="ou_colleague")
        other_group = _group_event("om_other_group", "帮我看看", chat_id="oc_other_group")
        owner_child = _group_event(
            "om_owner_child", "/状态", root_id="om_thread_root", parent_id="om_parent_1", thread_id="omt_1",
        )
        # normalize 层核验线程锚点与反重绑
        self.assertIsNone(normalize_inbound_message(
            other_member, owner_open_id="ou_owner_test", dm_chat_id="oc_dm_test", team_chat_id="oc_team_test",
        ))
        self.assertIsNone(normalize_inbound_message(
            other_group, owner_open_id="ou_owner_test", dm_chat_id="oc_dm_test", team_chat_id="oc_team_test",
        ))
        self.assertIsNone(normalize_inbound_message(
            _group_event("om_unpaired_grp", "hi"), owner_open_id="", dm_chat_id="", team_chat_id="oc_team_test",
        ))
        self.assertIsNone(normalize_inbound_message(
            _group_event("om_stranger_bind", "/绑定 123456", sender="ou_attacker"),
            owner_open_id="ou_owner_test", dm_chat_id="oc_dm_test", team_chat_id="oc_team_test", allow_rebind=True,
        ))
        norm = normalize_inbound_message(
            owner_child, owner_open_id="ou_owner_test", dm_chat_id="oc_dm_test", team_chat_id="oc_team_test", allow_rebind=True,
        )
        self.assertIsNotNone(norm)
        self.assertEqual(norm["chat_type"], "group")
        self.assertTrue(norm["is_team"])
        self.assertFalse(norm["rebind"])
        self.assertEqual(norm["root_id"], "om_thread_root")
        self.assertEqual(norm["parent_id"], "om_parent_1")
        self.assertEqual(norm["thread_id"], "omt_1")
        self.assertEqual(norm["reply_target_id"], "om_thread_root")

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            rec = kernel.pairing.generate()
            bind_in_group = _group_event("om_owner_bind_grp", f"/绑定 {rec['code']}", root_id="om_bind_root")
            for raw in (other_member, other_group, owner_child, bind_in_group):
                if (m := kernel.feishu.accept_raw(raw)) is not None:
                    kernel.route_inbound(m)
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))

        store = self.read_lark_store()
        self.assertEqual([r["message_id"] for r in (store.get("reactions") or [])], ["om_owner_child", "om_owner_bind_grp"])
        replies = store.get("replied_messages") or []
        self.assertEqual(len(replies), 2)
        self.assertEqual(replies[0]["reply_to"], "om_thread_root")
        self.assertTrue(replies[0]["data"]["reply_in_thread"])
        self.assertIn("主理", _reply_text_of(replies[0]))
        self.assertEqual(replies[1]["reply_to"], "om_bind_root")
        self.assertIn("请回私聊处理", _reply_text_of(replies[1]))
        # 确认未改变 owner / dm_chat_id 配对
        self.assertEqual(load_config(self.config_path)["feishu"]["dm_chat_id"], "oc_dm_test")

    def test_sensitive_commands_blocked_and_readonly_commands_reply_in_thread(self):
        """群内敏感/审批指令一律拒绝并提示回私聊；只读/展示指令（/状态 /看板 /mr /meego）均回原话题；原消息不可回复时降级直发。"""
        self._enable_team_chat("oc_team_test")
        fake_mr = write_executable(
            self.fake_bin / "fake_mr_dash",
            """
            import json
            print(json.dumps({
                "header": {"title": {"tag": "plain_text", "content": "MR 总览"}, "template": "blue"},
                "elements": [{"tag": "div", "text": {"tag": "lark_md", "content": "共 2 条 MR"}}]
            }, ensure_ascii=False))
            """,
        )
        fake_meego = write_executable(
            self.fake_bin / "fake_meego_dash",
            """
            print("Meego 总览纯文字：3 条待办")
            """,
        )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            kernel.roles.add_role("研发部", backend="codex", duty="负责研发。")
            kernel.tools.add_tool("mr-dashboard", command=[str(fake_mr)], needs_credentials=True)
            kernel.tools.add_tool("meego-dashboard", command=[str(fake_meego)], needs_credentials=True)
            kernel.tools.add_tool("ext-push", command=["/bin/echo", "ok"], outward=True)
            plan = kernel.tools.plan_call("ext-push", ["hi"], caller_role="主理")
            apr_id = plan["approval"]["id"]
            # 预先登记一条长期授权，测试群内撤销应被拦
            kernel.feishu.record_approval_evidence("ev-init-1", tool="ext-push", sender_id="ou_owner_test", excerpt="长期同意")
            ev = kernel.feishu.verify_owner_evidence("ev-init-1", tool="ext-push", consume=True)
            rule = kernel.approvals.add("测试授权", {"tool": "ext-push", "args_prefix": ["hi"]}, evidence=ev)

            sensitive_cmds = [
                ("om_s1", f"/同意 {apr_id}"),
                ("om_s2", f"/拒绝 {apr_id}"),
                ("om_s3", f"/同意并以后不再问 {apr_id}"),
                ("om_s4", "/授权"),
                ("om_s5", "/切换 gemini"),
                ("om_s6", f"撤销第 {rule['id']} 条"),
                ("om_s7", "同意并以后不再问"),
            ]
            for mid, text in sensitive_cmds:
                m = kernel.feishu.accept_raw(_group_event(mid, text))
                self.assertIsNotNone(m)
                kernel.route_inbound(m)

            # 验证敏感操作全部未执行
            self.assertEqual(kernel.roles.get_lead()["backend"], "claude")
            self.assertEqual(kernel.tools.get_approval(apr_id)["status"], "pending")
            self.assertFalse(kernel.approvals.get(rule["id"])["revoked"])

            # 群内只读/展示快捷指令
            for mid, text in (
                ("om_ro_board", "/看板"),
                ("om_ro_detail", "/看板 研发部"),
                ("om_ro_mr", "/mr"),
                ("om_ro_meego", "/meego"),
            ):
                m = kernel.feishu.accept_raw(_group_event(mid, text, root_id=f"root_{mid}"))
                kernel.route_inbound(m)

            # 顺测 reply 原消息不存在时降级直发到 chat_id
            self.update_lark_store(lambda st: st.update(reply_fail_ids=["om_deleted_msg"]))
            kernel.feishu.send_reply("fallback-test-1", "oc_team_test", "om_deleted_msg", "降级测试内容", reply_in_thread=True)
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))

        store = self.read_lark_store()
        replies = store.get("replied_messages") or []
        by_target = {r["reply_to"]: r for r in replies}
        for mid, _ in sensitive_cmds:
            self.assertIn(mid, by_target)
            self.assertTrue(by_target[mid]["data"]["reply_in_thread"])
            self.assertIn("请回私聊处理", _reply_text_of(by_target[mid]))

        self.assertEqual(by_target["root_om_ro_board"]["data"]["msg_type"], "interactive")
        self.assertTrue(by_target["root_om_ro_board"]["data"]["reply_in_thread"])
        self.assertIn("员工卡：研发部", _reply_text_of(by_target["root_om_ro_detail"]))
        self.assertEqual(by_target["root_om_ro_mr"]["data"]["msg_type"], "interactive")
        self.assertIn("Meego 总览纯文字", _reply_text_of(by_target["root_om_ro_meego"]))

        # 验证降级直发到了团队群
        sent = store.get("sent_messages") or []
        self.assertTrue(any(
            m["data"].get("receive_id") == "oc_team_test" and "降级测试内容" in json.loads(m["data"]["content"])["text"]
            for m in sent
        ))

    def test_group_mention_routes_directly_to_department_and_replies_in_thread(self):
        """群内点名（研发部，… 与 @研发部 …）直达部门并剥离前缀，完成后在原话题 reply_in_thread=True 回复。"""
        self._enable_team_chat("oc_team_test")
        seen_prompts = self.root / "dev_prompts.jsonl"
        lead_called = self.root / "lead_called.txt"

        write_executable(
            self.fake_bin / "fake_agy",
            f"""
            import json
            from pathlib import Path
            Path({json.dumps(str(lead_called))}).write_text("lead_ran", encoding="utf-8")
            print(json.dumps({{"event": "result", "result": {{"status": "SUCCESS", "conversation_id": "c-l", "response": "主理收悉"}}}}))
            """,
        )
        write_executable(
            self.fake_bin / "fake_codex",
            f"""
            import json, sys
            from pathlib import Path
            prompt = sys.argv[-1]
            with Path({json.dumps(str(seen_prompts))}).open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({{"prompt": prompt}}, ensure_ascii=False) + "\\n")
            tag = "BUG_FIXED" if "修一下 bug" in prompt else "CHECK_DONE"
            print(json.dumps({{"type": "thread.started", "thread_id": "th-dev"}}))
            print(json.dumps({{"type": "item.completed", "item": {{"id": "1", "type": "agent_message", "text": f"研发部完成：{{tag}}"}}}}))
            print(json.dumps({{"type": "turn.completed", "usage": {{"input_tokens": 20, "output_tokens": 10}}}}))
            """,
        )

        ev1 = _group_event("om_m1", "研发部，修一下 bug", ts_ms=1765890001000)
        ev2 = _group_event("om_m2", "@研发部 请查一下", root_id="om_m2_root", ts_ms=1765890002000)
        ev3 = _group_event("om_m3", "研发部: 检查配置项", ts_ms=1765890003000)
        ev4 = _group_event("om_m4", "研发部, 核对日志", ts_ms=1765890004000)
        ev5 = _group_event("om_m5", "研发部：补全说明", ts_ms=1765890005000)
        ev6 = _group_event("om_m6", "研发部 帮看下配置", ts_ms=1765890006000)
        self.update_lark_store(lambda st: st.update(stream_events=[ev1, ev2, ev3, ev4, ev5, ev6]))

        with Kernel(self.state_dir, config_override=self.config_path) as kernel:
            kernel.roles.add_role("研发", backend="codex", duty="短名干扰测试。")
            kernel.roles.add_role("研发部", backend="codex", duty="负责核心代码修复。")
            # 验证无分隔符前缀不误路由到部门
            self.assertEqual(_parse_team_mention("研发部怎么样了", kernel.roles.list_roles()), (None, "研发部怎么样了"))
            ok = wait_until(
                lambda: len(self.read_lark_store().get("replied_messages") or []) >= 6,
                timeout=12.0,
                on_tick=kernel.step,
            )
            self.assertTrue(ok)
            self.assertFalse(lead_called.exists())
            self.assertEqual(kernel.mailbox.list_letters("研发"), [])

        prompts = [json.loads(ln)["prompt"] for ln in seen_prompts.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(prompts), 6)
        self.assertIn("信件正文：\n修一下 bug", prompts[0])
        self.assertNotIn("信件正文：\n研发部，", prompts[0])
        self.assertIn("信件正文：\n请查一下", prompts[1])
        self.assertNotIn("信件正文：\n@研发部", prompts[1])
        self.assertIn("信件正文：\n检查配置项", prompts[2])
        self.assertIn("信件正文：\n核对日志", prompts[3])
        self.assertIn("信件正文：\n补全说明", prompts[4])
        self.assertIn("信件正文：\n帮看下配置", prompts[5])
        self.assertNotIn("信件正文：\n研发部 ", prompts[5])

        replies = self.read_lark_store().get("replied_messages") or []
        by_target = {r["reply_to"]: r for r in replies}
        self.assertIn("om_m1", by_target)
        self.assertEqual(by_target["om_m1"]["data"]["msg_type"], "post")
        self.assertEqual(json.loads(by_target["om_m1"]["data"]["content"])["zh_cn"]["content"][0][0]["tag"], "md")
        self.assertTrue(by_target["om_m1"]["data"]["reply_in_thread"])
        self.assertIn("BUG_FIXED", _reply_text_of(by_target["om_m1"]))
        self.assertIn("om_m2_root", by_target)
        self.assertEqual(by_target["om_m2_root"]["data"]["msg_type"], "post")
        self.assertTrue(by_target["om_m2_root"]["data"]["reply_in_thread"])
        self.assertIn("CHECK_DONE", _reply_text_of(by_target["om_m2_root"]))

    def test_group_unmentioned_lead_dispatch_to_dept_returns_to_original_thread(self):
        """群内未点名走主理 → 主理 dudu run 派研发部 → 研发部回报 → 主理最终汇总回到原话题。"""
        self._enable_team_chat("oc_team_test")

        write_executable(
            self.fake_bin / "fake_agy",
            """
            import json, subprocess, sys
            prompt = next((a[3:] for a in sys.argv[1:] if a.startswith("-p=")), "")
            if "【研发部 交付结果】" in prompt:
                reply = "主理最终汇总：研发部已完成排查，服务正常。"
            else:
                subprocess.run(
                    ["dudu", "run", "--to", "研发部", "请排查群里反馈的延迟问题"],
                    capture_output=True, text=True, check=True,
                )
                reply = "收到，已分派研发部排查。"
            print(json.dumps({"event": "result", "result": {"status": "SUCCESS", "conversation_id": "c-lead-grp", "response": reply}}, ensure_ascii=False))
            """,
        )
        write_executable(
            self.fake_bin / "fake_codex",
            """
            import json
            print(json.dumps({"type": "thread.started", "thread_id": "th-dev-2"}))
            print(json.dumps({"type": "item.completed", "item": {"id": "1", "type": "agent_message", "text": "已定位并修复缓存抖动"}}))
            print(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 30, "output_tokens": 15}}))
            """,
        )

        ev = _group_event("om_topic_msg", "帮我看一下今天接口延迟为什么高", root_id="om_topic_root", ts_ms=1765890010000)
        self.update_lark_store(lambda st: st.update(stream_events=[ev]))

        with Kernel(self.state_dir, config_override=self.config_path) as kernel:
            kernel.roles.add_role("研发部", backend="codex", duty="负责后端研发。")
            ok = wait_until(
                lambda: len(self.read_lark_store().get("replied_messages") or []) >= 2,
                timeout=8.0,
                on_tick=kernel.step,
            )
            self.assertTrue(ok)

        store = self.read_lark_store()
        replies = store.get("replied_messages") or []
        self.assertEqual(len(replies), 2)
        self.assertTrue(all(r["reply_to"] == "om_topic_root" and r["data"]["reply_in_thread"] for r in replies))
        texts = [_reply_text_of(r) for r in replies]
        self.assertFalse(any("【派活】" in t for t in texts))
        self.assertTrue(any("【纯告知｜" in t and "｜主理】\n收到，已分派研发部排查。" in t and "— claude-opus-5-5-high（high）" in t for t in texts))
        self.assertTrue(any("【已交付｜" in t and "｜主理←研发部】\n主理最终汇总：研发部已完成排查" in t and "— claude-opus-5-5-high（high）" in t for t in texts))
        post_replies = [r for r in replies if r["data"]["msg_type"] == "post"]
        self.assertEqual(len(post_replies), 2)
        self.assertTrue(all(json.loads(r["data"]["content"])["zh_cn"]["content"][0][0]["tag"] == "md" for r in post_replies))
        # 私聊不应收到这条群话题回复
        self.assertEqual(store.get("sent_messages") or [], [])

    def test_roster_pin_auto_refresh_on_role_changes_and_dedup(self):
        """/名册 发群置顶，未变化不重复刷群；角色新增/修改/删除自动发新名册、置顶新消息并取消旧置顶；取消旧置顶失败不阻塞。"""
        # 1) 未配置 team_chat_id 时，私聊 /名册 直接返回纯文字且不置顶
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            kernel.projects.add_project("alpha", name="核心平台", paths=[str(self.projects_dir)])
            kernel.roles.add_role("研发部", backend="codex", model="gpt-6.3-astra", duty="负责核心代码。", projects=["alpha"])
            m = kernel.feishu.accept_raw(_dm_event("om_dm_roster_1", "/名册"))
            kernel.route_inbound(m)
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
        st0 = self.read_lark_store()
        self.assertEqual(st0.get("pinned_messages") or [], [])
        self.assertEqual(len(st0.get("sent_messages") or []), 1)
        roster_dm = json.loads(st0["sent_messages"][0]["data"]["content"])["text"]
        self.assertIn("研发部", roster_dm)
        self.assertIn("codex（gpt-6.3-astra｜强度：", roster_dm)
        self.assertIn("核心平台(alpha)", roster_dm)
        self.assertIn("/状态", roster_dm)
        self.assertIn("私聊", roster_dm)

        # 2) 配置 team_chat_id，先验「此前从未发过名册时，新增角色不自动刷群」
        self._enable_team_chat("oc_team_test", auto_pin_roster=True)
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            self.assertEqual(
                cli_main(["roles", "add", "测试部", "--backend", "gemini", "--duty", "负责测试。"], state_base=self.state_dir, stdout=io.StringIO()),
                0,
            )
            time.sleep(0.15)
            self.assertEqual(self.read_lark_store().get("pinned_messages") or [], [])

            # 群内首次发 /名册 → 发群并置顶
            m1 = kernel.feishu.accept_raw(_group_event("om_r_cmd1", "/名册"))
            kernel.route_inbound(m1)
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            st1 = self.read_lark_store()
            pins1 = st1.get("pinned_messages") or []
            self.assertEqual(len(pins1), 1)
            first_roster_mid = pins1[0]["message_id"]
            self.assertEqual(kernel.feishu.get_team_roster()["message_id"], first_roster_mid)
            self.assertTrue(kernel.feishu.get_team_roster()["pinned"])

            # 内容未变再次发 /名册 或调 refresh_team_roster(force=False) → 不重复刷群
            m2 = kernel.feishu.accept_raw(_group_event("om_r_cmd2", "/名册"))
            kernel.route_inbound(m2)
            res_noop = kernel.refresh_team_roster(force=False)
            self.assertTrue(res_noop["skipped"])
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            self.assertEqual(len(self.read_lark_store().get("pinned_messages") or []), 1)

            # IPC 新增角色 → 后台异步自动发新名册、置顶新消息并取消旧置顶
            self.assertEqual(
                cli_main(["roles", "add", "运维部", "--backend", "claude", "--duty", "负责发布运维。"], state_base=self.state_dir, stdout=io.StringIO()),
                0,
            )
            self.assertTrue(wait_until(
                lambda: kernel.feishu.get_team_roster().get("message_id") not in ("", None, first_roster_mid),
                timeout=4.0,
            ))
            st2 = self.read_lark_store()
            self.assertEqual(len(st2.get("pinned_messages") or []), 2)
            second_roster_mid = st2["pinned_messages"][1]["message_id"]
            self.assertNotEqual(second_roster_mid, first_roster_mid)
            self.assertEqual([u["message_id"] for u in (st2.get("unpinned_messages") or [])], [first_roster_mid])
            latest_sent = json.loads(st2["sent_messages"][-1]["data"]["content"])["text"]
            self.assertIn("运维部", latest_sent)

            # IPC 修改角色（模拟旧置顶取消失败，验证不阻塞新置顶落盘）
            self.update_lark_store(lambda st: st.update(unpin_fail_ids=[second_roster_mid]))
            self.assertEqual(
                cli_main(["roles", "set", "运维部", "duty=负责稳定性与发布运维。"], state_base=self.state_dir, stdout=io.StringIO()),
                0,
            )
            self.assertTrue(wait_until(
                lambda: kernel.feishu.get_team_roster().get("message_id") not in ("", None, second_roster_mid),
                timeout=4.0,
            ))
            st3 = self.read_lark_store()
            self.assertEqual(len(st3.get("pinned_messages") or []), 3)
            third_roster_mid = st3["pinned_messages"][2]["message_id"]
            self.assertEqual(kernel.feishu.get_team_roster()["message_id"], third_roster_mid)
            self.assertTrue(kernel.feishu.get_team_roster()["pinned"])
            self.assertIn("稳定性与发布运维", json.loads(st3["sent_messages"][-1]["data"]["content"])["text"])

            # IPC 删除角色 → 自动刷新并取消旧置顶
            self.assertEqual(
                cli_main(["roles", "remove", "运维部"], state_base=self.state_dir, stdout=io.StringIO()),
                0,
            )
            self.assertTrue(wait_until(
                lambda: kernel.feishu.get_team_roster().get("message_id") not in ("", None, third_roster_mid),
                timeout=4.0,
            ))
            st4 = self.read_lark_store()
            self.assertEqual(len(st4.get("pinned_messages") or []), 4)
            self.assertIn(third_roster_mid, [u["message_id"] for u in (st4.get("unpinned_messages") or [])])
            self.assertNotIn("运维部", json.loads(st4["sent_messages"][-1]["data"]["content"])["text"])

            # 关闭 auto_pin_roster 后，新增角色不再自动刷群
            set_config_value("feishu.auto_pin_roster", False, path=self.config_path)
            self.assertEqual(
                cli_main(["roles", "add", "文档部", "--backend", "gemini", "--duty", "负责文档整理。"], state_base=self.state_dir, stdout=io.StringIO()),
                0,
            )
            time.sleep(0.2)
            self.assertEqual(len(self.read_lark_store().get("pinned_messages") or []), 4)

            # 私聊发 /名册（此时摘要已因新增文档部而变）触发同步刷新团队群置顶并私聊回纯文字名册
            m_dm_sync = kernel.feishu.accept_raw(_dm_event("om_dm_roster_sync", "/名册"))
            kernel.route_inbound(m_dm_sync)
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            st5 = self.read_lark_store()
            self.assertEqual(len(st5.get("pinned_messages") or []), 5)
            self.assertTrue(any(
                m["data"].get("receive_id") == "oc_dm_test" and "文档部" in json.loads(m["data"]["content"])["text"]
                for m in (st5.get("sent_messages") or [])
            ))

            # 强制刷新（force=True）即使内容未变也会重发换置顶
            forced = kernel.refresh_team_roster(force=True)
            self.assertTrue(forced["ok"] and forced["changed"] and forced["pinned"])
            self.assertEqual(len(self.read_lark_store().get("pinned_messages") or []), 6)

    def test_poll_once_catchup_team_messages_and_deduplication(self):
        """断线重连后 poll_once 同步补拉私聊与团队群消息，更新 team_poll_cursor_ms，且 seen 去重不重投。"""
        self._enable_team_chat("oc_team_test")
        clock = FakeClock(500.0)
        dup_ev = _group_event("om_team_dup", "/状态", ts_ms=1765890100000)
        missed_team = _poll_item("om_team_missed", "/状态", chat_id="oc_team_test", root_id="om_missed_root", ts_ms=1765890105000)
        stranger_team = _poll_item("om_team_stranger", "/状态", sender="ou_other", chat_id="oc_team_test", ts_ms=1765890106000)
        missed_dm = _poll_item("om_dm_missed", "/状态", chat_id="oc_dm_test", ts_ms=1765890107000)

        self.update_lark_store(lambda st: st.update(
            stream_mode="online",
            stream_events=[dup_ev],
            poll_messages_by_chat={
                "oc_dm_test": [missed_dm],
                "oc_team_test": [
                    _poll_item("om_team_dup", "/状态", chat_id="oc_team_test", ts_ms=1765890100000),
                    missed_team,
                    stranger_team,
                ],
            },
        ))

        with Kernel(self.state_dir, config_override=self.config_path, clock=clock) as kernel:
            # 1) 先经长连接收到 dup_ev
            self.assertTrue(wait_until(
                lambda: len(self.read_lark_store().get("replied_messages") or []) >= 1,
                timeout=5.0,
                on_tick=kernel.step,
            ))
            # 2) 模拟长连接断线，触发轮询补拉
            self.update_lark_store(lambda st: st.update(stream_mode="drop"))
            self.assertTrue(wait_until(lambda: not kernel.feishu.connected, timeout=4.0, on_tick=kernel.step))
            clock.advance(35.0)
            kernel.step()
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            # 再补拉一次，验证全部已去重不重投
            extra = kernel.feishu.poll_once()
            self.assertEqual(extra, [])

        store = self.read_lark_store()
        self.assertIn("oc_dm_test", store.get("poll_chats") or [])
        self.assertIn("oc_team_test", store.get("poll_chats") or [])
        replies = store.get("replied_messages") or []
        self.assertEqual([r["reply_to"] for r in replies], ["om_team_dup", "om_missed_root"])
        sent = store.get("sent_messages") or []
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["data"]["receive_id"], "oc_dm_test")

        # 验证 feishu_state.json 写入了独立的 team_poll_cursor_ms
        fstate = json.loads((self.state_dir / "feishu_state.json").read_text(encoding="utf-8"))
        self.assertEqual(fstate["team_poll_cursor_ms"], 1765890105000)
        self.assertEqual(fstate["poll_cursor_ms"], 1765890107000)

    def test_list_messages_filters_items_older_than_boundary_ms(self):
        """list_messages 同一页内遇到早于 boundary_ms 的消息应过滤掉并停止继续翻页。"""
        lark = Lark(self.state_dir, config_override=self.config_path)
        older = _poll_item("om_old", "旧消息", chat_id="oc_dm_test", ts_ms=1765890099999)
        equal_ts = _poll_item("om_eq", "同毫秒消息", chat_id="oc_dm_test", ts_ms=1765890100000)
        newer = _poll_item("om_new", "新消息", chat_id="oc_dm_test", ts_ms=1765890105000)

        with patch.object(
            lark,
            "api",
            return_value={
                "items": [newer, equal_ts, older],
                "has_more": True,
                "page_token": "next-page",
            },
        ) as mock_api:
            got = lark.list_messages("oc_dm_test", boundary_ms=1765890100000)

        self.assertEqual(mock_api.call_count, 1)
        self.assertEqual([x["message_id"] for x in got], ["om_new", "om_eq"])

    def test_poll_once_skips_messages_older_than_cursor_even_if_not_in_seen(self):
        """seen 为空时，poll_once 仍跳过早于游标的历史消息，既不投递也不写入 seen 或打 OK 表情。"""
        self._enable_team_chat("oc_team_test")
        (self.state_dir / "feishu_state.json").write_text(json.dumps({
            "seen": {},
            "poll_cursor_ms": 1765890100000,
            "team_poll_cursor_ms": 1765890200000,
            "deliveries": {},
            "owner_evidences": {},
            "team_roster": {},
        }, ensure_ascii=False), encoding="utf-8")

        old_dm = _poll_item("om_dm_old", "旧私聊", chat_id="oc_dm_test", ts_ms=1765890050000)
        new_dm = _poll_item("om_dm_new", "新私聊", chat_id="oc_dm_test", ts_ms=1765890105000)
        old_team = _poll_item("om_team_old", "旧群聊", chat_id="oc_team_test", ts_ms=1765890150000)
        new_team = _poll_item("om_team_new", "新群聊", chat_id="oc_team_test", ts_ms=1765890205000)

        self.update_lark_store(lambda st: st.update(
            poll_messages_by_chat={
                "oc_dm_test": [old_dm, new_dm],
                "oc_team_test": [old_team, new_team],
            },
        ))

        ch = FeishuChannel(self.state_dir, config_override=self.config_path, enable_listener=False)
        accepted = ch.poll_once()
        self.assertEqual([m["message_id"] for m in accepted], ["om_dm_new", "om_team_new"])

        # 再测第二层防线：即便 list_messages 未过滤返回了更早消息，poll_once 也应跳过
        old_dm_leak = _poll_item("om_dm_leak", "漏网旧私聊", chat_id="oc_dm_test", ts_ms=1765890090000)
        with patch.object(ch.lark, "list_messages", side_effect=[[old_dm_leak], []]):
            leaked = ch.poll_once()
        self.assertEqual(leaked, [])

        fstate = json.loads((self.state_dir / "feishu_state.json").read_text(encoding="utf-8"))
        self.assertIn("om_dm_new", fstate["seen"])
        self.assertIn("om_team_new", fstate["seen"])
        self.assertNotIn("om_dm_old", fstate["seen"])
        self.assertNotIn("om_team_old", fstate["seen"])
        self.assertNotIn("om_dm_leak", fstate["seen"])
        self.assertEqual(fstate["poll_cursor_ms"], 1765890105000)
        self.assertEqual(fstate["team_poll_cursor_ms"], 1765890205000)

        reactions = self.read_lark_store().get("reactions") or []
        self.assertEqual([r["message_id"] for r in reactions], ["om_dm_new", "om_team_new"])

    def test_team_thread_reply_attaches_recent_5_context_and_root_msg_skips(self):
        """团队群话题回复自动附加该话题最近 5 条上文；新开根消息不拉取上文。"""
        self._enable_team_chat("oc_team_test")
        seen_prompts = self.root / "thread_ctx_prompts.jsonl"
        write_executable(
            self.fake_bin / "fake_agy",
            f"""
            import json, sys
            from pathlib import Path
            p = next((a[3:] for a in sys.argv[1:] if a.startswith("-p=")), "")
            with Path({json.dumps(str(seen_prompts))}).open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({{"prompt": p}}, ensure_ascii=False) + "\\n")
            print(json.dumps({{"status": "SUCCESS", "conversation_id": "agy-th", "response": "收到"}}))
            """,
        )
        thread_msgs = [
            _poll_item(f"om_th_{i}", f"第{i}句讨论", chat_id="oc_team_test", ts_ms=1765890000000 + i * 1000)
            for i in range(1, 8)
        ]
        for it in thread_msgs:
            it["root_id"] = "om_th_1"
            it["thread_id"] = "omt_1"
        self.update_lark_store(lambda st: st.update(poll_messages_by_chat={"omt_1": thread_msgs}))

        ev_reply = _group_event("om_th_8", "飞书文档呢", root_id="om_th_1", thread_id="omt_1", ts_ms=1765890008000)
        ev_root = _group_event("om_fresh_root", "新话题安排一下", ts_ms=1765890009000)
        self.update_lark_store(lambda st: st.update(stream_events=[ev_reply, ev_root]))

        with Kernel(self.state_dir, config_override=self.config_path) as kernel:
            self.assertTrue(wait_until(
                lambda: len(self.read_lark_store().get("replied_messages") or []) >= 2,
                timeout=8.0, on_tick=kernel.step,
            ))

        prompts = [json.loads(ln)["prompt"] for ln in seen_prompts.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(prompts), 2)
        self.assertIn("【当前话题近期上文（最近 5 条）】", prompts[0])
        for n in ("第3句讨论", "第4句讨论", "第5句讨论", "第6句讨论", "第7句讨论"):
            self.assertIn(n, prompts[0])
        self.assertNotIn("第1句讨论", prompts[0])
        self.assertNotIn("第2句讨论", prompts[0])
        self.assertIn("【当前消息】\n飞书文档呢", prompts[0])
        self.assertNotIn("【当前话题近期上文", prompts[1])
        self.assertIn("信件正文：\n新话题安排一下", prompts[1])

    def test_role_aliases_and_four_char_word_order_mention_routing(self):
        """角色 aliases 别名解析与冲突拦截，以及四字中文部门自动词序互换点名直达（无分隔符不误判）。"""
        from dudu_core.roles import RoleError

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False) as kernel:
            r_sp = kernel.roles.add_role("策略产品", backend="gemini", duty="策略。", aliases=["产品策略"])
            self.assertEqual(r_sp["aliases"], ["产品策略"])
            kernel.roles.add_role("内容运营", backend="gemini", duty="写稿。")
            kernel.roles.set_role("策略产品", ops=[{"field": "aliases", "op": "add", "value": "策略组"}])
            self.assertEqual(kernel.roles.get_role("产品策略")["name"], "策略产品")
            self.assertEqual(kernel.roles.get_role("策略组")["name"], "策略产品")

            with self.assertRaises(RoleError):
                kernel.roles.add_role("冲突角色", backend="gemini", duty="test", aliases=["策略组"])
            with self.assertRaises(RoleError):
                kernel.roles.set_role("内容运营", ops=[{"field": "aliases", "op": "add", "value": "策略产品"}])

            all_roles = kernel.roles.list_roles()
            self.assertEqual(_parse_team_mention("产品策略 没明白", all_roles), ("策略产品", "没明白"))
            self.assertEqual(_parse_team_mention("策略组，看下这份方案", all_roles), ("策略产品", "看下这份方案"))
            self.assertEqual(_parse_team_mention("运营内容 改一下标题", all_roles), ("内容运营", "改一下标题"))
            self.assertEqual(_parse_team_mention("@运营内容，核对配图", all_roles), ("内容运营", "核对配图"))
            self.assertEqual(_parse_team_mention("运营内容怎么样了", all_roles), (None, "运营内容怎么样了"))

    def test_custom_assistant_name_via_init_dm_command_board_roster_and_dm_escrow(self):
        """支持自定义助手名称：init --name、私聊 /助手名 改名同步名册/看板标题/私聊托管默认代发署名。"""
        from dudu_core.board import build_board_card, render_board_html
        from dudu_core.config import assistant_name
        from plugins import dm_escrow
        from tools.install import init_config

        init_cfg = self.root / "init_custom_cfg.json"
        res_init = init_config(
            config_file=init_cfg, profile="my-pa",
            knowledge=str(self.knowledge_dir), projects=str(self.projects_dir),
            assistant_name="阿福",
        )
        self.assertEqual(res_init["assistant_name"], "阿福")
        self.assertEqual(assistant_name(path=init_cfg), "阿福")

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False) as kernel:
            msg_rename = kernel.feishu.accept_raw(_dm_event("om_rename_1", "/助手名 阿福"))
            kernel.route_inbound(msg_rename)
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            self.assertEqual(assistant_name(path=self.config_path), "阿福")

            snap = kernel.board_builder.snapshot()
            self.assertEqual(snap["assistant_name"], "阿福")
            self.assertIn("阿福 Agent 管理看板", json.dumps(build_board_card(snap), ensure_ascii=False))
            rendered_html = render_board_html(snap, token="tok-secret-never-leak")
            self.assertIn("阿福 指挥台", rendered_html)
            self.assertNotIn("tok-secret-never-leak", rendered_html)

            roster_txt = format_roster_text(kernel.roles, kernel.projects, assistant_label=assistant_name(path=self.config_path))
            self.assertIn("【阿福 团队名册】", roster_txt)

            cur_cfg = load_config(self.config_path)
            self.assertEqual(dm_escrow._signed_text(cur_cfg["dm_escrow"], "你好", cfg=cur_cfg), "你好\n\n—— 阿福 代发")
            self.assertEqual(dm_escrow._resolve_signature(cur_cfg["dm_escrow"], "signature_vip", cfg=cur_cfg), "—— 阿福 代发")


if __name__ == "__main__":
    import unittest
    unittest.main()
