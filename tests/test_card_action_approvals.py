"""飞书审批卡 Card 2.0 原生按钮与 card.action.trigger 长连接回调全链路单测。"""
import json
import sys
import time
from pathlib import Path

from dudu_core.board import build_outward_approval_card
from dudu_core.feishu import EVENT_CARD_ACTION, EVENT_MESSAGE, FeishuChannel, normalize_card_action
from dudu_core.loop import Kernel
from tests.helpers import IsolatedDuduTestCase, wait_until, write_executable


def _has_buttons(card):
    body_els = ((card.get("body") or {}).get("elements")) or card.get("elements") or []
    for el in body_els:
        if el.get("tag") in ("action", "button"):
            return True
        if el.get("tag") == "column_set":
            for col in el.get("columns") or ():
                if any(c.get("tag") == "button" for c in (col.get("elements") or ())):
                    return True
    return False


class TestCardActionApprovals(IsolatedDuduTestCase):
    def _mutate_store(self, fn):
        st = json.loads(self.lark_store.read_text(encoding="utf-8"))
        fn(st)
        tmp = self.lark_store.with_suffix(".tmp")
        tmp.write_text(json.dumps(st, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.lark_store)

    def _read_store(self):
        return json.loads(self.lark_store.read_text(encoding="utf-8"))

    def _create_outward_script(self, log_file, name="outward_op.py"):
        script = self.root / name
        write_executable(
            script,
            f"""
            import sys
            from pathlib import Path
            with Path({json.dumps(str(log_file))}).open("a", encoding="utf-8") as fh:
                fh.write(" ".join(sys.argv[1:]) + "\\n")
            print("exec_ok:" + " ".join(sys.argv[1:]))
            """,
        )
        return script

    def _flat_click(self, *, event_id, apr_id, decision, operator_id="ou_owner_test", chat_id="oc_dm_test", message_id="om_card_1", token="tok_card_1", action_tag="button"):
        return {
            "type": EVENT_CARD_ACTION,
            "event_id": event_id,
            "operator_id": operator_id,
            "chat_id": chat_id,
            "message_id": message_id,
            "token": token,
            "action_tag": action_tag,
            "action_value": json.dumps({
                "dudu_action": "approval_decide",
                "approval_id": apr_id,
                "decision": decision,
            }, ensure_ascii=False),
        }

    def test_normalize_card_action_formats_and_security_guards(self):
        """兼容扁平与飞书 v2 信封；未配对、非本人、非私聊、非 button、缺 event_id+token、未知 decision 全部 fail-closed。"""
        v2_ev = {
            "header": {"event_type": EVENT_CARD_ACTION, "event_id": "ev-v2-1"},
            "event": {
                "operator": {"open_id": "ou_owner_test"},
                "context": {"open_chat_id": "oc_dm_test", "open_message_id": "om_v2"},
                "token": "tok_v2",
                "action": {"tag": "button", "value": {"dudu_action": "approval_decide", "approval_id": "apr-9", "decision": "approve_once"}},
            },
        }
        norm = normalize_card_action(v2_ev, owner_open_id="ou_owner_test", dm_chat_id="oc_dm_test")
        self.assertIsNotNone(norm)
        self.assertEqual(norm["event_id"], "ev-v2-1")
        self.assertEqual(norm["dedup_key"], "card:ev-v2-1")
        self.assertEqual(norm["approval_id"], "apr-9")
        self.assertEqual(norm["decision"], "approve_once")

        # 无 event_id 时用 token 派生稳定确定性 dedup_key
        no_eid = self._flat_click(event_id="", apr_id="apr-9", decision="reject", token="tok_stable")
        norm2 = normalize_card_action(no_eid, owner_open_id="ou_owner_test", dm_chat_id="oc_dm_test")
        norm2_again = normalize_card_action(no_eid, owner_open_id="ou_owner_test", dm_chat_id="oc_dm_test")
        self.assertIsNotNone(norm2)
        self.assertEqual(len(norm2["event_id"]), 24)
        self.assertEqual(norm2["dedup_key"], norm2_again["dedup_key"])

        # 全量拒绝场景（含空/缺失 event_type、type、action_tag 严格 fail-closed）
        self.assertIsNone(normalize_card_action(v2_ev, owner_open_id="", dm_chat_id="oc_dm_test"))
        self.assertIsNone(normalize_card_action(v2_ev, owner_open_id="ou_owner_test", dm_chat_id=""))
        self.assertIsNone(normalize_card_action(self._flat_click(event_id="e1", apr_id="a1", decision="approve_once", operator_id="ou_other"), owner_open_id="ou_owner_test", dm_chat_id="oc_dm_test"))
        self.assertIsNone(normalize_card_action(self._flat_click(event_id="e2", apr_id="a1", decision="approve_once", chat_id="oc_group_other"), owner_open_id="ou_owner_test", dm_chat_id="oc_dm_test"))
        self.assertIsNone(normalize_card_action(self._flat_click(event_id="e3", apr_id="a1", decision="approve_once", action_tag="select_static"), owner_open_id="ou_owner_test", dm_chat_id="oc_dm_test"))
        self.assertIsNone(normalize_card_action(self._flat_click(event_id="e3b", apr_id="a1", decision="approve_once", action_tag=""), owner_open_id="ou_owner_test", dm_chat_id="oc_dm_test"))
        empty_type = self._flat_click(event_id="e3c", apr_id="a1", decision="approve_once")
        empty_type["type"] = ""
        self.assertIsNone(normalize_card_action(empty_type, owner_open_id="ou_owner_test", dm_chat_id="oc_dm_test"))
        v2_empty_type = json.loads(json.dumps(v2_ev))
        v2_empty_type["header"]["event_type"] = ""
        self.assertIsNone(normalize_card_action(v2_empty_type, owner_open_id="ou_owner_test", dm_chat_id="oc_dm_test"))
        bad_json = self._flat_click(event_id="e3d", apr_id="a1", decision="approve_once")
        bad_json["action_value"] = "{not-json"
        self.assertIsNone(normalize_card_action(bad_json, owner_open_id="ou_owner_test", dm_chat_id="oc_dm_test"))
        self.assertIsNone(normalize_card_action(self._flat_click(event_id="e4", apr_id="a1", decision="bogus"), owner_open_id="ou_owner_test", dm_chat_id="oc_dm_test"))
        self.assertIsNone(normalize_card_action(self._flat_click(event_id="", apr_id="a1", decision="reject", token=""), owner_open_id="ou_owner_test", dm_chat_id="oc_dm_test"))

        # authz_managed 工具的审批卡不展示 approve_dir 按钮与 /同意目录 文案，且禁转发
        am_card = build_outward_approval_card({"id": "apr-am", "tool": "git-branch-mr", "command": ["git"], "authz_managed": True}, dir_targets={"file": str(self.root)})
        self.assertIs(am_card["config"].get("enable_forward"), False)
        col_sets = [el for el in am_card["body"]["elements"] if el.get("tag") == "column_set"]
        decs = [c["elements"][0]["behaviors"][0]["value"]["decision"] for c in col_sets[0]["columns"]]
        self.assertNotIn("approve_dir", decs)
        self.assertNotIn("/同意目录", json.dumps(am_card, ensure_ascii=False))

    def test_approve_once_executes_and_refreshes_card_via_stream(self):
        """正向 1：stream_cards 推送同意本次 → 执行外部工具、私聊回报、token 刷新原卡为绿色无按钮终态。"""
        exec_log = self.root / "exec_once.log"
        script = self._create_outward_script(exec_log)
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=True, enable_ipc=False) as kernel:
            kernel.roles.add_role("研发部", backend="codex", duty="研发。")
            kernel.tools.add_tool("send-note", command=[sys.executable, str(script)], outward=True, params=["--msg"], description="发通知")
            auth = {"role": "研发部", "is_owner": False, "task_id": "t-1", "run_id": "r-1", "letter_id": "l-1", "project": ""}
            plan = kernel._ipc_tool_plan({"name": "send-note", "args": ["--msg", "hello"]}, auth)
            self.assertEqual(plan["mode"], "pending_approval")
            aid = plan["approval"]["id"]

            self.assertTrue(wait_until(lambda: kernel.feishu.connected and kernel.feishu.card_connected, timeout=5.0))
            self._mutate_store(lambda st: st.setdefault("stream_cards", []).append(
                self._flat_click(event_id="ev-once-1", apr_id=aid, decision="approve_once", token="tok_once_1")
            ))
            self.assertTrue(wait_until(
                lambda: exec_log.exists() and len(self._read_store().get("card_updates") or []) >= 1,
                timeout=6.0, on_tick=kernel.step,
            ))
            self.assertIn("--msg hello", exec_log.read_text(encoding="utf-8"))
            upd = self._read_store()["card_updates"][0]
            self.assertEqual(upd["token"], "tok_once_1")
            card = upd["card"]
            self.assertEqual(card["schema"], "2.0")
            self.assertEqual(card["header"]["template"], "green")
            self.assertIn("已同意", card["header"]["title"]["content"])
            self.assertFalse(_has_buttons(card))

    def test_approve_always_and_approve_dir_and_reject_and_guards(self):
        """正向 2/2b/3 + 安全反例：长期放行、按目录放行、拒绝、非本人/群聊拒绝、重复 event_id 去重与双击防重。"""
        exec_log = self.root / "exec_multi.log"
        script = self._create_outward_script(exec_log)
        proj_root = self.root / "proj_dir"
        sub_a = proj_root / "sub_a"
        sub_b = proj_root / "sub_b"
        sub_a.mkdir(parents=True, exist_ok=True)
        sub_b.mkdir(parents=True, exist_ok=True)
        file_a = sub_a / "a.txt"
        file_b = sub_b / "b.txt"
        file_a.write_text("a", encoding="utf-8")
        file_b.write_text("b", encoding="utf-8")

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False) as kernel:
            kernel.roles.add_role("内容运营", backend="codex", duty="运营。")
            kernel.tools.add_tool("send-ping", command=[sys.executable, str(script)], outward=True, params=["--to"], description="ping")
            kernel.tools.add_tool("send-file", command=[sys.executable, str(script)], outward=True, params=["--file"], path_params=["--file"], description="传文件")
            auth = {"role": "内容运营", "is_owner": False, "task_id": "t-2", "run_id": "r-2", "letter_id": "l-2", "project": ""}

            # 1) approve_always（记录并消费 kind=card_action 依据）
            p1 = kernel._ipc_tool_plan({"name": "send-ping", "args": ["--to", "team"]}, auth)
            aid1 = p1["approval"]["id"]
            # 安全反例：非本人或群聊直接调 route_card_action 均被拒
            self.assertIsNone(kernel.route_card_action({
                "event_id": "ev-bad-op", "operator_id": "ou_attacker", "chat_id": "oc_dm_test",
                "dudu_action": "approval_decide", "approval_id": aid1, "decision": "approve_once", "token": "tok_bad", "message_id": "om_bad",
            }))
            self.assertIsNone(kernel.route_card_action({
                "event_id": "ev-bad-chat", "operator_id": "ou_owner_test", "chat_id": "oc_group_fwd",
                "dudu_action": "approval_decide", "approval_id": aid1, "decision": "approve_once", "token": "tok_bad", "message_id": "om_bad",
            }))
            self.assertEqual(kernel.tools.get_approval(aid1)["status"], "pending")
            self.assertFalse(exec_log.exists())

            # 正常点击「同意并长期放行」
            act_always = kernel.feishu.accept_card_action(self._flat_click(event_id="ev-always-1", apr_id=aid1, decision="approve_always", token="tok_always_1"))
            self.assertIsNotNone(act_always)
            # 重复 event_id 在 accept_card_action 去重丢弃
            self.assertIsNone(kernel.feishu.accept_card_action(self._flat_click(event_id="ev-always-1", apr_id=aid1, decision="approve_always", token="tok_always_1")))

            res1 = kernel.route_card_action(act_always)
            self.assertTrue(res1["ok"])
            self.assertTrue(wait_until(lambda: exec_log.exists() and len(exec_log.read_text().splitlines()) == 1, timeout=5.0))
            rules = kernel.approvals.list_rules()
            self.assertEqual(len(rules), 1)
            self.assertEqual(rules[0]["evidence"]["kind"], "card_action")
            # 二次同参数免审批（proxied 模式直接代跑）
            p1_again = kernel._ipc_tool_plan({"name": "send-ping", "args": ["--to", "team"]}, auth)
            self.assertEqual(p1_again["mode"], "proxied")
            lines_before_dup = len(exec_log.read_text().splitlines())

            # 不同 event_id 双击旧单 → 409 不重复执行，且精确校验 tok_dup_1 刷新为无按钮终态
            act_dup = kernel.feishu.accept_card_action(self._flat_click(event_id="ev-always-2", apr_id=aid1, decision="approve_once", token="tok_dup_1"))
            res_dup = kernel.route_card_action(act_dup)
            self.assertFalse(res_dup["ok"])
            self.assertEqual(res_dup["status"], 409)
            self.assertTrue(wait_until(
                lambda: any(u["token"] == "tok_dup_1" for u in (self._read_store().get("card_updates") or [])),
                timeout=5.0,
            ))
            dup_upd = [u for u in self._read_store()["card_updates"] if u["token"] == "tok_dup_1"][0]
            self.assertFalse(_has_buttons(dup_upd["card"]))
            self.assertIn("未重复执行", json.dumps(dup_upd["card"], ensure_ascii=False))
            self.assertEqual(len(exec_log.read_text().splitlines()), lines_before_dup)

            # 2) approve_dir 按目录长期放行（相邻子目录免审）
            p2 = kernel._ipc_tool_plan({"name": "send-file", "args": ["--file", str(file_a)]}, auth)
            aid2 = p2["approval"]["id"]
            act_dir = kernel.feishu.accept_card_action(self._flat_click(event_id="ev-dir-1", apr_id=aid2, decision="approve_dir", token="tok_dir_1"))
            res2 = kernel.route_card_action(act_dir)
            self.assertTrue(res2["ok"])
            self.assertTrue(wait_until(lambda: len(kernel.approvals.list_rules()) == 2, timeout=5.0))
            p2_sib = kernel._ipc_tool_plan({"name": "send-file", "args": ["--file", str(sub_a / "a2.txt")]}, auth)
            self.assertEqual(p2_sib["mode"], "proxied")

            # 3) reject 拒绝：不执行、卡片变红无按钮、通知发起角色信箱
            p3 = kernel._ipc_tool_plan({"name": "send-file", "args": ["--file", str(file_b)]}, auth)
            aid3 = p3["approval"]["id"]
            lines_before = len(exec_log.read_text().splitlines())
            act_rej = kernel.feishu.accept_card_action(self._flat_click(event_id="ev-rej-1", apr_id=aid3, decision="reject", token="tok_rej_1"))
            res3 = kernel.route_card_action(act_rej)
            self.assertTrue(res3["ok"])
            self.assertEqual(res3["decision"], "rejected")
            self.assertTrue(wait_until(lambda: any(u["token"] == "tok_rej_1" for u in (self._read_store().get("card_updates") or [])), timeout=5.0))
            rej_upd = [u for u in self._read_store()["card_updates"] if u["token"] == "tok_rej_1"][0]
            self.assertEqual(rej_upd["card"]["header"]["template"], "red")
            self.assertIn("已拒绝", rej_upd["card"]["header"]["title"]["content"])
            self.assertFalse(_has_buttons(rej_upd["card"]))
            self.assertEqual(len(exec_log.read_text().splitlines()), lines_before)
            letters = kernel.mailbox.list_letters("内容运营")
            self.assertTrue(any("已拒绝执行工具" in (m.get("text") or "") for m in letters))

    def test_token_update_fallback_and_consumer_isolation(self):
        """update_card_by_token 失败降级 patch_card；card.action.trigger 退出不影响消息通道 ch.connected。"""
        # 1) token 失败 → 降级 patch_card
        self._mutate_store(lambda st: st.update(card_update_fail=True))
        ch = FeishuChannel(self.state_dir, config_override=self.config_path, enable_listener=False)
        card = build_outward_approval_card({"id": "apr-fb", "tool": "t", "command": ["echo"]}, interactive=False, resolved_status="approved", resolved_note="ok")
        self.assertTrue(ch.refresh_card_after_action(token="tok_exp", message_id="om_patch_1", card=card))
        patched = self._read_store().get("patched_messages") or []
        self.assertEqual(len(patched), 1)
        self.assertEqual(patched[0]["message_id"], "om_patch_1")

        # 2) card.action.trigger 异常退出不影响 im.message.receive_v1 在线状态
        write_executable(
            self.fake_bin / "fake_lark_cli",
            f"""
            import sys, time
            args = sys.argv[1:]
            if args[:1] == ["--profile"]:
                args = args[2:]
            if args[:2] == ["event", "consume"]:
                if args[2] == {EVENT_CARD_ACTION!r}:
                    sys.stderr.write('{{"ok":false,"error":{{"message":"disconnected"}}}}\\n')
                    sys.stderr.flush()
                    sys.exit(3)
                sys.stderr.write("[event] ready event_key={EVENT_MESSAGE}\\n")
                sys.stderr.flush()
                while sys.stdin.read(1):
                    time.sleep(0.05)
                sys.exit(0)
            print('{{"ok": true, "data": {{}}}}')
            """,
        )
        ch2 = FeishuChannel(self.state_dir, config_override=self.config_path, enable_listener=True)
        ch2.start()
        try:
            self.assertTrue(wait_until(lambda: ch2.connected, timeout=5.0))
            ch2.needs_catchup_poll = False
            time.sleep(0.25)
            self.assertTrue(ch2.connected)
            self.assertFalse(ch2.card_connected)
            self.assertFalse(ch2.needs_catchup_poll)
        finally:
            ch2.stop()
        self.assertFalse(ch2.connected)
        self.assertFalse(ch2.card_connected)
        self.assertEqual(ch2._procs, {})
        self.assertEqual(ch2._threads, [])
