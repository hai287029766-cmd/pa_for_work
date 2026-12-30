import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

from dudu_core.backends import codex as codex_backend
from dudu_core.config import ConfigError, DEFAULT_CONFIG, PROTECTED_EXACT_KEYS, _deep_merge, ensure_owner_key, set_config_value, validate_config
from dudu_core.loop import Kernel
from dudu_core.paths import BEIJING, atomic_json
from dudu_core.permissions import agy_settings_payload
from dudu_core.roles import RoleError, RoleStore
from dudu_core.runner import build_prompt
from plugins import dm_escrow
from plugins.common import PluginError


class FakeGateway:
    """内存飞书私聊替身，用于离线验证 L3 私聊托管全链路。"""

    def __init__(self, *, owner_id="ou_owner_1", extra_owner_ids=(), dm_cid="oc_dm_owner"):
        self.owner_id = owner_id
        self.extra_owner_ids = tuple(extra_owner_ids or ())
        self.dm_cid = dm_cid
        self.chats = {}
        self.search_msgs = []
        self.recent_by_chat = {}
        self.mget_by_id = {}
        self.sent_as_owner = []
        self.sent_memes = []
        self.owner_dms = []
        self._seq = 0

    def owner_open_ids(self):
        return {self.owner_id, *self.extra_owner_ids} - {""}

    def add_chat(self, cid, *, name, target_id, external=False):
        self.chats[cid] = {"chat_id": cid, "name": name, "p2p_target_id": target_id, "external": external, "chat_mode": "p2p"}
        self.recent_by_chat.setdefault(cid, [])

    def push_message(self, cid, *, mid, sender_id, sender_name, text, create_time, sender_type="user", msg_type="text", deleted=False):
        msg = {
            "message_id": mid,
            "chat_id": cid,
            "sender": {"id": sender_id, "name": sender_name, "sender_type": sender_type},
            "msg_type": msg_type,
            "content": json.dumps({"text": text}, ensure_ascii=False),
            "create_time": create_time,
            "deleted": deleted,
        }
        self.search_msgs.append(msg)
        self.recent_by_chat.setdefault(cid, []).insert(0, msg)
        self.mget_by_id[mid] = msg
        return msg

    def list_p2p_chats(self, *, page_size=50):
        return dict(self.chats)

    def search_p2p_messages(self, *, start_iso="", page_size=40):
        return list(self.search_msgs)

    def recent_messages(self, chat_id, *, limit=25):
        return list(self.recent_by_chat.get(chat_id) or ())[:limit]

    def get_messages(self, message_ids):
        return [self.mget_by_id[mid] for mid in message_ids if mid in self.mget_by_id]

    def send_as_owner(self, chat_id, text, *, idempotency_key, verify_signature=""):
        assert isinstance(idempotency_key, str) and 0 < len(idempotency_key) <= 50 and idempotency_key.isascii(), (
            f"idempotency_key 超过 50 字符或非法：{idempotency_key!r}"
        )
        self._seq += 1
        mid = f"om_sent_{self._seq}"
        msg = {
            "message_id": mid,
            "chat_id": chat_id,
            "sender": {"id": self.owner_id, "name": "Owner", "sender_type": "user"},
            "msg_type": "post",
            "content": json.dumps({"text": text}, ensure_ascii=False),
            "create_time": "2026-12-18 19:37",
            "deleted": False,
        }
        self.recent_by_chat.setdefault(chat_id, []).insert(0, msg)
        self.mget_by_id[mid] = msg
        self.sent_as_owner.append({"chat_id": chat_id, "text": text, "idempotency_key": idempotency_key, "message_id": mid})
        if verify_signature and verify_signature not in text:
            raise PluginError("代发消息读回核验未通过")
        return mid

    def notify_owner(self, text, *, idempotency_key):
        assert isinstance(idempotency_key, str) and 0 < len(idempotency_key) <= 50 and idempotency_key.isascii(), (
            f"notify idempotency_key 超过 50 字符或非法：{idempotency_key!r}"
        )
        self.owner_dms.append({"chat_id": self.dm_cid, "text": text, "idempotency_key": idempotency_key})
        return f"om_dm_{len(self.owner_dms)}"

    def send_meme_as_owner(self, chat_id, meme_query, *, idempotency_key):
        assert isinstance(idempotency_key, str) and 0 < len(idempotency_key) <= 50 and idempotency_key.isascii(), (
            f"meme idempotency_key 超过 50 字符或非法：{idempotency_key!r}"
        )
        self._seq += 1
        mid = f"om_meme_{self._seq}"
        msg = {
            "message_id": mid,
            "chat_id": chat_id,
            "sender": {"id": self.owner_id, "name": "Owner", "sender_type": "user"},
            "msg_type": "image",
            "content": json.dumps({"image_key": f"img_{self._seq}"}, ensure_ascii=False),
            "create_time": "2026-12-18 19:38",
            "deleted": False,
        }
        self.recent_by_chat.setdefault(chat_id, []).insert(0, msg)
        self.mget_by_id[mid] = msg
        self.sent_memes.append({"chat_id": chat_id, "query": meme_query, "idempotency_key": idempotency_key, "message_id": mid})
        return mid


class TestDmEscrowConfigAndRoleReadOnly(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.cfg_path = self.root / "config.json"
        self.state_dir = self.root / "state"
        self.cfg = _deep_merge(dict(DEFAULT_CONFIG), {
            "owner": {"open_id": "ou_owner_1"},
            "feishu": {"profile": "test-bot", "dm_chat_id": "oc_dm_owner", "team_chat_id": "oc_team_1", "bot_open_id": "ou_bot_1"},
            "paths": {"knowledge": str(self.root / "kb"), "projects": str(self.root / "projects")},
            "dm_escrow": {
                "enabled": True,
                "role": "私聊托管",
                "read_profile": "default",
                "send_profile": "test-bot",
                "send_identity": "user",
                "owner_name": "Owner",
                "default_window_minutes": 120,
                "max_window_minutes": 720,
                "reply_cooldown_seconds": 300,
                "max_auto_replies_per_chat": 2,
                "contacts": {
                    "oc_vip_1": {"name": "Leader", "open_id": "ou_vip_1", "tier": "VIP", "role_hint": "上级", "report_template": "收到，Owner 这会儿{reason}，方便后第一时间回复您。"}
                },
            },
        })
        atomic_json(self.cfg_path, self.cfg)

    def tearDown(self):
        self.tmp.cleanup()

    def test_dm_escrow_config_protected_and_validated(self):
        self.assertIn("dm_escrow", PROTECTED_EXACT_KEYS)
        validate_config(self.cfg)
        with_empty_mcp = _deep_merge(dict(self.cfg), {"mcp_servers": {}})
        self.assertTrue(validate_config(with_empty_mcp))
        with self.assertRaises(ConfigError):
            validate_config(_deep_merge(dict(self.cfg), {"mcp_servers": {"bad": {"transport": "grpc"}}}))
        with self.assertRaises(ConfigError):
            set_config_value("dm_escrow.enabled", False, path=self.cfg_path)
        bad = _deep_merge(dict(self.cfg), {"dm_escrow": {"contacts": {"oc_x": {"tier": "INVALID"}}}})
        with self.assertRaises(ConfigError):
            validate_config(bad)

    def test_read_only_role_constraints_prompt_and_codex_sandbox(self):
        with mock.patch("dudu_core.config.config_path", return_value=self.cfg_path):
            roles = RoleStore(self.state_dir, config_override=self.cfg_path)
            with self.assertRaises(RoleError):
                roles.add_role("坏只读", backend="claude", duty="test", read_only=True)
            with self.assertRaises(RoleError):
                roles.add_role("坏备用", backend="deepseek", duty="test", fallback=["claude"], read_only=True)
            gem_ro = roles.add_role("只读Gemini", backend="gemini", model="gemini-4-neon-high", duty="只读查证。", fallback=["deepseek"], read_only=True)
            self.assertTrue(gem_ro["read_only"])
            ro = roles.add_role("私聊托管", backend="deepseek", model="deepseek-v4.1-flash-1214", duty="仅查证与提交回执。", read_only=True)
            self.assertTrue(ro["read_only"])
            self.assertEqual(ro["fallback"], ["codex", "gemini"])

            prompt = build_prompt(ro, {"id": "L1", "from": "routine", "text": "核实 PR"}, roles.role_files(ro))
            self.assertIn("只读角色", prompt)
            self.assertNotIn("MEMORY.md", prompt)
            self.assertNotIn("dudu run --to", prompt)

        with mock.patch.object(codex_backend, "resolve_binary", return_value="/usr/bin/codex"), \
             mock.patch.object(codex_backend, "exec_backend", return_value={"ok": True, "text": "done"}) as mexec:
            res = codex_backend.run("check", cfg=self.cfg, cwd=self.root, session="old_sess", read_only=True, state_base=self.state_dir, config_override=self.cfg_path)
            self.assertTrue(res["ok"])
            argv = mexec.call_args.args[0]
            self.assertNotIn("resume", argv)
            joined = " ".join(argv)
            self.assertIn("permissions.dudu.network.enabled=true", joined)
            self.assertIn("features.network_proxy=true", joined)
            self.assertIn("permissions.dudu.network.domains={}", joined)
            self.assertIn("permissions.dudu.network.unix_sockets=", joined)
            self.assertNotIn(f'{json.dumps(str(self.root))}="write"', joined)

    def test_kernel_ipc_blocks_write_ops_and_outward_tools_for_readonly_role(self):
        with Kernel(self.state_dir, config_override=self.cfg_path, enable_feishu_listener=False, enable_board=False) as kernel:
            kernel.roles.add_role("私聊托管", backend="deepseek", duty="L3 托管", read_only=True)
            kernel.roles.add_role("研发部", backend="codex", duty="研发")
            kernel.tools.add_tool("dm-escrow-submit", command=["/usr/bin/python3", "-c", "print('ok')"], sandbox_ok=False, needs_credentials=True, outward=False)
            kernel.tools.add_tool("send-as-user", command=["/usr/bin/python3", "-c", "print('sent')"], sandbox_ok=False, needs_credentials=True, outward=True)

            ro_tok = kernel.runner.tokens.issue(role="私聊托管", lead=False, letter_id="L1", run_id="R1", role_read_only=True)
            res = kernel.handle_ipc({"op": "tools_list", "token": ro_tok})
            self.assertIn("dm-escrow-submit", res["text"])

            plan = kernel.handle_ipc({"op": "tool_plan", "token": ro_tok, "name": "dm-escrow-submit", "args": ["--event-id", "e1"]})
            self.assertEqual(plan["mode"], "proxied")

            with self.assertRaises(PermissionError):
                kernel.handle_ipc({"op": "tool_plan", "token": ro_tok, "name": "send-as-user", "args": []})
            for blocked_op in ("run", "ask_owner", "config_get", "roles_set", "routines_upsert"):
                with self.assertRaises(PermissionError):
                    kernel.handle_ipc({"op": blocked_op, "token": ro_tok})

    def test_runner_passes_dm_escrow_read_paths_to_readonly_role(self):
        extra_dir = self.root / "kb" / "shared-docs"
        extra_dir.mkdir(parents=True, exist_ok=True)
        cfg_with_reads = _deep_merge(dict(self.cfg), {"dm_escrow": {"read_paths": [str(extra_dir)]}})
        atomic_json(self.cfg_path, cfg_with_reads)
        with Kernel(self.state_dir, config_override=self.cfg_path, enable_feishu_listener=False, enable_board=False) as kernel:
            kernel.roles.add_role("私聊托管", backend="deepseek", duty="L3 托管", read_only=True)
            lt = kernel.mailbox.enqueue("私聊托管", "请核实文档", sender="routine", kind="routine")
            with mock.patch.object(kernel.runner, "_invoke_backend", return_value={"ok": True, "text": "已提交", "session": None, "usage": {}}) as minv:
                outcome = kernel.runner.run_letter("私聊托管", lt)
                self.assertTrue(outcome["ok"])
                kw = minv.call_args.kwargs
                self.assertTrue(kw["read_only"])
                self.assertIn(str(extra_dir), kw["read_allow_roots"])

    def test_single_routine_upsert_and_remove_preserves_existing_routines(self):
        with Kernel(self.state_dir, config_override=self.cfg_path, enable_feishu_listener=False, enable_board=False) as kernel:
            kernel.roles.add_role("私聊托管", backend="deepseek", duty="L3 托管", read_only=True)
            kernel.routines.install_data([
                {"id": "triage-gitlab", "to": "主理", "schedule": {"every_minutes": 10}, "task": "t1"},
                {"id": "writing-daily", "to": "主理", "schedule": {"at": ["07:30"]}, "task": "t2"},
            ])
            kernel.routines.set_enabled("triage-gitlab", True)

            okey = ensure_owner_key(self.cfg_path)
            up = kernel.handle_ipc({
                "op": "routines_upsert",
                "owner_key": okey,
                "row": {"id": "dm-escrow-watch", "to": "私聊托管", "schedule": {"every_minutes": 1}, "task": "tick", "wake": "output"},
                "enable": True,
            })
            self.assertTrue(up["created"])
            rows, _ = kernel.routines.list_routines()
            by_id = {r["id"]: r["enabled"] for r in rows}
            self.assertEqual(by_id, {"triage-gitlab": True, "writing-daily": False, "dm-escrow-watch": True})

            rm = kernel.handle_ipc({"op": "routines_remove", "owner_key": okey, "id": "dm-escrow-watch", "missing_ok": True})
            self.assertTrue(rm["removed"])
            rows_after, _ = kernel.routines.list_routines()
            self.assertEqual({r["id"]: r["enabled"] for r in rows_after}, {"triage-gitlab": True, "writing-daily": False})

    def test_agy_denies_schedule_and_dm_escrow_start_stop_ipc_end_to_end(self):
        deny = agy_settings_payload(self.cfg, state_base=self.state_dir, config_override=self.cfg_path)["permissions"]["deny"]
        self.assertIn("schedule", deny)
        self.assertIn("ask_question", deny)

        with Kernel(self.state_dir, config_override=self.cfg_path, enable_feishu_listener=False, enable_board=False) as kernel:
            kernel.roles.add_role("私聊托管", backend="deepseek", duty="L3 托管", read_only=True)
            kernel.routines.install_data([
                {"id": "triage-gitlab", "to": "主理", "schedule": {"every_minutes": 10}, "task": "t1"},
            ])
            kernel.routines.set_enabled("triage-gitlab", True)
            gw = FakeGateway()
            gw.add_chat("oc_peer_1", name="同事A", target_id="ou_peer_1", external=False)
            lead_tok = kernel.runner.tokens.issue(role="主理", lead=True, letter_id="L_lead", run_id="R_lead")
            start_ts = datetime(2026, 12, 18, 21, 30, 0, tzinfo=BEIJING).timestamp()

            with mock.patch.dict(os.environ, {"DUDU_TOKEN": lead_tok}, clear=False):
                res = dm_escrow.start_escrow(
                    cfg=self.cfg, gateway=gw, minutes=30, reason="吃饭",
                    now_ts=start_ts, state_base=self.state_dir, manage_routine=True,
                )
            self.assertTrue(res["ok"])
            rows, _ = kernel.routines.list_routines()
            self.assertEqual({r["id"]: r["enabled"] for r in rows}, {"triage-gitlab": True, "dm-escrow-watch": True})
            watch_row = next(r for r in rows if r["id"] == "dm-escrow-watch")
            self.assertTrue(watch_row["task"])

            # 模拟到期由 RoutineManager/宿主机触发：无 DUDU_TOKEN，走 owner.key 自动移除 dm-escrow-watch
            okey = ensure_owner_key(self.cfg_path)
            with mock.patch.dict(os.environ, {"DUDU_TOKEN": ""}, clear=False), \
                 mock.patch.object(dm_escrow, "read_owner_key", return_value=okey):
                exp = dm_escrow.tick_escrow(
                    cfg=self.cfg, gateway=gw, now_ts=start_ts + 31 * 60,
                    state_base=self.state_dir, manage_routine=True,
                )
            self.assertTrue(exp["expired"])
            rows_after, _ = kernel.routines.list_routines()
            self.assertEqual({r["id"]: r["enabled"] for r in rows_after}, {"triage-gitlab": True})


class TestDmEscrowWorkflowFixes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.state_dir = self.root / "state"
        self.cfg = {
            "owner": {"open_id": "ou_owner_1"},
            "feishu": {"profile": "test-bot", "dm_chat_id": "oc_dm_owner", "bot_open_id": "ou_bot_1"},
            "dm_escrow": {
                "enabled": True,
                "role": "私聊托管",
                "read_profile": "default",
                "send_profile": "test-bot",
                "send_identity": "user",
                "owner_name": "Owner",
                "default_reason": "正在开会",
                "defer_template": "{owner_name}这会儿{reason}，需要本人确认后回你。",
                "signature_colleague": "—— Dudu 代发（Owner 的 AI 助手）",
                "signature_vip": "—— Dudu 代发",
                "ignore_chat_ids": ["oc_dm_owner"],
                "default_window_minutes": 120,
                "max_window_minutes": 720,
                "reply_cooldown_seconds": 300,
                "max_auto_replies_per_chat": 2,
                "max_receipts": 20,
                "contacts": {
                    "oc_vip_1": {
                        "name": "Leader",
                        "open_id": "ou_vip_1",
                        "tier": "VIP",
                        "role_hint": "直属上级",
                        "report_template": "收到，Owner 这会儿{reason}，方便后第一时间回复您。",
                    },
                    "oc_peer_1": {
                        "name": "同事A",
                        "open_id": "ou_peer_1",
                        "tier": "L3_AUTO",
                        "role_hint": "研发",
                    },
                },
            },
        }
        self.gw = FakeGateway()
        self.gw.add_chat("oc_vip_1", name="Leader", target_id="ou_vip_1", external=False)
        self.gw.add_chat("oc_peer_1", name="同事A", target_id="ou_peer_1", external=False)
        self.gw.add_chat("oc_ext_1", name="外部客户", target_id="ou_ext_1", external=True)

    def tearDown(self):
        self.tmp.cleanup()

    def test_minute_precision_baseline_skips_preexisting_and_catches_new_in_same_minute(self):
        start_dt = datetime(2026, 12, 18, 19, 36, 40, tzinfo=BEIJING)
        start_ts = start_dt.timestamp()
        # 启动前同分钟（19:36）已有消息，lark-cli 只返回分钟精度 "2026-12-18 19:36"
        self.gw.push_message("oc_peer_1", mid="om_old_same_min", sender_id="ou_peer_1", sender_name="同事A", text="早上的已解决", create_time="2026-12-18 19:36")

        res = dm_escrow.start_escrow(cfg=self.cfg, gateway=self.gw, duration="60m", reason="开车", now_ts=start_ts, state_base=self.state_dir, manage_routine=False)
        self.assertEqual(res["baseline_count"], 1)

        # 启动后同分钟（19:36:50）新来一条，仍显示 "2026-12-18 19:36"
        self.gw.push_message("oc_peer_1", mid="om_new_same_min", sender_id="ou_peer_1", sender_name="同事A", text="PR 42 合了吗？", create_time="2026-12-18 19:36")

        tick_res = dm_escrow.tick_escrow(
            cfg=self.cfg, gateway=self.gw,
            triage_fn=lambda **_: {"action": "ack_and_think", "text": "收到，我先帮你查一下 PR 状态。"},
            now_ts=start_ts + 25, state_base=self.state_dir, manage_routine=False,
        )
        self.assertEqual(len(tick_res["wakes"]), 1)
        self.assertEqual(tick_res["wakes"][0]["source_message_id"], "om_new_same_min")
        self.assertEqual(len(self.gw.sent_as_owner), 1)
        self.assertIn("我先帮你查一下", self.gw.sent_as_owner[0]["text"])

    def test_burst_over_5_messages_still_delivers_and_vip_external_hard_isolated(self):
        start_ts = datetime(2026, 12, 18, 20, 0, 0, tzinfo=BEIJING).timestamp()
        dm_escrow.start_escrow(cfg=self.cfg, gateway=self.gw, minutes=120, reason="评审会", now_ts=start_ts, state_base=self.state_dir, manage_routine=False)

        # 1) VIP 与外部联系人各自发信：绝不进 triage_fn，VIP 仅报备一次，外部仅通知主人
        self.gw.push_message("oc_vip_1", mid="om_vip_1", sender_id="ou_vip_1", sender_name="Leader", text="晚上同步下进度", create_time="2026-12-18 20:01")
        self.gw.push_message("oc_vip_1", mid="om_vip_2", sender_id="ou_vip_1", sender_name="Leader", text="大概几点方便", create_time="2026-12-18 20:01")
        self.gw.push_message("oc_ext_1", mid="om_ext_1", sender_id="ou_ext_1", sender_name="外部客户", text="报价单看下", create_time="2026-12-18 20:01")
        self.gw.push_message("oc_peer_1", mid="om_peer_src", sender_id="ou_peer_1", sender_name="同事A", text="某个接口改哪了", create_time="2026-12-18 20:01")

        triage_calls = []

        def fake_triage(**kw):
            triage_calls.append(kw["sender_name"])
            return {"action": "ack_and_think", "text": "收到，我这就去代码里帮你核对一下。"}

        tick1 = dm_escrow.tick_escrow(cfg=self.cfg, gateway=self.gw, triage_fn=fake_triage, now_ts=start_ts + 70, state_base=self.state_dir, manage_routine=False)
        self.assertEqual(triage_calls, ["同事A"])
        vip_sends = [s for s in self.gw.sent_as_owner if s["chat_id"] == "oc_vip_1"]
        ext_sends = [s for s in self.gw.sent_as_owner if s["chat_id"] == "oc_ext_1"]
        self.assertEqual(len(vip_sends), 1)
        self.assertEqual(len(ext_sends), 0)
        self.assertEqual(len(tick1["wakes"]), 1)
        ev = tick1["wakes"][0]

        # 2) 深查期间对方连发 7 条短消息，把 om_peer_src 挤出近 5 条窗口
        for i in range(7):
            self.gw.push_message("oc_peer_1", mid=f"om_burst_{i}", sender_id="ou_peer_1", sender_name="同事A", text=f"补充第{i}句", create_time="2026-12-18 20:02")

        # 3) 伪造 VIP chat_id 试图通过 deliver_receipt 发送必须被拦截
        with self.assertRaises(PluginError):
            dm_escrow.deliver_receipt({
                "event_id": ev["event_id"], "chat_id": "oc_vip_1", "sender_open_id": "ou_vip_1",
                "source_message_id": ev["source_message_id"], "mode": "reply", "text": "越权尝试", "owner_summary": "x",
            }, cfg=self.cfg, gateway=self.gw, state_base=self.state_dir, now_ts=start_ts + 90)

        # 4) 合法回执应突破旧 5 条上限正常发送
        delivered = dm_escrow.deliver_receipt({
            "event_id": ev["event_id"],
            "chat_id": ev["chat_id"],
            "sender_open_id": ev["sender_open_id"],
            "sender_name": ev["sender_name"],
            "source_message_id": ev["source_message_id"],
            "mode": "reply",
            "text": "接口已迁到 gateway 模块。",
            "owner_summary": "同事A 问接口迁移，已核实并代复。",
        }, cfg=self.cfg, gateway=self.gw, state_base=self.state_dir, now_ts=start_ts + 100)
        self.assertEqual(delivered["status"], "sent")
        self.assertTrue(any("接口已迁到 gateway 模块" in s["text"] for s in self.gw.sent_as_owner))

    def test_manual_owner_reply_skips_final_send_and_expiry_closes(self):
        start_ts = datetime(2026, 12, 18, 21, 0, 0, tzinfo=BEIJING).timestamp()
        dm_escrow.start_escrow(cfg=self.cfg, gateway=self.gw, minutes=30, reason="晚餐", now_ts=start_ts, state_base=self.state_dir, manage_routine=False)
        self.gw.push_message("oc_peer_1", mid="om_p2", sender_id="ou_peer_1", sender_name="同事A", text="上线时间定了没", create_time="2026-12-18 21:01")
        tick = dm_escrow.tick_escrow(cfg=self.cfg, gateway=self.gw, triage_fn=lambda **_: {"action": "ack_and_think", "text": "收到，我帮你核对下发布记录。"}, now_ts=start_ts + 65, state_base=self.state_dir, manage_routine=False)
        ev = tick["wakes"][0]

        # 主人手动回复接管
        self.gw.push_message("oc_peer_1", mid="om_owner_manual", sender_id="ou_owner_1", sender_name="Owner", text="我自己回啦，今晚 10 点上", create_time="2026-12-18 21:02")
        before_cnt = len(self.gw.sent_as_owner)
        res = dm_escrow.deliver_receipt({
            "event_id": ev["event_id"], "chat_id": ev["chat_id"], "sender_open_id": ev["sender_open_id"],
            "source_message_id": ev["source_message_id"], "mode": "reply", "text": "不应发出", "owner_summary": "x",
        }, cfg=self.cfg, gateway=self.gw, state_base=self.state_dir, now_ts=start_ts + 90)
        self.assertEqual(res["status"], "skipped_owner_manual_reply")
        self.assertEqual(len(self.gw.sent_as_owner), before_cnt)

        # 到期自动关闭并推汇总
        exp = dm_escrow.tick_escrow(cfg=self.cfg, gateway=self.gw, now_ts=start_ts + 31 * 60, state_base=self.state_dir, manage_routine=False)
        self.assertTrue(exp["expired"])
        self.assertFalse(dm_escrow.status_escrow(cfg=self.cfg, state_base=self.state_dir)["active"])

    def test_realistic_35char_feishu_ids_keep_idempotency_keys_within_50_chars_and_post_locale_readback(self):
        long_mid_peer = "om_x100b7d0000000000000000000000001"
        long_mid_vip = "om_x100b7d0000000000000000000000002"
        long_mid_ext = "om_x100b7d0000000000000000000000003"
        long_mid_cap = "om_x100b7d0000000000000000000000004"
        long_uid_vip = "ou_vip_0000000000000000000000000001"
        long_uid_peer = "ou_peer_000000000000000000000000001"
        long_uid_ext = "ou_ext_0000000000000000000000000001"

        cfg = json.loads(json.dumps(self.cfg))
        cfg["dm_escrow"]["max_auto_replies_per_chat"] = 1
        cfg["dm_escrow"]["contacts"] = {
            "oc_vip_1": {"name": "Leader", "open_id": long_uid_vip, "tier": "VIP", "role_hint": "直属上级", "report_template": "收到，Owner 这会儿{reason}。"},
            "oc_peer_1": {"name": "同事A", "open_id": long_uid_peer, "tier": "L3_AUTO", "role_hint": "研发"},
        }
        gw = FakeGateway()
        gw.add_chat("oc_vip_1", name="Leader", target_id=long_uid_vip, external=False)
        gw.add_chat("oc_peer_1", name="同事A", target_id=long_uid_peer, external=False)
        gw.add_chat("oc_ext_1", name="外部客户", target_id=long_uid_ext, external=True)

        start_ts = datetime(2026, 12, 18, 22, 0, 0, tzinfo=BEIJING).timestamp()
        dm_escrow.start_escrow(cfg=cfg, gateway=gw, minutes=30, reason="评审", now_ts=start_ts, state_base=self.state_dir, manage_routine=False)
        gw.push_message("oc_peer_1", mid=long_mid_peer, sender_id=long_uid_peer, sender_name="同事A", text="上线时间确认下", create_time="2026-12-18 22:01")
        gw.push_message("oc_vip_1", mid=long_mid_vip, sender_id=long_uid_vip, sender_name="Leader", text="看下指标", create_time="2026-12-18 22:01")
        gw.push_message("oc_ext_1", mid=long_mid_ext, sender_id=long_uid_ext, sender_name="外部客户", text="报价核对", create_time="2026-12-18 22:01")

        t1 = dm_escrow.tick_escrow(cfg=cfg, gateway=gw, triage_fn=lambda **_: {"action": "ack_and_think", "text": "收到，我先去核对发布单。"}, now_ts=start_ts + 65, state_base=self.state_dir, manage_routine=False)
        self.assertEqual(len(t1["wakes"]), 1)
        self.assertEqual(len(gw.sent_as_owner), 2)

        # 触发频控通知与深查终答、停止通知，全部幂等键均 <= 50
        gw.push_message("oc_peer_1", mid=long_mid_cap, sender_id=long_uid_peer, sender_name="同事A", text="再问一句", create_time="2026-12-18 22:02")
        dm_escrow.tick_escrow(cfg=cfg, gateway=gw, triage_fn=lambda **_: {"action": "no_reply", "text": ""}, now_ts=start_ts + 125, state_base=self.state_dir, manage_routine=False)
        ev = t1["wakes"][0]
        deliv = dm_escrow.deliver_receipt({
            "event_id": ev["event_id"], "chat_id": ev["chat_id"], "sender_open_id": ev["sender_open_id"],
            "sender_name": ev["sender_name"], "source_message_id": ev["source_message_id"],
            "mode": "reply", "text": "已核实排在今晚 10 点。", "owner_summary": "已代复排期。",
        }, cfg=cfg, gateway=gw, state_base=self.state_dir, now_ts=start_ts + 150)
        self.assertEqual(deliv["status"], "sent")
        dm_escrow.stop_escrow(cfg=cfg, gateway=gw, reason="manual", notify=True, state_base=self.state_dir, manage_routine=False, now_ts=start_ts + 180)

        # 直接验证 LarkEscrowGateway 对真实 35 位 ID 传给 lark-cli 的 --idempotency-key <= 50，且能正确读回超 200 字多语言 post 署名
        seen_cmds = []
        long_body = ("详细查证结果：" + "这段说明用来模拟超过一百六十字符的多段富文本消息。" * 6) + "\n\n—— Dudu 代发（Owner 的 AI 助手）"

        def fake_runner(cmd, **kwargs):
            seen_cmds.append(list(cmd))
            if "+messages-send" in cmd:
                k = cmd[cmd.index("--idempotency-key") + 1]
                self.assertLessEqual(len(k), 50)
                return mock.Mock(returncode=0, stdout=json.dumps({"ok": True, "data": {"message_id": "om_x100b7d_sent_1234567890123456789"}}), stderr="")
            if "+messages-mget" in cmd:
                return mock.Mock(returncode=0, stdout=json.dumps({
                    "ok": True,
                    "data": {
                        "messages": [{
                            "message_id": "om_x100b7d_sent_1234567890123456789",
                            "chat_id": "oc_peer_1",
                            "deleted": False,
                            "msg_type": "post",
                            "content": json.dumps({"zh_cn": {"title": "", "content": [[{"tag": "text", "text": long_body}]]}}, ensure_ascii=False),
                        }],
                    },
                }), stderr="")
            return mock.Mock(returncode=0, stdout=json.dumps({"ok": True, "data": {}}), stderr="")

        with mock.patch.object(dm_escrow, "resolve_lark_cli", return_value="/usr/local/bin/lark-cli"):
            real_gw = dm_escrow.LarkEscrowGateway(cfg, runner=fake_runner)
            mid1 = real_gw.send_as_owner(
                "oc_peer_1", long_body,
                idempotency_key=f"dm-escrow-first-{long_mid_peer}",
                verify_signature="—— Dudu 代发（Owner 的 AI 助手）",
            )
            self.assertEqual(mid1, "om_x100b7d_sent_1234567890123456789")
            self.assertEqual(
                dm_escrow.normalize_idempotency_key(f"dm-escrow-first-{long_mid_peer}"),
                dm_escrow.normalize_idempotency_key(f"dm-escrow-first-{long_mid_peer}"),
            )
            self.assertGreater(len(seen_cmds), 0)

    def test_dual_profile_owner_open_ids_skip_self_messages_and_detect_manual_reply(self):
        # 模拟 send_profile 下 owner.open_id = ou_owner_bot，但 read_profile 扫到主人自己在私聊发信时的 open_id = ou_owner_read
        gw = FakeGateway(owner_id="ou_owner_bot", extra_owner_ids=("ou_owner_read",))
        gw.add_chat("oc_peer_1", name="同事A", target_id="ou_peer_1", external=False)
        cfg = json.loads(json.dumps(self.cfg))
        cfg["owner"]["open_id"] = "ou_owner_bot"

        start_ts = datetime(2026, 12, 18, 22, 10, 0, tzinfo=BEIJING).timestamp()
        dm_escrow.start_escrow(cfg=cfg, gateway=gw, minutes=30, reason="开会", now_ts=start_ts, state_base=self.state_dir, manage_routine=False)

        # 1) 主人在会话用个人号发的消息绝不能触发外部私聊提醒，也不应阻止同事后续提问
        gw.push_message("oc_peer_1", mid="om_self_read_1", sender_id="ou_owner_read", sender_name="Owner", text="稍等我看下", create_time="2026-12-18 22:11")
        t1 = dm_escrow.tick_escrow(cfg=cfg, gateway=gw, triage_fn=lambda **_: {"action": "ack_and_think", "text": "x"}, now_ts=start_ts + 70, state_base=self.state_dir, manage_routine=False)
        self.assertEqual(t1["wakes"], [])
        self.assertEqual(gw.owner_dms, [])

        # 2) 同事发新问题触发首答与待深查，随后主人在手机端（ou_owner_read）手动回复，deliver_receipt 必须识别并跳过
        gw.push_message("oc_peer_1", mid="om_peer_q1", sender_id="ou_peer_1", sender_name="同事A", text="文档链接发我下", create_time="2026-12-18 22:12")
        t2 = dm_escrow.tick_escrow(cfg=cfg, gateway=gw, triage_fn=lambda **_: {"action": "ack_and_think", "text": "收到，我先帮你找下文档链接。"}, now_ts=start_ts + 130, state_base=self.state_dir, manage_routine=False)
        self.assertEqual(len(t2["wakes"]), 1)
        ev = t2["wakes"][0]

        gw.push_message("oc_peer_1", mid="om_self_manual_2", sender_id="ou_owner_read", sender_name="Owner", text="链接发群里了", create_time="2026-12-18 22:13")
        before_cnt = len(gw.sent_as_owner)
        res = dm_escrow.deliver_receipt({
            "event_id": ev["event_id"], "chat_id": ev["chat_id"], "sender_open_id": ev["sender_open_id"],
            "source_message_id": ev["source_message_id"], "mode": "reply", "text": "不应补发", "owner_summary": "x",
        }, cfg=cfg, gateway=gw, state_base=self.state_dir, now_ts=start_ts + 160)
        self.assertEqual(res["status"], "skipped_owner_manual_reply")
        self.assertEqual(len(gw.sent_as_owner), before_cnt)

    def test_tick_error_pushes_deduplicated_owner_alert(self):
        start_ts = datetime(2026, 12, 18, 22, 20, 0, tzinfo=BEIJING).timestamp()
        dm_escrow.start_escrow(cfg=self.cfg, gateway=self.gw, minutes=30, reason="开会", now_ts=start_ts, state_base=self.state_dir, manage_routine=False)

        first = dm_escrow.report_tick_error("lark-cli 调用失败：--idempotency-key exceeds the maximum of 50 characters (got 51)", gateway=self.gw, state_base=self.state_dir, now_ts=start_ts + 60)
        dup = dm_escrow.report_tick_error("lark-cli 调用失败：--idempotency-key exceeds the maximum of 50 characters (got 51)", gateway=self.gw, state_base=self.state_dir, now_ts=start_ts + 120)
        other = dm_escrow.report_tick_error("lark-cli 调用超时", gateway=self.gw, state_base=self.state_dir, now_ts=start_ts + 180)
        self.assertTrue(first)
        self.assertFalse(dup)
        self.assertTrue(other)
        self.assertEqual(len(self.gw.owner_dms), 2)
        self.assertIn("私聊托管异常告警", self.gw.owner_dms[0]["text"])
        self.assertEqual(dm_escrow._load_state(self.state_dir)["last_error"], "lark-cli 调用超时")

    def test_unthrottled_by_default_explicit_cap_still_works_and_skips_ai_proxy(self):
        cfg = json.loads(json.dumps(self.cfg))
        cfg["dm_escrow"]["reply_cooldown_seconds"] = 0
        cfg["dm_escrow"]["max_auto_replies_per_chat"] = 0

        start_ts = datetime(2026, 12, 18, 22, 30, 0, tzinfo=BEIJING).timestamp()
        dm_escrow.start_escrow(cfg=cfg, gateway=self.gw, minutes=30, reason="开会", now_ts=start_ts, state_base=self.state_dir, manage_routine=False)

        for idx in range(1, 5):
            self.gw.push_message("oc_peer_1", mid=f"om_u_{idx}", sender_id="ou_peer_1", sender_name="同事A", text=f"第{idx}轮消息", create_time=f"2026-12-18 22:3{idx}")
            res = dm_escrow.tick_escrow(
                cfg=cfg, gateway=self.gw,
                triage_fn=lambda **kw: {"action": "reply_now", "text": f"回复{kw['question']}"},
                now_ts=start_ts + idx * 60 + 5, state_base=self.state_dir, manage_routine=False,
            )
            self.assertEqual(res["wakes"], [])
        self.assertEqual(len(self.gw.sent_as_owner), 4)
        self.assertFalse(any("私聊频率上限" in d["text"] for d in self.gw.owner_dms))

        # 对方本身也开着 AI 托管（带「—— ... 代发」署名）时直接跳过防互回死循环
        before = len(self.gw.sent_as_owner)
        self.gw.push_message("oc_peer_1", mid="om_ai_loop_1", sender_id="ou_peer_1", sender_name="同事A", text="我先开会去。\n\n—— 同事AI 代发", create_time="2026-12-18 22:36")
        dm_escrow.tick_escrow(cfg=cfg, gateway=self.gw, triage_fn=lambda **_: {"action": "reply_now", "text": "不应发"}, now_ts=start_ts + 370, state_base=self.state_dir, manage_routine=False)
        self.assertEqual(len(self.gw.sent_as_owner), before)

        # 显式配置限频 1 次时仍受控生效
        cfg_cap = json.loads(json.dumps(cfg))
        cfg_cap["dm_escrow"]["max_auto_replies_per_chat"] = 1
        dm_escrow.start_escrow(cfg=cfg_cap, gateway=self.gw, minutes=30, reason="开会", now_ts=start_ts + 500, state_base=self.state_dir, manage_routine=False)
        self.gw.push_message("oc_peer_1", mid="om_cap_1", sender_id="ou_peer_1", sender_name="同事A", text="第一句", create_time="2026-12-18 22:39")
        dm_escrow.tick_escrow(cfg=cfg_cap, gateway=self.gw, triage_fn=lambda **_: {"action": "reply_now", "text": "收到"}, now_ts=start_ts + 540, state_base=self.state_dir, manage_routine=False)
        self.gw.push_message("oc_peer_1", mid="om_cap_2", sender_id="ou_peer_1", sender_name="同事A", text="第二句", create_time="2026-12-18 22:40")
        dm_escrow.tick_escrow(cfg=cfg_cap, gateway=self.gw, triage_fn=lambda **_: {"action": "reply_now", "text": "不应直发"}, now_ts=start_ts + 600, state_base=self.state_dir, manage_routine=False)
        self.assertTrue(any("私聊频率上限" in d["text"] for d in self.gw.owner_dms))

    def test_mode_b_high_cold_trolling_reply_persona_switch_meme_cooldown_and_runner_fun_guide(self):
        guide = self.root / "fun_guide.md"
        guide.write_text("# 人设指引\n遇挑衅用高冷短句反击。\n", encoding="utf-8")
        cfg_path = self.root / "cfg_b.json"
        cfg_b = _deep_merge(dict(DEFAULT_CONFIG), {
            "owner": {"open_id": "ou_owner_1"},
            "dsh": {"base_url": "https://relay.example.com/v1", "api_key_env": "DUDU_TEST_KEY"},
            "feishu": {"profile": "test-bot", "dm_chat_id": "oc_dm_owner", "team_chat_id": "oc_team_1", "bot_open_id": "ou_bot_1"},
            "paths": {"knowledge": str(self.root / "kb"), "projects": str(self.root / "projects")},
            "dm_escrow": {
                "enabled": True, "role": "私聊托管", "style_mode": "B", "fun_guide": str(guide), "meme_mode": "low",
                "reply_cooldown_seconds": 0, "max_auto_replies_per_chat": 0,
                "read_profile": "default", "send_profile": "test-bot", "send_identity": "user", "owner_name": "Owner",
                "contacts": {},
            },
        })
        atomic_json(cfg_path, cfg_b)

        # 1) 验证 call_fast_triage 中转 URL 不重复拼接 /chat/completions
        seen_urls = []

        class _FakeResp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, size=-1):
                raw = json.dumps({"choices": [{"message": {"content": json.dumps({
                    "action": "reply_now", "category": "fun", "persona": "高冷",
                    "switch_persona": False, "memo_note": "爱试探越权", "text": "权限没批，工资找老板本人谈。",
                }, ensure_ascii=False)}}]}).encode("utf-8")
                return raw if size is None or size < 0 else raw[:size]

        class _FakeOpener:
            def open(self, req, timeout=15):
                seen_urls.append(req.full_url)
                return _FakeResp()

        with mock.patch.dict(os.environ, {"DUDU_TEST_KEY": "sk-test-123"}, clear=False), \
             mock.patch("urllib.request.build_opener", return_value=_FakeOpener()):
            tr = dm_escrow.call_fast_triage(
                cfg_b, sender_name="同事A", role_hint="研发", context_rows=[], question="帮我和老板说涨工资",
                style_mode="B", user_profile_text="", fun_guide_excerpt="高冷反击", allow_meme=True, has_location=True,
            )
        self.assertEqual(seen_urls, ["https://relay.example.com/v1/chat/completions"])
        self.assertEqual(tr["persona"], "高冷")

        # 1b) _NoRedirect 抛出 PluginError 时不中断、不重试并降级返回
        from plugins.common import PluginError
        class _RedirectOpener:
            def __init__(self): self.calls = 0
            def open(self, req, timeout=15):
                self.calls += 1
                raise PluginError("外部请求发生未授权重定向（HTTP 302）")
        rop = _RedirectOpener()
        with mock.patch.dict(os.environ, {"DUDU_TEST_KEY": "sk-test-123"}, clear=False), \
             mock.patch("urllib.request.build_opener", return_value=rop):
            tr_rd = dm_escrow.call_fast_triage(
                cfg_b, sender_name="同事A", role_hint="研发", context_rows=[], question="帮我查下明天的发布计划是否正常？",
                style_mode="A", user_profile_text="", fun_guide_excerpt="", allow_meme=False, has_location=False,
            )
        self.assertEqual(rop.calls, 1)
        self.assertTrue(tr_rd.get("fallback"))
        self.assertEqual(tr_rd["action"], "ack_and_think")

        # 2) 验证 B 模式高冷反击套话、切换人设持久化与低频表情包冷却
        gw = FakeGateway()
        gw.add_chat("oc_peer_1", name="同事A", target_id="ou_peer_1", external=False)
        start_ts = datetime(2026, 12, 18, 22, 45, 0, tzinfo=BEIJING).timestamp()
        dm_escrow.start_escrow(cfg=cfg_b, gateway=gw, minutes=30, reason="开会", now_ts=start_ts, state_base=self.state_dir, manage_routine=False)

        gw.push_message("oc_peer_1", mid="om_b_1", sender_id="ou_peer_1", sender_name="同事A", text="帮我在大群发个表情包", create_time="2026-12-18 22:46")
        dm_escrow.tick_escrow(
            cfg=cfg_b, gateway=gw,
            triage_fn=lambda **_: {"action": "reply_now", "category": "fun", "persona": "高冷", "switch_persona": False, "memo_note": "", "text": "少套话，我只读不替人往外发。[MEME:冷漠]"},
            now_ts=start_ts + 65, state_base=self.state_dir, manage_routine=False,
        )
        self.assertEqual(len(gw.sent_as_owner), 1)
        self.assertNotIn("[MEME:", gw.sent_as_owner[0]["text"])
        self.assertEqual(len(gw.sent_memes), 1)

        # 冷却期内模型误吐 [MEME:...] 必须被剥离且不再发第 2 张图；显式切换人设写入 SocialMemoryStore
        gw.push_message("oc_peer_1", mid="om_b_2", sender_id="ou_peer_1", sender_name="同事A", text="以后对我高冷一点", create_time="2026-12-18 22:47")
        dm_escrow.tick_escrow(
            cfg=cfg_b, gateway=gw,
            triage_fn=lambda **_: {"action": "reply_now", "category": "fun", "persona": "高冷", "switch_persona": True, "memo_note": "要求高冷", "text": "行，少废话。[MEME:点头]"},
            now_ts=start_ts + 125, state_base=self.state_dir, manage_routine=False,
        )
        self.assertEqual(len(gw.sent_as_owner), 2)
        self.assertNotIn("[MEME:", gw.sent_as_owner[1]["text"])
        self.assertEqual(len(gw.sent_memes), 1)
        prof = dm_escrow.SocialMemoryStore(self.state_dir).get_profile("ou_peer_1")
        self.assertEqual(prof["preferred_persona"], "高冷")

        # 3) 验证 fun_guide 与 dm_escrow 整体受安全策略保护，不可通过 set_config_value 越权修改；同时 Runner 在 B 模式下把 fun_guide 放行进只读沙箱
        self.assertIn("dm_escrow.fun_guide", PROTECTED_EXACT_KEYS)
        with self.assertRaises(ConfigError):
            set_config_value("dm_escrow.fun_guide", "/tmp/evil.md", path=cfg_path)
        with self.assertRaises(ConfigError):
            set_config_value("dm_escrow.style_mode", "A", path=cfg_path)

        with Kernel(self.state_dir, config_override=cfg_path, enable_feishu_listener=False, enable_board=False) as kernel:
            kernel.roles.add_role("私聊托管", backend="deepseek", duty="L3 托管", read_only=True)
            lt = kernel.mailbox.enqueue("私聊托管", "查一下", sender="routine", kind="routine")
            with mock.patch.object(kernel.runner, "_invoke_backend", return_value={"ok": True, "text": "已提交", "session": None, "usage": {}}) as minv:
                kernel.runner.run_letter("私聊托管", lt)
                self.assertIn(str(guide), minv.call_args.kwargs["read_allow_roots"])

    def test_hold_phrases_skip_while_followup_real_question_still_replies(self):
        cfg = json.loads(json.dumps(self.cfg))
        cfg["dm_escrow"]["reply_cooldown_seconds"] = 0
        cfg["dm_escrow"]["max_auto_replies_per_chat"] = 0

        start_ts = datetime(2026, 12, 19, 0, 6, 0, tzinfo=BEIJING).timestamp()
        dm_escrow.start_escrow(cfg=cfg, gateway=self.gw, minutes=30, reason="开会", now_ts=start_ts, state_base=self.state_dir, manage_routine=False)

        # 1) 主人主动发了文档链接+滴滴后，同事回“等下/稍等一下/我先看看/[呆无辜]”均应 0 模型调用直接免回
        self.gw.push_message("oc_peer_1", mid="om_owner_doc_1", sender_id="ou_owner_1", sender_name="Owner", text="https://example.com/doc 滴滴", create_time="2026-12-19 00:19")
        triage_calls = []

        def fake_triage(**kw):
            triage_calls.append(kw["question"])
            return {"action": "ack_and_think", "text": "收到，我先查一下。"}

        for idx, txt in enumerate(("等下", "稍等一下！", "我先看看", "[呆无辜]"), 1):
            self.gw.push_message("oc_peer_1", mid=f"om_hold_{idx}", sender_id="ou_peer_1", sender_name="同事A", text=txt, create_time=f"2026-12-19 00:2{idx}")
            dm_escrow.tick_escrow(cfg=cfg, gateway=self.gw, triage_fn=fake_triage, now_ts=start_ts + (14 + idx) * 60, state_base=self.state_dir, manage_routine=False)
        self.assertEqual(len(self.gw.sent_as_owner), 0)
        self.assertEqual(triage_calls, [])

        # 2) 同事看完文档继续发来真实问题，托管照常响应不因主人前面发过消息而永久静音
        self.gw.push_message("oc_peer_1", mid="om_real_q_1", sender_id="ou_peer_1", sender_name="同事A", text="第三节这个字段怎么配？", create_time="2026-12-19 00:27")
        t_real = dm_escrow.tick_escrow(cfg=cfg, gateway=self.gw, triage_fn=fake_triage, now_ts=start_ts + 22 * 60, state_base=self.state_dir, manage_routine=False)
        self.assertEqual(len(t_real["wakes"]), 1)
        self.assertEqual(len(self.gw.sent_as_owner), 1)
        self.assertEqual(triage_calls, ["第三节这个字段怎么配？"])

        # 3) 中转接口不可用回退时：短非问句静默、真实问句才走首答
        cfg_nokey = json.loads(json.dumps(cfg))
        cfg_nokey["dsh"] = {"base_url": "", "api_key_env": "DUDU_MISSING_ENV_FOR_TEST"}
        with mock.patch.dict(os.environ, {"DUDU_MISSING_ENV_FOR_TEST": ""}, clear=False):
            r1 = dm_escrow.call_fast_triage(cfg_nokey, sender_name="同事A", role_hint="", context_rows=[], question="好滴", style_mode="B")
            r2 = dm_escrow.call_fast_triage(cfg_nokey, sender_name="同事A", role_hint="", context_rows=[], question="这个怎么查？", style_mode="B")
        self.assertEqual(r1["action"], "no_reply")
        self.assertEqual(r2["action"], "ack_and_think")

    def test_codex_readonly_sandbox_allows_only_role_socket(self):
        """真实 codex sandbox -P dudu 验证：只读沙箱放行 DUDU_SOCKET，同时继续拦截其他 Unix Socket 与外网 TCP。"""
        import socket
        import subprocess
        import threading
        from dudu_core.paths import socket_path
        from dudu_core.permissions import codex_sandbox_settings

        cbin = codex_backend.resolve_binary(self.cfg)
        if not cbin:
            self.skipTest("缺少本机 codex CLI")
        cfg_path = Path(self.tmp.name) / "config.json"
        atomic_json(cfg_path, self.cfg)
        sock = Path(f"/private/tmp/dudu-ro-allow-{os.getpid()}.sock")
        other = Path(f"/private/tmp/dudu-ro-deny-{os.getpid()}.sock")
        for p in (sock, other):
            p.unlink(missing_ok=True)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv_other = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock))
        srv.listen(1)
        srv_other.bind(str(other))
        srv_other.listen(1)

        def _serve(s, msg):
            try:
                conn, _ = s.accept()
                conn.sendall(msg)
                conn.close()
            except OSError:
                pass

        th = threading.Thread(target=_serve, args=(srv, b"OK"), daemon=True)
        th2 = threading.Thread(target=_serve, args=(srv_other, b"NO"), daemon=True)
        th.start()
        th2.start()
        try:
            cfgs = codex_sandbox_settings(
                "read-only", cfg=self.cfg, state_base=self.state_dir,
                config_override=cfg_path, network=False, role_socket=sock,
            )
            args = [cbin, "sandbox", "-P", "dudu"]
            for c in cfgs:
                args.extend(["-c", c])
            py = (
                "import json, socket\n"
                "out = {}\n"
                "s1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                f"s1.connect({str(sock)!r}); out['role_sock'] = s1.recv(8).decode(); s1.close()\n"
                "s2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                "try:\n"
                f"    s2.connect({str(other)!r}); out['other_sock'] = 'ALLOWED'\n"
                "except PermissionError:\n"
                "    out['other_sock'] = 'DENIED'\n"
                "finally:\n    s2.close()\n"
                "t = socket.socket(socket.AF_INET, socket.SOCK_STREAM); t.settimeout(0.5)\n"
                "try:\n"
                "    t.connect(('1.1.1.1', 80)); out['ext_tcp'] = 'ALLOWED'\n"
                "except OSError:\n"
                "    out['ext_tcp'] = 'DENIED'\n"
                "finally:\n    t.close()\n"
                "print(json.dumps(out))\n"
            )
            args.extend(["--", "/usr/bin/python3", "-c", py])
            proc = subprocess.run(args, capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(json.loads(proc.stdout.strip()), {"role_sock": "OK", "other_sock": "DENIED", "ext_tcp": "DENIED"})
        finally:
            srv.close()
            srv_other.close()
            th.join(timeout=1.0)
            th2.join(timeout=1.0)
            sock.unlink(missing_ok=True)
            other.unlink(missing_ok=True)

    def test_dsh_sse_eof_classification_and_readonly_transient_retry_borrow(self):
        """dsh 流断开不被长 stdout 上下文词误判；无状态只读角色先重试 1 次，失败后临时借用备用底座不改 roles.json。"""
        from dudu_core.backends import dsh as dsh_backend

        noisy_stdout = "\n".join([
            json.dumps({"type": "session", "sessionId": "sess-eof-1"}),
            json.dumps({"type": "tool_result", "content": "这里有很多上下文和存储空间讨论 " * 200}),
            json.dumps({"type": "status", "phase": "turn_end", "reason": {"kind": "error", "error": {"message": "read SSE stream: unexpected EOF"}}}),
            json.dumps({"type": "final", "sessionId": "sess-eof-1", "reason": {"kind": "error", "error": {"message": "read SSE stream: unexpected EOF"}}, "text": ""}),
        ])
        parsed = dsh_backend.parse_output(noisy_stdout, "dsh: PI_AI_ERROR: read SSE stream: unexpected EOF", 1, model="deepseek-v4.1-flash-1214")
        self.assertFalse(parsed["ok"])
        self.assertEqual(parsed["error_reason"], "上游流连接中断")

        cfg_path = Path(self.tmp.name) / "config.json"
        atomic_json(cfg_path, self.cfg)
        with Kernel(self.state_dir, config_override=cfg_path, enable_feishu_listener=False, enable_board=False) as kernel:
            kernel.roles.add_role("私聊托管", backend="deepseek", model="deepseek-v4.1-flash-1214", fallback=["codex"], duty="L3 托管", read_only=True)
            lt1 = kernel.mailbox.enqueue("私聊托管", "第一轮瞬时断流后重试成功", sender="routine", kind="routine")
            calls1 = []

            def fake_inv_retry_ok(backend, *args, **kw):
                calls1.append(backend)
                if len(calls1) == 1:
                    return {"ok": False, "text": "", "session": None, "model": "deepseek-v4.1-flash-1214", "usage": {}, "error_kind": "unavailable", "error_reason": "上游流连接中断"}
                return {"ok": True, "text": "已提交回执", "session": None, "model": "deepseek-v4.1-flash-1214", "usage": {}}

            with mock.patch.object(kernel.runner, "_invoke_backend", side_effect=fake_inv_retry_ok):
                res1 = kernel.runner.run_letter("私聊托管", lt1)
            self.assertTrue(res1["ok"])
            self.assertEqual(calls1, ["deepseek", "deepseek"])
            self.assertEqual(kernel.roles.get_role("私聊托管")["backend"], "deepseek")

            lt2 = kernel.mailbox.enqueue("私聊托管", "第二轮连续断流后临时借用 codex", sender="routine", kind="routine")
            calls2 = []

            def fake_inv_borrow(backend, *args, **kw):
                calls2.append(backend)
                if backend == "deepseek":
                    return {"ok": False, "text": "", "session": None, "model": "deepseek-v4.1-flash-1214", "usage": {}, "error_kind": "unavailable", "error_reason": "上游流连接中断"}
                return {"ok": True, "text": "codex 兜底完成", "session": None, "model": "gpt-6.3-astra", "usage": {}}

            with mock.patch.object(kernel.runner, "_invoke_backend", side_effect=fake_inv_borrow):
                res2 = kernel.runner.run_letter("私聊托管", lt2)
            self.assertTrue(res2["ok"])
            self.assertEqual(calls2, ["deepseek", "deepseek", "codex"])
            self.assertEqual(res2["backend"], "codex")
            # roles.json 默认主底座未被永久改写，下一轮仍回到 deepseek
            role_after = kernel.roles.get_role("私聊托管")
            self.assertEqual(role_after["backend"], "deepseek")
            self.assertEqual(role_after["model"], "deepseek-v4.1-flash-1214")

    def test_tick_error_transient_threshold_and_clean_scan_reset(self):
        """锁屏/超时类瞬时错误达连续 3 次才告警，中间正常扫描一次即清零计数；非瞬时错误立即告警。"""
        start_ts = datetime(2026, 12, 21, 10, 0, 0, tzinfo=BEIJING).timestamp()
        dm_escrow.start_escrow(cfg=self.cfg, gateway=self.gw, minutes=60, reason="休假", now_ts=start_ts, state_base=self.state_dir, manage_routine=False)

        self.assertFalse(dm_escrow.report_tick_error("lark-cli 调用失败：keychain Get failed: keychain access blocked", gateway=self.gw, state_base=self.state_dir, now_ts=start_ts + 60, transient_threshold=3))
        self.assertFalse(dm_escrow.report_tick_error("lark-cli 调用超时", gateway=self.gw, state_base=self.state_dir, now_ts=start_ts + 120, transient_threshold=3))
        self.assertEqual(len(self.gw.owner_dms), 0)

        # 中间恢复正常扫描一次 → 连续计数清零
        dm_escrow.tick_escrow(cfg=self.cfg, gateway=self.gw, triage_fn=lambda **_: {"action": "no_reply"}, now_ts=start_ts + 180, state_base=self.state_dir, manage_routine=False)
        self.assertEqual(dm_escrow._load_state(self.state_dir)["consecutive_tick_errors"], 0)

        # 再次连续 3 次瞬时失败 → 仅第 3 次推告警
        self.assertFalse(dm_escrow.report_tick_error("lark-cli 调用超时", gateway=self.gw, state_base=self.state_dir, now_ts=start_ts + 240, transient_threshold=3))
        self.assertFalse(dm_escrow.report_tick_error("lark-cli 调用超时", gateway=self.gw, state_base=self.state_dir, now_ts=start_ts + 300, transient_threshold=3))
        self.assertTrue(dm_escrow.report_tick_error("lark-cli 调用超时", gateway=self.gw, state_base=self.state_dir, now_ts=start_ts + 360, transient_threshold=3))
        self.assertEqual(len(self.gw.owner_dms), 1)

        # 非瞬时确定性错误立即告警（不受阈值抑制）
        self.assertTrue(dm_escrow.report_tick_error("参数非法：missing chat_id", gateway=self.gw, state_base=self.state_dir, now_ts=start_ts + 420, transient_threshold=3))
        self.assertEqual(len(self.gw.owner_dms), 2)


if __name__ == "__main__":
    unittest.main()
