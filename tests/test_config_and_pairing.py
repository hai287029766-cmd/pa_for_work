"""M4a 主理改配置（set/rollback/受保护键/20份备份/空闲自重启）与试跑配对（dudu pair / 绑定）单元测试。"""
import io
import json
import os
import re
from pathlib import Path

from dudu_core.cli import main as cli_main
from dudu_core.config import list_backups, load_config
from dudu_core.loop import Kernel
from dudu_core.pairing import is_paired
from tests.helpers import FakeClock, IsolatedDuduTestCase, wait_until, write_executable


def _raw_dm(msg_id, text, *, sender="ou_try_user", chat_id="oc_try_dm", sender_type="user", ts_ms=1765871000000):
    return {
        "type": "im.message.receive_v1",
        "message_id": msg_id,
        "chat_id": chat_id,
        "chat_type": "p2p",
        "sender_id": sender,
        "sender_type": sender_type,
        "message_type": "text",
        "content": json.dumps({"text": text}, ensure_ascii=False),
        "create_time": str(ts_ms),
    }


def _sent_texts(store):
    out = []
    for m in (*(store.get("sent_messages") or ()), *(store.get("replied_messages") or ())):
        data = m.get("data") or {}
        if data.get("msg_type") == "text":
            out.append({
                "chat_id": data.get("receive_id"),
                "reply_to": m.get("reply_to"),
                "text": json.loads(data["content"])["text"],
            })
        elif data.get("msg_type") == "post":
            parsed = json.loads(data["content"])
            out.append({
                "chat_id": data.get("receive_id"),
                "reply_to": m.get("reply_to"),
                "text": ((parsed.get("zh_cn") or {}).get("content") or [[{}]])[0][0].get("text", ""),
            })
    return out


class TestConfigAndPairing(IsolatedDuduTestCase):
    def test_config_set_rollback_protected_keys_20_backup_cap_and_idle_restart(self):
        """配置：set 与 rollback、私聊告知旧→新、禁止改的键与父对象绕过拦截、备份只留 20 份、需重启项空闲自重启。"""
        wclock = FakeClock(1765872000.0)
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, wall_clock=wclock) as kernel:
            kernel.roles.add_role("研发部", backend="codex", duty="研发。")

            # 1) 部门禁止调用 config get / set / rollback
            dept_tok = kernel.tokens.issue(role="研发部", lead=False, letter_id="m-d", run_id="r-d")
            try:
                os.environ["DUDU_ROLE"] = "研发部"
                os.environ["DUDU_TOKEN"] = dept_tok
                err_d = io.StringIO()
                self.assertEqual(cli_main(["config", "set", "max_parallel", "8"], state_base=self.state_dir, stderr=err_d), 1)
                self.assertIn("仅允许主理", err_d.getvalue())
                self.assertEqual(cli_main(["config", "get", "max_parallel"], state_base=self.state_dir, stderr=err_d), 1)
            finally:
                os.environ.pop("DUDU_ROLE", None)
                os.environ.pop("DUDU_TOKEN", None)
                kernel.tokens.revoke(dept_tok)

            # 2) 主理禁止修改受保护键（open_id / dm_chat_id / 凭据路径 / 父键覆盖绕过）
            lead_tok = kernel.tokens.issue(role="主理", lead=True, letter_id="m-l", run_id="r-l")
            try:
                os.environ["DUDU_ROLE"] = "主理"
                os.environ["DUDU_TOKEN"] = lead_tok

                forbidden_cases = [
                    ("owner.open_id", "ou_hijacked"),
                    ("feishu.dm_chat_id", "oc_hijacked"),
                    ("dsh.api_key_env", "EVIL_KEY"),
                    ("gitlab.pat_file", "/tmp/evil_pat"),
                    ("release.kubeconfig", "/tmp/evil_kube"),
                    ("paths.credentials_dir", "/tmp/creds"),
                    ("owner", '{"open_id":"ou_evil","name":"黑客"}'),
                    ("feishu", '{"profile":"dudu","dm_chat_id":"oc_evil"}'),
                ]
                for key, val in forbidden_cases:
                    err_p = io.StringIO()
                    rc = cli_main(["config", "set", key, val], state_base=self.state_dir, stderr=err_p)
                    self.assertEqual(rc, 1, msg=f"应禁止修改受保护键：{key}")
                    self.assertIn("保护", err_p.getvalue())
                # 确认未产生备份、原值未动
                self.assertEqual(len(list_backups(self.config_path)), 0)
                self.assertEqual(load_config(self.config_path)["owner"]["open_id"], "ou_owner_test")

                # 3) 校验拦截非法值（如负数 max_parallel）
                err_inv = io.StringIO()
                self.assertEqual(cli_main(["config", "set", "max_parallel", "-3"], state_base=self.state_dir, stderr=err_inv), 1)
                self.assertIn("正整数", err_inv.getvalue())
                self.assertEqual(len(list_backups(self.config_path)), 0)

                # 4) 合法修改：校验通过、写备份、生效、私聊告知旧值 → 新值
                out_set = io.StringIO()
                self.assertEqual(cli_main(["config", "set", "max_parallel", "6"], state_base=self.state_dir, stdout=out_set), 0)
                self.assertEqual(load_config(self.config_path)["max_parallel"], 6)
                self.assertIn("12 → 6", out_set.getvalue())
                self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
                sent = _sent_texts(self.read_lark_store())
                self.assertTrue(any("max_parallel" in m["text"] and "12 → 6" in m["text"] for m in sent))

                out_get = io.StringIO()
                self.assertEqual(cli_main(["config", "get", "max_parallel"], state_base=self.state_dir, stdout=out_get), 0)
                self.assertIn("max_parallel = 6", out_get.getvalue())

                # 5) 连续修改 24 次（连同前面共 25 次），备份必须严格只保留最近 20 份
                for i in range(1, 25):
                    wclock.advance(1.0)
                    self.assertEqual(
                        cli_main(["config", "set", "max_parallel", str(10 + i)], state_base=self.state_dir, stdout=io.StringIO()),
                        0,
                    )
                baks = list_backups(self.config_path)
                self.assertEqual(len(baks), 20)
                # 最新修改为 34，最新一份备份保存的是 33
                self.assertEqual(load_config(self.config_path)["max_parallel"], 34)
                self.assertEqual(json.loads(baks[0].read_text(encoding="utf-8"))["max_parallel"], 33)

                # 6) rollback（不带参数回滚到最新一份：34 → 33；再指定较旧备份回滚）
                wclock.advance(1.0)
                out_rb1 = io.StringIO()
                self.assertEqual(cli_main(["config", "rollback"], state_base=self.state_dir, stdout=out_rb1), 0)
                self.assertEqual(load_config(self.config_path)["max_parallel"], 33)
                self.assertIn("34 → 33", out_rb1.getvalue())
                self.assertEqual(len(list_backups(self.config_path)), 20)

                older_bak = list_backups(self.config_path)[5]
                expected_old_val = json.loads(older_bak.read_text(encoding="utf-8"))["max_parallel"]
                wclock.advance(1.0)
                out_rb2 = io.StringIO()
                self.assertEqual(cli_main(["config", "rollback", older_bak.name], state_base=self.state_dir, stdout=out_rb2), 0)
                self.assertEqual(load_config(self.config_path)["max_parallel"], expected_old_val)

                # 7) 修改需要重启内核的项（如 feishu.profile），忙碌时不提前退出，空闲后才自动退出以交由 launchd 拉起
                self.assertFalse(kernel.restart_requested)
                write_executable(
                    self.fake_bin / "fake_codex",
                    """
                    import json, time
                    time.sleep(0.25)
                    print(json.dumps({"type": "thread.started", "thread_id": "th-busy"}))
                    print(json.dumps({"type": "item.completed", "item": {"id": "m1", "type": "agent_message", "text": "忙碌轮完成"}}))
                    print(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 10, "output_tokens": 5}}))
                    """,
                )
                busy_letter = kernel.mailbox.enqueue("研发部", "先跑完这轮再重启", sender="user")
                kernel.step()
                self.assertEqual(kernel.active_count(), 1)

                wclock.advance(1.0)
                out_rst = io.StringIO()
                self.assertEqual(
                    cli_main(["config", "set", "feishu.profile", "board"], state_base=self.state_dir, stdout=out_rst),
                    0,
                )
                self.assertIn("需重启生效", out_rst.getvalue())
                # 忙碌中推进一拍：不得立即退出
                kernel.step()
                self.assertFalse(kernel.restart_requested)
                self.assertFalse(kernel.stop_event.is_set())
                # 待研发部该轮完成并变为空闲后，自动进入优雅重启退出
                self.assertTrue(wait_until(
                    lambda: kernel.restart_requested and kernel.stop_event.is_set(),
                    timeout=5.0, on_tick=kernel.step,
                ))
                self.assertEqual(kernel.mailbox.get_letter("研发部", busy_letter["id"])["status"], "done")
            finally:
                os.environ.pop("DUDU_ROLE", None)
                os.environ.pop("DUDU_TOKEN", None)
                kernel.tokens.revoke(lead_tok)

    def test_pairing_unpaired_ignores_messages_single_use_and_expiry(self):
        """试跑配对：配对前忽略其他消息只回「未配对」；配对码 6 位、10 分钟过期、一次性使用、绑定写入配置。"""
        # 初始配置清空 owner.open_id 和 feishu.dm_chat_id（未配对状态）
        unpaired_cfg = json.loads(json.dumps(self.default_cfg))
        unpaired_cfg["owner"]["open_id"] = ""
        unpaired_cfg["feishu"]["dm_chat_id"] = ""
        unpaired_cfg["feishu"]["profile"] = "board"
        self.write_config(unpaired_cfg)
        self.assertFalse(is_paired(load_config(self.config_path)))

        lead_invoked = self.root / "lead_invoked"
        write_executable(
            self.fake_bin / "fake_agy",
            f"""
            import json
            from pathlib import Path
            Path({json.dumps(str(lead_invoked))}).write_text("ran", encoding="utf-8")
            print(json.dumps({{"event": "result", "result": {{"status": "SUCCESS", "conversation_id": "c-p", "response": "配对后正常回复"}}}}, ensure_ascii=False))
            """,
        )

        # 0) 内核未启动时（离线模式）也可在终端运行 dudu pair 生成 6 位配对码
        out_offline = io.StringIO()
        self.assertEqual(cli_main(["pair"], state_base=self.state_dir, stdout=out_offline), 0)
        self.assertIsNotNone(re.search(r"一次性配对码：\d{6}", out_offline.getvalue()))

        wclock = FakeClock(1765873000.0)
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, wall_clock=wclock) as kernel:
            # 1) 配对前，普通私聊和快捷指令一律不处理，只回「未配对」
            for mid, text in (("om_u1", "你好在吗"), ("om_u2", "/状态"), ("om_u3", "/看板")):
                msg = kernel.feishu.accept_raw(_raw_dm(mid, text, sender="ou_someone", chat_id="oc_chat_a"))
                self.assertIsNotNone(msg)
                kernel.route_inbound(msg)
            # 机器人自己发的消息（sender_type=app）必须被直接过滤，不触发循环回复
            self.assertIsNone(kernel.feishu.accept_raw(_raw_dm("om_bot_self", "未配对", sender="cli_bot", chat_id="oc_chat_a", sender_type="app")))

            kernel.step()
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            self.assertFalse(lead_invoked.exists())
            self.assertEqual(len(kernel.mailbox.list_letters("主理")), 0)
            replies1 = _sent_texts(self.read_lark_store())
            self.assertEqual([r["text"] for r in replies1], ["未配对", "未配对", "未配对"])
            self.assertTrue(all(r["chat_id"] == "oc_chat_a" for r in replies1))

            # 2) Agent 会话内不允许调用 dudu pair
            lead_tok = kernel.tokens.issue(role="主理", lead=True, letter_id="m-x", run_id="r-x")
            try:
                os.environ["DUDU_ROLE"] = "主理"
                os.environ["DUDU_TOKEN"] = lead_tok
                err_agent = io.StringIO()
                self.assertEqual(cli_main(["pair"], state_base=self.state_dir, stderr=err_agent), 1)
                self.assertIn("宿主机终端", err_agent.getvalue())
            finally:
                os.environ.pop("DUDU_ROLE", None)
                os.environ.pop("DUDU_TOKEN", None)
                kernel.tokens.revoke(lead_tok)

            # 3) 本地终端生成第一个 6 位配对码 → 推进 601 秒（超过 10 分钟）→ 绑定必须失败
            out_pair1 = io.StringIO()
            self.assertEqual(cli_main(["pair"], state_base=self.state_dir, stdout=out_pair1), 0)
            m1 = re.search(r"一次性配对码：(\d{6})", out_pair1.getvalue())
            self.assertIsNotNone(m1, msg=out_pair1.getvalue())
            code1 = m1.group(1)

            wclock.advance(601.0)
            msg_exp = kernel.feishu.accept_raw(_raw_dm("om_exp", f"/绑定 {code1}", sender="ou_board_me", chat_id="oc_board_dm"))
            kernel.route_inbound(msg_exp)
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            self.assertFalse(is_paired(load_config(self.config_path)))
            self.assertIn("已过期", _sent_texts(self.read_lark_store())[-1]["text"])

            # 4) 重新生成配对码 → 错误码失败 → 正确码绑定成功写入配置
            out_pair2 = io.StringIO()
            self.assertEqual(cli_main(["pair"], state_base=self.state_dir, stdout=out_pair2), 0)
            code2 = re.search(r"一次性配对码：(\d{6})", out_pair2.getvalue()).group(1)
            wrong_code = "000000" if code2 != "000000" else "999999"

            msg_wrong = kernel.feishu.accept_raw(_raw_dm("om_wrong", f"/绑定 {wrong_code}", sender="ou_board_me", chat_id="oc_board_dm"))
            kernel.route_inbound(msg_wrong)
            self.assertFalse(is_paired(load_config(self.config_path)))

            msg_bind = kernel.feishu.accept_raw(_raw_dm("om_bind_ok", f"/绑定 {code2}", sender="ou_board_me", chat_id="oc_board_dm"))
            kernel.route_inbound(msg_bind)
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            cfg_after = load_config(self.config_path)
            self.assertTrue(is_paired(cfg_after))
            self.assertEqual(cfg_after["owner"]["open_id"], "ou_board_me")
            self.assertEqual(cfg_after["feishu"]["dm_chat_id"], "oc_board_dm")
            self.assertIn("配对成功", _sent_texts(self.read_lark_store())[-1]["text"])

            # 5) 一次性验证：即使再次直接调用 pairing.consume 用旧码也必须失败
            ok_again, reason_again = kernel.pairing.consume(code2, sender_id="ou_other", chat_id="oc_other")
            self.assertFalse(ok_again)
            self.assertIn("已使用", reason_again)

            # 6) 配对完成后：路人消息被忽略，本人消息正常走主理回复
            self.assertIsNone(kernel.feishu.accept_raw(_raw_dm("om_stranger_after", "路人发言", sender="ou_stranger", chat_id="oc_other")))
            msg_real = kernel.feishu.accept_raw(_raw_dm("om_after_1", "配对后第一句", sender="ou_board_me", chat_id="oc_board_dm"))
            self.assertIsNotNone(msg_real)
            kernel.route_inbound(msg_real)
            self.assertTrue(wait_until(
                lambda: any(
                    "【已交付｜" in r["text"] and "｜主理】\n配对后正常回复" in r["text"] and r.get("reply_to") == "om_after_1"
                    for r in _sent_texts(self.read_lark_store())
                ),
                timeout=6.0, on_tick=kernel.step,
            ))

    def test_voice_unread_config_and_read_receipt_helper(self):
        """验证 voice.unread_* 配置热校验，以及 FeishuChannel.is_message_read_by 的 True / False / None 分支。"""
        from unittest.mock import patch

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            cfg0 = load_config(self.config_path)
            self.assertTrue(cfg0["voice"]["unread_push_enabled"])
            self.assertEqual(cfg0["voice"]["unread_push_minutes"], 10)
            self.assertEqual(cfg0["voice"]["unread_quiet_hours"], "01:00-08:00")
            self.assertEqual(cfg0["voice"]["unread_max_age_minutes"], 720)

            self.assertEqual(cli_main(["config", "set", "voice.unread_push_minutes", "15"], state_base=self.state_dir, stdout=io.StringIO()), 0)
            self.assertEqual(load_config(self.config_path)["voice"]["unread_push_minutes"], 15)
            self.assertEqual(cli_main(["config", "set", "voice.unread_push_minutes", "0"], state_base=self.state_dir, stderr=io.StringIO()), 1)
            self.assertEqual(cli_main(["config", "set", "voice.unread_push_minutes", "abc"], state_base=self.state_dir, stderr=io.StringIO()), 1)

            self.assertEqual(cli_main(["config", "set", "voice.unread_quiet_hours", "23:30-08:00"], state_base=self.state_dir, stdout=io.StringIO()), 0)
            self.assertEqual(load_config(self.config_path)["voice"]["unread_quiet_hours"], "23:30-08:00")
            self.assertEqual(cli_main(["config", "set", "voice.unread_quiet_hours", ""], state_base=self.state_dir, stdout=io.StringIO()), 0)
            self.assertEqual(load_config(self.config_path)["voice"]["unread_quiet_hours"], "")
            self.assertEqual(cli_main(["config", "set", "voice.unread_quiet_hours", "25:00-08:00"], state_base=self.state_dir, stderr=io.StringIO()), 1)
            self.assertEqual(cli_main(["config", "set", "voice.unread_quiet_hours", "08:00-08:00"], state_base=self.state_dir, stderr=io.StringIO()), 1)
            self.assertEqual(cli_main(["config", "set", "voice.unread_push_minutes", "720"], state_base=self.state_dir, stderr=io.StringIO()), 1)

            # FeishuChannel.is_message_read_by (fail-closed on malformed/truncated pagination)
            self.assertIsNone(kernel.feishu.is_message_read_by("sent-fake", "ou_owner_test"))
            self.assertIsNone(kernel.feishu.is_message_read_by("", "ou_owner_test"))
            with patch.object(kernel.feishu.lark, "api", return_value={"has_more": False, "items": [{"user_id": "ou_owner_test"}]}):
                self.assertTrue(kernel.feishu.is_message_read_by("om_1", "ou_owner_test"))
            with patch.object(kernel.feishu.lark, "api", return_value={"has_more": False, "items": []}):
                self.assertFalse(kernel.feishu.is_message_read_by("om_2", "ou_owner_test"))
            with patch.object(kernel.feishu.lark, "api", return_value={"has_more": False, "read_user_list": [{"user_id": "ou_owner_test"}]}):
                self.assertTrue(kernel.feishu.is_message_read_by("om_3", "ou_owner_test"))
            with patch.object(kernel.feishu.lark, "api", side_effect=RuntimeError("api down")):
                self.assertIsNone(kernel.feishu.is_message_read_by("om_4", "ou_owner_test"))
            with patch.object(kernel.feishu.lark, "api", return_value={}):
                self.assertIsNone(kernel.feishu.is_message_read_by("om_5", "ou_owner_test"))
            with patch.object(kernel.feishu.lark, "api", return_value={"has_more": True, "items": [], "page_token": ""}):
                self.assertIsNone(kernel.feishu.is_message_read_by("om_6", "ou_owner_test"))
            with patch.object(kernel.feishu.lark, "api", return_value={"has_more": True, "items": [], "page_token": "tok-loop"}):
                self.assertIsNone(kernel.feishu.is_message_read_by("om_7", "ou_owner_test"))
            with patch.object(
                kernel.feishu.lark,
                "api",
                side_effect=[
                    {"has_more": True, "items": [{"user_id": "ou_other"}], "page_token": "p2"},
                    {"has_more": False, "items": [{"user_id": "ou_owner_test"}]},
                ],
            ):
                self.assertTrue(kernel.feishu.is_message_read_by("om_8", "ou_owner_test"))

            # enqueue_only=True must stage in feishu_state.json without invoking lark.api synchronously
            with patch.object(kernel.feishu.lark, "api", side_effect=AssertionError("must not call lark synchronously")):
                self.assertTrue(kernel.feishu.send_md("voice-enqueue-only-test", "queued text", enqueue_only=True))
            queued_st = json.loads((self.state_dir / "feishu_state.json").read_text(encoding="utf-8"))
            self.assertIn("voice-enqueue-only-test", queued_st["deliveries"])
            self.assertFalse(queued_st["deliveries"]["voice-enqueue-only-test"]["done"])


if __name__ == "__main__":
    import unittest
    unittest.main()
