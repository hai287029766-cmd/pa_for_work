import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from dudu_core.config import DEFAULT_CONFIG, _deep_merge
from dudu_core.loop import Kernel
from dudu_core.paths import atomic_json
from plugins import lark_auth
from plugins.common import PluginError


class _FakeProc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class _FakeLark:
    def __init__(self):
        self.texts = []
        self.apis = []

    def send_text(self, chat_id, text, uuid_key):
        self.texts.append({"chat_id": chat_id, "text": text, "uuid": uuid_key})
        return {"message_id": "om_dm_txt_1"}

    def api(self, method, path, params=None, data=None, *, timeout=30):
        self.apis.append({"method": method, "path": path, "params": params, "data": data})
        return {"message_id": "om_dm_qr_1"}


class TestLarkAuthPlugin(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.cfg_path = self.root / "config.json"
        self.state_dir = self.root / "state"
        self.cfg = _deep_merge(dict(DEFAULT_CONFIG), {
            "owner": {"open_id": "ou_owner_test"},
            "feishu": {"profile": "test-bot", "dm_chat_id": "oc_dm_test", "team_chat_id": "oc_team_test", "bot_open_id": "ou_bot_test"},
            "paths": {"knowledge": str(self.root / "kb"), "projects": str(self.root / "projects"), "lark_cli": "/usr/bin/lark-cli"},
        })
        atomic_json(self.cfg_path, self.cfg)

    def tearDown(self):
        self.tmp.cleanup()

    def test_already_authorized_short_circuits_before_login(self):
        calls = []

        def fake_run(cmd, **kw):
            calls.append(cmd)
            if cmd[1:3] == ["auth", "status"]:
                return _FakeProc(0, json.dumps({
                    "identities": {"user": {"available": True, "scope": "im:message calendar:calendar.event:read task:task:read"}},
                }))
            raise AssertionError(f"unexpected call: {cmd}")

        with mock.patch("plugins.lark_auth.resolve_lark_cli", return_value="/usr/bin/lark-cli"):
            res = lark_auth.run_lark_auth(
                scope="calendar:calendar.event:read task:task:read",
                config_path=self.cfg_path, state_base=self.state_dir, runner=fake_run,
            )
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "already_authorized")
        self.assertEqual(len(calls), 1)

    def test_app_scope_not_enabled_fails_fast_with_console_url(self):
        def fake_run(cmd, **kw):
            if cmd[1:3] == ["auth", "status"]:
                return _FakeProc(0, json.dumps({"identities": {"user": {"available": True, "scope": "im:message"}}}))
            if cmd[1:3] == ["auth", "scopes"]:
                return _FakeProc(0, "[lark-cli] [WARN] proxy\n" + json.dumps({
                    "appId": "cli_test_app",
                    "userScopes": ["im:message", "docx:document:readonly"],
                    "_notice": {"update": {"latest": "1.0.101"}},
                }))
            raise AssertionError(f"should not initiate login when app scope missing: {cmd}")

        with mock.patch("plugins.lark_auth.resolve_lark_cli", return_value="/usr/bin/lark-cli"):
            res = lark_auth.run_lark_auth(
                scope="calendar:calendar.event:read task:task:read",
                config_path=self.cfg_path, state_base=self.state_dir, runner=fake_run,
            )
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "app_scope_not_enabled")
        self.assertEqual(res["app_id"], "cli_test_app")
        self.assertEqual(res["console_url"], "https://open.feishu.cn/app/cli_test_app/auth")
        self.assertEqual(res["missing_app_scopes"], ["calendar:calendar.event:read", "task:task:read"])

    def test_full_qr_dm_push_and_poll_authorized_without_leaking_device_code(self):
        fake_lark = _FakeLark()
        secret_dc = "secret_device_code_xyz"
        url = "https://accounts.feishu.cn/oauth/v1/device/verify?user_code=TEST-1234"

        def fake_run(cmd, **kw):
            if cmd[1:3] == ["auth", "status"]:
                return _FakeProc(0, json.dumps({"identities": {"user": {"available": True, "scope": "im:message"}}}))
            if cmd[1:3] == ["auth", "scopes"]:
                return _FakeProc(0, json.dumps({
                    "appId": "cli_test_app",
                    "userScopes": ["im:message", "calendar:calendar.event:read", "task:task:read"],
                }))
            if cmd[1:3] == ["auth", "login"] and "--no-wait" in cmd:
                return _FakeProc(0, json.dumps({"device_code": secret_dc, "verification_url": url}))
            if cmd[1:3] == ["auth", "qrcode"]:
                (Path(kw["cwd"]) / "qrcode.png").write_bytes(b"\x89PNG\r\n\x1a\nfakeqr")
                return _FakeProc(0, "ok")
            if cmd[1:3] == ["auth", "login"] and "--device-code" in cmd:
                self.assertIn(secret_dc, cmd)
                self.assertEqual(kw["timeout"], 45)
                return _FakeProc(0, json.dumps({"ok": True}))
            raise AssertionError(f"unexpected call: {cmd}")

        with mock.patch("plugins.lark_auth.resolve_lark_cli", return_value="/usr/bin/lark-cli"), \
             mock.patch("plugins.lark_auth._upload_lark_image", return_value="img_qr_123"):
            res = lark_auth.run_lark_auth(
                scope="calendar:calendar.event:read task:task:read",
                wait_seconds=45,
                config_path=self.cfg_path, state_base=self.state_dir,
                runner=fake_run, lark=fake_lark,
            )
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "authorized")
        self.assertEqual(res["image_key"], "img_qr_123")
        self.assertNotIn(secret_dc, json.dumps(res, ensure_ascii=False))
        self.assertEqual(len(fake_lark.texts), 1)
        self.assertIn(url, fake_lark.texts[0]["text"])
        self.assertEqual(fake_lark.apis[0]["data"]["msg_type"], "image")

    def test_poll_timeout_returns_clean_timeout_status(self):
        fake_lark = _FakeLark()
        secret_dc = "secret_dc_timeout"

        def fake_run(cmd, **kw):
            if cmd[1:3] == ["auth", "status"]:
                return _FakeProc(0, json.dumps({"identities": {"user": {"available": False}}}))
            if cmd[1:3] == ["auth", "scopes"]:
                return _FakeProc(0, json.dumps({"appId": "cli_test_app", "userScopes": ["calendar:calendar.event:read"]}))
            if cmd[1:3] == ["auth", "login"] and "--no-wait" in cmd:
                return _FakeProc(0, json.dumps({"device_code": secret_dc, "verification_url": "https://accounts.feishu.cn/v/1"}))
            if cmd[1:3] == ["auth", "qrcode"]:
                (Path(kw["cwd"]) / "qrcode.png").write_bytes(b"\x89PNG\r\n\x1a\nfakeqr")
                return _FakeProc(0, "ok")
            if cmd[1:3] == ["auth", "login"] and "--device-code" in cmd:
                raise lark_auth.subprocess.TimeoutExpired(cmd, timeout=10)
            raise AssertionError(f"unexpected call: {cmd}")

        with mock.patch("plugins.lark_auth.resolve_lark_cli", return_value="/usr/bin/lark-cli"), \
             mock.patch("plugins.lark_auth._upload_lark_image", return_value="img_qr_1"):
            res = lark_auth.run_lark_auth(
                scope="calendar:calendar.event:read",
                wait_seconds=10,
                config_path=self.cfg_path, state_base=self.state_dir,
                runner=fake_run, lark=fake_lark,
            )
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "timeout_or_declined")
        self.assertNotIn(secret_dc, json.dumps(res, ensure_ascii=False))

    def test_validation_and_kernel_blocks_social_and_readonly_roles(self):
        with self.assertRaises(PluginError):
            lark_auth.run_lark_auth(config_path=self.cfg_path, state_base=self.state_dir)
        with self.assertRaises(PluginError):
            lark_auth.run_lark_auth(domain="all", config_path=self.cfg_path, state_base=self.state_dir)

        with Kernel(self.state_dir, config_override=self.cfg_path, enable_feishu_listener=False, enable_board=False) as kernel:
            kernel.roles.add_role("交际花", backend="deepseek", duty="群聊")
            kernel.roles.add_role("私聊托管", backend="deepseek", duty="托管", read_only=True)
            kernel.tools.add_tool("lark-auth", command=["/usr/bin/python3", "plugins/lark_auth.py"], sandbox_ok=False, needs_credentials=True, outward=False)

            social_tok = kernel.runner.tokens.issue(role="交际花", lead=False, letter_id="L1", run_id="R1", is_social=True, social_policy={"allowed_tools": ["lark-auth"]})
            with self.assertRaises(PermissionError):
                kernel.handle_ipc({"op": "tool_plan", "token": social_tok, "name": "lark-auth", "args": []})

            ro_tok = kernel.runner.tokens.issue(role="私聊托管", lead=False, letter_id="L2", run_id="R2", role_read_only=True)
            with self.assertRaises(PermissionError):
                kernel.handle_ipc({"op": "tool_plan", "token": ro_tok, "name": "lark-auth", "args": []})


if __name__ == "__main__":
    unittest.main()
