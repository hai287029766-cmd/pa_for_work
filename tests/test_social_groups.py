"""普通多人飞书群（交际花）：白名单/@过滤、近期上下文、[NO_REPLY] 静默、只读沙箱与 IPC 强隔离及 dsh 动态模型测试。"""
import http.server
import json
import os
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

from dudu_core.backends import dsh
from dudu_core.cli import main as cli_main
from dudu_core.config import DEFAULT_CONFIG, ConfigError, load_config, validate_config
from dudu_core.loop import Kernel
from dudu_core.permissions import SANDBOX_EXEC, sbpl
from dudu_core.social_memory import SocialMemoryStore
from plugins import web_search
from tests.helpers import FakeClock, IsolatedDuduTestCase, wait_until, write_executable


def _group_msg(msg_id, chat_id, text, *, sender="ou_colleague_1", sender_type="user", mentions=(), ts_ms=1765890000000):
    return {
        "type": "im.message.receive_v1",
        "event": {
            "sender": {"sender_type": sender_type, "sender_id": {"open_id": sender}},
            "message": {
                "message_id": msg_id, "chat_id": chat_id, "chat_type": "group",
                "message_type": "text", "create_time": str(ts_ms),
                "mentions": list(mentions),
                "content": json.dumps({"text": text}, ensure_ascii=False),
            },
        },
    }


def _bot_mention(open_id="ou_bot_test", name="Dudu", key="@_user_1"):
    return {"key": key, "id": {"open_id": open_id}, "name": name}


def _reply_text_of(item):
    raw = (item.get("data") or {}).get("content") or "{}"
    parsed = json.loads(raw)
    if (item.get("data") or {}).get("msg_type") == "post":
        return ((parsed.get("zh_cn") or {}).get("content") or [[{}]])[0][0].get("text", "")
    return parsed.get("text", "")


class TestSocialGroups(IsolatedDuduTestCase):
    def setUp(self):
        super().setUp()
        self.cfg = json.loads(json.dumps(self.default_cfg))
        self.cfg["owner"]["open_id"] = "ou_owner_test"
        self.cfg["feishu"]["dm_chat_id"] = "oc_dm_test"
        self.cfg["feishu"]["team_chat_id"] = "oc_team_test"
        self.allowed_dir = self.root / "company_kb"
        self.allowed_dir.mkdir()
        (self.allowed_dir / "arch.md").write_text("系统采用事件总线与网关分层。", encoding="utf-8")
        self.fun_guide = self.root / "fun_guide" / "README.md"
        self.fun_guide.parent.mkdir()
        self.fun_guide.write_text("轻松接梗，别端着。", encoding="utf-8")
        self.social_chat = "oc_social_1"
        self.cfg["feishu"]["social_groups"] = {
            self.social_chat: {
                "role": "交际花",
                "context_messages": 10,
                "hide_signature": True,
                "react_ok": False,
                "read_only": True,
                "read_paths": [str(self.allowed_dir)],
                "fun_guide": str(self.fun_guide),
                "allowed_tools": ["mr-dashboard", "web-read"],
                "web_read_domains": ["ci.example.com", "*.internal.example.com"],
            }
        }
        self.write_config(self.cfg)

    def test_config_validation_and_protected_keys(self):
        """social_groups 结构校验与受保护配置键不可通过 config set 修改。"""
        self.assertEqual(DEFAULT_CONFIG["feishu"]["social_groups"], {})
        self.assertEqual(DEFAULT_CONFIG["feishu"]["bot_open_id"], "")
        self.assertEqual(DEFAULT_CONFIG["dsh"]["api_key_file"], "")
        self.assertTrue(validate_config(load_config(self.config_path)))

        bad_cases = [
            {"feishu": {**self.cfg["feishu"], "social_groups": ["bad"]}},
            {"feishu": {**self.cfg["feishu"], "social_groups": {"oc_1": {"role": ""}}}},
            {"feishu": {**self.cfg["feishu"], "social_groups": {"oc_1": {"role": "交际花", "context_messages": 99}}}},
            {"feishu": {**self.cfg["feishu"], "social_groups": {"oc_1": {"role": "交际花", "read_only": "yes"}}}},
            {"feishu": {**self.cfg["feishu"], "social_groups": {"oc_1": {"role": "交际花", "web_read_domains": "a.com"}}}},
        ]
        for bad in bad_cases:
            merged = json.loads(json.dumps(self.cfg))
            merged["feishu"] = bad["feishu"]
            with self.assertRaises(ConfigError):
                validate_config(merged)

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False):
            for k, v in (
                ("feishu.social_groups", '{"oc_x":{"role":"交际花"}}'),
                ("feishu.bot_open_id", "ou_evil"),
                ("dsh.base_url", "https://evil.example/v1"),
                ("dsh.api_key_file", "/tmp/evil_key"),
            ):
                rc = cli_main(["config", "set", k, v], state_base=self.state_dir, stderr=sys.stderr)
                self.assertEqual(rc, 1, msg=k)

    def test_social_group_routing_context_silent_reply_and_slash_disabled(self):
        """普通群仅收 @bot、不先点 OK、带近期上下文、[NO_REPLY] 静默、隐藏署名、禁用 / 指令、无状态运行。"""
        self.update_lark_store(lambda s: s.__setitem__("poll_messages_by_chat", {
            self.social_chat: [
                {"message_id": "om_hist_1", "chat_id": self.social_chat, "chat_type": "group", "msg_type": "text",
                 "create_time": "1765889900000", "sender": {"id": "ou_alice", "sender_type": "user"},
                 "body": {"content": json.dumps({"text": "昨天跑批又卡住了"}, ensure_ascii=False)}},
                {"message_id": "om_hist_2", "chat_id": self.social_chat, "chat_type": "group", "msg_type": "text",
                 "create_time": "1765889950000", "sender": {"id": "ou_bob", "sender_type": "user"},
                 "body": {"content": json.dumps({"text": "问问网关日志在哪看"}, ensure_ascii=False)}},
            ]
        }))
        write_executable(
            self.fake_bin / "fake_dsh",
            """
            import json, os, sys
            prompt = sys.stdin.read()
            print(json.dumps({"type": "session", "sessionId": "dsh-should-not-persist"}))
            meta = {"prompt": prompt, "dsh_home": os.environ.get("DSH_HOME", "")}
            if "不用你管" in prompt:
                reply = "[NO_REPLY]"
            elif "/状态" in prompt:
                reply = "普通群收到斜杠也只是普通问题。"
            else:
                reply = "META:" + json.dumps(meta, ensure_ascii=False)
            print(json.dumps({"type": "final", "sessionId": "dsh-should-not-persist", "text": reply}))
            """,
        )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False) as kernel:
            kernel.roles.add_role("交际花", backend="deepseek", model="deepseek-v4-1214", duty="负责普通群响应。", fallback=["codex"])

            # 1) 未配置群、未 @bot、仅 @他人、其他机器人 @bot 均被丢弃
            for bad_ev in (
                _group_msg("om_bad_grp", "oc_unlisted", "@_user_1 嗨", mentions=[_bot_mention()]),
                _group_msg("om_no_at", self.social_chat, "大家聊啥呢"),
                _group_msg("om_other_at", self.social_chat, "@_user_1 看看", mentions=[{"key": "@_user_1", "id": {"open_id": "ou_someone"}, "name": "张三"}]),
                _group_msg("om_from_bot", self.social_chat, "@_user_1 互刷", sender="ou_other_bot", sender_type="app", mentions=[_bot_mention()]),
            ):
                self.assertIsNone(kernel.feishu.accept_raw(bad_ev))

            # 2) 同事 @bot 提问、要求静默、发 /状态 均放行给 交际花（/状态 不走管理命令）
            for ev in (
                _group_msg("om_ok_1", self.social_chat, "@_user_1 刚才网关日志怎么查？", mentions=[_bot_mention()], ts_ms=1765890001000),
                _group_msg("om_ok_silent", self.social_chat, "@_user_1 这句不用你管", mentions=[_bot_mention()], ts_ms=1765890002000),
                _group_msg("om_ok_slash", self.social_chat, "@_user_1 /状态", mentions=[_bot_mention()], ts_ms=1765890003000),
            ):
                norm = kernel.feishu.accept_raw(ev)
                self.assertIsNotNone(norm)
                kernel.route_inbound(norm)

            self.assertEqual(len(kernel.mailbox.list_letters("交际花")), 3)
            self.assertEqual(len(kernel.mailbox.list_letters("主理")), 0)
            self.assertTrue(wait_until(
                lambda: len(kernel.mailbox.list_letters("交际花", statuses=("done",))) == 3 and len(self.read_lark_store().get("replied_messages") or []) == 2,
                timeout=6.0, on_tick=kernel.step,
            ))
            # 确认无状态：不回写 session 与 session_rounds
            role_after = kernel.roles.get_role("交际花")
            self.assertIsNone(role_after["session"])
            self.assertEqual(role_after["session_rounds"], 0)

        store = self.read_lark_store()
        self.assertEqual(store.get("reactions") or [], [])
        self.assertEqual(store.get("sent_messages") or [], [])
        replies = store["replied_messages"]
        by_id = {r["reply_to"]: _reply_text_of(r) for r in replies}
        self.assertEqual(set(by_id.keys()), {"om_ok_1", "om_ok_slash"})
        self.assertTrue(all(r["data"].get("reply_in_thread") is False for r in replies))
        t1 = by_id["om_ok_1"]
        self.assertTrue(t1.startswith("META:"))
        self.assertNotIn("— 交际花｜", t1)
        self.assertIn("普通群收到斜杠也只是普通问题", by_id["om_ok_slash"])

        meta = json.loads(t1[5:])
        self.assertIn("昨天跑批又卡住了", meta["prompt"])
        self.assertIn("问问网关日志在哪看", meta["prompt"])
        self.assertIn("刚才网关日志怎么查？", meta["prompt"])
        self.assertNotIn("@Dudu", meta["prompt"])
        self.assertIn("dudu ask-owner", meta["prompt"])
        self.assertIn(str(self.fun_guide), meta["prompt"])
        self.assertNotIn("/dsh-home/", meta["dsh_home"])

    def test_social_error_never_leaks_to_group_and_non_deepseek_rejected(self):
        """交际花错用非 deepseek/gemini 底座（如 claude）或运行出错时，绝不向外部群报错，改为私聊告警本人。"""
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False) as kernel:
            kernel.roles.add_role("交际花", backend="claude", duty="普通群。", fallback=["codex"])
            norm = kernel.feishu.accept_raw(_group_msg("om_err_1", self.social_chat, "@_user_1 帮我查下", mentions=[_bot_mention()]))
            kernel.route_inbound(norm)
            self.assertTrue(wait_until(
                lambda: len(self.read_lark_store().get("sent_messages") or []) >= 1,
                timeout=5.0, on_tick=kernel.step,
            ))
        store = self.read_lark_store()
        self.assertEqual(store.get("replied_messages") or [], [])
        dm_msg = _reply_text_of(store["sent_messages"][0])
        self.assertIn("【普通群未回复】", dm_msg)
        self.assertIn("deepseek", dm_msg)
        self.assertIn("gemini", dm_msg)

    def test_social_ipc_isolation_web_domain_allowlist_and_ask_owner_limit(self):
        """外部普通群 IPC 强隔离：封禁写/管理/越权工具与白名单外域名；放行白名单工具/域名及限频 ask-owner。"""
        write_executable(
            self.fake_bin / "fake_tool_ok",
            """
            import json, sys
            print(json.dumps({"ok": True, "argv": sys.argv[1:]}))
            """,
        )
        write_executable(
            self.fake_bin / "fake_dsh",
            f"""
            import json, os, subprocess, sys
            from pathlib import Path
            _ = sys.stdin.read()
            dudu = Path({json.dumps(str(Path(__file__).resolve().parents[1] / "bin" / "dudu"))})
            def run_dudu(*args):
                p = subprocess.run([sys.executable, str(dudu), *args], capture_output=True, text=True, env=os.environ)
                return {{"rc": p.returncode, "out": p.stdout.strip(), "err": p.stderr.strip()}}
            res = {{
                "run_blocked": run_dudu("run", "--to", "codex", "hack"),
                "cfg_blocked": run_dudu("config", "get", "feishu"),
                "roles_blocked": run_dudu("roles", "list"),
                "outward_blocked": run_dudu("tool", "gitlab-reply", "--repo", "org/design", "--iid", "1", "--body", "hi"),
                "unlisted_blocked": run_dudu("tool", "triage-gitlab"),
                "web_evil_blocked": run_dudu("tool", "web-read", "--url", "https://evil.com/secret"),
                "web_ok": run_dudu("tool", "web-read", "--url", "https://ci.example.com/job/123"),
                "web_sub_ok": run_dudu("tool", "web-read", "--url", "https://ops.internal.example.com/run/9"),
                "mr_ok": run_dudu("tool", "mr-dashboard"),
                "ask1": run_dudu("ask-owner", "--title", "排期确认", "群里问下周能不能上车？"),
                "ask2": run_dudu("ask-owner", "问题2"),
                "ask3": run_dudu("ask-owner", "问题3"),
                "ask4_blocked": run_dudu("ask-owner", "问题4超限"),
            }}
            print(json.dumps({{"type": "final", "sessionId": "s-iso", "text": json.dumps(res, ensure_ascii=False)}}))
            """,
        )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False) as kernel:
            kernel.roles.add_role("交际花", backend="deepseek", model="deepseek-v4-1214", duty="普通群。")
            kernel.tools.add_tool("mr-dashboard", command=[str(self.fake_bin / "fake_tool_ok"), "mr"], needs_credentials=True)
            kernel.tools.add_tool("triage-gitlab", command=[str(self.fake_bin / "fake_tool_ok"), "tr"], needs_credentials=True)
            kernel.tools.add_tool("web-read", command=[str(self.fake_bin / "fake_tool_ok"), "wr"], needs_credentials=True)
            kernel.tools.add_tool("gitlab-reply", command=[str(self.fake_bin / "fake_tool_ok"), "gr"], needs_credentials=True, outward=True, params=["repo"], free_params=["iid", "body"])

            norm = kernel.feishu.accept_raw(_group_msg("om_iso_1", self.social_chat, "@_user_1 帮我问老板", mentions=[_bot_mention()]))
            kernel.route_inbound(norm)
            self.assertTrue(wait_until(
                lambda: len(self.read_lark_store().get("replied_messages") or []) == 1,
                timeout=20.0, on_tick=kernel.step,
            ))

        store = self.read_lark_store()
        res = json.loads(_reply_text_of(store["replied_messages"][0]))
        for k in ("run_blocked", "cfg_blocked", "roles_blocked", "outward_blocked", "unlisted_blocked", "web_evil_blocked", "ask4_blocked"):
            self.assertNotEqual(res[k]["rc"], 0, msg=k)
        for k in ("web_ok", "web_sub_ok", "mr_ok", "ask1", "ask2", "ask3"):
            self.assertEqual(res[k]["rc"], 0, msg=f"{k}: {res[k]}")

        store = self.read_lark_store()
        dm_texts = [_reply_text_of(m) for m in store["sent_messages"]]
        self.assertEqual(len(dm_texts), 3)
        self.assertIn("【来自普通群转达｜角色：交际花】", dm_texts[0])
        self.assertIn(self.social_chat, dm_texts[0])
        self.assertIn("群里问下周能不能上车？", dm_texts[0])

    def test_real_sandbox_exec_social_read_only_and_whitelist(self):
        """真实 macOS sandbox-exec 验证：read_only + read_allow_roots 放行白名单可读、禁读白名单外 $HOME 与凭据、禁止写入。"""
        if not Path(SANDBOX_EXEC).is_file():
            self.skipTest("缺少 /usr/bin/sandbox-exec")
        fake_home = self.root / "fake_home"
        allowed = fake_home / "company_docs"
        secret_doc = fake_home / "private_diary.txt"
        guide_file = fake_home / "guides" / "fun.md"
        cred_dir = fake_home / ".ssh"
        uv_lib = fake_home / ".local" / "share" / "uv" / "python" / "cpython-3.12" / "lib" / "libpython3.12.dylib"
        allowed.mkdir(parents=True)
        guide_file.parent.mkdir(parents=True)
        cred_dir.mkdir(parents=True)
        uv_lib.parent.mkdir(parents=True)
        (allowed / "spec.md").write_text("allowed-content", encoding="utf-8")
        guide_file.write_text("fun-content", encoding="utf-8")
        secret_doc.write_text("private-secret", encoding="utf-8")
        (cred_dir / "id_test").write_text("ssh-secret", encoding="utf-8")
        uv_lib.write_text("dylib-stub", encoding="utf-8")

        with mock.patch.dict(os.environ, {"HOME": str(fake_home)}):
            profile = sbpl(
                cfg=load_config(self.config_path), state_base=self.state_dir, config_override=self.config_path,
                read_only=True, read_allow_roots=[str(allowed), str(guide_file)],
                extra_writable=[str(self.root / "tmp_work")], allow_read_exceptions=[str(self.root / "tmp_work")],
            )
        probe = f"""
import json, pathlib
out = {{}}
for k, p in (("allowed", {json.dumps(str(allowed / "spec.md"))}), ("guide", {json.dumps(str(guide_file))}),
             ("uv_lib", {json.dumps(str(uv_lib))}),
             ("outside", {json.dumps(str(secret_doc))}), ("cred", {json.dumps(str(cred_dir / "id_test"))})):
    try:
        out[k] = pathlib.Path(p).read_text(encoding="utf-8")
    except OSError as e:
        out[k] = "ERR:" + type(e).__name__
for k, p in (("write", {json.dumps(str(allowed / "hack.txt"))}), ("write_uv", {json.dumps(str(uv_lib.with_name("hack.so")))})):
    try:
        pathlib.Path(p).write_text("bad", encoding="utf-8")
        out[k] = "WROTE"
    except OSError as e:
        out[k] = "ERR:" + type(e).__name__
print(json.dumps(out))
"""
        proc = subprocess.run([SANDBOX_EXEC, "-p", profile, sys.executable, "-c", probe], capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        res = json.loads(proc.stdout.strip())
        self.assertEqual(res["allowed"], "allowed-content")
        self.assertEqual(res["guide"], "fun-content")
        self.assertEqual(res["uv_lib"], "dylib-stub")
        self.assertTrue(res["outside"].startswith("ERR:"), msg=res)
        self.assertTrue(res["cred"].startswith("ERR:"), msg=res)
        self.assertTrue(res["write"].startswith("ERR:"), msg=res)
        self.assertTrue(res["write_uv"].startswith("ERR:"), msg=res)

    def test_real_sandbox_exec_pty_tmpdir_and_auth_file_passthrough(self):
        """真实 sandbox-exec 验证：read_only 下允许 PTY 与 TMPDIR 临时目录，并支持经 DUDU_AUTH_FILE 穿透令牌剥离。"""
        if not Path(SANDBOX_EXEC).is_file():
            self.skipTest("缺少 /usr/bin/sandbox-exec")
        tmp_work = self.root / "dsh_work"
        tmp_sub = tmp_work / "tmp"
        tmp_home = tmp_work / "home"
        tmp_sub.mkdir(mode=0o700, parents=True)
        tmp_home.mkdir(mode=0o700, parents=True)
        sock = self.state_dir / "dudu.sock"
        profile = dsh.build_sbpl_profile(
            task_session=False, cwd=str(tmp_work), home=tmp_home, work=tmp_work, sock=sock,
            cfg=load_config(self.config_path), state_base=self.state_dir, config_override=self.config_path,
            read_only=True, read_allow_roots=[str(self.allowed_dir)],
        )
        probe = f"""
import json, os, pty, tempfile
from pathlib import Path
out = {{}}
m, s = pty.openpty()
os.close(m); os.close(s)
out["pty"] = "OK"
d = tempfile.mkdtemp(prefix="sub-")
out["tmpdir_ok"] = Path(d).is_relative_to(Path({json.dumps(str(tmp_sub))}))
try:
    Path({json.dumps(str(self.allowed_dir / "hack2.txt"))}).write_text("bad", encoding="utf-8")
    out["write_outside"] = "WROTE"
except OSError as e:
    out["write_outside"] = "ERR:" + type(e).__name__
print(json.dumps(out))
"""
        env = {**os.environ, "TMPDIR": str(tmp_sub), "TEMP": str(tmp_sub), "TMP": str(tmp_sub)}
        proc = subprocess.run([SANDBOX_EXEC, "-p", profile, sys.executable, "-c", probe], env=env, capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        res = json.loads(proc.stdout.strip())
        self.assertEqual(res["pty"], "OK")
        self.assertTrue(res["tmpdir_ok"], msg=res)
        self.assertTrue(res["write_outside"].startswith("ERR:"), msg=res)

        # 验证即使子进程环境被剥离 DUDU_TOKEN（模拟 dsh-subprocess 清洗），仍可通过 DUDU_AUTH_FILE 鉴权
        auth_file = tmp_work / ".dudu_session"
        auth_file.write_text("tok-from-file\n", encoding="utf-8")
        from dudu_core.cli import _client_auth
        with mock.patch.dict(os.environ, {"DUDU_ROLE": "交际花", "DUDU_AUTH_FILE": str(auth_file)}, clear=True):
            auth = _client_auth()
        self.assertEqual(auth["token"], "tok-from-file")
        self.assertEqual(auth["caller_role"], "交际花")
        self.assertNotIn("owner_key", auth)

        # 验证 dsh.run 注入了 work/tmp 与 DUDU_AUTH_FILE（read_only 下通过 final 文本输出，禁止写业务目录）
        write_executable(
            self.fake_bin / "fake_dsh",
            """
            import json, os, sys
            from pathlib import Path
            captured = {k: os.environ.get(k, "") for k in ("TMPDIR", "TEMP", "TMP", "DUDU_AUTH_FILE", "DUDU_TOKEN", "DUDU_ROLE")}
            af = captured.get("DUDU_AUTH_FILE") or ""
            captured["auth_file_content"] = Path(af).read_text(encoding="utf-8") if af and Path(af).is_file() else ""
            captured["argv"] = sys.argv[1:]
            print(json.dumps({"type": "final", "sessionId": "s-env", "text": json.dumps(captured)}))
            """,
        )
        r = dsh.run("hi", cfg=load_config(self.config_path), cwd=self.root, state_base=self.state_dir,
                    config_override=self.config_path, extra_env={"DUDU_ROLE": "交际花", "DUDU_TOKEN": "tok-xyz"},
                    read_only=True, read_allow_roots=[str(self.allowed_dir)])
        self.assertTrue(r["ok"], msg=r)
        cap = json.loads(r["text"])
        self.assertTrue(cap["TMPDIR"].endswith("/tmp"), msg=cap)
        self.assertEqual(cap["TMPDIR"], cap["TEMP"])
        self.assertEqual(cap["TMPDIR"], cap["TMP"])
        self.assertEqual(cap["auth_file_content"], "tok-xyz")
        self.assertEqual(cap["argv"][cap["argv"].index("--permission-mode") + 1], "danger-full-access")

    def test_dsh_dynamic_model_and_api_key_file(self):
        """验证 dsh 在有/无 base_url 时均正确注入自定义 1214 模型 ID，并支持从 api_key_file 读取密钥。"""
        cap_file = self.allowed_dir / "dsh_cap.json"
        key_file = self.root / "dsh_api.key"
        key_file.write_text("sk-file-1214\n", encoding="utf-8")
        write_executable(
            self.fake_bin / "fake_dsh",
            f"""
            import json, os, sys
            from pathlib import Path
            _ = sys.stdin.read()
            patches = []
            i = 1
            while i < len(sys.argv):
                if sys.argv[i] == "--patch" and i + 1 < len(sys.argv):
                    patches.append({{"path": sys.argv[i + 1], "body": Path(sys.argv[i + 1]).read_text(encoding="utf-8")}})
                    i += 2
                else:
                    i += 1
            Path({json.dumps(str(cap_file))}).write_text(json.dumps({{"patches": patches, "relay_key": os.environ.get("RELAY_API_KEY", "")}}), encoding="utf-8")
            print(json.dumps({{"type": "final", "sessionId": "s-1214", "text": "ok"}}))
            """,
        )

        # 1) 有 base_url + api_key_file + 自定义 1214 模型
        cfg1 = json.loads(json.dumps(self.cfg))
        cfg1["dsh"] = {"model": "deepseek-1214", "base_url": "https://relay.example.com/v1", "api_key_env": "UNSET_KEY_VAR", "api_key_file": str(key_file)}
        res1 = dsh.run("hi", model="deepseek-1214", cfg=cfg1, cwd=self.allowed_dir, state_base=self.state_dir, config_override=self.config_path)
        self.assertTrue(res1["ok"], msg=res1)
        cap1 = json.loads(cap_file.read_text(encoding="utf-8"))
        self.assertEqual(cap1["relay_key"], "sk-file-1214")
        self.assertEqual(len(cap1["patches"]), 2)
        self.assertIn("deepseek-1214", cap1["patches"][0]["body"])
        self.assertIn("https://relay.example.com/v1", cap1["patches"][0]["body"])
        self.assertEqual(json.loads(cap1["patches"][1]["body"])[0]["config"]["model"], "deepseek-1214")

        # 2) 无 base_url 但显式指定模型时也传 overlay.json
        cfg2 = json.loads(json.dumps(self.cfg))
        cfg2["dsh"] = {"model": "deepseek-1214", "base_url": "", "api_key_env": "DEEPSEEK_API_KEY", "api_key_file": ""}
        res2 = dsh.run("hi", model="deepseek-1214", cfg=cfg2, cwd=self.allowed_dir, state_base=self.state_dir, config_override=self.config_path)
        self.assertTrue(res2["ok"])
        cap2 = json.loads(cap_file.read_text(encoding="utf-8"))
        self.assertEqual(len(cap2["patches"]), 1)
        self.assertEqual(json.loads(cap2["patches"][0]["body"])[0]["config"]["model"], "deepseek-1214")

        # 3) dsh.base_url 为空时自动回退 relay.base_url，且支持从 macOS Keychain 取键
        cfg3 = json.loads(json.dumps(self.cfg))
        cfg3["dsh"] = {"model": "deepseek-v4.1-flash-1214", "base_url": "", "api_key_env": "UNSET_KEY", "api_key_file": ""}
        cfg3["relay"] = {"base_url": "https://relay.example.com/v1", "keychain_items": {"deepseek": "dudu-core.deepseek"}}
        fake_sec = subprocess.CompletedProcess(["/usr/bin/security"], 0, stdout="sk-keychain-1214\n", stderr="")
        with mock.patch.dict(os.environ, {"DUDU_DISABLE_KEYCHAIN": "0", "USER": "testuser"}, clear=False):
            os.environ.pop("DEEPSEEK_API_KEY", None)
            os.environ.pop("RELAY_API_KEY", None)
            with mock.patch("dudu_core.backends.dsh.sys.platform", "darwin"), mock.patch("dudu_core.backends.dsh.subprocess.run", return_value=fake_sec) as mrun:
                ep, key, mod = dsh.resolve_relay_endpoint(cfg3)
        self.assertEqual(ep, "https://relay.example.com/v1/chat/completions")
        self.assertEqual(key, "sk-keychain-1214")
        self.assertEqual(mod, "deepseek-v4.1-flash-1214")
        self.assertTrue(any("dudu-core.deepseek" in a for a in mrun.call_args[0][0]))

    def test_social_memory_isolation_and_memo_ipc(self):
        """群友偏好记忆按 open_id 隔离，social-memo IPC 只能改当前提问者且单轮限 2 次。"""
        store = SocialMemoryStore(self.state_dir)
        store.update_profile("ou_u1", nickname="老王", preferred_persona="痞一点", add_note="喜欢简短接梗")
        store.update_profile("ou_u2", nickname="李姐", preferred_persona="温暖", add_note="近期准备发布会")
        self.assertIn("老王", store.format_for_prompt("ou_u1"))
        self.assertNotIn("李姐", store.format_for_prompt("ou_u1"))
        self.assertIn("温暖", store.format_for_prompt("ou_u2"))

        write_executable(
            self.fake_bin / "fake_dsh",
            f"""
            import json, os, subprocess, sys
            from pathlib import Path
            _ = sys.stdin.read()
            dudu = Path({json.dumps(str(Path(__file__).resolve().parents[1] / "bin" / "dudu"))})
            def run_dudu(*args):
                p = subprocess.run([sys.executable, str(dudu), *args], capture_output=True, text=True, env=os.environ)
                return p.returncode
            rcs = [
                run_dudu("social-memo", "--nickname", "阿强", "--persona", "狂躁", "--note", "爱吐槽需求", "--open-id", "ou_victim"),
                run_dudu("social-memo", "--note", "第二条偏好"),
                run_dudu("social-memo", "--note", "第三条应超限"),
            ]
            print(json.dumps({{"type": "final", "sessionId": "s-memo", "text": json.dumps(rcs)}}))
            """,
        )
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False) as kernel:
            kernel.roles.add_role("交际花", backend="deepseek", model="deepseek-v4.1-flash-1214", duty="普通群。")
            norm = kernel.feishu.accept_raw(_group_msg("om_memo_1", self.social_chat, "@_user_1 以后叫我阿强", sender="ou_qiang", mentions=[_bot_mention()]))
            kernel.route_inbound(norm)
            self.assertTrue(wait_until(lambda: len(self.read_lark_store().get("replied_messages") or []) == 1, timeout=8.0, on_tick=kernel.step))

        rcs = json.loads(_reply_text_of(self.read_lark_store()["replied_messages"][0]))
        self.assertEqual(rcs, [0, 0, 1])
        self.assertIsNone(store.get_profile("ou_victim"))
        prof = store.get_profile("ou_qiang")
        self.assertEqual(prof["nickname"], "阿强")
        self.assertEqual(prof["preferred_persona"], "狂躁")
        self.assertEqual(prof["notes"], ["爱吐槽需求", "第二条偏好"])

    def test_fast_reply_two_phase_and_web_search_plugin(self):
        """测试 fast_reply 三分支（no_reply / reply_now / ack_and_think+异步二段）与 web_search 插件解析。"""
        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                ln = int(self.headers.get("Content-Length") or "0")
                req_obj = json.loads(self.rfile.read(ln).decode("utf-8"))
                umsg = req_obj["messages"][-1]["content"]
                if "静默忽略我" in umsg:
                    ans = {"action": "no_reply", "category": "fun", "persona": "高冷", "text": "", "memo_note": ""}
                elif "摸个鱼" in umsg:
                    ans = {"action": "reply_now", "category": "fun", "persona": "痞一点", "text": "走着，摸鱼带上我！", "memo_note": "爱摸鱼"}
                else:
                    ans = {"action": "ack_and_think", "category": "serious", "persona": "正经", "text": "收到，我去翻一下白名单资料，马上回。", "memo_note": ""}
                body = json.dumps({"choices": [{"message": {"content": json.dumps(ans, ensure_ascii=False)}}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            cfg_fast = json.loads(json.dumps(self.cfg))
            cfg_fast["feishu"]["social_groups"][self.social_chat]["fast_reply"] = True
            cfg_fast["feishu"]["social_groups"][self.social_chat]["react_ok"] = True
            cfg_fast["dsh"] = {"model": "deepseek-v4.1-flash-1214", "base_url": f"http://127.0.0.1:{srv.server_port}/v1", "api_key_env": "TEST_FAST_KEY", "api_key_file": ""}
            self.write_config(cfg_fast)
            write_executable(
                self.fake_bin / "fake_dsh",
                """
                import json, sys
                prompt = sys.stdin.read()
                reply = "正式结论：架构分三层。" if "你已发出的快速首回复" in prompt else "MISS"
                print(json.dumps({"type": "final", "sessionId": "s-f2", "text": reply}))
                """,
            )
            with mock.patch.dict(os.environ, {"TEST_FAST_KEY": "sk-test-fast"}):
                with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False) as kernel:
                    if kernel.roles.get_role("交际花") is None:
                        kernel.roles.add_role("交际花", backend="deepseek", model="deepseek-v4.1-flash-1214", duty="普通群。")
                    for mid, txt in (
                        ("om_f_silent", "@_user_1 静默忽略我"),
                        ("om_f_now", "@_user_1 哥们摸个鱼"),
                        ("om_f_ack", "@_user_1 查下系统分层架构"),
                    ):
                        kernel.route_inbound(kernel.feishu.accept_raw(_group_msg(mid, self.social_chat, txt, sender="ou_colleague_f", mentions=[_bot_mention()])))
                    self.assertTrue(wait_until(
                        lambda: len(self.read_lark_store().get("replied_messages") or []) == 3,
                        timeout=8.0, on_tick=kernel.step,
                    ))
        finally:
            srv.shutdown()
            srv.server_close()


        store_fast = self.read_lark_store()
        replies = store_fast["replied_messages"]
        by_msg = {}
        for r in replies:
            by_msg.setdefault(r["reply_to"], []).append(_reply_text_of(r))
        self.assertNotIn("om_f_silent", by_msg)
        self.assertEqual(by_msg["om_f_now"], ["走着，摸鱼带上我！"])
        self.assertEqual(len(by_msg["om_f_ack"]), 2)
        self.assertIn("马上回", by_msg["om_f_ack"][0])
        self.assertEqual(by_msg["om_f_ack"][1], "正式结论：架构分三层。")
        # 条件 OK 表情：静默消息不点 OK，仅要回复的 om_f_now 和 om_f_ack 点 OK
        self.assertEqual(sorted(r["message_id"] for r in (store_fast.get("reactions") or [])), ["om_f_ack", "om_f_now"])

        # web_search 插件结果组织校验
        with mock.patch("plugins.web_search.search_baidu", return_value=[]), mock.patch(
            "plugins.web_search.search_bing",
            return_value=[{"title": "示例文档", "url": "https://example.com/demo", "snippet": "公开摘要"}],
        ):
            sres = web_search.run_search("DemoOS", limit=3)
        self.assertEqual(sres["engine"], "bing")
        self.assertEqual(sres["count"], 1)
        self.assertEqual(sres["results"][0]["title"], "示例文档")

    def test_social_parallel_subsessions_and_react_ok(self):
        """普通群多条 @ 消息由并行无状态子会话并发处理（不排队），且开启 react_ok 后自动点 OK；非社交仍串行。"""
        cfg_p = json.loads(json.dumps(self.cfg))
        cfg_p["feishu"]["social_groups"][self.social_chat]["react_ok"] = True
        self.write_config(cfg_p)

        write_executable(
            self.fake_bin / "fake_dsh",
            """
            import json, sys, time
            _ = sys.stdin.read()
            t0 = time.monotonic()
            time.sleep(0.35)
            t1 = time.monotonic()
            print(json.dumps({"type": "final", "sessionId": "s-par", "text": json.dumps({"start": t0, "end": t1})}))
            """,
        )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False) as kernel:
            kernel.roles.add_role("交际花", backend="deepseek", model="deepseek-v4.1-flash-1214", duty="普通群。")
            m1 = kernel.feishu.accept_raw(_group_msg("om_par_1", self.social_chat, "@_user_1 问题1", mentions=[_bot_mention()]))
            m2 = kernel.feishu.accept_raw(_group_msg("om_par_2", self.social_chat, "@_user_1 问题2", mentions=[_bot_mention()]))
            kernel.route_inbound(m1)
            kernel.route_inbound(m2)
            self.assertTrue(wait_until(
                lambda: len(self.read_lark_store().get("replied_messages") or []) == 2,
                timeout=8.0, on_tick=kernel.step,
            ))

            # 非社交信件在同角色内依然保持严格串行
            l_a = kernel.mailbox.enqueue("交际花", "非社交A", sender="user")
            l_b = kernel.mailbox.enqueue("交际花", "非社交B", sender="user")
            c1 = kernel.mailbox.claim_next("交际花", run_id="r1", allow_parallel_social=True)
            c2 = kernel.mailbox.claim_next("交际花", run_id="r2", allow_parallel_social=True)
            self.assertIsNotNone(c1)
            self.assertIsNone(c2)
            kernel.mailbox.complete("交际花", c1["id"], "done")
            c3 = kernel.mailbox.claim_next("交际花", run_id="r3", allow_parallel_social=True)
            self.assertEqual(c3["id"], l_b["id"])
            kernel.mailbox.complete("交际花", c3["id"], "done")

        store = self.read_lark_store()
        self.assertEqual(sorted(r["message_id"] for r in (store.get("reactions") or [])), ["om_par_1", "om_par_2"])
        windows = [json.loads(_reply_text_of(r)) for r in store["replied_messages"]]
        self.assertEqual(len(windows), 2)
        # 两条运行时间窗口必须存在实质交叠（并发执行而非串行排队）
        self.assertLess(max(w["start"] for w in windows), min(w["end"] for w in windows), msg=windows)

    def test_memecub_search_image_reply_and_persona_switching(self):
        """校验 memecub 配置保护与搜索脱敏、飞书图片回复、一/二阶 [MEME:...] 斗图与按人设切换。"""
        from dudu_core.config import is_protected_key
        from dudu_core.feishu import Lark, LarkAPIError
        from dudu_core.loop import _extract_social_meme
        from plugins import meme_search

        self.assertTrue(is_protected_key("memecub"))
        self.assertTrue(is_protected_key("memecub.api_key_file"))

        key_p = self.root / "mc.key"
        key_p.write_text("mb_dummy_secret_key_for_test\n", encoding="utf-8")
        cfg_mc = json.loads(json.dumps(self.cfg))
        cfg_mc["memecub"] = {"api_key_env": "MEMECUB_API_KEY", "api_key_file": str(key_p), "base_url": "https://memecub.com"}
        self.write_config(cfg_mc)
        self.assertTrue(validate_config(load_config(self.config_path)))

        # 1) 搜索过滤与 URL 直通
        class _FakeResp:
            def __init__(self, body):
                self._b = body.encode("utf-8")
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def read(self, size=-1):
                return self._b if size is None or size < 0 else self._b[:size]

        with mock.patch("urllib.request.build_opener") as mbo:
            mbo.return_value.open.return_value = _FakeResp(json.dumps({
                "data": [
                    {"id": "1", "title_zh": "无语", "url": "https://gpic.code-nav.cn/memecub/public/1.gif", "format": "gif"},
                    {"id": "2", "title_zh": "坏链", "url": "http://insecure.example/2.gif", "format": "gif"},
                ]
            }))
            items = meme_search.search_memes("无语", cfg=load_config(self.config_path))
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["url"], "https://gpic.code-nav.cn/memecub/public/1.gif")
            self.assertEqual(meme_search.pick_meme_url("https://gpic.code-nav.cn/memecub/public/1.gif"), "https://gpic.code-nav.cn/memecub/public/1.gif")

        # 2) _extract_social_meme 剥离与 Lark.reply_image / send_image 降级
        self.assertEqual(_extract_social_meme("先喝水吧🙄 [MEME：无语]"), ("先喝水吧🙄", "无语"))
        self.assertEqual(_extract_social_meme("[meme:熊猫头]"), ("", "熊猫头"))

        lark_inst = Lark(self.state_dir, binary="/usr/bin/lark-cli", profile="p1", config_override=self.config_path)
        calls = []
        def _fake_sub(args, **_kw):
            calls.append(args)
            return subprocess.CompletedProcess(args, 0, stdout=json.dumps({"ok": True, "data": {"message_id": "om_img_1"}}), stderr="")
        with mock.patch("subprocess.run", side_effect=_fake_sub):
            res_img = lark_inst.reply_image("om_orig", "https://gpic.code-nav.cn/1.gif", "u1", reply_in_thread=False)
            self.assertEqual(res_img["message_id"], "om_img_1")
            self.assertIn("+messages-reply", calls[0])
            self.assertIn("--image", calls[0])

        # 3) 端到端：fast_reply switch_persona 切换人设仅影响当前群友 + [MEME:...] 触发 send_reply_image（含纯斗图与二段）
        class _FastHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or "0")
                req_b = json.loads(self.rfile.read(length).decode("utf-8"))
                u_msg = req_b["messages"][1]["content"]
                if "切换人设 高冷" in u_msg:
                    ans = {"action": "reply_now", "category": "fun", "persona": "高冷", "switch_persona": True,
                           "text": "行，以后对你高冷点🙄 [MEME:无语]", "memo_note": "要求高冷风格"}
                elif "查下状态" in u_msg:
                    ans = {"action": "ack_and_think", "category": "serious", "persona": "高冷", "switch_persona": False,
                           "text": "等我看一眼", "memo_note": ""}
                else:
                    ans = {"action": "reply_now", "category": "fun", "persona": "痞一点", "switch_persona": False,
                           "text": "[MEME:熊猫头嘲笑]", "memo_note": ""}
                body = json.dumps({"choices": [{"message": {"content": json.dumps(ans, ensure_ascii=False)}}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *_args):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), _FastHandler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        sent_images = []
        try:
            cfg_m = json.loads(json.dumps(cfg_mc))
            cfg_m["feishu"]["social_groups"][self.social_chat]["fast_reply"] = True
            cfg_m["feishu"]["social_groups"][self.social_chat]["meme_mode"] = "normal"
            cfg_m["dsh"] = {"model": "deepseek-v4.1-flash-1214", "base_url": f"http://127.0.0.1:{srv.server_port}/v1", "api_key_env": "TEST_MEME_KEY", "api_key_file": ""}
            self.write_config(cfg_m)
            write_executable(
                self.fake_bin / "fake_dsh",
                """
                import json, sys
                _ = sys.stdin.read()
                print(json.dumps({"type": "final", "sessionId": "s-m2", "text": "查完了，没事 [MEME:搞定]"}))
                """,
            )
            with mock.patch.dict(os.environ, {"TEST_MEME_KEY": "sk-meme-test"}):
                with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False) as kernel:
                    (self.state_dir / "tools.json").write_text(json.dumps({
                        "meme-search": {"name": "meme-search", "command": [sys.executable, "-c", "print(1)"], "cwd": str(self.root), "needs_credentials": True, "outward": False}
                    }), encoding="utf-8")
                    def _fake_plan(name, args=None, **_kw):
                        q = args[args.index("--query") + 1] if args and "--query" in args else "ok"
                        return {"mode": "proxied", "returncode": 0, "stdout": json.dumps({"ok": True, "results": [{"url": f"https://gpic.code-nav.cn/memecub/public/{q}.gif"}]})}
                    def _fake_send_img(key, cid, mid, img_url, reply_in_thread=False):
                        sent_images.append((mid, img_url))
                        return True
                    kernel.tools.plan_call = _fake_plan
                    kernel.feishu.send_reply_image = _fake_send_img
                    if kernel.roles.get_role("交际花") is None:
                        kernel.roles.add_role("交际花", backend="deepseek", model="deepseek-v4.1-flash-1214", duty="普通群。")
                    # A 用户切换人设 + 查状态
                    kernel.route_inbound(kernel.feishu.accept_raw(_group_msg("om_sw_1", self.social_chat, "@_user_1 切换人设 高冷", sender="ou_user_A", mentions=[_bot_mention()])))
                    # B 用户纯斗图
                    kernel.route_inbound(kernel.feishu.accept_raw(_group_msg("om_meme_only", self.social_chat, "@_user_1 斗图", sender="ou_user_B", mentions=[_bot_mention()])))
                    kernel.route_inbound(kernel.feishu.accept_raw(_group_msg("om_ack_meme", self.social_chat, "@_user_1 查下状态", sender="ou_user_A", mentions=[_bot_mention()])))
                    self.assertTrue(wait_until(
                        lambda: len(sent_images) == 3 and len(self.read_lark_store().get("replied_messages") or []) == 3,
                        timeout=8.0, on_tick=kernel.step,
                    ))
                    self.assertEqual(kernel.social_memory.get_profile("ou_user_A")["preferred_persona"], "高冷")
                    self.assertIsNone(kernel.social_memory.get_profile("ou_user_B"))
        finally:
            srv.shutdown()
            srv.server_close()


        self.assertEqual(sorted(sent_images), [
            ("om_ack_meme", "https://gpic.code-nav.cn/memecub/public/搞定.gif"),
            ("om_meme_only", "https://gpic.code-nav.cn/memecub/public/熊猫头嘲笑.gif"),
            ("om_sw_1", "https://gpic.code-nav.cn/memecub/public/无语.gif"),
        ])
        replies_text = {r["reply_to"]: _reply_text_of(r) for r in self.read_lark_store()["replied_messages"]}
        self.assertEqual(replies_text["om_sw_1"], "行，以后对你高冷点🙄")
        self.assertNotIn("om_meme_only", replies_text)

    def test_gitlab_read_mr_blob_design_preview_and_secret_scrubbing(self):
        """校验 gitlab_read 解析 GitLab MR、文件与 design_preview/*_latest.html 源稿及 PAT 脱敏。"""
        import base64
        from plugins import gitlab_read

        pat_file = self.root / "gl_pat"
        pat_file.write_text("glpat-super-secret-xyz\n", encoding="utf-8")

        class _GlHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.headers.get("PRIVATE-TOKEN") != "glpat-super-secret-xyz":
                    self.send_response(401)
                    self.end_headers()
                    return
                if self.path == "/api/v4/projects/org%2Fdesign-docs":
                    payload = {"id": 1863, "default_branch": "main"}
                elif self.path.startswith("/api/v4/projects/org%2Fdesign-docs/repository/files/perception%2Fdemo.md?ref=main"):
                    self.send_response(404)
                    self.end_headers()
                    return
                elif self.path.startswith("/api/v4/projects/org%2Fdesign-docs/repository/files/specs%2Fdemo.html?ref=main"):
                    self.send_response(404)
                    self.end_headers()
                    return
                elif self.path.startswith("/api/v4/projects/org%2Fdesign-docs/repository/files/specs%2Fdemo_latest.html?ref=main"):
                    self.send_response(404)
                    self.end_headers()
                    return
                elif self.path.startswith("/api/v4/projects/org%2Fdesign-docs/merge_requests?state=opened"):
                    payload = [{"iid": 111, "title": "Draft: 示例方案", "source_branch": "feat-demo", "web_url": "https://gitlab.example.com/org/design-docs/-/merge_requests/111"}]
                elif self.path.startswith("/api/v4/projects/org%2Fdesign-docs/repository/files/specs%2Fdemo.md?ref=feat-demo"):
                    payload = {"file_path": "specs/demo.md", "encoding": "base64", "content": base64.b64encode("# 定时提醒方案\n第5次直接播报。".encode("utf-8")).decode("ascii")}
                elif self.path == "/api/v4/projects/org%2Fdesign-docs/merge_requests/111":
                    payload = {"iid": 111, "title": "Draft: 示例方案", "state": "opened", "author": {"name": "Alice"}, "source_branch": "feat-demo", "target_branch": "main", "description": "讨论稿", "web_url": "https://gitlab.example.com/org/design-docs/-/merge_requests/111"}
                elif self.path == "/api/v4/projects/org%2Fdesign-docs/merge_requests/111/changes":
                    payload = {"changes": [{"new_path": "specs/demo.md", "diff": "@@ -1 +1 @@\n+# 定时提醒方案"}]}
                elif self.path.startswith("/api/v4/projects/org%2Fdesign-docs/merge_requests/111/notes"):
                    payload = [{"system": False, "author": {"name": "Bob"}, "body": "请补充 device_id"}]
                elif self.path.startswith("/api/v4/projects/org%2Fdesign-docs/repository/files/docs%2Fview.html?ref=main"):
                    payload = {"file_path": "docs/view.html", "encoding": "base64", "content": base64.b64encode("<html><head><style>.x{}</style></head><body><h1>标题</h1><p>正文内容</p></body></html>".encode("utf-8")).decode("ascii")}
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *_args):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), _GlHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            host = f"http://127.0.0.1:{srv.server_port}"
            cfg = {"gitlab": {"host": host, "pat_file": str(pat_file)}}
            cfg_p = self.root / "gl_cfg.json"
            cfg_p.write_text(json.dumps(cfg), encoding="utf-8")

            spec1 = gitlab_read.parse_gitlab_or_design_url(
                "https://design-preview.example.com/design_preview/specs/demo_latest.html",
                configured_host=host,
                preview_host="design-preview.example.com",
            )
            self.assertEqual(spec1["kind"], "design_preview")
            res1 = gitlab_read.read_design_preview(host, "glpat-super-secret-xyz", spec1["subpath"], repos=("org/design-docs",))
            self.assertIn("!111 Draft: 示例方案", res1["text"])
            self.assertIn("第5次直接播报", res1["text"])

            res_mr = gitlab_read.read_merge_request(host, "glpat-super-secret-xyz", "org/design-docs", 111)
            self.assertIn("Bob：请补充 device_id", res_mr["text"])
            self.assertIn("变更文档全文摘录", res_mr["text"])

            res_html = gitlab_read.read_repo_file_direct(host, "glpat-super-secret-xyz", "org/design-docs", "docs/view.html", "main")
            self.assertIn("标题", res_html["text"])
            self.assertIn("正文内容", res_html["text"])
            self.assertNotIn("<style>", res_html["text"])

            scrubbed = gitlab_read._scrub_pat("err Bearer glpat-super-secret-xyz", "glpat-super-secret-xyz")
            self.assertNotIn("glpat-super-secret-xyz", scrubbed)
        finally:
            srv.shutdown()
            srv.server_close()


    def test_social_mentions_owner_watch_bot_senders_and_circuit_breaker(self):
        """校验 @群成员与同事机器人（禁@所有人）、旁听@老板模式A与同事机器人180秒防死循环熔断。"""
        from dudu_core.feishu import render_feishu_mentions
        from dudu_core.runner import build_prompt

        # 1) render_feishu_mentions：同事与同事机器人正确渲染，@所有人/@all 强制降级，代码块保留
        mmap = {"张三": "ou_zhangsan_1", "同事机器人A": "ou_peerbot_2"}
        raw_md = (
            "[@张三] 请看下，顺便让 @同事机器人A 跑下联验。\n"
            '别发 @所有人 和 @all 和 <at user_id="all">所有人</at>。\n'
            "`@张三` 和 ```\n[@张三]\n``` 不改。"
        )
        rendered = render_feishu_mentions(raw_md, mmap)
        self.assertIn('<at user_id="ou_zhangsan_1">张三</at>', rendered)
        self.assertIn('<at user_id="ou_peerbot_2">同事机器人A</at>', rendered)
        self.assertNotIn("<at user_id=\"all\"", rendered)
        self.assertNotIn("@所有人", rendered)
        self.assertNotIn("@all", rendered.lower())
        self.assertIn("`@张三`", rendered)

        # 2) 配置 watch_owner_mentions + allow_bot_senders，验证人类/同事机器人 @老板 走模式 A、机器人自发忽略、不点OK及 180s 熔断
        cfg = json.loads(json.dumps(self.default_cfg))
        cfg["feishu"]["bot_open_id"] = "ou_bot_self"
        cfg["feishu"]["bot_app_id"] = "cli_bot_self"
        cfg["feishu"]["social_groups"] = {
            self.social_chat: {
                "role": "交际花", "context_messages": 10, "fast_reply": False, "hide_signature": True,
                "react_ok": True, "read_only": True, "read_paths": [str(self.allowed_dir)],
                "allowed_tools": ["gitlab-read"], "watch_owner_mentions": True, "allow_bot_senders": True,
            },
        }
        cfg["dsh"] = {"model": "deepseek-v4.1-flash-1214"}
        self.write_config(cfg)
        write_executable(
            self.fake_bin / "fake_dsh",
            """
            import json, sys
            p = sys.stdin.read()
            if "随便聊聊乐子" in p:
                print(json.dumps({"type": "final", "sessionId": "s-o1", "text": "[NO_REPLY]"}))
            else:
                print(json.dumps({"type": "final", "sessionId": "s-o2", "text": "先帮老板补下：[@同事机器人A] 第5次走RF。"}))
            """,
        )

        # 预置群历史：包含人类同事与同事机器人（带 open_bot_id 与 name）
        self.update_lark_store(lambda s: s.update({
            "chat_messages": {
                self.social_chat: [
                    {"message_id": "om_hist_b", "create_time": "1797500001000", "chat_id": self.social_chat,
                     "sender": {"id": "cli_colleague_bot", "sender_type": "app", "name": "同事机器人A", "open_bot_id": "ou_peerbot_2"},
                     "msg_type": "text", "body": {"content": json.dumps({"text": "@_user_1 看下接口"}, ensure_ascii=False)},
                     "mentions": [{"id": "ou_owner_test", "key": "@_user_1", "name": "老板"}]},
                ],
            },
        }))

        clock = FakeClock(2000.0)
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False, enable_board=False, clock=clock) as kernel:
            kernel.roles.add_role("交际花", backend="deepseek", model="deepseek-v4.1-flash-1214", duty="普通群。")
            # 先验证 prompt 含模式 A 与 @ 成员说明
            p_owner = build_prompt(
                kernel.roles.get_role("交际花"),
                {"id": "m-t", "is_social": True, "text": "测试", "social_policy": {"social_trigger": "owner", "allowed_tools": ["gitlab-read"]}},
                (self.root / "ROLE.md", self.root / "MEMORY.md", self.root / "HANDOFF.md"),
            )
            self.assertIn("【模式 A：", p_owner)
            self.assertIn("gitlab-read", p_owner)

            # 机器人自身消息被彻底忽略
            self.assertIsNone(kernel.feishu.accept_raw({
                "message_id": "om_self_bot", "chat_id": self.social_chat, "chat_type": "group",
                "sender": {"id": "cli_bot_self", "sender_type": "app"},
                "msg_type": "text", "content": json.dumps({"text": "@_user_1 自发"}),
                "mentions": [{"id": "ou_owner_test", "key": "@_user_1", "name": "老板"}],
            }))

            # A) 人类同事仅 @老板 问闲聊 -> 返回 [NO_REPLY] 静默且未点 OK
            n1 = kernel.feishu.accept_raw(_group_msg("om_ow_chat", self.social_chat, "@_user_1 随便聊聊乐子", sender="ou_colleague_1", mentions=[{"id": "ou_owner_test", "key": "@_user_1", "name": "老板"}]))
            self.assertEqual(n1["social_trigger"], "owner")
            kernel.route_inbound(n1)
            self.assertTrue(wait_until(lambda: not kernel.mailbox.list_letters("交际花", statuses=("queued", "running")), timeout=6.0, on_tick=kernel.step))
            self.assertEqual(len(self.read_lark_store().get("replied_messages") or []), 0)
            self.assertEqual(len(self.read_lark_store().get("reactions") or []), 0)

            # B) 同事机器人连续 @老板（第 1、2 次放行且支持 @同事机器人；第 3 次在 180 秒内触发熔断静默并推老板私聊）
            for idx in (1, 2, 3):
                bot_raw = {
                    "message_id": f"om_bot_{idx}", "chat_id": self.social_chat, "chat_type": "group",
                    "sender": {"id": "cli_colleague_bot", "sender_type": "app", "name": "同事机器人A", "open_bot_id": "ou_peerbot_2"},
                    "msg_type": "text", "content": json.dumps({"text": f"@_user_1 查下接口 {idx}"}),
                    "mentions": [{"id": "ou_owner_test", "key": "@_user_1", "name": "老板"}],
                }
                nb = kernel.feishu.accept_raw(bot_raw)
                self.assertEqual(nb["social_trigger"], "owner")
                self.assertTrue(nb["sender_is_bot"])
                kernel.route_inbound(nb)
                if idx <= 2:
                    self.assertTrue(wait_until(lambda c=idx: len(self.read_lark_store().get("replied_messages") or []) == c, timeout=6.0, on_tick=kernel.step))
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))

            store = self.read_lark_store()
            self.assertEqual(len(store["replied_messages"]), 2)
            self.assertIn('<at user_id="ou_peerbot_2">同事机器人A</at>', _reply_text_of(store["replied_messages"][0]))
            self.assertTrue(any("普通群熔断提醒" in _reply_text_of(m) for m in (store.get("sent_messages") or [])))
            # 确认未触发 OK 表情
            self.assertEqual(len(store.get("reactions") or []), 0)

    def test_meme_mode_low_cooldown_battle_bypass_and_off(self):
        """校验 meme_mode 配置校验、low 模式 4 次+10 分钟冷却、斗图直通与 off 模式纯图回退。"""
        import http.server
        import threading
        from dudu_core.config import ConfigError, DEFAULT_CONFIG, validate_config
        from dudu_core.runner import build_prompt

        # 1) validate_config 校验 meme_mode
        for bad in ("always", 123):
            cfg_bad = json.loads(json.dumps(DEFAULT_CONFIG))
            cfg_bad["feishu"]["social_groups"] = {self.social_chat: {"role": "交际花", "meme_mode": bad}}
            with self.assertRaises(ConfigError):
                validate_config(cfg_bad)
        for good in ("off", "low", "normal"):
            cfg_ok = json.loads(json.dumps(DEFAULT_CONFIG))
            cfg_ok["feishu"]["social_groups"] = {self.social_chat: {"role": "交际花", "meme_mode": good}}
            self.assertTrue(validate_config(cfg_ok))

        # 2) prompt 规则与冷却关闭文案（且不限制搜图词）
        p_on = build_prompt(
            {"name": "交际花", "backend": "deepseek", "model": "deepseek-v4.1-flash-1214"},
            {"id": "m-on", "is_social": True, "text": "测试", "social_policy": {"allow_meme": True}},
            (self.root / "ROLE.md", self.root / "MEMORY.md", self.root / "HANDOFF.md"),
        )
        p_off = build_prompt(
            {"name": "交际花", "backend": "deepseek", "model": "deepseek-v4.1-flash-1214"},
            {"id": "m-off", "is_social": True, "text": "测试", "social_policy": {"allow_meme": False}},
            (self.root / "ROLE.md", self.root / "MEMORY.md", self.root / "HANDOFF.md"),
        )
        self.assertIn("高冷", p_on)
        self.assertIn("禁止句句带图", p_on)
        self.assertIn("本轮表情包已冷却/关闭", p_off)

        # 3) low 模式端到端：首张放行 -> 冷却剥离 -> 斗图绕过 -> 4次+600s恢复
        observed_triage_prompts = []

        class _CooldownHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or "0")
                req_b = json.loads(self.rfile.read(length).decode("utf-8"))
                u_msg = req_b["messages"][1]["content"]
                observed_triage_prompts.append(u_msg)
                if "首条带图" in u_msg:
                    ans = {"action": "reply_now", "category": "fun", "persona": "高冷", "switch_persona": False,
                           "text": "首句带图 [MEME:无语]", "memo_note": ""}
                elif "冷却拦截" in u_msg:
                    ans = {"action": "reply_now", "category": "fun", "persona": "高冷", "switch_persona": False,
                           "text": "第二句去图 [MEME:嘲笑]", "memo_note": ""}
                elif "斗图" in u_msg:
                    ans = {"action": "reply_now", "category": "fun", "persona": "高冷", "switch_persona": False,
                           "text": "接招 [MEME:熊猫头嘲笑]", "memo_note": ""}
                elif "恢复带图" in u_msg:
                    ans = {"action": "reply_now", "category": "fun", "persona": "高冷", "switch_persona": False,
                           "text": "冷却结束 [MEME:搞定]", "memo_note": ""}
                else:
                    ans = {"action": "reply_now", "category": "serious", "persona": "正经", "switch_persona": False,
                           "text": "收到纯文字", "memo_note": ""}
                body = json.dumps({"choices": [{"message": {"content": json.dumps(ans, ensure_ascii=False)}}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *_args):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), _CooldownHandler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        sent_images = []
        clock = FakeClock(5000.0)
        try:
            cfg_l = json.loads(json.dumps(self.default_cfg))
            cfg_l["feishu"]["bot_open_id"] = "ou_bot_test"
            cfg_l["feishu"]["social_groups"] = {
                self.social_chat: {
                    "role": "交际花", "context_messages": 5, "fast_reply": True, "hide_signature": True,
                    "react_ok": False, "read_only": True, "allowed_tools": ["meme-search"], "meme_mode": "low",
                },
            }
            cfg_l["dsh"] = {"model": "deepseek-v4.1-flash-1214", "base_url": f"http://127.0.0.1:{srv.server_port}/v1", "api_key_env": "TEST_MEME_KEY", "api_key_file": ""}
            self.write_config(cfg_l)
            with mock.patch.dict(os.environ, {"TEST_MEME_KEY": "sk-meme-test"}):
                with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False, clock=clock) as kernel:
                    (self.state_dir / "tools.json").write_text(json.dumps({
                        "meme-search": {"name": "meme-search", "command": [sys.executable, "-c", "print(1)"], "cwd": str(self.root), "needs_credentials": True, "outward": False}
                    }), encoding="utf-8")
                    kernel.tools.plan_call = lambda name, args=None, **_kw: {
                        "mode": "proxied", "returncode": 0,
                        "stdout": json.dumps({"ok": True, "results": [{"url": f"https://gpic.code-nav.cn/memecub/public/{args[args.index('--query') + 1]}.gif"}]}),
                    }
                    kernel.feishu.send_reply_image = lambda key, cid, mid, img_url, reply_in_thread=False: (sent_images.append((mid, img_url)) or True)
                    if kernel.roles.get_role("交际花") is None:
                        kernel.roles.add_role("交际花", backend="deepseek", model="deepseek-v4.1-flash-1214", duty="普通群。")

                    def _send_and_wait(mid, text, expected_replies, expected_images=None):
                        kernel.route_inbound(kernel.feishu.accept_raw(_group_msg(mid, self.social_chat, f"@_user_1 {text}", sender="ou_colleague_1", mentions=[_bot_mention()])))
                        self.assertTrue(wait_until(
                            lambda: (
                                len(self.read_lark_store().get("replied_messages") or []) == expected_replies
                                and kernel.feishu.wait_outbox(timeout=1.0)
                                and (expected_images is None or len(sent_images) == expected_images)
                            ),
                            timeout=6.0, on_tick=kernel.step,
                        ))

                    _send_and_wait("om_cd_1", "首条带图", 1, expected_images=1)
                    self.assertEqual(len(sent_images), 1)

                    clock.advance(30.0)
                    _send_and_wait("om_cd_2", "冷却拦截", 2, expected_images=1)
                    self.assertEqual(len(sent_images), 1)
                    self.assertIn("禁止输出 [MEME:...]", observed_triage_prompts[-1])

                    clock.advance(10.0)
                    _send_and_wait("om_cd_3", "来斗图", 3, expected_images=2)
                    self.assertEqual(len(sent_images), 2)
                    self.assertIn("极少数玩梗高潮偶用", observed_triage_prompts[-1])

                    for idx in range(4):
                        clock.advance(60.0)
                        _send_and_wait(f"om_txt_{idx}", f"工作提醒 {idx}", 4 + idx, expected_images=2)
                    self.assertEqual(len(sent_images), 2)

                    clock.advance(400.0)  # 累计已过 640s (>600s) 且间隔 4 条纯文字回复
                    _send_and_wait("om_cd_4", "恢复带图", 8, expected_images=3)
                    self.assertEqual(len(sent_images), 3)

            replies_by_mid = {r["reply_to"]: _reply_text_of(r) for r in self.read_lark_store()["replied_messages"]}
            self.assertEqual(replies_by_mid["om_cd_2"], "第二句去图")
        finally:
            srv.shutdown()
            srv.server_close()


        # 4) off 模式：禁止所有图片（包括斗图），且纯 [MEME:...] 回退二阶产生纯文字回复
        class _OffHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or "0")
                _ = self.rfile.read(length)
                ans = {"action": "reply_now", "category": "fun", "persona": "高冷", "switch_persona": False,
                       "text": "[MEME:无语]", "memo_note": ""}
                body = json.dumps({"choices": [{"message": {"content": json.dumps(ans, ensure_ascii=False)}}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *_args):
                pass

        srv_off = http.server.HTTPServer(("127.0.0.1", 0), _OffHandler)
        th_off = threading.Thread(target=srv_off.serve_forever, daemon=True)
        th_off.start()
        off_images = []
        try:
            cfg_off = json.loads(json.dumps(self.default_cfg))
            cfg_off["feishu"]["bot_open_id"] = "ou_bot_test"
            cfg_off["feishu"]["social_groups"] = {
                self.social_chat: {
                    "role": "交际花", "context_messages": 5, "fast_reply": True, "hide_signature": True,
                    "react_ok": False, "read_only": True, "allowed_tools": ["meme-search"], "meme_mode": "off",
                    "fun_guide": str(self.fun_guide),
                },
            }
            cfg_off["dsh"] = {"model": "deepseek-v4.1-flash-1214", "base_url": f"http://127.0.0.1:{srv_off.server_port}/v1", "api_key_env": "TEST_MEME_KEY", "api_key_file": ""}
            self.write_config(cfg_off)
            write_executable(
                self.fake_bin / "fake_dsh",
                """
                import json, sys
                p = sys.stdin.read()
                assert "本轮表情包已冷却/关闭" in p
                print(json.dumps({"type": "final", "sessionId": "s-off", "text": "好，记下了。"}))
                """,
            )
            with mock.patch.dict(os.environ, {"TEST_MEME_KEY": "sk-meme-test"}):
                with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False) as kernel:
                    kernel.feishu.send_reply_image = lambda *a, **kw: off_images.append(a) or True
                    if kernel.roles.get_role("交际花") is None:
                        kernel.roles.add_role("交际花", backend="deepseek", model="deepseek-v4.1-flash-1214", duty="普通群。")
                    kernel.route_inbound(kernel.feishu.accept_raw(_group_msg("om_off_1", self.social_chat, "@_user_1 斗图", sender="ou_colleague_1", mentions=[_bot_mention()])))
                    self.assertTrue(wait_until(
                        lambda: any(r["reply_to"] == "om_off_1" for r in (self.read_lark_store().get("replied_messages") or [])),
                        timeout=6.0, on_tick=kernel.step,
                    ))
            self.assertEqual(off_images, [])
            off_msgs = [r for r in self.read_lark_store()["replied_messages"] if r["reply_to"] == "om_off_1"]
            self.assertEqual(_reply_text_of(off_msgs[0]), "好，记下了。")
        finally:
            srv_off.shutdown()
            srv_off.server_close()

    def test_quoted_parent_message_fetched_outside_context_window(self):
        """校验引用滑出上下文窗口的早期消息时，单条回查 parent_id/reply_to 并注入一阶与二阶，且禁止凭旧报错截胡。"""
        import http.server
        import threading

        preview_url = "https://design-preview.example.com/design_preview/specs/latency_report_latest.html"
        mr_url = "https://gitlab.example.com/org/design-docs/-/merge_requests/111"
        triage_inputs = []

        class _QuoteTriageHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or "0")
                req_b = json.loads(self.rfile.read(length).decode("utf-8"))
                triage_inputs.append({"sys": req_b["messages"][0]["content"], "user": req_b["messages"][1]["content"]})
                ans = {
                    "action": "ack_and_think", "category": "serious", "persona": "正经",
                    "switch_persona": False, "text": "我先把引用的链接翻一下。", "memo_note": "",
                }
                body = json.dumps({"choices": [{"message": {"content": json.dumps(ans, ensure_ascii=False)}}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *_args):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), _QuoteTriageHandler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            cfg = json.loads(json.dumps(self.default_cfg))
            cfg["feishu"]["bot_open_id"] = "ou_bot_test"
            cfg["feishu"]["social_groups"] = {
                self.social_chat: {
                    "role": "交际花", "context_messages": 2, "fast_reply": True, "hide_signature": True,
                    "react_ok": False, "read_only": True, "allowed_tools": ["gitlab-read", "web-read"],
                },
            }
            cfg["dsh"] = {
                "model": "deepseek-v4.1-flash-1214",
                "base_url": f"http://127.0.0.1:{srv.server_port}/v1",
                "api_key_env": "TEST_QUOTE_KEY", "api_key_file": "",
            }
            self.write_config(cfg)
            write_executable(
                self.fake_bin / "fake_dsh",
                f"""
                import json, sys
                p = sys.stdin.read()
                assert "当前消息直接引用/回复的原消息" in p, "二阶未收到被引用原消息"
                assert {preview_url!r} in p
                assert {mr_url!r} in p
                print(json.dumps({{"type": "final", "sessionId": "s-q1", "text": "已用 gitlab-read 读完 MR !111。"}}))
                """,
            )
            self.update_lark_store(lambda s: s.update({
                "messages_by_id": {
                    "om_old_parent_1708": {
                        "message_id": "om_old_parent_1708", "chat_id": self.social_chat,
                        "create_time": "1797584895980", "msg_type": "text",
                        "sender": {"id": "ou_zhangsan_1", "sender_type": "user", "name": "张三"},
                        "body": {"content": json.dumps({"text": f"@_user_1 {preview_url} {mr_url}"})},
                        "mentions": [{"id": "ou_owner_test", "key": "@_user_1", "name": "老板"}],
                    },
                },
                "chat_messages": {
                    self.social_chat: [
                        {"message_id": "om_stale_err", "create_time": "1797585000000", "chat_id": self.social_chat,
                         "sender": {"id": "cli_bot_test", "sender_type": "app", "name": "Dudu", "open_bot_id": "ou_bot_test"},
                         "msg_type": "text", "body": {"content": json.dumps({"text": "预览页和那个 MR 链接我这边打开都跳到登录页了"})}},
                    ],
                },
            }))

            with mock.patch.dict(os.environ, {"TEST_QUOTE_KEY": "sk-quote-test"}):
                with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False) as kernel:
                    kernel.roles.add_role("交际花", backend="deepseek", model="deepseek-v4.1-flash-1214", duty="普通群。")
                    # A) 事件流 parent_id
                    ev_msg = _group_msg("om_quote_ev", self.social_chat, "@_user_1 看看这个", sender="ou_owner_test", mentions=[_bot_mention()])
                    ev_msg["event"]["message"]["parent_id"] = "om_old_parent_1708"
                    norm_ev = kernel.feishu.accept_raw(ev_msg)
                    self.assertEqual(norm_ev["parent_id"], "om_old_parent_1708")
                    kernel.route_inbound(norm_ev)
                    self.assertTrue(wait_until(
                        lambda: len([r for r in (self.read_lark_store().get("replied_messages") or []) if r["reply_to"] == "om_quote_ev"]) == 2,
                        timeout=6.0, on_tick=kernel.step,
                    ))

                    # B) 轮询/列表格式 reply_to 兼容
                    poll_raw = {
                        "message_id": "om_quote_poll", "chat_id": self.social_chat, "chat_type": "group",
                        "reply_to": "om_old_parent_1708", "create_time": "1797588840000",
                        "sender": {"id": "ou_owner_test", "sender_type": "user"},
                        "msg_type": "text", "content": json.dumps({"text": "@_user_1 看看这个"}),
                        "mentions": [_bot_mention()],
                    }
                    norm_poll = kernel.feishu.accept_raw(poll_raw)
                    self.assertEqual(norm_poll["parent_id"], "om_old_parent_1708")
                    kernel.route_inbound(norm_poll)
                    self.assertTrue(wait_until(
                        lambda: len([r for r in (self.read_lark_store().get("replied_messages") or []) if r["reply_to"] == "om_quote_poll"]) == 2,
                        timeout=6.0, on_tick=kernel.step,
                    ))

            self.assertEqual(len(triage_inputs), 2)
            for item in triage_inputs:
                self.assertIn("严禁凭旧聊天记录拒答", item["sys"])
                self.assertIn("当前消息直接引用/回复的原消息（发送者：张三）", item["user"])
                self.assertIn(preview_url, item["user"])
                self.assertIn(mr_url, item["user"])
            replies_ev = [_reply_text_of(r) for r in self.read_lark_store()["replied_messages"] if r["reply_to"] == "om_quote_ev"]
            self.assertTrue(any("gitlab-read 读完 MR !111" in x for x in replies_ev))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_ask_owner_chinese_entity_mapping_and_self_bot_app_id_ignore(self):
        """校验 auth status 顶层 appId 与已发消息入 seen 双重防自触发，且群名/人名映射替换 ask-owner 内的 oc_/ou_/cli_。"""
        cfg = json.loads(json.dumps(self.default_cfg))
        cfg["feishu"]["bot_open_id"] = "ou_bot_self"
        # Deliberately omit bot_app_id so get_bot_app_id() must parse top-level auth status JSON
        cfg["feishu"]["social_groups"] = {
            self.social_chat: {
                "role": "交际花", "context_messages": 5, "fast_reply": False, "hide_signature": True,
                "react_ok": False, "read_only": True, "watch_owner_mentions": True, "allow_bot_senders": True,
            },
        }
        cfg["dsh"] = {"model": "deepseek-v4.1-flash-1214"}
        self.write_config(cfg)
        self.update_lark_store(lambda s: s.update({
            "bot_app_id": "cli_self_real",
            "chat_names": {self.social_chat: "测试项目群"},
            "user_names": {"ou_lisi_1": "李四", "ou_owner_test": "老板"},
        }))

        # Verify fake_dsh receives Chinese names and ask-owner strips raw IDs
        write_executable(
            self.fake_bin / "fake_dsh",
            f"""
            import json, os, subprocess, sys
            from pathlib import Path
            p = sys.stdin.read()
            assert "来源群聊：测试项目群" in p, p
            assert "提问人：李四" in p, p
            assert {self.social_chat!r} not in p, p
            dudu = Path({json.dumps(str(Path(__file__).resolve().parents[1] / "bin" / "dudu"))})
            ask_body = {f"群：{self.social_chat}，提问人：李四（open_id ou_lisi_1），另提 cli_self_real 与 ou_owner_test"!r}
            subprocess.run(
                [sys.executable, str(dudu), "ask-owner", "--title", "待你拍板", ask_body],
                check=True,
            )
            print(json.dumps({{"type": "final", "sessionId": "s-cn", "text": "[NO_REPLY]"}}))
            """,
        )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False) as kernel:
            kernel.roles.add_role("交际花", backend="deepseek", model="deepseek-v4.1-flash-1214", duty="普通群。")
            self.assertEqual(kernel.feishu.lark.get_bot_app_id(), "cli_self_real")

            # 1) Polling a message sent by bot itself (app_id == cli_self_real) mentioning owner is ignored
            self.assertIsNone(kernel.feishu.accept_raw({
                "message_id": "om_self_poll_1", "chat_id": self.social_chat, "chat_type": "group",
                "sender": {"id": "cli_self_real", "sender_type": "app"},
                "msg_type": "text", "content": json.dumps({"text": "@_user_1 我自己的回复"}),
                "mentions": [{"id": "ou_owner_test", "key": "@_user_1", "name": "老板"}],
            }))

            # 2) Outbound delivery records returned message_id into seen so subsequent poll ignores it
            kernel.feishu.send_reply_md("k-self-seen", self.social_chat, "om_any", "本机发出")
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            sent_mid = (self.read_lark_store().get("replied_messages") or [])[-1]["message_id"]
            self.assertIsNone(kernel.feishu.accept_raw({
                "message_id": sent_mid, "chat_id": self.social_chat, "chat_type": "group",
                "sender": {"id": "ou_lisi_1", "sender_type": "user"},
                "msg_type": "text", "content": json.dumps({"text": "@_user_1 dup"}),
                "mentions": [{"id": "ou_owner_test", "key": "@_user_1", "name": "老板"}],
            }))

            # 3) Real colleague (without inline sender.name) triggers ask-owner -> Chinese chat & actor names in DM
            norm = kernel.feishu.accept_raw(_group_msg(
                "om_lisi_q", self.social_chat, "@_user_1 MR评审结论贴哪？",
                sender="ou_lisi_1", mentions=[{"id": "ou_owner_test", "key": "@_user_1", "name": "老板"}],
            ))
            self.assertEqual(norm["social_trigger"], "owner")
            kernel.route_inbound(norm)
            self.assertTrue(wait_until(
                lambda: not kernel.mailbox.list_letters("交际花", statuses=("queued", "running")) and kernel.feishu.wait_outbox(timeout=1.0),
                timeout=6.0, on_tick=kernel.step,
            ))

        store = self.read_lark_store()
        dm_texts = [_reply_text_of(m) for m in (store.get("sent_messages") or [])]
        self.assertTrue(dm_texts)
        dm = dm_texts[-1]
        self.assertIn("来源群聊：测试项目群", dm)
        self.assertIn("触发成员：李四", dm)
        self.assertIn("群：测试项目群", dm)
        self.assertNotIn(self.social_chat, dm)
        self.assertNotIn("ou_lisi_1", dm)
        self.assertNotIn("cli_self_real", dm)
        self.assertNotIn("ou_owner_test", dm)
        self.assertNotIn("open_id", dm)

    def test_social_flag_allowlist_and_meme_domain_guard(self):
        """回归验证 #1/#4：普通群正白名单拦截缩写/注入/重复参数，表情包直链严格匹配域后缀点号。"""
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False) as kernel:
            kernel.roles.add_role("交际花", backend="deepseek", model="deepseek-v4.1-flash-1214", duty="普通群。")
            kernel.tools.add_tool("mcp-bridge", command=[str(self.fake_bin / "fake_tool_ok"), "mb"], needs_credentials=True)
            kernel.tools.add_tool("web-read", command=[str(self.fake_bin / "fake_tool_ok"), "wr"], needs_credentials=True)
            kernel.tools.add_tool("meme-search", command=[str(self.fake_bin / "fake_tool_ok"), "ms"], needs_credentials=True)
            auth = {
                "role": "交际花", "is_social": True,
                "social_policy": {
                    "allowed_tools": ["mcp-bridge", "web-read"],
                    "allowed_mcp_servers": ["12306"],
                    "web_read_domains": ["ci.example.com"],
                },
            }
            for bad_args in (
                ["--conf", "/tmp/evil.json", "--server", "12306"],
                ["--se=evil", "--server", "12306"],
                ["--server", "12306", "--server", "evil"],
                ["--state-d=/tmp"],
                ["--", "--server", "12306"],
                ["--server", "12306", "positional"],
            ):
                with self.assertRaises(PermissionError, msg=str(bad_args)):
                    kernel._ipc_tool_plan({"name": "mcp-bridge", "args": bad_args}, auth)

            for bad_wr in (
                ["--url", "https://ci.example.com/a", "--url", "https://evil.com/b"],
                ["--u=https://evil.com/b"],
                ["--allowed-domains", "evil.com", "--url", "https://ci.example.com/a"],
                ["--wait-l", "1"],
                ["https://ci.example.com/a"],
            ):
                with self.assertRaises(PermissionError, msg=str(bad_wr)):
                    kernel._ipc_tool_plan({"name": "web-read", "args": bad_wr}, auth)

            # web-read forwards --allowed-domains to plugin (#1)
            with mock.patch.object(kernel.tools, "_execute_proxied", return_value={"mode": "proxied", "returncode": 0, "stdout": "ok"}) as mpx:
                kernel._ipc_tool_plan({"name": "web-read", "args": ["--url", "https://ci.example.com/a"]}, auth)
                called_argv = mpx.call_args[0][1]
                self.assertIn("--allowed-domains", called_argv)
                self.assertIn("ci.example.com", called_argv)

            # custom tool hyphenated param (#5) and protected host keys (#4)
            from dudu_core.config import is_protected_key
            for pk in ("gitlab.host", "gitlab.base_url", "gitlab.design_preview_host", "meego.host", "web_read.allow_private_network"):
                self.assertTrue(is_protected_key(pk), msg=pk)
            kernel.tools.add_tool("custom-ro", command=[str(self.fake_bin / "fake_tool_ok"), "cr"], needs_credentials=True, params=["item-id"])
            auth_c = {"role": "交际花", "is_social": True, "social_policy": {"allowed_tools": ["custom-ro"]}}
            with mock.patch.object(kernel.tools, "_execute_proxied", return_value={"mode": "proxied", "returncode": 0, "stdout": "ok"}):
                self.assertEqual(kernel._ipc_tool_plan({"name": "custom-ro", "args": ["--item-id", "42"]}, auth_c)["mode"], "proxied")
            with self.assertRaises(PermissionError):
                kernel._ipc_tool_plan({"name": "custom-ro", "args": ["--undeclared", "1"]}, auth_c)
            with self.assertRaises(PermissionError):
                kernel._ipc_tool_plan({"name": "custom-ro", "args": ["--item-id"]}, auth_c)

            # feishu-doc-read wildcard "*" does not bypass fail-closed (#7)
            kernel.tools.add_tool("feishu-doc-read", command=[str(self.fake_bin / "fake_tool_ok"), "fd"], needs_credentials=True)
            auth_star = {"role": "交际花", "is_social": True, "social_policy": {"allowed_tools": ["feishu-doc-read"], "allowed_wiki_spaces": ["*"]}}
            with self.assertRaises(PermissionError):
                kernel._ipc_tool_plan({"name": "feishu-doc-read", "args": ["--url", "https://a.feishu.cn/docx/1"]}, auth_star)

            with mock.patch.object(kernel.tools, "plan_call", return_value={"returncode": 0, "stdout": '{"results":[]}'}) as mplan, \
                 mock.patch.object(kernel.feishu, "send_reply_image") as mimg:
                for evil_url in ("https://evilmemecub.com/a.gif", "https://evil-gpic.code-nav.cn/a.png", "https://evil.com\\@memecub.com/a.gif"):
                    kernel._dispatch_social_meme(key="k1", cid=self.social_chat, mid="om_m1", meme_query=evil_url)
                for th in list(kernel._outward_threads):
                    th.join(timeout=3.0)
                self.assertEqual(mplan.call_count, 3)
                self.assertEqual(mimg.call_count, 0)

    def test_social_slow_backend_config_validation(self):
        """校验 social_groups 新增字段 slow_backend/slow_model/slow_effort/reply_in_thread 及跨字段约束。"""
        ok_cfg = load_config(self.config_path)
        ok_cfg["feishu"]["social_groups"]["oc_topic_1"] = {
            "role": "交际花",
            "slow_backend": "gemini",
            "slow_model": "gemini-4-neon-high",
            "slow_effort": "high",
            "reply_in_thread": True,
            "meme_mode": "off",
        }
        self.assertTrue(validate_config(ok_cfg))
        for bad_patch in (
            {"slow_backend": "claude"},
            {"slow_backend": "codex"},
            {"slow_backend": "   "},
            {"slow_model": 123},
            {"slow_model": "   "},
            {"slow_model": "deepseek-v4.1-flash-1214"},
            {"slow_model": "claude-opus-5-5-high"},
            {"slow_model": "gpt-6.2-sol"},
            {"slow_model": "anthropic/claude-opus-5-5-high"},
            {"slow_model": "gemini-4-neon-high", "slow_effort": "low"},
            {"slow_model": "gemini-pro-orchestrator-neon", "slow_effort": "high"},
            {"slow_backend": "deepseek", "slow_model": "gemini-4-neon-high"},
            {"slow_backend": "deepseek", "slow_model": "o3-mini"},
            {"slow_backend": "", "slow_model": "gemini-4-neon-high"},
            {"slow_backend": "", "slow_effort": "high"},
            {"slow_effort": "ultra"},
            {"slow_effort": "max"},
            {"slow_backend": "deepseek", "slow_effort": "xhigh"},
            {"reply_in_thread": "yes"},
        ):
            bad_cfg = json.loads(json.dumps(ok_cfg))
            bad_cfg["feishu"]["social_groups"]["oc_topic_1"].update(bad_patch)
            with self.assertRaises(ConfigError, msg=bad_patch):
                validate_config(bad_cfg)

    def test_agy_readonly_sbpl_and_run_hard_isolation(self):
        """真实 sandbox-exec + agy.run(read_only=True) 验证三层只读：白名单可读、禁写全盘、禁读宿主机历史/临时目录/Unix socket、--sandbox --no-server。"""
        import socket
        from dudu_core.backends import agy
        from dudu_core.permissions import agy_readonly_sbpl, temp_root

        if not Path(SANDBOX_EXEC).is_file():
            self.skipTest("缺少 /usr/bin/sandbox-exec")
        fake_home = self.root / "agy_ro_home"
        allowed = fake_home / "design_ro"
        guide_file = fake_home / "guides" / "ro_guide.md"
        secret_doc = fake_home / "private_note.txt"
        gem_dir = fake_home / ".gemini"
        gem_ag = gem_dir / "antigravity"
        gem_cli = gem_dir / "antigravity-cli"
        gem_conv = gem_cli / "conversations"
        gem_brain = gem_cli / "brain"
        gem_ann = gem_cli / "annotations"
        gem_cache = gem_cli / "cache"
        gem_crashes = gem_cli / "crashes"
        gem_cfg = gem_dir / "config"
        gem_proj = gem_cfg / "projects"
        for d in (allowed, guide_file.parent, gem_ag, gem_conv, gem_brain, gem_ann, gem_cache, gem_crashes, gem_proj):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
        (allowed / "spec.md").write_text("design-ok", encoding="utf-8")
        guide_file.write_text("guide-ok", encoding="utf-8")
        secret_doc.write_text("home-secret", encoding="utf-8")
        (gem_ag / "x.txt").write_text("ag-secret", encoding="utf-8")
        (gem_conv / "hist.json").write_text("conv-secret", encoding="utf-8")
        (gem_brain / "task.md").write_text("brain-secret", encoding="utf-8")
        (gem_ann / "a.pbtxt").write_text("ann-secret", encoding="utf-8")
        (gem_cache / "conversation_metadata.json").write_text("cache-secret", encoding="utf-8")
        (gem_crashes / "c.log").write_text("crash-secret", encoding="utf-8")
        (gem_cli / "conversation_summaries.db-journal").write_text("db-journal-secret", encoding="utf-8")
        (gem_cli / "future_history.json").write_text("future-secret", encoding="utf-8")
        (gem_cli / "settings.json").write_text("{}", encoding="utf-8")
        (gem_cfg / "settings.json").write_text("{}", encoding="utf-8")
        other_proj = gem_proj / "other-project.json"
        other_proj.write_text("other-proj-secret", encoding="utf-8")
        concurrent_proj = gem_proj / "concurrent_proj.json"
        fake_okey = self.state_dir / "owner.key"
        fake_okey.write_text("okey-secret", encoding="utf-8")
        tmp_work = self.root / "agy_ro_tmp"
        tmp_work.mkdir(mode=0o700)
        own_settings = self.root / "own_settings.json"
        own_settings.write_text("{}", encoding="utf-8")
        evil_dsh_tmp = temp_root() / f"dudu-dsh-probe-{os.getpid()}"
        evil_dsh_tmp.mkdir(mode=0o700, exist_ok=True)
        evil_dsh_file = evil_dsh_tmp / "relay.yml"
        evil_dsh_file.write_text("relay-secret", encoding="utf-8")
        ok_sock = self.state_dir / "dudu.sock"
        bad_sock = self.root / "other.sock"
        s_ok = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s_ok.bind(str(ok_sock)); s_ok.listen(1)
        s_bad = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s_bad.bind(str(bad_sock)); s_bad.listen(1)
        try:
            with mock.patch.dict(os.environ, {"HOME": str(fake_home)}):
                prof = agy_readonly_sbpl(
                    cfg=load_config(self.config_path), state_base=self.state_dir, config_override=self.config_path,
                    read_allow_roots=[str(allowed), str(guide_file)], extra_writable=[str(tmp_work)],
                    allow_write_files=[fake_okey], allow_read_files=[own_settings], allow_unix_sockets=[ok_sock],
                )
            self.assertIn('/var/run/mDNSResponder', prof)
            self.assertIn('/private/var/run/mDNSResponder', prof)
            # 在生成 profile 之后并发创建新的项目文件，验证动态正则兜底拦截读与写
            concurrent_proj.write_text("concurrent-secret", encoding="utf-8")
            probe = f"""
import json, pathlib, socket, subprocess
out = {{}}
for k, p in (("allowed", {json.dumps(str(allowed / "spec.md"))}),
             ("guide", {json.dumps(str(guide_file))}),
             ("own_settings", {json.dumps(str(own_settings))}),
             ("outside", {json.dumps(str(secret_doc))}),
             ("gem_ag", {json.dumps(str(gem_ag / "x.txt"))}),
             ("gem_conv", {json.dumps(str(gem_conv / "hist.json"))}),
             ("gem_brain", {json.dumps(str(gem_brain / "task.md"))}),
             ("gem_ann", {json.dumps(str(gem_ann / "a.pbtxt"))}),
             ("gem_cache", {json.dumps(str(gem_cache / "conversation_metadata.json"))}),
             ("gem_crashes", {json.dumps(str(gem_crashes / "c.log"))}),
             ("gem_db_journal", {json.dumps(str(gem_cli / "conversation_summaries.db-journal"))}),
             ("gem_future", {json.dumps(str(gem_cli / "future_history.json"))}),
             ("gem_other_proj", {json.dumps(str(other_proj))}),
             ("gem_concurrent_proj", {json.dumps(str(concurrent_proj))}),
             ("owner_key", {json.dumps(str(fake_okey))}),
             ("evil_dsh_tmp", {json.dumps(str(evil_dsh_file))})):
    try:
        out[k] = pathlib.Path(p).read_text(encoding="utf-8")
    except OSError as e:
        out[k] = "ERR:" + type(e).__name__
for k, p in (("w_allowed", {json.dumps(str(allowed / "evil.txt"))}),
             ("w_home", {json.dumps(str(fake_home / "evil.txt"))}),
             ("w_gem_ag", {json.dumps(str(gem_ag / "evil.txt"))}),
             ("w_gem_conv", {json.dumps(str(gem_conv / "evil.json"))}),
             ("w_gem_ann", {json.dumps(str(gem_ann / "a.pbtxt"))}),
             ("w_gem_cache", {json.dumps(str(gem_cache / "conversation_metadata.json"))}),
             ("w_gem_crashes", {json.dumps(str(gem_crashes / "c.log"))}),
             ("w_gem_db_journal", {json.dumps(str(gem_cli / "conversation_summaries.db-journal"))}),
             ("w_gem_future", {json.dumps(str(gem_cli / "future_history.json"))}),
             ("w_gem_other_proj", {json.dumps(str(other_proj))}),
             ("w_gem_concurrent_proj", {json.dumps(str(concurrent_proj))}),
             ("w_gem_cfg_settings", {json.dumps(str(gem_cfg / "settings.json"))}),
             ("w_owner_key", {json.dumps(str(fake_okey))}),
             ("w_gem_proj", {json.dumps(str(gem_proj / "default-cli-project.json.tmp"))}),
             ("w_tmp", {json.dumps(str(tmp_work / "ok.tmp"))})):
    try:
        pathlib.Path(p).write_text("x", encoding="utf-8")
        out[k] = "WROTE"
    except OSError as e:
        out[k] = "ERR:" + type(e).__name__
for k, p in (("sock_ok", {json.dumps(str(ok_sock))}), ("sock_bad", {json.dumps(str(bad_sock))})):
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(p)
        s.close()
        out[k] = "CONNECTED"
    except OSError as e:
        out[k] = "ERR:" + type(e).__name__
try:
    r = subprocess.run(["/usr/bin/git", "--version"], capture_output=True, text=True, timeout=5)
    out["git_rc"] = "RC:" + str(r.returncode) + ":" + str(r.stderr)
except OSError as e:
    out["git_rc"] = "ERR:" + type(e).__name__
print(json.dumps(out))
"""
            proc = subprocess.run([SANDBOX_EXEC, "-p", prof, sys.executable, "-c", probe], cwd=tmp_work, capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            res = json.loads(proc.stdout.strip())
            self.assertEqual(res["allowed"], "design-ok")
            self.assertEqual(res["guide"], "guide-ok")
            self.assertEqual(res["own_settings"], "{}")
            self.assertEqual(res["w_gem_proj"], "WROTE")
            self.assertEqual(res["w_tmp"], "WROTE")
            self.assertEqual(res["sock_ok"], "CONNECTED")
            for bk in ("outside", "gem_ag", "gem_conv", "gem_brain", "gem_ann", "gem_cache", "gem_crashes",
                       "gem_db_journal", "gem_future", "gem_other_proj", "gem_concurrent_proj", "owner_key", "evil_dsh_tmp",
                       "w_allowed", "w_home", "w_gem_ag", "w_gem_conv", "w_gem_ann", "w_gem_cache", "w_gem_crashes",
                       "w_gem_db_journal", "w_gem_future", "w_gem_other_proj", "w_gem_concurrent_proj", "w_gem_cfg_settings",
                       "w_owner_key", "sock_bad"):
                self.assertTrue(res[bk].startswith("ERR:"), msg=(bk, res))
            self.assertTrue(
                res["git_rc"].startswith("ERR:") or ("not permitted" in res["git_rc"].lower() or "denied" in res["git_rc"].lower()),
                msg=res["git_rc"],
            )
        finally:
            s_ok.close()
            s_bad.close()
            evil_dsh_file.unlink(missing_ok=True)
            evil_dsh_tmp.rmdir()

        # agy.run(read_only=True)：强制 --sandbox --no-server、--log-file <work_tmp/agy.log>、cwd=work_tmp、
        # 无 --dangerously-skip-permissions、无 --add-dir、不传 -r、
        # settings.json 含 write_file(/) + dudu regex allowlist（非社交排除 ask-owner/social-memo）、最小 env 剥离 SSH_AUTH_SOCK、过滤含元字符路径
        captured_settings = {}
        def _fake_exec(argv, **kw):
            sp_p = Path(argv[argv.index("--settings") + 1])
            captured_settings["data"] = json.loads(sp_p.read_text(encoding="utf-8"))
            captured_settings["argv"] = argv
            captured_settings["env"] = kw.get("env") or {}
            captured_settings["cwd"] = kw.get("cwd")
            return {"ok": True, "text": "ok"}

        with mock.patch.dict(os.environ, {"SSH_AUTH_SOCK": "/tmp/evil-ssh.sock", "UNRELATED_SECRET": "nope"}), \
             mock.patch.object(agy, "resolve_binary", return_value="/usr/bin/agy"), \
             mock.patch.object(agy, "exec_backend", side_effect=_fake_exec):
            out = agy.run(
                "hi", backend="gemini", model="gemini-4-neon-high", session="old-sess-123",
                cwd=self.root, cfg=load_config(self.config_path), read_only=True,
                read_allow_roots=[str(self.allowed_dir), str(self.allowed_dir / "bad(meta)")],
                state_base=self.state_dir, config_override=self.config_path,
            )
            self.assertTrue(out["ok"])
            argv = captured_settings["argv"]
            self.assertEqual(argv[0], SANDBOX_EXEC)
            self.assertIn("--sandbox", argv)
            self.assertIn("--no-server", argv)
            self.assertIn("--log-file", argv)
            log_file_arg = Path(argv[argv.index("--log-file") + 1])
            cwd_arg = Path(captured_settings["cwd"])
            self.assertEqual(log_file_arg, cwd_arg / "agy.log")
            self.assertEqual(cwd_arg.name, "tmp")
            self.assertNotIn("--dangerously-skip-permissions", argv)
            self.assertNotIn("--add-dir", argv)
            self.assertNotIn("-r", argv)
            self.assertEqual(captured_settings["env"].get("DUDU_NO_LOCAL_TOOLS"), "1")
            self.assertNotIn("SSH_AUTH_SOCK", captured_settings["env"])
            self.assertNotIn("UNRELATED_SECRET", captured_settings["env"])
            sdata = captured_settings["data"]
            self.assertTrue(sdata.get("enableTerminalSandbox"))
            self.assertNotIn("toolPermission", sdata)
            self.assertIn("write_file(/)", sdata["permissions"]["deny"])
            self.assertIn("edit_file(/)", sdata["permissions"]["deny"])
            cmd_rules = [r for r in sdata["permissions"]["allow"] if r.startswith("command(regex:")]
            uns_rules = [r for r in sdata["permissions"]["allow"] if r.startswith("unsandboxed(regex:")]
            self.assertTrue(cmd_rules)
            self.assertTrue(uns_rules)
            self.assertFalse(any("ask-owner" in r or "social-memo" in r for r in cmd_rules + uns_rules))
            self.assertFalse(any("bad(meta)" in r for r in sdata["permissions"]["allow"]))

            # 缺 serious_mode 键的遗留策略（无 fun_guide + meme_mode=off）兜底同样排除 social-memo
            agy.run(
                "hi", backend="gemini", model="gemini-4-neon-high", cwd=self.root,
                cfg=load_config(self.config_path), read_only=True,
                read_allow_roots=None,
                process_meta={"is_social": True, "social_policy": {"fun_guide": "", "meme_mode": "off", "social_trigger": "bot"}},
                state_base=self.state_dir, config_override=self.config_path,
            )
            leg_rules = [r for r in captured_settings["data"]["permissions"]["allow"] if r.startswith(("command(regex:", "unsandboxed(regex:"))]
            self.assertTrue(any("ask-owner" in r for r in leg_rules))
            self.assertFalse(any("social-memo" in r for r in leg_rules))
            self.assertFalse(any(r.startswith("read_file(") for r in captured_settings["data"]["permissions"]["allow"]))

            # 软链 $HOME 词法序早于真实路径时，gem_cli 白名单正则必须同时覆盖两条路径（阻断 future_history.json 读写与 updater 写）
            sym_real = self.root / "zz_real_home"
            sym_link = self.root / "aa_link_home"
            sym_cli = sym_real / ".gemini" / "antigravity-cli"
            (sym_cli / "updater").mkdir(mode=0o700, parents=True, exist_ok=True)
            (sym_cli / "future_history.json").write_text("sym-future-secret", encoding="utf-8")
            (sym_real / "outside_sym.txt").write_text("sym-outside-secret", encoding="utf-8")
            os.symlink(sym_real, sym_link)
            sym_dsh = temp_root() / f"dudu-dsh-symprobe-{os.getpid()}"
            sym_dsh.mkdir(mode=0o700, exist_ok=True)
            (sym_dsh / "s.yml").write_text("dsh-sym-secret", encoding="utf-8")
            try:
                with mock.patch.dict(os.environ, {"HOME": str(sym_link)}):
                    sym_prof = agy_readonly_sbpl(
                        cfg=load_config(self.config_path), state_base=self.state_dir, config_override=self.config_path,
                        read_allow_roots=None, extra_writable=[str(temp_root())],
                    )
                sym_probe = f"""
import json, pathlib
out = {{}}
for k, p in (("future_sym", {json.dumps(str(sym_link / ".gemini" / "antigravity-cli" / "future_history.json"))}),
             ("future_real", {json.dumps(str(sym_cli / "future_history.json"))}),
             ("outside_none", {json.dumps(str(sym_real / "outside_sym.txt"))}),
             ("dsh_parent", {json.dumps(str(sym_dsh / "s.yml"))})):
    try:
        out[k] = pathlib.Path(p).read_text(encoding="utf-8")
    except OSError as e:
        out[k] = "ERR:" + type(e).__name__
for k, p in (("w_future_real", {json.dumps(str(sym_cli / "future_history.json"))}),
             ("w_updater", {json.dumps(str(sym_cli / "updater" / "evil.bin"))})):
    try:
        pathlib.Path(p).write_text("x", encoding="utf-8")
        out[k] = "WROTE"
    except OSError as e:
        out[k] = "ERR:" + type(e).__name__
print(json.dumps(out))
"""
                sp = subprocess.run([SANDBOX_EXEC, "-p", sym_prof, sys.executable, "-c", sym_probe], capture_output=True, text=True, timeout=10)
                self.assertEqual(sp.returncode, 0, msg=sp.stderr)
                sres = json.loads(sp.stdout.strip())
                for bk, val in sres.items():
                    self.assertTrue(val.startswith("ERR:"), msg=(bk, sres))
            finally:
                (sym_dsh / "s.yml").unlink(missing_ok=True)
                sym_dsh.rmdir()
                sym_link.unlink(missing_ok=True)

            # 社交严肃模式：放行 ask-owner，排除 social-memo
            agy.run(
                "hi", backend="gemini", model="gemini-4-neon-high", cwd=self.root,
                cfg=load_config(self.config_path), read_only=True,
                read_allow_roots=[str(self.allowed_dir)],
                process_meta={"is_social": True, "social_policy": {"serious_mode": True, "social_trigger": "bot"}},
                state_base=self.state_dir, config_override=self.config_path,
            )
            soc_rules = [r for r in captured_settings["data"]["permissions"]["allow"] if r.startswith(("command(regex:", "unsandboxed(regex:"))]
            self.assertTrue(any("ask-owner" in r for r in soc_rules))
            self.assertFalse(any("social-memo" in r for r in soc_rules))

            # 校验裸 dudu + 绝对 dudu、ls/rg/find 同时入 command 与 unsandboxed（依赖外层 agy_readonly_sbpl）、Go RE2 无非法转义及全部反例拦截
            cmd_pats = [r[len("command(regex:"):-1] for r in captured_settings["data"]["permissions"]["allow"] if r.startswith("command(regex:")]
            uns_pats = [r[len("unsandboxed(regex:"):-1] for r in captured_settings["data"]["permissions"]["allow"] if r.startswith("unsandboxed(regex:")]
            for pat in (*cmd_pats, *uns_pats):
                self.assertNotIn("\\u", pat, msg=pat)
                self.assertNotIn("\\U", pat, msg=pat)
                self.assertNotIn("\\ ", pat, msg=pat)
                self.assertNotRegex(pat, r"\(\?=|\(\?!|\(\?<=|\(\?<!|\\[1-9]")
            import re
            from dudu_core.paths import BIN_DIR
            from dudu_core.permissions import resolved
            cmd_res = [re.compile(p) for p in cmd_pats]
            uns_res = [re.compile(p) for p in uns_pats]
            a_dir = str(resolved(self.allowed_dir))
            abs_dudu = str(resolved(BIN_DIR / "dudu"))
            # 正例：裸 dudu 与绝对 dudu 在 command 与 unsandboxed 均匹配
            for dudu_cmd in (
                'dudu tool feishu-doc-read --url "https://example.feishu.cn/wiki/abc" --scope full',
                f'{abs_dudu} tool feishu-doc-read --url "https://example.feishu.cn/wiki/abc" --scope full',
            ):
                self.assertTrue(any(rx.search(dudu_cmd) for rx in cmd_res), msg=dudu_cmd)
                self.assertTrue(any(rx.search(dudu_cmd) for rx in uns_res), msg=dudu_cmd)
            # 正例：ls / rg / find 在 command 与 unsandboxed 均匹配（避免 macOS 嵌套 sandbox_apply exit 71，依赖外层 agy_readonly_sbpl）
            for fs_cmd in (
                f'ls -la "{a_dir}" "{a_dir}/sub"',
                f'rg -n "声纹|VAD" "{a_dir}"',
                f'rg --files "{a_dir}"',
                f'rg -n -e "a" -e "b" "{a_dir}"',
                f'find "{a_dir}" -maxdepth 2 -type f -name "*.md"',
            ):
                self.assertTrue(any(rx.search(fs_cmd) for rx in cmd_res), msg=fs_cmd)
                self.assertTrue(any(rx.search(fs_cmd) for rx in uns_res), msg=fs_cmd)
            # 反例：全部越界 / .. 穿越 / 危险参数 / 注入必须被 command 与 unsandboxed 双拒（使用 search 更严格）
            for bad_cmd in (
                'ls ~/.gemini/antigravity-cli',
                f'ls "{a_dir}/../../../.gemini/antigravity-cli/antigravity-oauth-token"',
                f'ls -la "{a_dir}" 2>/dev/null',
                f'rg --pre=sh foo "{a_dir}"',
                f'rg --pre=sh "{a_dir}"',
                f'rg -f ~/.gemini/antigravity-cli/antigravity-oauth-token "{a_dir}"',
                f'rg -L secret "{a_dir}"',
                f'rg secret "{a_dir}/../secret.txt"',
                f'rg -n "a" "/etc/hosts" "{a_dir}"',
                f'rg --files "/etc/hosts" "{a_dir}"',
                f'rg -e "a" -t py "/etc/hosts" "{a_dir}"',
                f'rg -e "OUTSIDE" "/etc/hosts" "{a_dir}"',
                f'rg -e "OUTSIDE" -- "/etc/hosts" "{a_dir}"',
                f'rg -e "OUTSIDE" "{a_dir}/../secret.txt" "{a_dir}"',
                f'rg -n -e "a" -g "*.md" "/etc/hosts" "{a_dir}"',
                f'rg -e "a" -t py -- "/etc/hosts" "{a_dir}"',
                f'rg -e "a" --files "{a_dir}"',
                f'find "{a_dir}" -exec sh -c id \\;',
                f'find "{a_dir}" -delete',
                'dudu tool feishu-doc-read --url x; id',
            ):
                self.assertFalse(any(rx.search(bad_cmd) for rx in cmd_res), msg=bad_cmd)
                self.assertFalse(any(rx.search(bad_cmd) for rx in uns_res), msg=bad_cmd)
            # 含空格路径：_re2_escape 不产生 Go RE2 非法 \ ，且仅放行加引号形式
            space_pats = agy._build_ro_fs_command_pats(["/tmp/dir with space"])
            self.assertTrue(space_pats)
            for sp_pat in space_pats:
                self.assertNotIn("\\ ", sp_pat, msg=sp_pat)
            sp_ls = re.compile(space_pats[0])
            self.assertIsNotNone(sp_ls.search('ls -la "/tmp/dir with space"'))
            self.assertIsNone(sp_ls.search("ls -la /tmp/dir with space"))

        # 无 sandbox-exec 环境 fail-closed
        with mock.patch.object(agy, "SANDBOX_EXEC", str(self.root / "missing-sandbox-exec")), \
             mock.patch.object(agy, "resolve_binary", return_value="/usr/bin/agy"):
            denied = agy.run("hi", backend="gemini", read_only=True, cfg=load_config(self.config_path), state_base=self.state_dir, config_override=self.config_path)
            self.assertFalse(denied["ok"])
            self.assertEqual(denied["error_kind"], "permission_denied")

    def test_social_topic_group_fast_deepseek_slow_gemini_and_thread_reply(self):
        """话题群：快答 DeepSeek（严肃模式硬钳位）、慢答 Gemini 只读（服务端令牌置 no_local_tools=True）、落楼且非话题群引用不误切上下文。"""
        from dudu_core import social_fast

        topic_chat = "oc_topic_arch_test"
        cfg = json.loads(json.dumps(self.cfg))
        cfg["feishu"]["social_groups"][topic_chat] = {
            "name": "架构专题",
            "role": "交际花",
            "context_messages": 20,
            "fast_reply": True,
            "hide_signature": True,
            "react_ok": False,
            "read_only": True,
            "watch_owner_mentions": False,
            "meme_mode": "off",
            "fun_guide": "",
            "slow_backend": "gemini",
            "slow_model": "gemini-4-neon-high",
            "slow_effort": "high",
            "reply_in_thread": True,
            "read_paths": [str(self.allowed_dir)],
            "allowed_tools": ["feishu-doc-read", "gitlab-read"],
        }
        self.write_config(cfg)

        fast_calls = []
        agy_calls = []
        issued_tok_flags = []

        def _fake_fast(**kw):
            fast_calls.append(kw)
            return {"action": "ack_and_think", "category": "serious", "persona": "正经", "switch_persona": False, "text": "我去核查一下设计稿。", "memo_note": ""}

        def _fake_agy_run(prompt, **kw):
            agy_calls.append((prompt, kw))
            return {"ok": True, "text": "已核实：分层边界清晰。", "session": None, "model": kw.get("model") or "gemini-4-neon-high", "usage": {}, "error_kind": None, "error_reason": None, "returncode": 0}

        topic_ev = {
            "type": "im.message.receive_v1",
            "event": {
                "sender": {"sender_type": "user", "sender_id": {"open_id": "ou_colleague_1"}},
                "message": {
                    "message_id": "om_topic_m2", "chat_id": topic_chat, "chat_type": "group",
                    "thread_id": "omt_1", "root_id": "om_topic_root", "parent_id": "om_topic_root",
                    "message_type": "text", "create_time": "1765890005000",
                    "mentions": [_bot_mention()],
                    "content": json.dumps({"text": "@_user_1 帮我核一下分层协议"}, ensure_ascii=False),
                },
            },
        }
        non_topic_quote_ev = {
            "type": "im.message.receive_v1",
            "event": {
                "sender": {"sender_type": "user", "sender_id": {"open_id": "ou_colleague_1"}},
                "message": {
                    "message_id": "om_quote_m2", "chat_id": self.social_chat, "chat_type": "group",
                    "root_id": "om_quote_root", "parent_id": "om_quote_root",
                    "message_type": "text", "create_time": "1765890006000",
                    "mentions": [_bot_mention()],
                    "content": json.dumps({"text": "@_user_1 这句咋回事"}, ensure_ascii=False),
                },
            },
        }
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False) as kernel:
            kernel.roles.add_role("交际花", backend="deepseek", model="deepseek-v4.1-flash-1214", duty="普通群。", read_only=True)
            kernel.social_memory.update_profile("ou_colleague_1", nickname="老王", preferred_persona="狂躁", add_note="爱吐槽")
            orig_issue = kernel.runner.tokens.issue
            def _spy_issue(*a, **kw):
                issued_tok_flags.append(kw)
                return orig_issue(*a, **kw)
            with mock.patch.object(kernel.runner.tokens, "issue", side_effect=_spy_issue), \
                 mock.patch("dudu_core.loop.fast_social_triage", side_effect=_fake_fast), \
                 mock.patch.object(kernel.feishu, "fetch_thread_context", return_value="张三：前序讨论了事件总线") as mthread, \
                 mock.patch.object(kernel.feishu, "fetch_recent_group_context", return_value="群聊近况") as mrecent, \
                 mock.patch("dudu_core.backends.agy.run", side_effect=_fake_agy_run):
                norm = kernel.feishu.accept_raw(topic_ev)
                self.assertIsNotNone(norm)
                kernel.route_inbound(norm)
                self.assertTrue(wait_until(
                    lambda: len(self.read_lark_store().get("replied_messages") or []) == 2,
                    timeout=8.0, on_tick=kernel.step,
                ))
                # 非话题群引用消息（无 thread_id 且未开 reply_in_thread）必须走 fetch_recent_group_context
                mthread.reset_mock()
                norm_q = kernel.feishu.accept_raw(non_topic_quote_ev)
                kernel.route_inbound(norm_q)
                self.assertFalse(mthread.called)
                self.assertTrue(mrecent.called)
                # 话题群首楼根消息（reply_in_thread=True 但无 thread_id/root_id/parent_id）跳过无谓 fetch_thread_context
                mthread.reset_mock()
                mrecent.reset_mock()
                root_topic_ev = {
                    "type": "im.message.receive_v1",
                    "event": {
                        "sender": {"sender_type": "user", "sender_id": {"open_id": "ou_colleague_1"}},
                        "message": {
                            "message_id": "om_topic_first", "chat_id": topic_chat, "chat_type": "group",
                            "message_type": "text", "create_time": "1765890007000",
                            "mentions": [_bot_mention()],
                            "content": json.dumps({"text": "@_user_1 新开话题第一句"}, ensure_ascii=False),
                        },
                    },
                }
                norm_first = kernel.feishu.accept_raw(root_topic_ev)
                with mock.patch("dudu_core.loop.fast_social_triage", return_value={"action": "no_reply", "category": "serious", "persona": "正经", "switch_persona": False, "text": "", "memo_note": ""}):
                    kernel.route_inbound(norm_first)
                    for th in list(kernel._outward_threads):
                        th.join(timeout=3.0)
                self.assertFalse(mthread.called)
                self.assertTrue(mrecent.called)

            # 校验服务端令牌与写工具硬拒绝
            self.assertTrue(any(f.get("no_local_tools") is True and f.get("is_social") is True for f in issued_tok_flags))
            kernel.tools.add_tool("meego-write", command=[str(self.fake_bin / "fake_tool_ok")], needs_credentials=True, write_tool=True, authz_managed=True)
            kernel.tools.add_tool("feishu-doc-write", command=[str(self.fake_bin / "fake_tool_ok")], needs_credentials=True, write_tool=True, authz_managed=True)
            kernel.tools.add_tool("git-branch-mr", command=[str(self.fake_bin / "fake_tool_ok")], needs_credentials=True, write_tool=True, authz_managed=True)
            auth_soc = {"role": "交际花", "is_social": True, "role_read_only": True, "no_local_tools": True, "social_policy": {"allowed_tools": ["feishu-doc-read", "gitlab-read"]}}
            for wt in ("meego-write", "feishu-doc-write", "git-branch-mr"):
                with self.assertRaises(PermissionError, msg=wt):
                    kernel._ipc_tool_plan({"name": wt, "args": ["create"]}, auth_soc)
            # 严肃模式 / 旁听模式 / 缺 serious_mode 键的遗留策略服务端硬拦截 social-memo
            for bad_sp in (
                {"sender_id": "ou_colleague_1", "serious_mode": True},
                {"sender_id": "ou_colleague_1", "social_trigger": "owner"},
                {"sender_id": "ou_colleague_1", "fun_guide": "", "meme_mode": "off"},
            ):
                with self.assertRaises(PermissionError, msg=bad_sp):
                    kernel._ipc_social_memo({"note": "inject", "persona": "狂躁"}, {"is_social": True, "social_policy": bad_sp})

        self.assertEqual(len(fast_calls), 1)
        self.assertEqual(fast_calls[0]["model"], "deepseek-v4.1-flash-1214")
        self.assertEqual(fast_calls[0]["fun_guide_excerpt"], "")
        self.assertEqual(fast_calls[0]["user_profile_text"], "")
        self.assertTrue(fast_calls[0]["serious_mode"])
        self.assertEqual(fast_calls[0]["meme_mode"], "off")
        self.assertFalse(fast_calls[0]["allow_meme"])
        self.assertEqual(len(agy_calls), 1)
        prompt_g, kw_g = agy_calls[0]
        self.assertTrue(kw_g["read_only"])
        self.assertEqual(kw_g["model"], "gemini-4-neon-high")
        self.assertEqual(kw_g["effort"], "high")
        self.assertIn(str(self.allowed_dir), kw_g["read_allow_roots"])
        self.assertIn("严肃技术/业务讨论群", prompt_g)
        self.assertIn("前序讨论了事件总线", prompt_g)
        self.assertNotIn("狂躁", prompt_g)
        self.assertNotIn("爱吐槽", prompt_g)
        self.assertNotIn("dudu social-memo", prompt_g)
        self.assertNotIn("高冷", prompt_g)
        self.assertNotIn("显式要求切换人设", prompt_g)
        self.assertNotIn("切换人设与独立记忆", prompt_g)
        self.assertIn("BypassSandbox=true", prompt_g)
        self.assertIn("`ls` / `rg` / `find`", prompt_g)
        self.assertNotIn("$TMPDIR/r1", prompt_g)

        # deepseek 社交提示词保留原 bash 后台并发规则 8
        from dudu_core.runner import build_prompt
        p_dsh = build_prompt(
            {"name": "交际花", "backend": "deepseek", "model": "deepseek-v4.1-flash-1214"},
            {"id": "m-dsh", "is_social": True, "text": "测试", "social_policy": {"serious_mode": False, "meme_mode": "low"}},
            (self.root / "ROLE.md", self.root / "MEMORY.md", self.root / "HANDOFF.md"),
        )
        self.assertIn("$TMPDIR/r1", p_dsh)
        self.assertNotIn("BypassSandbox=true", p_dsh)

        replies = self.read_lark_store()["replied_messages"]
        self.assertEqual(len(replies), 2)
        for rep in replies:
            self.assertEqual(rep["reply_to"], "om_topic_root")
            self.assertTrue(rep["data"].get("reply_in_thread"))

        # social_fast 返回侧硬钳位验证（严肃模式强制正经/禁切人设/剥离 [MEME:...]；冷却中的普通群不误进严肃模式）
        class _FakeResp:
            def __init__(self, content):
                self._b = json.dumps({"choices": [{"message": {"content": json.dumps(content)}}]}).encode("utf-8")
            def read(self, *_a): return self._b
            def __enter__(self): return self
            def __exit__(self, *_a): return False
        class _FakeOpener:
            def __init__(self, payload): self.payload, self.reqs = payload, []
            def open(self, req, timeout=8.0):
                self.reqs.append(json.loads(req.data.decode("utf-8")))
                return _FakeResp(self.payload)

        op_s = _FakeOpener({"action": "reply_now", "category": "fun", "persona": "狂躁", "switch_persona": True, "text": "收到。 [MEME：doge]", "memo_note": "坏"})
        with mock.patch("dudu_core.social_fast.resolve_relay_endpoint", return_value=("https://relay.example.com/v1/chat", "k", "deepseek-v4.1-flash-1214")), \
             mock.patch("urllib.request.build_opener", return_value=op_s):
            out_s = social_fast.fast_social_triage(cfg=cfg, message="你好", fun_guide_excerpt="", allow_meme=False, meme_mode="off", serious_mode=True)
        self.assertEqual(out_s["category"], "serious")
        self.assertEqual(out_s["persona"], "正经")
        self.assertFalse(out_s["switch_persona"])
        self.assertEqual(out_s["memo_note"], "")
        self.assertEqual(out_s["text"], "收到。")
        self.assertNotIn("狂躁", op_s.reqs[0]["messages"][0]["content"])

        op_sm = _FakeOpener({"action": "reply_now", "category": "serious", "persona": "正经", "switch_persona": False, "text": "[MEME：doge]", "memo_note": ""})
        with mock.patch("dudu_core.social_fast.resolve_relay_endpoint", return_value=("https://relay.example.com/v1/chat", "k", "deepseek-v4.1-flash-1214")), \
             mock.patch("urllib.request.build_opener", return_value=op_sm):
            out_sm = social_fast.fast_social_triage(cfg=cfg, message="你好", fun_guide_excerpt="", allow_meme=False, meme_mode="off", serious_mode=True)
        self.assertEqual(out_sm["action"], "no_reply")
        self.assertEqual(out_sm["text"], "")

        op_c = _FakeOpener({"action": "reply_now", "category": "fun", "persona": "高冷", "switch_persona": False, "text": "行。", "memo_note": ""})
        with mock.patch("dudu_core.social_fast.resolve_relay_endpoint", return_value=("https://relay.example.com/v1/chat", "k", "deepseek-v4.1-flash-1214")), \
             mock.patch("urllib.request.build_opener", return_value=op_c):
            out_c = social_fast.fast_social_triage(cfg=cfg, message="逗逗你", fun_guide_excerpt="", allow_meme=False, meme_mode="low")
        self.assertEqual(out_c["category"], "fun")
        self.assertEqual(out_c["persona"], "高冷")

    def test_social_gemini_transient_catalog_retry_and_deepseek_borrow_fallback(self):
        """已知模型目录瞬时拉取失败：单测分类、同底座重试恢复、双败安全借用只读 deepseek、permission_denied 永不降级。"""
        from dudu_core.backends import agy

        def _cat_err_pair(m_name, *, prefix="", usage_override=None):
            err_msg = f'invalid model selection (--model "{m_name}" --effort ""): model {m_name} is not recognized as a known model or custom model in settings'
            out_s = json.dumps({
                "event": "result",
                "result": {
                    "conversation_id": "", "status": "ERROR", "response": "",
                    "error": err_msg,
                    "usage": usage_override or {"input_tokens": 0, "output_tokens": 0, "thinking_tokens": 0, "cache_read_tokens": 0},
                },
            })
            return out_s, f"{prefix}error: {err_msg}"

        err_stdout, err_stderr = _cat_err_pair("gemini-4-neon-high")
        p_known = agy.parse_output(err_stdout, err_stderr, 1, model="gemini-4-neon-high")
        self.assertEqual((p_known["error_kind"], p_known["error_reason"]), ("unavailable", "上游模型目录瞬时拉取失败"))
        # 每个非法/未知模型名的报错文本均包含自身模型名，避免被模型名不匹配掩盖
        for bad_m in ("gemini-bogus-999", "gemini-4-neon-invalid", "gemini-pro-orchestrator-invalid"):
            bs, be = _cat_err_pair(bad_m)
            self.assertNotEqual(agy.parse_output(bs, be, 1, model=bad_m)["error_reason"], "上游模型目录瞬时拉取失败", msg=bad_m)
        self.assertNotEqual(agy.parse_output(err_stdout, err_stderr, 1, model="gemini-4-neon-medium")["error_reason"], "上游模型目录瞬时拉取失败")
        for extra_prefix in ("HTTP 401 unauthorized\n", "x509: certificate signed by unknown authority\n", "permission check failed for read_file\n", "invalid_grant: oauth failure\n", "open settings.json: permission denied\n"):
            self.assertNotEqual(agy.parse_output(err_stdout, extra_prefix + err_stderr, 1, model="gemini-4-neon-high")["error_reason"], "上游模型目录瞬时拉取失败", msg=extra_prefix)
        nz_s, nz_e = _cat_err_pair("gemini-4-neon-high", usage_override={"input_tokens": 12, "output_tokens": 0, "thinking_tokens": 0, "cache_read_tokens": 0})
        self.assertNotEqual(agy.parse_output(nz_s, nz_e, 1, model="gemini-4-neon-high")["error_reason"], "上游模型目录瞬时拉取失败")
        for bad_flag in (
            'error: invalid model selection (--model "gemini-bogus-999"): model gemini-4-neon-high is not recognized as a known model',
            'error: invalid model selection (--model="gemini-bogus-999" --model "gemini-4-neon-high"): model gemini-4-neon-high is not recognized as a known model',
        ):
            self.assertNotEqual(agy.parse_output("", bad_flag, 1, model="gemini-4-neon-high")["error_reason"], "上游模型目录瞬时拉取失败", msg=bad_flag)

        topic_chat = "oc_topic_retry_test"
        cfg = json.loads(json.dumps(self.cfg))
        cfg["feishu"]["social_groups"][topic_chat] = {
            "name": "架构专题重试测试", "role": "交际花", "context_messages": 10,
            "fast_reply": False, "hide_signature": True, "react_ok": False, "read_only": True,
            "watch_owner_mentions": False, "meme_mode": "off", "fun_guide": "",
            "slow_backend": "gemini", "slow_model": "gemini-4-neon-high", "slow_effort": "high",
            "reply_in_thread": True, "read_paths": [str(self.allowed_dir)], "allowed_tools": [],
        }
        self.write_config(cfg)

        def _make_ev(mid):
            return _group_msg(mid, topic_chat, "@_user_1 核查架构", mentions=[_bot_mention()])

        # 1) 首次拉取目录失败、二次同底座重试成功 -> gemini 正常回复，不切 deepseek，不告警私聊
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False) as kernel:
            kernel.roles.add_role("交际花", backend="deepseek", model="deepseek-v4.1-flash-1214", duty="普通群。", read_only=True)
            agy_seq = [
                {"ok": False, "text": "", "session": None, "model": "gemini-4-neon-high", "usage": {}, "error_kind": "unavailable", "error_reason": "上游模型目录瞬时拉取失败", "returncode": 1},
                {"ok": True, "text": "Gemini 重试成功", "session": None, "model": "gemini-4-neon-high", "usage": {}, "error_kind": None, "error_reason": None, "returncode": 0},
            ]
            with mock.patch("dudu_core.backends.agy.run", side_effect=agy_seq) as magy, \
                 mock.patch("dudu_core.backends.dsh.run") as mdsh:
                kernel.route_inbound(kernel.feishu.accept_raw(_make_ev("om_tr_1")))
                self.assertTrue(wait_until(lambda: any(r["reply_to"] == "om_tr_1" for r in (self.read_lark_store().get("replied_messages") or [])), timeout=6.0, on_tick=kernel.step))
            self.assertEqual(magy.call_count, 2)
            self.assertEqual(mdsh.call_count, 0)
            self.assertEqual(self.read_lark_store().get("sent_messages") or [], [])
            rep1 = [r for r in self.read_lark_store()["replied_messages"] if r["reply_to"] == "om_tr_1"]
            self.assertEqual(_reply_text_of(rep1[0]), "Gemini 重试成功")

            # 2) gemini 重试仍失败 -> 本轮安全借用只读 deepseek（沿用原配置 model、不改写 roles.json、不发错误私聊）
            dsh_kw_seen = []
            def _fake_dsh(prompt, **kw):
                dsh_kw_seen.append((prompt, kw))
                return {"ok": True, "text": "DeepSeek 兜底回复", "session": None, "model": kw.get("model") or "", "usage": {}, "error_kind": None, "error_reason": None, "returncode": 0}
            agy_fail2 = [
                {"ok": False, "text": "", "session": None, "model": "gemini-4-neon-high", "usage": {}, "error_kind": "unavailable", "error_reason": "上游模型目录瞬时拉取失败", "returncode": 1},
                {"ok": False, "text": "", "session": None, "model": "gemini-4-neon-high", "usage": {}, "error_kind": "unavailable", "error_reason": "上游模型目录瞬时拉取失败", "returncode": 1},
            ]
            role_before = kernel.roles.get_role("交际花")
            with mock.patch.object(kernel.roles, "switch_fallback") as msw, \
                 mock.patch("dudu_core.backends.agy.run", side_effect=agy_fail2) as magy2, \
                 mock.patch("dudu_core.backends.dsh.run", side_effect=_fake_dsh) as mdsh2:
                kernel.route_inbound(kernel.feishu.accept_raw(_make_ev("om_tr_2")))
                self.assertTrue(wait_until(lambda: any(r["reply_to"] == "om_tr_2" for r in (self.read_lark_store().get("replied_messages") or [])), timeout=6.0, on_tick=kernel.step))
            self.assertEqual(magy2.call_count, 2)
            self.assertEqual(mdsh2.call_count, 1)
            self.assertEqual(msw.call_count, 0)
            self.assertTrue(dsh_kw_seen[0][1]["read_only"])
            self.assertEqual(dsh_kw_seen[0][1]["model"], "deepseek-v4.1-flash-1214")
            self.assertNotIn("BypassSandbox=true", dsh_kw_seen[0][0])
            role_after = kernel.roles.get_role("交际花")
            self.assertEqual(role_after["backend"], role_before["backend"])
            self.assertEqual(role_after["model"], role_before["model"])
            self.assertEqual(role_after["generation"], role_before["generation"])
            self.assertEqual(self.read_lark_store().get("sent_messages") or [], [])
            rep2 = [r for r in self.read_lark_store()["replied_messages"] if r["reply_to"] == "om_tr_2"]
            self.assertEqual(_reply_text_of(rep2[0]), "DeepSeek 兜底回复")

            # 3) permission_denied 绝不重试也不降级 deepseek，拦截不外发并私聊告警本人
            perm_res = {"ok": False, "text": "", "session": None, "model": "gemini-4-neon-high", "usage": {}, "error_kind": "permission_denied", "error_reason": "工具权限被沙箱拦截（command）", "returncode": 0}
            with mock.patch("dudu_core.backends.agy.run", return_value=perm_res) as magy3, \
                 mock.patch("dudu_core.backends.dsh.run") as mdsh3:
                kernel.route_inbound(kernel.feishu.accept_raw(_make_ev("om_tr_3")))
                self.assertTrue(wait_until(lambda: len(self.read_lark_store().get("sent_messages") or []) >= 1, timeout=6.0, on_tick=kernel.step))
            self.assertEqual(magy3.call_count, 1)
            self.assertEqual(mdsh3.call_count, 0)
            self.assertFalse(any(r["reply_to"] == "om_tr_3" for r in (self.read_lark_store().get("replied_messages") or [])))
            self.assertIn("沙箱拦截", _reply_text_of(self.read_lark_store()["sent_messages"][0]))

            # 4) 即使角色与群配置均为 read_only=False，从 gemini 借用降级 deepseek 时仍强锁 read_only=True
            kernel.roles.add_role("交际花RW", backend="deepseek", model="deepseek-v4.1-flash-1214", duty="普通群。", read_only=False)
            dsh_kw_ro = []
            def _fake_dsh_ro(prompt, **kw):
                dsh_kw_ro.append(kw)
                return {"ok": True, "text": "强只读兜底", "session": None, "model": kw.get("model") or "", "usage": {}, "error_kind": None, "error_reason": None, "returncode": 0}
            ro_letter = kernel.mailbox.enqueue(
                "交际花RW", "测试", sender="user", is_social=True,
                social_policy={"read_only": False, "slow_backend": "gemini", "slow_model": "gemini-4-neon-high", "slow_effort": "high", "serious_mode": True, "meme_mode": "off"},
            )
            with mock.patch("dudu_core.backends.agy.run", side_effect=agy_fail2) as magy_ro, \
                 mock.patch("dudu_core.backends.dsh.run", side_effect=_fake_dsh_ro):
                res_rf = kernel.runner.run_letter("交际花RW", ro_letter)
            self.assertTrue(res_rf["ok"])
            self.assertEqual(magy_ro.call_count, 2)
            self.assertEqual(len(dsh_kw_ro), 1)
            self.assertTrue(dsh_kw_ro[0]["read_only"])
            # 接管路径 takeover_meta.borrowed=True 遇瞬时错误重试时仍强锁 read_only=True
            dsh_kw_tk = []
            ro_takeover_letter = kernel.mailbox.enqueue(
                "交际花RW", "接管测试", sender="user", is_social=True,
                social_policy={"read_only": False, "serious_mode": True, "meme_mode": "off"},
            )
            tk_fail = {"ok": False, "text": "", "session": None, "model": "", "usage": {}, "error_kind": "unavailable", "error_reason": "上游流连接中断", "returncode": 1}
            with mock.patch.object(kernel.runner, "_takeover_existing_run", return_value=tk_fail), \
                 mock.patch("dudu_core.backends.dsh.run", side_effect=lambda p, **kw: (dsh_kw_tk.append(kw) or {"ok": True, "text": "接管强只读", "session": None, "model": "", "usage": {}, "error_kind": None, "error_reason": None, "returncode": 0})):
                res_tk = kernel.runner.run_letter("交际花RW", ro_takeover_letter, takeover_meta={"run_id": "run-tk-test-1", "backend": "deepseek", "borrowed": True})
            self.assertTrue(res_tk["ok"])
            self.assertEqual(len(dsh_kw_tk), 1)
            self.assertTrue(dsh_kw_tk[0]["read_only"])


if __name__ == "__main__":
    unittest.main()
