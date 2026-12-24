"""M5a 独立插件单元测试：send_as_user（通讯录/重名/幂等/缺权限/R9）与 web_reader（隔离/SSRF/快照/扫码续读/超时清理）。"""
import io
import json
import os
import shutil
import subprocess
import time
import unittest
from pathlib import Path
from unittest import mock

from dudu_core.cli import main as cli_main
from dudu_core.loop import Kernel
from dudu_core.paths import ROOT
from dudu_core.tools_reg import ToolStore
from plugins import send_as_user, web_reader
from plugins.common import PluginError
from tests.helpers import FakeClock, IsolatedDuduTestCase, wait_until, write_executable

# 合法最小 1x1 PNG 字节，用于测试二维码图片上传。
_TINY_PNG = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\nIDATx\x9cc\x00\x01"
    b"\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
)


def _dm_msg(msg_id, text, *, sender="ou_owner_test", chat_id="oc_dm_test", ts_ms=1797500000000):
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


def _sent_items(store, key="sent_messages"):
    out = []
    for item in store.get(key) or []:
        data = item.get("data") or {}
        raw = data.get("content") or ""
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = {"raw": raw}
        out.append({
            "message_id": item.get("message_id"),
            "profile": item.get("profile"),
            "as": item.get("as"),
            "params": item.get("params"),
            "msg_type": data.get("msg_type"),
            "receive_id": data.get("receive_id"),
            "uuid": data.get("uuid"),
            "content": parsed,
            "raw": raw,
        })
    return out


def _assert_no_interactive_elements(testcase, obj, path="card"):
    if isinstance(obj, dict):
        tag = obj.get("tag")
        testcase.assertNotIn(tag, ("action", "button", "form", "select_static", "input"), msg=f"{path} 含交互元素 {tag!r}")
        testcase.assertNotIn("behaviors", obj, msg=f"{path} 含 behaviors")
        for k, v in obj.items():
            _assert_no_interactive_elements(testcase, v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            _assert_no_interactive_elements(testcase, item, f"{path}[{i}]")


def _make_m5a_fake_lark_cli(bin_dir, store_path):
    """生成扩展替身 lark-cli：同时支持 bot 收发、im/v1/images 上传、user 发信、contact +search-user 与 auth status。"""
    script = f"""
    import fcntl
    import json
    import os
    import sys
    import time
    from pathlib import Path

    STORE = Path({json.dumps(str(store_path))})
    LOCK = STORE.with_suffix(".lock")

    def load():
        if not STORE.exists():
            return {{}}
        for _ in range(20):
            try:
                return json.loads(STORE.read_text(encoding="utf-8"))
            except ValueError:
                time.sleep(0.01)
        return {{}}

    def save(data):
        tmp = STORE.with_name(f"{{STORE.name}}.{{os.getpid()}}.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(STORE)

    def mutate(fn):
        with LOCK.open("a", encoding="utf-8") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            st = load()
            res = fn(st)
            save(st)
            return res

    raw_args = sys.argv[1:]
    args = list(raw_args)
    profile = ""
    if args[:1] == ["--profile"]:
        profile = args[1]
        args = args[2:]

    mutate(lambda s: s.setdefault("invocations", []).append({{"profile": profile, "args": args}}))

    if args[:2] == ["auth", "status"]:
        st = load()
        resp = st.get("auth_status") or {{"ok": True, "data": {{"appId": "cli_m5a_test_app01", "loggedIn": True}}}}
        print(json.dumps(resp, ensure_ascii=False))
        sys.exit(int(st.get("auth_status_rc", 0)))

    if args[:2] == ["contact", "+search-user"]:
        st = load()
        if st.get("contact_error"):
            err = st["contact_error"]
            print(json.dumps(err, ensure_ascii=False))
            sys.exit(int(st.get("contact_error_rc", 1)))
        query = ""
        i = 2
        while i < len(args):
            if args[i] == "--query" and i + 1 < len(args):
                query = args[i + 1]
                i += 2
            else:
                i += 1
        contacts = st.get("contacts") or []
        qcf = query.strip().casefold()
        matched = [
            c for c in contacts
            if not qcf
            or qcf in str(c.get("name") or "").casefold()
            or qcf in str(c.get("localized_name") or "").casefold()
            or qcf in str(c.get("email") or "").casefold()
            or qcf in str(c.get("enterprise_email") or "").casefold()
        ]
        print(json.dumps({{"ok": True, "data": {{"users": matched}}}}, ensure_ascii=False))
        sys.exit(0)

    if args[:1] == ["api"]:
        method = args[1]
        path = args[2]
        as_mode = "bot"
        data_payload = None
        params_payload = None
        file_spec = ""
        i = 3
        while i < len(args):
            if args[i] == "--as" and i + 1 < len(args):
                as_mode = args[i + 1]
                i += 2
            elif args[i] == "--data" and i + 1 < len(args):
                val = args[i + 1]
                data_payload = json.loads(Path(val[1:]).read_text(encoding="utf-8")) if val.startswith("@") else json.loads(val)
                i += 2
            elif args[i] == "--params" and i + 1 < len(args):
                params_payload = json.loads(args[i + 1])
                i += 2
            elif args[i] == "--file" and i + 1 < len(args):
                file_spec = args[i + 1]
                i += 2
            else:
                i += 1

        if method == "POST" and path.endswith("/reactions"):
            mid = path.split("/")[-2]
            mutate(lambda s: s.setdefault("reactions", []).append({{"message_id": mid, "data": data_payload, "profile": profile}}))
            print(json.dumps({{"ok": True, "data": {{"reaction_id": "r-1"}}}}))
            sys.exit(0)

        if method == "POST" and path == "/open-apis/im/v1/images":
            fname = file_spec.split("=", 1)[1] if "=" in file_spec else file_spec
            fpath = Path(fname)
            if not fpath.is_file() or fpath.stat().st_size <= 0:
                print(json.dumps({{"ok": False, "error": {{"code": 400, "message": "missing image file"}}}}))
                sys.exit(1)
            size = fpath.stat().st_size
            def _add_img(s):
                imgs = s.setdefault("uploaded_images", [])
                key = f"img_fake_qr_{{len(imgs) + 1:04d}}"
                imgs.append({{"image_key": key, "file": fname, "size": size, "profile": profile, "as": as_mode}})
                return key
            img_key = mutate(_add_img)
            print(json.dumps({{"ok": True, "data": {{"image_key": img_key}}}}))
            sys.exit(0)

        if method == "POST" and path == "/open-apis/im/v1/messages":
            st = load()
            if as_mode == "user" and st.get("send_error"):
                print(json.dumps(st["send_error"], ensure_ascii=False))
                sys.exit(int(st.get("send_error_rc", 1)))
            bucket = "user_sent_messages" if as_mode == "user" else "sent_messages"
            prefix = "om_user_" if as_mode == "user" else "om_sent_"
            def _add_msg(s):
                sent = s.setdefault(bucket, [])
                mid = f"{{prefix}}{{len(sent) + 1}}"
                sent.append({{
                    "message_id": mid, "profile": profile, "as": as_mode,
                    "params": params_payload, "data": data_payload,
                }})
                return mid
            mid = mutate(_add_msg)
            print(json.dumps({{"ok": True, "data": {{"message_id": mid}}}}))
            sys.exit(0)

        if method == "GET" and path == "/open-apis/im/v1/messages":
            print(json.dumps({{"ok": True, "data": {{"items": [], "has_more": False}}}}))
            sys.exit(0)

        print(json.dumps({{"ok": True, "data": {{}}}}))
        sys.exit(0)

    sys.stderr.write(f"unsupported fake lark-cli args: {{raw_args}}\\n")
    sys.exit(2)
    """
    return write_executable(Path(bin_dir) / "fake_lark_m5a", script)


def _make_fake_reader(bin_dir, name, mode, *, extra_file=None, content="默认正文", title="测试页面"):
    """生成受控替身网页读取器脚本（支持 direct / login_then_ok / timeout_with_child / login_required_no_qr）。"""
    script = f"""
    import json, os, signal, subprocess, sys, time
    from pathlib import Path

    MODE = {json.dumps(mode)}
    EXTRA_FILE = {json.dumps(str(extra_file) if extra_file else "")}
    CONTENT = {json.dumps(content)}
    TITLE = {json.dumps(title)}
    PNG_BYTES = {repr(_TINY_PNG)}

    args = sys.argv[1:]
    opts = {{}}
    i = 0
    while i < len(args):
        if args[i].startswith("--") and i + 1 < len(args):
            opts[args[i][2:]] = args[i + 1]
            i += 2
        else:
            i += 1

    state_file = Path(opts["state-file"])
    snap_dir = Path(opts["snapshot-dir"])
    snap_name = opts["snapshot-name"]
    qr_dir = Path(opts["qr-dir"])
    url = opts["url"]

    def write_state(obj):
        state_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = state_file.with_name(state_file.name + ".tmp")
        tmp.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")
        tmp.replace(state_file)

    if MODE == "direct":
        snap_dir.mkdir(parents=True, exist_ok=True)
        html_path = snap_dir / f"{{snap_name}}.html"
        html_path.write_text(f"<html><title>{{TITLE}}</title><body>{{CONTENT}}</body></html>", encoding="utf-8")
        write_state({{
            "ok": True,
            "phase": "readable",
            "url": url,
            "final_url": url,
            "title": TITLE,
            "content": CONTENT,
            "html_path": str(html_path),
            "pdf_path": "",
            "pid": os.getpid(),
        }})
        sys.exit(0)

    if MODE == "login_then_ok":
        qr_dir.mkdir(parents=True, exist_ok=True)
        qr_path = qr_dir / "qr-1.png"
        qr_path.write_bytes(PNG_BYTES)
        write_state({{
            "ok": False,
            "phase": "qr_ready",
            "url": url,
            "login_url": "https://passport.example.com/sso/qr?ticket=abc",
            "qr_path": str(qr_path),
            "attempt": 1,
            "pid": os.getpid(),
        }})
        # 等待插件推送通知后模拟扫码完成
        time.sleep(0.35)
        snap_dir.mkdir(parents=True, exist_ok=True)
        html_path = snap_dir / f"{{snap_name}}.html"
        html_path.write_text(f"<html><title>{{TITLE}}</title><body>{{CONTENT}}</body></html>", encoding="utf-8")
        write_state({{
            "ok": True,
            "phase": "authorized",
            "url": url,
            "final_url": url + "?authed=1",
            "title": TITLE,
            "content": CONTENT,
            "html_path": str(html_path),
            "pdf_path": "",
            "pid": os.getpid(),
        }})
        sys.exit(0)

    if MODE == "timeout_with_child":
        # 故意忽略 SIGTERM 的孙进程，验证插件按进程组 SIGKILL 彻底清理无孤儿进程。
        child = subprocess.Popen(
            ["/usr/bin/python3", "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if EXTRA_FILE:
            Path(EXTRA_FILE).write_text(json.dumps({{"parent_pid": os.getpid(), "child_pid": child.pid}}), encoding="utf-8")
        write_state({{
            "ok": False,
            "phase": "login_required",
            "url": url,
            "login_url": "https://passport.example.com/login",
            "attempt": 1,
            "pid": os.getpid(),
        }})
        time.sleep(60)
        sys.exit(0)

    sys.exit(2)
    """
    return write_executable(Path(bin_dir) / name, script)


def _pid_alive(pid):
    try:
        os.kill(int(pid), 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


class TestM5aPlugins(IsolatedDuduTestCase):
    def setUp(self):
        super().setUp()
        self._m5a_saved_env = {
            k: os.environ.get(k) for k in (
                "DUDU_USER_PROFILE", "DUDU_WEB_READER_CMD", "DUDU_NODE_BIN", "DUDU_WEB_POLL_MS",
            )
        }
        for k in self._m5a_saved_env:
            os.environ.pop(k, None)

        self.fake_lark = _make_m5a_fake_lark_cli(self.fake_bin, self.lark_store)
        cfg = json.loads(json.dumps(self.default_cfg))
        cfg["paths"]["lark_cli"] = str(self.fake_lark)
        self.write_config(cfg)

    def tearDown(self):
        for k, v in self._m5a_saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        super().tearDown()

    # ------------------------------------------------------------------
    # 一、send_as_user 插件测试
    # ------------------------------------------------------------------

    def test_send_as_user_single_match_default_profile_and_validation(self):
        """姓名单人精准解析发送，未配 user_profile 时不传 --profile（不误用 bot 档）；校验控制字符与超长正文。"""
        self.update_lark_store(lambda s: s.update({
            "contacts": [
                {"open_id": "ou_zhangsan_01", "localized_name": "张三", "name": "Zhang San",
                 "department": "质量评测部", "enterprise_email": "zhangsan@example.com"},
            ],
        }))

        # --dry-run 预览不发消息、不落状态文件
        dry = send_as_user.run_send_as_user(
            to="张三", text="明天 10 点同步一下排期", category="schedule", dry_run=True,
            config_path=self.config_path, state_base=self.state_dir,
        )
        self.assertTrue(dry["ok"])
        self.assertTrue(dry["dry_run"])
        self.assertEqual(dry["target_id"], "ou_zhangsan_01")
        self.assertEqual(dry["profile"], "default")
        self.assertEqual(len(self.read_lark_store().get("user_sent_messages") or []), 0)
        self.assertFalse((self.state_dir / "plugins" / "send_as_user_state.json").exists())

        # 正式发送
        res = send_as_user.run_send_as_user(
            to="张三", text="明天 10 点同步一下排期", category="schedule",
            config_path=self.config_path, state_base=self.state_dir,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "sent")
        self.assertEqual(res["target_id"], "ou_zhangsan_01")
        self.assertEqual(res["message_id"], "om_user_1")

        store = self.read_lark_store()
        user_sent = _sent_items(store, "user_sent_messages")
        self.assertEqual(len(user_sent), 1)
        self.assertEqual(user_sent[0]["as"], "user")
        # 绝不误用 config 里的 bot 档 feishu.profile="test-profile"
        self.assertEqual(user_sent[0]["profile"], "")
        self.assertEqual(user_sent[0]["params"], {"receive_id_type": "open_id"})
        self.assertEqual(user_sent[0]["receive_id"], "ou_zhangsan_01")
        self.assertEqual(user_sent[0]["content"]["text"], "明天 10 点同步一下排期")

        # 校验：--to / --chat-id 互斥、空字节、控制字符、超 4000 字
        with self.assertRaises(PluginError):
            send_as_user.run_send_as_user(text="无目标", config_path=self.config_path, state_base=self.state_dir)
        with self.assertRaises(PluginError):
            send_as_user.run_send_as_user(to="ou_zhangsan_01", chat_id="oc_group_1", text="双目标", config_path=self.config_path, state_base=self.state_dir)
        with self.assertRaises(PluginError):
            send_as_user.run_send_as_user(to="ou_zhangsan_01", text="含空字节\x00测试", config_path=self.config_path, state_base=self.state_dir)
        with self.assertRaises(PluginError):
            send_as_user.run_send_as_user(to="ou_zhangsan_01", text="含控制符\x07测试", config_path=self.config_path, state_base=self.state_dir)
        with self.assertRaises(PluginError):
            send_as_user.run_send_as_user(to="ou_zhangsan_01", text="字" * 4001, config_path=self.config_path, state_base=self.state_dir)

    def test_send_as_user_ambiguous_and_not_found_never_blind_send(self):
        """重名或仅相似候选时严禁盲发，返回含姓名、部门、open_id 的候选清单；未找到明确报错。"""
        self.update_lark_store(lambda s: s.update({
            "contacts": [
                {"open_id": "ou_wang_01", "localized_name": "王明", "department": "研发一部", "enterprise_email": "wangming1@example.com"},
                {"open_id": "ou_wang_02", "localized_name": "王明", "department": "测试二部", "enterprise_email": "wangming2@example.com"},
                {"open_id": "ou_li_0001", "localized_name": "李小华", "department": "产品部", "enterprise_email": "lixiaohua@example.com"},
            ],
        }))

        # 1) 多位同名：拦截并返回完整候选清单
        amb = send_as_user.run_send_as_user(
            to="王明", text="请查收纪要", config_path=self.config_path, state_base=self.state_dir,
        )
        self.assertFalse(amb["ok"])
        self.assertEqual(amb["status"], "ambiguous")
        self.assertEqual(len(amb["candidates"]), 2)
        self.assertEqual({c["open_id"] for c in amb["candidates"]}, {"ou_wang_01", "ou_wang_02"})
        self.assertEqual({c["department"] for c in amb["candidates"]}, {"研发一部", "测试二部"})
        self.assertIn("研发一部", amb["message"])
        self.assertIn("ou_wang_02", amb["message"])

        # 2) 非精准的相似候选（仅查 "李小" 命中 "李小华"）：同样不盲发
        sim = send_as_user.run_send_as_user(
            to="李小", text="你好", config_path=self.config_path, state_base=self.state_dir,
        )
        self.assertFalse(sim["ok"])
        self.assertEqual(sim["status"], "ambiguous")
        self.assertEqual(sim["candidates"][0]["open_id"], "ou_li_0001")

        # 2b) 邮箱精准唯一命中时可正常通过 --dry-run 预览解析
        by_email = send_as_user.run_send_as_user(
            to="wangming2@example.com", text="按邮箱精准发送", dry_run=True,
            config_path=self.config_path, state_base=self.state_dir,
        )
        self.assertTrue(by_email["ok"])
        self.assertEqual(by_email["target_id"], "ou_wang_02")

        # 3) 未找到：明确报错
        nf = send_as_user.run_send_as_user(
            to="不存在的人", text="你好", config_path=self.config_path, state_base=self.state_dir,
        )
        self.assertFalse(nf["ok"])
        self.assertEqual(nf["status"], "not_found")
        self.assertIn("未找到", nf["message"])

        # 全程 0 次实际发送
        self.assertEqual(len(self.read_lark_store().get("user_sent_messages") or []), 0)

    def test_send_as_user_idempotency_and_30day_retention(self):
        """幂等去重：同幂等键/同内容 30 天内不二次发送；超过 30 天自动滚动清理后允许重发。"""
        clk = FakeClock(1797500000.0)

        # 首次使用显式幂等键发送到群会话
        r1 = send_as_user.run_send_as_user(
            chat_id="oc_team_sync_01", text="今日同步：进度正常", idempotency_key="sync-20261216",
            config_path=self.config_path, state_base=self.state_dir, clock=clk,
        )
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["status"], "sent")
        self.assertFalse(r1["replayed"])
        self.assertEqual(r1["message_id"], "om_user_1")

        # 同一幂等键再次调用：直接返回已有结果，不二次发送
        clk.advance(60.0)
        r2 = send_as_user.run_send_as_user(
            chat_id="oc_team_sync_01", text="今日同步：进度正常", idempotency_key="sync-20261216",
            config_path=self.config_path, state_base=self.state_dir, clock=clk,
        )
        self.assertTrue(r2["ok"])
        self.assertEqual(r2["status"], "replayed")
        self.assertTrue(r2["replayed"])
        self.assertEqual(r2["message_id"], "om_user_1")
        self.assertEqual(len(self.read_lark_store().get("user_sent_messages") or []), 1)

        # 不传幂等键时，同一 (target_kind, target_id, text) 也去重
        r3 = send_as_user.run_send_as_user(
            to="ou_direct_user_1", text="一次性提醒",
            config_path=self.config_path, state_base=self.state_dir, clock=clk,
        )
        r4 = send_as_user.run_send_as_user(
            to="ou_direct_user_1", text="一次性提醒",
            config_path=self.config_path, state_base=self.state_dir, clock=clk,
        )
        self.assertEqual(r3["status"], "sent")
        self.assertEqual(r4["status"], "replayed")
        self.assertEqual(len(self.read_lark_store().get("user_sent_messages") or []), 2)

        # 推进 31 天后，旧幂等记录自动滚动清理，允许重新发送
        clk.advance(31 * 86400.0)
        r5 = send_as_user.run_send_as_user(
            chat_id="oc_team_sync_01", text="今日同步：进度正常", idempotency_key="sync-20261216",
            config_path=self.config_path, state_base=self.state_dir, clock=clk,
        )
        self.assertTrue(r5["ok"])
        self.assertEqual(r5["status"], "sent")
        self.assertEqual(r5["message_id"], "om_user_3")
        self.assertEqual(len(self.read_lark_store().get("user_sent_messages") or []), 3)

    def test_send_as_user_missing_scope_guidance_and_notify_auth(self):
        """缺权限/未登录时提取 app_id 返回缺失 scope、补办链接，并支持 --notify-auth 推本人私聊且不泄密。"""
        self.update_lark_store(lambda s: s.update({
            "auth_status": {"ok": True, "data": {"appId": "cli_a9auth_demo01", "loggedIn": False}},
            "send_error": {
                "ok": False,
                "error": {
                    "code": 99991679,
                    "subtype": "missing_scope",
                    "missing_scopes": ["im:message.send_as_user"],
                    "message": "missing required scope im:message.send_as_user; Bearer sk-secret-should-not-leak",
                },
            },
        }))

        res = send_as_user.run_send_as_user(
            to="ou_colleague_99", text="测试权限不足", notify_auth=True,
            config_path=self.config_path, state_base=self.state_dir,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "auth_required")
        self.assertEqual(res["app_id"], "cli_a9auth_demo01")
        self.assertEqual(res["auth_url"], "https://open.feishu.cn/app/cli_a9auth_demo01/auth")
        self.assertIn("im:message.send_as_user", res["missing_scopes"])
        self.assertTrue(res["auth_notified"])
        self.assertNotIn("sk-secret-should-not-leak", json.dumps(res, ensure_ascii=False))

        # 验证已通过内核 Lark（bot 档）向本人私聊发送补办提醒
        dm_sent = _sent_items(self.read_lark_store(), "sent_messages")
        self.assertEqual(len(dm_sent), 1)
        self.assertIn("https://open.feishu.cn/app/cli_a9auth_demo01/auth", dm_sent[0]["content"]["text"])
        self.assertIn("im:message.send_as_user", dm_sent[0]["content"]["text"])
        self.assertNotIn("sk-secret-should-not-leak", dm_sent[0]["content"]["text"])

        # 未登录查通讯录 + DUDU_USER_PROFILE 环境变量优先
        os.environ["DUDU_USER_PROFILE"] = "me_user"
        self.update_lark_store(lambda s: s.update({
            "send_error": None,
            "contact_error": {"ok": False, "error": {"code": 99991661, "subtype": "not_logged_in", "message": "user not logged in"}},
        }))
        res_unauth = send_as_user.run_send_as_user(
            to="张三", text="测试未登录", notify_auth=False,
            config_path=self.config_path, state_base=self.state_dir,
        )
        self.assertFalse(res_unauth["ok"])
        self.assertEqual(res_unauth["blocker"], "not_logged_in")
        self.assertEqual(res_unauth["profile"], "me_user")
        self.assertIn("--profile me_user", res_unauth["login_command"])
        self.assertIn("contact:user:search", res_unauth["missing_scopes"])

    def test_cli_entrypoints_dry_run_json_and_node_bin_override(self):
        """校验 send_as_user.py 与 web_reader.py 的 CLI --dry-run --json 及 DUDU_NODE_BIN 覆盖。"""
        self.update_lark_store(lambda s: s.update({
            "contacts": [
                {"open_id": "ou_cli_demo01", "localized_name": "赵七", "department": "平台部"},
            ],
        }))
        env = dict(os.environ, DUDU_CONFIG=str(self.config_path), DUDU_STATE=str(self.state_dir))
        p1 = subprocess.run(
            ["/usr/bin/python3", str(ROOT / "plugins/send_as_user.py"),
             "--to", "赵七", "--text", "CLI 预演测试", "--dry-run", "--json"],
            capture_output=True, text=True, env=env, timeout=15,
        )
        self.assertEqual(p1.returncode, 0, msg=p1.stderr)
        d1 = json.loads(p1.stdout)
        self.assertTrue(d1["ok"] and d1["dry_run"])
        self.assertEqual(d1["target_id"], "ou_cli_demo01")

        fake_node = write_executable(self.fake_bin / "fake_node", "import sys; sys.exit(0)\n")
        env2 = dict(env, DUDU_NODE_BIN=str(fake_node))
        env2.pop("DUDU_WEB_READER_CMD", None)
        p2 = subprocess.run(
            ["/usr/bin/python3", str(ROOT / "plugins/web_reader.py"),
             "--url", "https://portal.example.com/dry", "--dry-run", "--json"],
            capture_output=True, text=True, env=env2, timeout=15,
        )
        self.assertEqual(p2.returncode, 0, msg=p2.stderr)
        d2 = json.loads(p2.stdout)
        self.assertTrue(d2["ok"] and d2["dry_run"])
        self.assertEqual(d2["command"][0], str(fake_node))
        self.assertTrue(d2["command"][1].endswith("tools/web_reader/reader.mjs"))

    def test_send_as_user_r9_standing_approval_closed_loop(self):
        """经 dudu tool send-as-user 走通 R9 长期授权闭环：首次确认 → 建规则 → 同收件人/类别直放、异收件人/越权拦截。"""
        self.update_lark_store(lambda s: s.update({
            "contacts": [
                {"open_id": "ou_zhangsan_01", "localized_name": "张三", "department": "研发部"},
                {"open_id": "ou_lisi_02", "localized_name": "李四", "department": "运营部"},
            ],
        }))

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False) as kernel:
            kernel.tools.add_tool(
                "send-as-user",
                command=["/usr/bin/python3", str(ROOT / "plugins/send_as_user.py")],
                cwd=str(ROOT),
                description="以本人身份发飞书消息",
                needs_credentials=True,
                outward=True,
                params=["to", "chat-id", "category"],
                free_params=["text", "idempotency-key"],
            )

            # 1) 首次调用：进入本人确认，未实际发送
            out1 = io.StringIO()
            rc1 = cli_main(
                ["tool", "send-as-user", "--to", "张三", "--category", "schedule", "--text", "明天上午 10 点评审"],
                state_base=self.state_dir, stdout=out1,
            )
            self.assertEqual(rc1, 0)
            self.assertIn("需本人确认", out1.getvalue())
            self.assertEqual(len(self.read_lark_store().get("user_sent_messages") or []), 0)
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))

            dm_cards = _sent_items(self.read_lark_store(), "sent_messages")
            self.assertEqual(dm_cards[-1]["msg_type"], "interactive")
            sau_card = json.loads(dm_cards[-1]["content"]) if isinstance(dm_cards[-1]["content"], str) else dm_cards[-1]["content"]
            self.assertEqual(sau_card["schema"], "2.0")
            sau_cols = [el for el in sau_card["body"]["elements"] if el.get("tag") == "column_set"]
            self.assertEqual(len(sau_cols), 1)
            self.assertEqual([c["elements"][0]["behaviors"][0]["value"]["decision"] for c in sau_cols[0]["columns"]], ["approve_once", "approve_always", "reject"])

            # 2) 私聊 /同意并以后不再问 <编号>：建立规则并执行首次发送
            apr_id = kernel.tools.list_approvals(statuses=("pending",))[0]["id"]
            msg_ok = kernel.feishu.accept_raw(_dm_msg("om_r9_sau_1", f"/同意并以后不再问 {apr_id}", ts_ms=1797500001000))
            kernel.route_inbound(msg_ok)
            self.assertTrue(wait_until(
                lambda: len(self.read_lark_store().get("user_sent_messages") or []) == 1
                and (kernel.tools.get_approval(apr_id) or {}).get("status") == "done",
                timeout=6.0, on_tick=kernel.step,
            ))
            rule = kernel.approvals.get(1)
            self.assertEqual(rule["match"], {"tool": "send-as-user", "params": {"category": "schedule", "to": "张三"}})

            # 3) 同收件人 + 同类别（不同正文与幂等键）：直接放行执行
            out2 = io.StringIO()
            rc2 = cli_main(
                ["tool", "send-as-user", "--to", "张三", "--category", "schedule",
                 "--text", "后天下午 3 点复盘", "--idempotency-key", "sched-2"],
                state_base=self.state_dir, stdout=out2,
            )
            self.assertEqual(rc2, 0)
            self.assertIn("已以本人身份发送给 张三", out2.getvalue())
            self.assertEqual(len(self.read_lark_store().get("user_sent_messages") or []), 2)
            self.assertEqual(kernel.approvals.get(1)["used_count"], 1)

            # 4) 异收件人、异类别、未声明参数（G2 防绕过）：全部拦截进入确认
            for bad_args in (
                ["--to", "李四", "--category", "schedule", "--text", "跨收件人拦截"],
                ["--to", "张三", "--category", "finance", "--text", "跨类别拦截"],
                ["--to", "张三", "--category", "schedule", "--text", "越权参数", "--profile", "other"],
            ):
                out_bad = io.StringIO()
                self.assertEqual(cli_main(["tool", "send-as-user", *bad_args], state_base=self.state_dir, stdout=out_bad), 0)
                self.assertIn("需本人确认", out_bad.getvalue(), msg=bad_args)
            self.assertEqual(len(self.read_lark_store().get("user_sent_messages") or []), 2)

    # ------------------------------------------------------------------
    # 二、web_reader 插件测试
    # ------------------------------------------------------------------

    def test_web_reader_url_ssrf_and_isolated_browser_profile_guards(self):
        """URL 合法性与 SSRF 拦截 + 严禁触碰用户默认浏览器目录与 symlink 越界断言。"""
        # 合法 http / https 放行
        ok_https = web_reader.validate_web_url("https://portal.example.com/docs/1")
        self.assertEqual(ok_https["site"], "portal.example.com")
        ok_http = web_reader.validate_web_url("http://docs.example.org:8080/report")
        self.assertEqual(ok_http["site"], "docs.example.org:8080")

        # 危险协议、回环、元数据、无域名主机全部拦截
        bad_urls = (
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<h1>x</h1>",
            "ftp://example.com/a",
            "http://127.0.0.1/admin",
            "https://127.0.1.1:8443/",
            "http://localhost:8080/api",
            "http://sub.localhost/test",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://0.0.0.0/",
            "http://intranet/dashboard",
            "http://metadata.google.internal/",
            "http://0177.0.0.1/",
            "http://127.1/",
            "http://2130706433/",
            "https://user:pass@portal.example.com/",
        )
        for bad in bad_urls:
            with self.assertRaises(PluginError, msg=f"应拦截非法 URL：{bad}"):
                web_reader.validate_web_url(bad)

        # 禁读用户默认浏览器目录断言
        home = Path.home()
        for rel in (
            "Library/Application Support/Google/Chrome",
            "Library/Application Support/Chromium/Default",
            "Library/Application Support/BraveSoftware/Brave-Browser",
            "Library/Application Support/Microsoft Edge",
        ):
            with self.assertRaises(PluginError, msg=f"应拦截用户浏览器目录：{rel}"):
                web_reader.assert_isolated_profile_dir(home / rel, state_base=self.state_dir)

        # 必须位于 <state_dir>/plugins/web-profile/ 下，禁止符号链接逃逸
        outside = self.root / "other-profile"
        outside.mkdir(parents=True, exist_ok=True)
        with self.assertRaises(PluginError):
            web_reader.assert_isolated_profile_dir(outside, state_base=self.state_dir)

        prof_root = self.state_dir / "plugins" / "web-profile"
        prof_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        evil_link = prof_root / "evil-link"
        evil_link.symlink_to(home / "Library/Application Support/Google")
        with self.assertRaises(PluginError):
            web_reader.assert_isolated_profile_dir(evil_link, state_base=self.state_dir)

        # 合法隔离路径通过
        safe_dir = web_reader.profile_dir_for(self.state_dir, "portal.example.com", create=True)
        self.assertTrue(safe_dir.is_relative_to(prof_root.resolve()))

    def test_web_reader_direct_extract_truncation_snapshot_and_30day_prune(self):
        """已登录页面直接提取正文、清洗控制字符并截断至 36,000 字，落盘快照并自动清理超过 30 天旧快照。"""
        big_body = "正文开头\x00\x07\n" + ("甲" * 37_000)
        fake_reader = _make_fake_reader(self.fake_bin, "reader_direct", "direct", content=big_body, title="季度报告\x07")
        os.environ["DUDU_WEB_READER_CMD"] = str(fake_reader)
        os.environ["DUDU_WEB_POLL_MS"] = "50"

        # 预置一个 31 天前的旧快照与一个 1 小时前的新快照
        snap_dir = web_reader.snapshot_dir_for(self.state_dir, create=True)
        clk = FakeClock(1797500000.0)
        old_snap = snap_dir / "stale-old-page.txt"
        fresh_snap = snap_dir / "recent-page.txt"
        old_snap.write_text("old", encoding="utf-8")
        fresh_snap.write_text("fresh", encoding="utf-8")
        os.utime(old_snap, (clk() - 31 * 86400.0, clk() - 31 * 86400.0))
        os.utime(fresh_snap, (clk() - 3600.0, clk() - 3600.0))

        with mock.patch("plugins.web_reader.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]):
            res = web_reader.read_web_page(
                url="https://portal.example.com/reports/q4",
                wait_login=10,
                config_path=self.config_path,
                state_base=self.state_dir,
                clock=clk,
            )
        self.assertTrue(res["ok"])
        self.assertFalse(res["login_waited"])
        self.assertEqual(res["title"], "季度报告")
        self.assertTrue(res["truncated"])
        self.assertEqual(len(res["content"]), web_reader.MAX_WEB_TEXT_CHARS)
        self.assertNotIn("\x00", res["content"])
        self.assertNotIn("\x07", res["content"])
        self.assertTrue(Path(res["snapshot_path"]).is_file())
        self.assertTrue(Path(res["html_path"]).is_file())
        # 30 天清理生效：旧快照删除，新快照保留
        self.assertIn("stale-old-page.txt", res["pruned_snapshots"])
        self.assertFalse(old_snap.exists())
        self.assertTrue(fresh_snap.exists())

    def test_web_reader_login_notify_and_auto_resume(self):
        """遇登录页时上传二维码并推本人私聊提醒，进程内等待登录完成后自动续读提取正文；--no-notify 不推私聊。"""
        fake_reader = _make_fake_reader(
            self.fake_bin, "reader_login", "login_then_ok",
            content="登录后成功拿到的内部看板数据：通过率 99.2%。",
            title="内部看板",
        )
        os.environ["DUDU_WEB_READER_CMD"] = str(fake_reader)
        os.environ["DUDU_WEB_POLL_MS"] = "50"

        with mock.patch("plugins.web_reader.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]):
            res = web_reader.read_web_page(
                url="https://internal.example.com/board",
                wait_login=10,
                no_notify=False,
                config_path=self.config_path,
                state_base=self.state_dir,
            )
        self.assertTrue(res["ok"])
        self.assertTrue(res["login_waited"])
        self.assertTrue(res["notified"])
        self.assertEqual(res["title"], "内部看板")
        self.assertIn("通过率 99.2%", res["content"])
        self.assertEqual(res["final_url"], "https://internal.example.com/board?authed=1")

        # 核实飞书上传了二维码图片并向私聊发了图片 + 文本提醒
        store = self.read_lark_store()
        self.assertEqual(len(store.get("uploaded_images") or []), 1)
        sent = _sent_items(store, "sent_messages")
        self.assertEqual(len(sent), 2)
        self.assertEqual(sent[0]["msg_type"], "image")
        self.assertEqual(sent[0]["content"]["image_key"], "img_fake_qr_0001")
        self.assertEqual(sent[1]["msg_type"], "text")
        self.assertIn("请扫码登录，完成后自动继续读取", sent[1]["content"]["text"])

        # --no-notify 模式：同样能自动续读，但不额外发私聊
        with mock.patch("plugins.web_reader.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]):
            res_quiet = web_reader.read_web_page(
                url="https://internal.example.com/board",
                wait_login=10,
                no_notify=True,
                config_path=self.config_path,
                state_base=self.state_dir,
            )
        self.assertTrue(res_quiet["ok"])
        self.assertFalse(res_quiet["notified"])
        self.assertEqual(len(self.read_lark_store().get("sent_messages") or []), 2)

    def test_web_reader_timeout_kills_entire_process_group(self):
        """等待登录超时后干净终止整个进程组（包括忽略 SIGTERM 的孙进程），绝不留孤儿浏览器进程。"""
        pids_file = self.root / "reader_pids.json"
        fake_reader = _make_fake_reader(self.fake_bin, "reader_timeout", "timeout_with_child", extra_file=pids_file)
        os.environ["DUDU_WEB_READER_CMD"] = str(fake_reader)
        os.environ["DUDU_WEB_POLL_MS"] = "50"

        with mock.patch("plugins.web_reader.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]):
            res = web_reader.read_web_page(
                url="https://slow-sso.example.com/page",
                wait_login=1.5,
                no_notify=True,
                config_path=self.config_path,
                state_base=self.state_dir,
            )
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "timeout")
        self.assertTrue(res["login_waited"])
        self.assertIn("超时", res["message"])

        self.assertTrue(pids_file.is_file())
        pids = json.loads(pids_file.read_text(encoding="utf-8"))
        self.assertTrue(wait_until(
            lambda: not _pid_alive(pids["parent_pid"]) and not _pid_alive(pids["child_pid"]),
            timeout=3.0,
        ))

    # ------------------------------------------------------------------
    # 三、示例配置与零内核改动边界核验
    # ------------------------------------------------------------------

    def test_m5a_tools_example_and_zero_kernel_changes(self):
        """校验 docs/examples/m5a_tools.json 规范以及 dudu_core/ 与 plugins 保持零反向耦合。"""
        ex_path = ROOT / "docs/examples/m5a_tools.json"
        self.assertTrue(ex_path.is_file())
        raw = json.loads(ex_path.read_text(encoding="utf-8"))
        self.assertIn("send-as-user", raw)
        self.assertIn("web-read", raw)

        # 通过内核 ToolStore 校验示例配置合法性
        (self.state_dir / "tools.json").write_text(ex_path.read_text(encoding="utf-8"), encoding="utf-8")
        ts = ToolStore(self.state_dir)
        sau = ts.get_tool("send-as-user")
        wr = ts.get_tool("web-read")
        self.assertIsNotNone(sau)
        self.assertIsNotNone(wr)
        self.assertTrue(sau["needs_credentials"])
        self.assertTrue(sau["outward"])
        self.assertEqual(sau["params"], ["to", "chat_id", "category"])
        self.assertEqual(sau["free_params"], ["text", "idempotency_key"])
        self.assertTrue(wr["needs_credentials"])
        self.assertFalse(wr["outward"])

        # 核实 dudu_core/ 与 plugins 保持零反向耦合（无论跨历史还是压平单提交均有效）
        for py in (ROOT / "dudu_core").rglob("*.py"):
            src = py.read_text(encoding="utf-8")
            for forbidden in ("send_as_user", "web_reader", "import plugins", "from plugins"):
                self.assertNotIn(forbidden, src, msg=f"{py.relative_to(ROOT)} 严禁耦合 {forbidden}")

        # 核实本轮产出中不含任何旧内部仓库名运行时引用
        legacy_pair = ("agent" + "hub", "agent" + "-hub")
        for rel in ("plugins/send_as_user.py", "plugins/web_reader.py", "tools/web_reader/reader.mjs"):
            content = (ROOT / rel).read_text(encoding="utf-8").lower()
            for tok in legacy_pair:
                self.assertNotIn(tok, content, msg=f"{rel} 严禁引用 {tok}")

    def test_reader_mjs_delayed_login_redirect_and_login_blocked_phase(self):
        """校验 reader.mjs 延迟跳转飞书登录/通用账号登录页不会误判为 readable，且 login_blocked 清晰报错。"""
        mjs_src = (ROOT / "tools/web_reader/reader.mjs").read_text(encoding="utf-8")
        self.assertIn("lateFeishuLogin", mjs_src)
        self.assertIn("isGenericSignInPage", mjs_src)
        self.assertIn("gitlab-read", mjs_src)
        self.assertIn("login_blocked", web_reader.TERMINAL_FAIL_PHASES)

        try:
            node_bin = shutil.which("node") or (web_reader.resolve_reader_command() or [""])[0]
        except Exception:
            node_bin = ""
        if node_bin:
            js_probe = "\n".join([
                mjs_src[mjs_src.index("function isFeishuHost"):mjs_src.index("async function sleep")],
                "console.log(JSON.stringify({",
                "  feishuByTitle: isFeishuLoginOrAuthUrl('https://design-preview.example.com/design_preview/a.html', 'https://design-preview.example.com/design_preview/a.html', '飞书 - 登录'),",
                "  feishuByHost: isFeishuLoginOrAuthUrl('https://accounts.feishu.cn/accounts/page/login', 'https://design-preview.example.com/design_preview/a.html', ''),",
                "  genericSignIn: isGenericSignInPage('https://gitlab.example.com/users/sign_in', 'https://gitlab.example.com/group/repo/-/merge_requests/1', 'Sign in · GitLab'),",
                "  normalDoc: isGenericSignInPage('https://design-preview.example.com/design_preview/a.html', 'https://design-preview.example.com/design_preview/a.html', '示例应用方案'),",
                "}));",
            ])
            proc = subprocess.run([node_bin, "--input-type=module", "-e", js_probe], capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            flags = json.loads(proc.stdout.strip())
            self.assertTrue(flags["feishuByTitle"])
            self.assertTrue(flags["feishuByHost"])
            self.assertTrue(flags["genericSignIn"])
            self.assertFalse(flags["normalDoc"])

            ssrf_js = "\n".join([
                "import net from 'node:net';",
                mjs_src[mjs_src.index("function _checkIpv4Octets"):mjs_src.index("const _dnsCheckCache")],
                "const blocked = [",
                "  'http://[::ffff:127.0.0.1]/',",
                "  'http://[::ffff:169.254.169.254]/',",
                "  'http://[::ffff:0.0.0.0]/',",
                "  'http://[fe80::1]/',",
                "  'http://[fc00::1]/',",
                "  'http://[fd00::1]/',",
                "  'http://10.0.0.1/',",
                "  'http://172.16.0.1/',",
                "  'http://192.168.1.1/',",
                "  'http://100.64.0.1/',",
                "  'http://[2002:7f00:0001::1]/',",
                "  'http://[64:ff9b::127.0.0.1]/',",
                "  'http://[fec0::1]/',",
                "  'http://intranet/admin',",
                "];",
                "console.log(JSON.stringify({",
                "  allBlocked: blocked.every(u => isForbiddenHost(u)),",
                "  blockedList: blocked.filter(u => !isForbiddenHost(u)),",
                "  publicOk: !isForbiddenHost('https://portal.example.com/a'),",
                "  privOptInOk: !isForbiddenHost('http://10.0.0.1/', { allowPrivate: true }),",
                "  loopbackStillBlockedOptIn: isForbiddenHost('http://[::ffff:127.0.0.1]/', { allowPrivate: true }) && isForbiddenHost('http://[2002:7f00:0001::1]/', { allowPrivate: true }) && isForbiddenHost('http://[64:ff9b::127.0.0.1]/', { allowPrivate: true }),",
                "}));",
            ])
            ssrf_proc = subprocess.run([node_bin, "--input-type=module", "-e", ssrf_js], capture_output=True, text=True, timeout=10)
            self.assertEqual(ssrf_proc.returncode, 0, msg=ssrf_proc.stderr)
            sres = json.loads(ssrf_proc.stdout.strip())
            self.assertTrue(sres["allBlocked"], msg=f"missed SSRF URLs: {sres['blockedList']}")
            self.assertTrue(sres["publicOk"])
            self.assertTrue(sres["privOptInOk"])
            self.assertTrue(sres["loopbackStillBlockedOptIn"])


if __name__ == "__main__":
    unittest.main()
