"""测试替身与隔离夹具：假时钟、替身 lark-cli、替身 agy/codex/dsh 脚本生成。"""
import json
import os
import stat
import tempfile
import textwrap
import threading
import time
import unittest
from pathlib import Path


class FakeClock:
    def __init__(self, initial=10000.0):
        self._lock = threading.Lock()
        self._now = float(initial)

    def __call__(self):
        with self._lock:
            return self._now

    def advance(self, seconds):
        with self._lock:
            self._now += float(seconds)
            return self._now

    def set(self, value):
        with self._lock:
            self._now = float(value)
            return self._now


def write_executable(path, code):
    target = Path(path)
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    content = "#!/usr/bin/python3\n" + textwrap.dedent(code).lstrip()
    target.write_text(content, encoding="utf-8")
    target.chmod(0o700 | stat.S_IXUSR)
    return target


def make_fake_lark_cli(bin_dir, store_path):
    """生成替身 lark-cli 脚本：通过读写临时 JSON 文件模拟 event consume 与 api 收发。"""
    script = f"""
    import fcntl
    import json
    import os
    import select
    import sys
    import time
    from pathlib import Path

    def stdin_closed():
        try:
            r, _, _ = select.select([sys.stdin], [], [], 0)
            if r:
                return sys.stdin.buffer.peek(1) == b""
        except OSError:
            return True
        return False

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

    args = sys.argv[1:]
    profile = ""
    if args[:1] == ["--profile"]:
        profile = args[1]
        args = args[2:]

    if args[:2] == ["auth", "status"]:
        st = load()
        print(json.dumps({{"appId": st.get("bot_app_id") or f"cli_fake_{{profile or 'default'}}", "brand": "feishu"}}, ensure_ascii=False))
        sys.exit(0)

    if args[:2] == ["event", "status"]:
        st = load()
        ev_status = st.get("event_status")
        if ev_status is None:
            ev_status = {{"apps": [{{"app_id": f"cli_fake_{{profile or 'default'}}", "status": "not_running", "running": False}}]}}
        print(json.dumps(ev_status, ensure_ascii=False))
        sys.exit(int(st.get("event_status_rc", 0)))

    if args[:2] == ["event", "consume"]:
        event_key = args[2]
        if event_key == "card.action.trigger":
            sys.stderr.write("[event] ready event_key=card.action.trigger\\n")
            sys.stderr.flush()
            while True:
                if stdin_closed():
                    sys.exit(0)
                if load().get("stop_all"):
                    sys.exit(0)
                ev = mutate(lambda s: (s["stream_cards"].pop(0) if s.get("stream_cards") else None))
                if ev is not None:
                    sys.stdout.write(json.dumps(ev, ensure_ascii=False) + "\\n")
                    sys.stdout.flush()
                time.sleep(0.03)

        # im.message.receive_v1
        st = load()
        mode = st.get("stream_mode", "online")
        if mode == "down":
            sys.stderr.write('{{"ok":false,"error":{{"message":"disconnected"}}}}\\n')
            sys.stderr.flush()
            time.sleep(0.05)
            sys.exit(4)

        st = mutate(lambda s: s.__setitem__("consume_starts", int(s.get("consume_starts") or 0) + 1) or s)
        sys.stderr.write(f"[event] ready event_key={{event_key}}\\n")
        sys.stderr.flush()
        cursor = int(st.get("stream_cursor") or 0)
        while True:
            if stdin_closed():
                sys.exit(0)
            st = load()
            if st.get("stop_all"):
                sys.exit(0)
            cur_mode = st.get("stream_mode", "online")
            if cur_mode == "drop":
                mutate(lambda s: s.__setitem__("stream_mode", "down"))
                sys.exit(1)
            if cur_mode == "down":
                sys.exit(1)
            events = st.get("stream_events") or []
            while cursor < len(events):
                ev = events[cursor]
                cursor += 1
                mutate(lambda s, c=cursor: s.__setitem__("stream_cursor", c))
                sys.stdout.write(json.dumps(ev, ensure_ascii=False) + "\\n")
                sys.stdout.flush()
            if cur_mode == "silent":
                # 静默不发任何心跳或数据，用于测试 60 秒无心跳断线
                time.sleep(0.05)
                continue
            time.sleep(0.03)

    if args[:1] == ["api"]:
        method = args[1]
        path = args[2]
        data_payload = None
        params_payload = None
        i = 3
        while i < len(args):
            if args[i] == "--data" and i + 1 < len(args):
                val = args[i + 1]
                if val.startswith("@"):
                    data_payload = json.loads(Path(val[1:]).read_text(encoding="utf-8"))
                else:
                    data_payload = json.loads(val)
                i += 2
            elif args[i] == "--params" and i + 1 < len(args):
                params_payload = json.loads(args[i + 1])
                i += 2
            else:
                i += 1

        if method == "POST" and path.endswith("/reactions"):
            mid = path.split("/")[-2]
            mutate(lambda s: s.setdefault("reactions", []).append({{"message_id": mid, "data": data_payload, "profile": profile}}))
            print(json.dumps({{"ok": True, "data": {{"reaction_id": "r-1"}}}}))
            sys.exit(0)

        if method == "POST" and path.startswith("/open-apis/im/v1/messages/") and path.endswith("/reply"):
            reply_to = path.split("/")[-2]
            st = load()
            if reply_to in (st.get("reply_fail_ids") or []):
                print(json.dumps({{"ok": False, "code": 230011, "msg": "message not found"}}))
                sys.exit(1)
            def _add_reply(s):
                replied = s.setdefault("replied_messages", [])
                mid = f"om_reply_{{len(replied) + 1}}"
                replied.append({{"message_id": mid, "reply_to": reply_to, "profile": profile, "data": data_payload}})
                return mid
            mid = mutate(_add_reply)
            print(json.dumps({{"ok": True, "data": {{"message_id": mid}}}}))
            sys.exit(0)

        if method == "POST" and path == "/open-apis/im/v1/messages":
            def _add_sent(s):
                sent = s.setdefault("sent_messages", [])
                mid = f"om_sent_{{len(sent) + 1}}"
                sent.append({{"message_id": mid, "profile": profile, "params": params_payload, "data": data_payload}})
                return mid
            mid = mutate(_add_sent)
            print(json.dumps({{"ok": True, "data": {{"message_id": mid}}}}))
            sys.exit(0)

        if method == "PATCH" and path.startswith("/open-apis/im/v1/messages/"):
            mid = path.split("/")[-1]
            mutate(lambda s: s.setdefault("patched_messages", []).append({{"message_id": mid, "profile": profile, "data": data_payload}}))
            print(json.dumps({{"ok": True, "data": {{"message_id": mid}}}}))
            sys.exit(0)

        if method == "POST" and path == "/open-apis/interactive/v1/card/update":
            st = load()
            if st.get("card_update_fail"):
                print(json.dumps({{"ok": False, "code": 200340, "msg": "token expired"}}))
                sys.exit(1)
            mutate(lambda s: s.setdefault("card_updates", []).append({{"token": (data_payload or {{}}).get("token"), "card": (data_payload or {{}}).get("card"), "profile": profile}}))
            print(json.dumps({{"ok": True, "data": {{}}}}))
            sys.exit(0)

        if method == "POST" and path == "/open-apis/im/v1/pins":
            mid = (data_payload or {{}}).get("message_id")
            st = load()
            if st.get("pin_fail"):
                print(json.dumps({{"ok": False, "code": 230099, "msg": "no pin permission"}}))
                sys.exit(1)
            mutate(lambda s: s.setdefault("pinned_messages", []).append({{"message_id": mid, "profile": profile, "data": data_payload}}))
            print(json.dumps({{"ok": True, "data": {{"pin": {{"message_id": mid}}}}}}))
            sys.exit(0)

        if method == "DELETE" and path.startswith("/open-apis/im/v1/pins/"):
            mid = path.split("/")[-1]
            st = load()
            if mid in (st.get("unpin_fail_ids") or []):
                print(json.dumps({{"ok": False, "code": 230098, "msg": "already unpinned"}}))
                sys.exit(1)
            mutate(lambda s: s.setdefault("unpinned_messages", []).append({{"message_id": mid, "profile": profile}}))
            print(json.dumps({{"ok": True, "data": {{}}}}))
            sys.exit(0)

        if method == "GET" and path == "/open-apis/bot/v3/info":
            st = load()
            print(json.dumps({{"ok": True, "data": {{"open_id": st.get("bot_open_id") or "ou_bot_test"}}}}))
            sys.exit(0)

        if method == "GET" and path == "/open-apis/im/v1/messages":
            cid = (params_payload or {{}}).get("container_id") or ""
            def _poll(s):
                s["poll_calls"] = int(s.get("poll_calls") or 0) + 1
                s.setdefault("poll_chats", []).append(cid)
                by_chat = s.get("poll_messages_by_chat")
                if isinstance(by_chat, dict) and cid in by_chat:
                    return list(by_chat[cid])
                items = list(s.get("poll_messages") or [])
                if cid:
                    return [it for it in items if not isinstance(it, dict) or not it.get("chat_id") or it.get("chat_id") == cid]
                return items
            items = mutate(_poll)
            print(json.dumps({{"ok": True, "data": {{"items": items, "has_more": False}}}}))
            sys.exit(0)

        if method == "GET" and path.startswith("/open-apis/im/v1/messages/"):
            qmid = path.split("/")[-1]
            st = load()
            found = (st.get("messages_by_id") or {{}}).get(qmid)
            if found is None:
                for lst in [st.get("poll_messages") or [], *((st.get("poll_messages_by_chat") or {{}}).values()), *((st.get("chat_messages") or {{}}).values())]:
                    for it in (lst or []):
                        if isinstance(it, dict) and it.get("message_id") == qmid:
                            found = it
                            break
                    if found is not None:
                        break
            if found is None:
                print(json.dumps({{"ok": True, "data": {{}}}}))
            else:
                print(json.dumps({{"ok": True, "data": {{"items": [found]}}}}))
            sys.exit(0)

        if method == "GET" and path.startswith("/open-apis/im/v1/chats/"):
            qcid = path.split("/")[-1]
            cname = (load().get("chat_names") or {{}}).get(qcid)
            print(json.dumps({{"ok": True, "data": {{"chat_id": qcid, "name": cname}} if cname else {{}}}}, ensure_ascii=False))
            sys.exit(0)

        if method == "GET" and path.startswith("/open-apis/contact/v3/users/"):
            qoid = path.split("/")[-1]
            uname = (load().get("user_names") or {{}}).get(qoid)
            print(json.dumps({{"ok": True, "data": {{"user": {{"open_id": qoid, "name": uname}}}} if uname else {{}}}}, ensure_ascii=False))
            sys.exit(0)

        print(json.dumps({{"ok": True, "data": {{}}}}))
        sys.exit(0)

    sys.exit(2)
    """
    return write_executable(Path(bin_dir) / "fake_lark_cli", script)


def wait_until(predicate, *, timeout=5.0, step=0.02, on_tick=None):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if on_tick is not None:
            on_tick()
        if predicate():
            return True
        time.sleep(step)
    if on_tick is not None:
        on_tick()
    return bool(predicate())


class IsolatedDuduTestCase(unittest.TestCase):
    """每个测试用例拥有完全隔离的临时目录与环境变量，绝不触碰宿主机真实配置或线上服务。"""

    def setUp(self):
        # 使用 /private/tmp 短前缀避免 macOS Unix Socket 路径超长
        self._tmp = tempfile.TemporaryDirectory(prefix="dc-test-", dir="/private/tmp")
        self.root = Path(self._tmp.name).resolve()
        self.state_dir = self.root / "state"
        self.config_dir = self.root / "config"
        self.knowledge_dir = self.root / "knowledge"
        self.projects_dir = self.root / "projects"
        self.projects_registry = self.root / "projects_registry"
        self.fake_bin = self.root / "bin"
        for folder in (self.state_dir, self.config_dir, self.knowledge_dir, self.projects_dir, self.projects_registry, self.fake_bin):
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)

        self.config_path = self.config_dir / "config.json"
        self.lark_store = self.root / "lark_store.json"
        self.lark_store.write_text("{}", encoding="utf-8")
        self.fake_lark = make_fake_lark_cli(self.fake_bin, self.lark_store)

        self.default_cfg = {
            "owner": {"open_id": "ou_owner_test", "name": "测试用户"},
            "feishu": {
                "profile": "test-profile",
                "dm_chat_id": "oc_dm_test",
                "heartbeat_timeout": 60,
                "poll_interval": 30,
                "reconnect_delay": 0.05,
            },
            "paths": {
                "knowledge": str(self.knowledge_dir),
                "projects": str(self.projects_dir),
                "projects_registry": str(self.projects_registry),
                "lark_cli": str(self.fake_lark),
                "agy": str(self.fake_bin / "fake_agy"),
                "codex": str(self.fake_bin / "fake_codex"),
                "dsh": str(self.fake_bin / "fake_dsh"),
            },
            "board": {"port": 0, "enabled": True},
            "mailbox": {"coalesce_seconds": 0},
            "max_parallel": 12,
            "stall_seconds": 1200,
            "lead": {
                "name": "主理",
                "backend": "claude",
                "duty": "负责分派与跟进所有项目。",
                "fallback": ["codex", "gemini"],
            },
        }
        self.write_config(self.default_cfg)

        self._saved_env = {k: os.environ.get(k) for k in (
            "DUDU_STATE", "DUDU_CONFIG", "DUDU_SOCKET", "DUDU_LARK_CLI",
            "DUDU_AGY", "DUDU_CODEX", "DUDU_DSH", "DUDU_ROLE", "DUDU_TOKEN",
            "DUDU_DISABLE_KEYCHAIN",
        )}
        os.environ["DUDU_STATE"] = str(self.state_dir)
        os.environ["DUDU_CONFIG"] = str(self.config_path)
        os.environ["DUDU_DISABLE_KEYCHAIN"] = "1"
        for k in ("DUDU_SOCKET", "DUDU_LARK_CLI", "DUDU_AGY", "DUDU_CODEX", "DUDU_DSH", "DUDU_ROLE", "DUDU_TOKEN"):
            os.environ.pop(k, None)

    def tearDown(self):
        try:
            st = json.loads(self.lark_store.read_text(encoding="utf-8"))
            st["stop_all"] = True
            self.lark_store.write_text(json.dumps(st), encoding="utf-8")
        except OSError:
            pass
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    def write_config(self, data):
        self.config_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    def read_lark_store(self):
        import fcntl
        lock = self.lark_store.with_suffix(".lock")
        with lock.open("a", encoding="utf-8") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_SH)
            return json.loads(self.lark_store.read_text(encoding="utf-8"))

    def update_lark_store(self, updater):
        import fcntl
        lock = self.lark_store.with_suffix(".lock")
        with lock.open("a", encoding="utf-8") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            data = json.loads(self.lark_store.read_text(encoding="utf-8"))
            updater(data)
            tmp = self.lark_store.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(self.lark_store)
