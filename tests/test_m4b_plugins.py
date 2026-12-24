"""M4b 分诊与纯展示总览卡插件单元测试（含 R9 外发授权闭环、DeepSeek 降级、30 天状态清理与私聊路由）。"""
import io
import json
import os
import threading
import time
import unittest
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, unquote, urlsplit

from dudu_core.cli import main as cli_main
from dudu_core.loop import Kernel
from dudu_core.paths import ROOT
from dudu_core.routines import validate_config_data
from dudu_core.tools_reg import ToolStore
from plugins import common as pcommon
from plugins import meego_dashboard, mr_dashboard, reply_outward, triage_gitlab, triage_meego
from tests.helpers import FakeClock, IsolatedDuduTestCase, wait_until, write_executable


def _assert_no_interactive_elements(testcase, obj, path="card"):
    """递归断言飞书卡片 JSON 中绝对不含 action 按钮或交互表单元素。"""
    if isinstance(obj, dict):
        tag = obj.get("tag")
        testcase.assertNotIn(
            tag,
            ("action", "button", "form", "select_static", "input"),
            msg=f"{path} 包含禁止的交互元素 tag={tag!r}",
        )
        testcase.assertNotIn("behaviors", obj, msg=f"{path} 包含禁止的交互 behaviors")
        for k, v in obj.items():
            _assert_no_interactive_elements(testcase, v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            _assert_no_interactive_elements(testcase, item, f"{path}[{i}]")


def _dm_msg(msg_id, text, *, sender="ou_owner_test", chat_id="oc_dm_test", ts_ms=1797400000000):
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
        raw = data.get("content") or ""
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = {"raw": raw}
        out.append({"msg_type": data.get("msg_type"), "content": parsed, "raw": raw})
    return out


class _StubHTTPServer:
    """本地轻量替身 HTTP 服务（支持模拟 GitLab API 与 OpenAI 兼容 DeepSeek 接口）。"""

    def __init__(self, routes):
        self.routes = routes
        self.requests = []
        self._lock = threading.Lock()
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, _fmt, *_args):
                return

            def _handle(self, method):
                length = int(self.headers.get("Content-Length") or "0")
                raw_body = self.rfile.read(length) if length > 0 else b""
                try:
                    parsed_body = json.loads(raw_body.decode("utf-8")) if raw_body else None
                except ValueError:
                    parsed_body = raw_body.decode("utf-8", errors="replace")
                sp = urlsplit(self.path)
                req = {
                    "method": method,
                    "path": sp.path,
                    "query": parse_qs(sp.query),
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": parsed_body,
                }
                with parent._lock:
                    parent.requests.append(req)
                status, payload, extra_headers = parent.routes(req)
                raw = payload.encode("utf-8") if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(int(status))
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                for hk, hv in (extra_headers or {}).items():
                    self.send_header(hk, str(hv))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                self._handle("GET")

            def do_POST(self):
                self._handle("POST")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2.0)


def _make_fake_meegle(bin_dir, data_path, writes_path):
    """生成本地替身 meegle CLI 脚本。"""
    return write_executable(
        Path(bin_dir) / "fake_meegle",
        f"""
        import json, sys
        from pathlib import Path

        DATA = json.loads(Path({json.dumps(str(data_path))}).read_text(encoding="utf-8"))
        WRITES = Path({json.dumps(str(writes_path))})
        args = sys.argv[1:]
        params = {{}}
        flags = {{}}
        cmd = []
        i = 0
        while i < len(args):
            a = args[i]
            if a == "--params" and i + 1 < len(args):
                params = json.loads(args[i + 1])
                i += 2
            elif a in ("--format", "--profile", "--project-key", "--work-item-ids", "--fields") and i + 1 < len(args):
                flags[a] = args[i + 1]
                i += 2
            elif a.startswith("--"):
                i += 1
            else:
                cmd.append(a)
                i += 1

        if cmd[:2] == ["auth", "status"]:
            print(json.dumps({{"authenticated": True, "host": "project.feishu.cn"}}))
            sys.exit(0)
        if cmd[:2] == ["mywork", "todo"]:
            print(json.dumps({{"ok": True, "data": {{"items": DATA.get("todos", []), "has_more": False}}}}, ensure_ascii=False))
            sys.exit(0)
        if cmd[:2] == ["comment", "list"]:
            key = f"{{params.get('project_key')}}:{{params.get('work_item_id')}}"
            rows = (DATA.get("comments") or {{}}).get(key, [])
            print(json.dumps({{"ok": True, "data": {{"items": rows, "has_more": False}}}}, ensure_ascii=False))
            sys.exit(0)
        if cmd[:2] == ["workitem", "+batch-get"]:
            sp = flags.get("--project-key", "")
            ids = [x for x in (flags.get("--work-item-ids") or "").split(",") if x]
            meta = DATA.get("workitems") or {{}}
            results = []
            for wid in ids:
                if (m := meta.get(f"{{sp}}:{{wid}}")) is not None:
                    results.append({{"work_item_id": wid, "data": m}})
            print(json.dumps({{"ok": True, "results": results}}, ensure_ascii=False))
            sys.exit(0)
        if cmd[:2] == ["comment", "add"]:
            with WRITES.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(params, ensure_ascii=False) + "\\n")
            print(json.dumps({{"ok": True, "comment_id": "cm_new_9001", "params": params}}, ensure_ascii=False))
            sys.exit(0)
        sys.stderr.write(f"unsupported fake_meegle command: {{cmd}}\\n")
        sys.exit(2)
        """,
    )


class TestM4bPlugins(IsolatedDuduTestCase):
    def setUp(self):
        super().setUp()
        self._extra_saved_env = {
            k: os.environ.get(k) for k in (
                "DEEPSEEK_API_KEY", "RELAY_API_KEY", "DUDU_DSH_BASE_URL", "DUDU_DSH_MODEL",
                "DUDU_GITLAB_BASE_URL", "DUDU_GITLAB_HOST", "DUDU_GITLAB_PAT", "DUDU_GITLAB_PAT_FILE",
                "GITLAB_PAT", "GITLAB_TOKEN", "DUDU_MEEGLE_CLI", "DUDU_MEEGLE", "DUDU_MEEGO_PROFILE",
            )
        }
        for k in self._extra_saved_env:
            os.environ.pop(k, None)

        self.pat_file = self.root / "gitlab.pat"
        self.pat_file.write_text("glpat-test-secret-token-12345\n", encoding="utf-8")

    def tearDown(self):
        for k, v in self._extra_saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        super().tearDown()

    def _gitlab_cfg(self, base_url):
        cfg = json.loads(json.dumps(self.default_cfg))
        cfg["owner"].update(name="测试用户", gitlab_usernames=["owner_u"], meego_user_key="uk_owner_1")
        cfg["gitlab"] = {"host": base_url.removeprefix("http://"), "base_url": base_url, "pat_file": str(self.pat_file)}
        cfg["meego"] = {"host": "project.feishu.cn", "space_slug": "demo_eval"}
        self.write_config(cfg)
        return cfg

    def test_gitlab_triage_fetch_filter_dedup_and_delivery(self):
        """GitLab 分诊：拉取 pending todos、过滤终态与本人发言/已回复、游标去重、私聊推送带 I1…与草稿。"""
        base_ref = {}

        def handler(req):
            if req["headers"].get("private-token") != "glpat-test-secret-token-12345":
                return 401, {"message": "401 Unauthorized"}, {}
            p = req["path"]
            base = base_ref["url"]
            if p == "/api/v4/todos":
                return 200, [
                    {
                        "id": 101,
                        "action_name": "mentioned",
                        "target_type": "MergeRequest",
                        "target_url": f"{base}/org/design/-/merge_requests/12#note_501",
                        "body": "@owner_u 请确认这个接口的向后兼容策略",
                        "created_at": "2026-12-16T08:00:00Z",
                        "author": {"name": "张三", "username": "zhangsan"},
                        "project": {"path_with_namespace": "org/design"},
                        "target": {"iid": 12, "title": "补充接口协议 v2 规范", "state": "opened"},
                    },
                    {
                        "id": 102,
                        "action_name": "review_requested",
                        "target_type": "MergeRequest",
                        "target_url": f"{base}/org/core/-/merge_requests/88",
                        "body": "请协助评审重构改动",
                        "created_at": "2026-12-16T08:10:00Z",
                        "author": {"name": "李四", "username": "lisi"},
                        "project": {"path_with_namespace": "org/core"},
                        "target": {"iid": 88, "title": "核心队列并发优化", "state": "opened"},
                    },
                    {
                        "id": 103,
                        "action_name": "assigned",
                        "target_type": "MergeRequest",
                        "target_url": f"{base}/org/design/-/merge_requests/10",
                        "body": "已合并旧单",
                        "created_at": "2026-12-15T08:00:00Z",
                        "author": {"name": "王五", "username": "wangwu"},
                        "project": {"path_with_namespace": "org/design"},
                        "target": {"iid": 10, "title": "已完成文档修订", "state": "merged"},
                    },
                    {
                        "id": 104,
                        "action_name": "mentioned",
                        "target_type": "MergeRequest",
                        "target_url": f"{base}/org/design/-/merge_requests/12#note_502",
                        "body": "我自己给自己留的备注",
                        "created_at": "2026-12-16T08:15:00Z",
                        "author": {"name": "测试用户", "username": "owner_u"},
                        "project": {"path_with_namespace": "org/design"},
                        "target": {"iid": 12, "title": "补充接口协议 v2 规范", "state": "opened"},
                    },
                    {
                        "id": 105,
                        "action_name": "assigned",
                        "target_type": "MergeRequest",
                        "target_url": f"{base}/org/design/-/merge_requests/15",
                        "body": "请你跟进一下",
                        "created_at": "2026-12-16T07:00:00Z",
                        "author": {"name": "赵六", "username": "zhaoliu"},
                        "project": {"path_with_namespace": "org/design"},
                        "target": {"iid": 15, "title": "本人已回复的 MR", "state": "opened"},
                    },
                ], {"X-Next-Page": ""}
            if p.endswith("/merge_requests/15"):
                return 200, {"iid": 15, "state": "opened", "merged_at": None}, {}
            if p.endswith("/merge_requests/15/notes"):
                return 200, [
                    {"id": 900, "system": False, "author": {"name": "测试用户", "username": "owner_u"},
                     "body": "已处理完毕", "created_at": "2026-12-16T07:30:00Z"},
                ], {}
            if p.endswith("/notes"):
                return 200, [], {}
            if "/merge_requests/" in p:
                return 200, {"state": "opened", "merged_at": None}, {}
            return 404, {"message": "not found"}, {}

        with _StubHTTPServer(handler) as srv:
            base_ref["url"] = srv.base_url
            self._gitlab_cfg(srv.base_url)

            # 1) --dry-run：不发飞书、不推进游标、自动无 Key 降级为规则摘要
            dry = triage_gitlab.run_triage(config_path=self.config_path, state_base=self.state_dir, dry_run=True)
            self.assertEqual(dry["fetched"], 5)
            self.assertEqual(dry["filtered"], 3)
            self.assertEqual(dry["count"], 2)
            self.assertEqual([x["inbox_id"] for x in dry["items"]], ["I1", "I2"])
            self.assertTrue(all(x["degraded"] and x["provider"] == "rule" for x in dry["items"]))
            self.assertEqual(len(self.read_lark_store().get("sent_messages") or []), 0)
            self.assertFalse((self.state_dir / "plugins" / "triage_state.json").exists())

            # 2) 正式运行：推送 2 张纯展示卡片（带 I1/I2、可点击直达链接、摘要、草稿与外发命令），写入 triage_state.json
            real = triage_gitlab.run_triage(config_path=self.config_path, state_base=self.state_dir, dry_run=False)
            self.assertEqual(real["count"], 2)
            self.assertTrue(all(x["sent"] for x in real["items"]))
            sent = _sent_items(self.read_lark_store())
            self.assertEqual(len(sent), 2)
            self.assertTrue(all(x["msg_type"] == "interactive" for x in sent))
            c0 = json.dumps(sent[0]["content"], ensure_ascii=False)
            c1 = json.dumps(sent[1]["content"], ensure_ascii=False)
            self.assertFalse(any(el.get("tag") == "action" for el in sent[0]["content"].get("elements") or []))
            self.assertIn("[I1] GitLab · @你", c0)
            self.assertIn("回复草稿", c0)
            self.assertIn("gitlab-reply --repo org/design --iid 12", c0)
            self.assertNotIn("【规则摘要】", c0)
            self.assertIn("[I2] GitLab · 请你评审", c1)

            # 3) 二次运行：游标去重，不再重复推送
            again = triage_gitlab.run_triage(config_path=self.config_path, state_base=self.state_dir, dry_run=False)
            self.assertEqual(again["count"], 0)
            self.assertEqual(again["skipped_seen"], 2)
            self.assertEqual(len(self.read_lark_store().get("sent_messages") or []), 2)

    def test_meego_triage_fetch_filter_dedup_and_delivery(self):
        """Meego 分诊：经 meegle 替身拉取待办与评论、过滤终态与本人发言、游标去重与私聊推送。"""
        meego_data = self.root / "meego_data.json"
        meego_writes = self.root / "meego_writes.jsonl"
        meego_data.write_text(json.dumps({
            "todos": [
                {
                    "todo_id": "td-1",
                    "project_key": "perception",
                    "work_item_id": "1001",
                    "title": "唤醒误触发复测单",
                    "status": "待处理",
                    "created_at": "2026-12-16T09:00:00Z",
                },
                {
                    "todo_id": "td-2",
                    "project_key": "perception",
                    "work_item_id": "1002",
                    "title": "已验证历史缺陷",
                    "status": "已验证",
                    "created_at": "2026-12-15T09:00:00Z",
                },
            ],
            "workitems": {
                "perception:1001": {
                    "work_item_attribute": {"work_item_id": "1001", "work_item_name": "唤醒误触发复测单", "work_item_status": "处理中"},
                    "work_item_fields": [{"field_key": "description", "value": "请核对最新跑批日志"}],
                },
                "perception:1002": {
                    "work_item_attribute": {"work_item_id": "1002", "work_item_name": "已验证历史缺陷", "work_item_status": "已验证", "is_closed": True},
                    "work_item_fields": [],
                },
            },
            "comments": {
                "perception:1001": [
                    {
                        "comment_id": "cm-1",
                        "creator": {"user_key": "uk_colleague", "name_cn": "王同事"},
                        "content": "@测试用户 这个用例预计今天几点出复测结论？",
                        "created_at": "2026-12-16T09:10:00Z",
                    },
                    {
                        "comment_id": "cm-2",
                        "creator": {"user_key": "uk_owner_1", "name_cn": "测试用户"},
                        "content": "我自己在工单里的记录",
                        "created_at": "2026-12-16T08:50:00Z",
                    },
                ],
                "perception:1002": [],
            },
        }, ensure_ascii=False), encoding="utf-8")
        fake_meegle = _make_fake_meegle(self.fake_bin, meego_data, meego_writes)
        self._gitlab_cfg("http://127.0.0.1:1")

        # 1) --dry-run 预览
        dry = triage_meego.run_triage(config_path=self.config_path, state_base=self.state_dir, meegle_bin=str(fake_meegle), dry_run=True)
        # todo td-1 (新待办) + comment cm-1 (@你) 合并为 1 条 @你；td-2 (终态) 与 cm-2 (本人发言) 被过滤
        self.assertEqual(dry["count"], 1)
        self.assertEqual(dry["filtered"], 2)
        self.assertEqual(dry["items"][0]["action"], "@你")
        self.assertEqual(len(self.read_lark_store().get("sent_messages") or []), 0)

        # 2) 正式推送 + 落盘游标（默认纯提醒模式：纯展示卡片，不含建议/回复草稿/外发命令）
        real = triage_meego.run_triage(config_path=self.config_path, state_base=self.state_dir, meegle_bin=str(fake_meegle), dry_run=False)
        self.assertEqual(real["count"], 1)
        self.assertEqual(real["notify_mode"], "reminder")
        self.assertTrue(real["items"][0]["reminder_only"])
        self.assertEqual(real["items"][0]["provider"], "excerpt")
        self.assertEqual(real["items"][0]["reply_hint"], "")
        sent = _sent_items(self.read_lark_store())
        self.assertEqual(len(sent), 1)
        self.assertTrue(all(x["msg_type"] == "interactive" for x in sent))
        joined = "\n".join(json.dumps(x["content"], ensure_ascii=False) for x in sent)
        dm_txt = real["items"][0]["dm_text"]
        for rendered in (joined, dm_txt):
            self.assertIn("https://project.feishu.cn/demo_eval/issue/detail/1001", rendered)
            self.assertIn("#1001", rendered)
            self.assertIn("王同事", rendered)
            self.assertIn("处理中", rendered)
            self.assertIn("原评论摘录", rendered)
            self.assertNotIn("建议", rendered)
            self.assertNotIn("回复草稿", rendered)
            self.assertNotIn("外发命令", rendered)
            self.assertNotIn("meego-reply", rendered)
            self.assertNotIn("【规则摘要】", rendered)
        self.assertIn("Meego · @你", joined)

        # 3) 二次运行游标去重
        again = triage_meego.run_triage(config_path=self.config_path, state_base=self.state_dir, meegle_bin=str(fake_meegle), dry_run=False)
        self.assertEqual(again["count"], 0)
        self.assertGreaterEqual(again["skipped_seen"], 2)
        self.assertEqual(len(self.read_lark_store().get("sent_messages") or []), 1)

    def test_triage_state_30day_rolling_pruning(self):
        """分诊状态库 30 天滚动清理：超期 seen / items / delivered / comments 被清除，近期数据保留。"""
        clk = FakeClock(1797400000.0)
        store = pcommon.TriageStateStore(self.state_dir, clock=clk)
        old_ts = clk() - 31 * 86400.0
        fresh_ts = clk() - 3600.0

        def _seed(st, _now):
            st["next_inbox_id"] = 5
            st["seen"] = {"gitlab:todo:old": old_ts, "gitlab:todo:fresh": fresh_ts}
            st["delivered"] = {"k_old": old_ts, "k_fresh": fresh_ts}
            st["items"] = {
                "I1": {"id": "I1", "created_at": old_ts, "updated_at": old_ts},
                "I2": {"id": "I2", "created_at": fresh_ts, "updated_at": fresh_ts},
            }
            st["meego_items"] = {
                "p:old": {"updated_at": old_ts},
                "p:fresh": {"updated_at": fresh_ts},
            }
            st["cursors"]["meego"]["comments"] = {
                '["p", "old"]': {"floor": 0, "until": int(old_ts * 1000), "seen": {"c1": int(old_ts * 1000)}},
                '["p", "fresh"]': {"floor": 0, "until": int(fresh_ts * 1000), "seen": {"c2": int(fresh_ts * 1000)}},
            }

        store.mutate(_seed)
        snap = store.read()
        self.assertEqual(snap["next_inbox_id"], 5)
        self.assertNotIn("gitlab:todo:old", snap["seen"])
        self.assertIn("gitlab:todo:fresh", snap["seen"])
        self.assertNotIn("k_old", snap["delivered"])
        self.assertIn("k_fresh", snap["delivered"])
        self.assertNotIn("I1", snap["items"])
        self.assertIn("I2", snap["items"])
        self.assertNotIn("p:old", snap["meego_items"])
        self.assertIn("p:fresh", snap["meego_items"])
        self.assertNotIn('["p", "old"]', snap["cursors"]["meego"]["comments"])
        self.assertIn('["p", "fresh"]', snap["cursors"]["meego"]["comments"])

    def test_deepseek_summary_success_and_fallback_degradation(self):
        """DeepSeek 摘要成功路径与无 Key / HTTP 报错 / 非法 JSON 自动降级规则摘要路径。"""
        mode = {"behavior": "ok"}

        def handler(req):
            if mode["behavior"] == "ok":
                self.assertEqual(req["headers"].get("authorization"), "Bearer sk-test-dsh-key")
                content = '```json\n{"summary": "张三询问接口兼容策略，需今天拍板。", "suggestion": "给出明确兼容版本范围", "draft": "好的，v2 保持向后兼容，细节我稍后补进文档。"}\n```'
                return 200, {"choices": [{"message": {"content": content}}]}, {}
            if mode["behavior"] == "bad_json":
                return 200, {"choices": [{"message": {"content": "这里不是合法 JSON"}}]}, {}
            return 503, {"error": "service unavailable"}, {}

        sample_item = {
            "source": "gitlab", "action": "@你", "ref": "org/design !12",
            "title": "协议 v2 规范", "status": "opened", "author": "张三",
            "body": "@owner_u 请确认接口兼容策略",
        }
        with _StubHTTPServer(handler) as srv:
            cfg = json.loads(json.dumps(self.default_cfg))
            cfg["dsh"] = {"model": "deepseek-v4-pro", "base_url": f"{srv.base_url}/v1", "api_key_env": "TEST_DSH_KEY"}

            # 1) 无 Key：不发请求直接降级
            os.environ.pop("TEST_DSH_KEY", None)
            r_nokey = pcommon.summarize_with_deepseek(sample_item, cfg)
            self.assertTrue(r_nokey["degraded"])
            self.assertEqual(r_nokey["provider"], "rule")
            self.assertIn("张三：@owner_u 请确认接口兼容策略", r_nokey["summary"])
            self.assertTrue(r_nokey["draft"])
            self.assertEqual(len(srv.requests), 0)

            # 2) 成功调用 DeepSeek
            os.environ["TEST_DSH_KEY"] = "sk-test-dsh-key"
            try:
                r_ok = pcommon.summarize_with_deepseek(sample_item, cfg)
                self.assertFalse(r_ok["degraded"])
                self.assertEqual(r_ok["provider"], "deepseek")
                self.assertEqual(r_ok["summary"], "张三询问接口兼容策略，需今天拍板。")
                self.assertEqual(r_ok["draft"], "好的，v2 保持向后兼容，细节我稍后补进文档。")

                # 3) 返回非法 JSON 自动降级
                mode["behavior"] = "bad_json"
                r_bad = pcommon.summarize_with_deepseek(sample_item, cfg)
                self.assertTrue(r_bad["degraded"])
                self.assertIn("张三：@owner_u 请确认接口兼容策略", r_bad["summary"])

                # 4) HTTP 503 自动降级
                mode["behavior"] = "error"
                r_err = pcommon.summarize_with_deepseek(sample_item, cfg)
                self.assertTrue(r_err["degraded"])
                self.assertIn("HTTP 503", r_err["degrade_reason"])
            finally:
                os.environ.pop("TEST_DSH_KEY", None)

    def test_mr_and_meego_dashboards_pure_display_cards_no_action_buttons(self):
        """MR 总览卡与 Meego 总览卡均输出纯展示飞书卡片（严禁含 action 按钮），并支持纯文字与 JSON 模式。"""
        base_ref = {}
        now_ts = time.time()
        iso = lambda dt_sec: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now_ts - dt_sec))

        def gl_handler(req):
            p, q = req["path"], req["query"]
            base = base_ref["url"]
            if p == "/api/v4/merge_requests":
                state = (q.get("state") or ["opened"])[0]
                scope = (q.get("scope") or ["created_by_me"])[0]
                if state == "opened" and scope == "created_by_me":
                    return 200, [
                        {"iid": 12, "title": "协议规范更新", "state": "opened", "updated_at": iso(2 * 86400),
                         "references": {"full": "org/design!12"}, "web_url": f"{base}/org/design/-/merge_requests/12",
                         "detailed_merge_status": "mergeable"},
                        {"iid": 13, "title": "修复空指针异常", "state": "opened", "updated_at": iso(2 * 86400 + 3600),
                         "references": {"full": "org/design!13"}, "web_url": f"{base}/org/design/-/merge_requests/13",
                         "detailed_merge_status": "mergeable"},
                        {"iid": 14, "title": "后台守护重构", "state": "opened", "updated_at": iso(2 * 86400 + 7200),
                         "references": {"full": "org/core!14"}, "web_url": f"{base}/org/core/-/merge_requests/14",
                         "detailed_merge_status": "mergeable"},
                    ], {}
                if state == "all":
                    return 200, [
                        {"iid": 10, "title": "已完成重构", "state": "merged", "merged_at": iso(3 * 86400),
                         "updated_at": iso(3 * 86400), "references": {"full": "org/design!10"},
                         "web_url": f"{base}/org/design/-/merge_requests/10"},
                    ], {}
                return 200, [], {}
            if p.endswith("/merge_requests/12/notes"):
                return 200, [
                    {"id": 1, "system": False, "author": {"name": "review-bot", "username": "review-bot"},
                     "body": "评审完成：共发现 0 项致命、0 项严重问题，可以合并。", "created_at": iso(2 * 86400 - 300)},
                ], {}
            if p.endswith("/merge_requests/13/notes"):
                return 200, [
                    {"id": 2, "system": False, "author": {"name": "review-bot", "username": "review-bot"},
                     "body": "发现 1 项致命、2 项严重问题，建议修改后再合并。", "created_at": iso(2 * 86400 + 3300)},
                ], {}
            if p.endswith("/merge_requests/14/notes"):
                return 200, [], {}
            return 404, {}, {}

        with _StubHTTPServer(gl_handler) as srv:
            base_ref["url"] = srv.base_url
            self._gitlab_cfg(srv.base_url)
            host = srv.base_url.removeprefix("http://")
            wcache = self.root / "watcher_cache"
            alive_dir = wcache / host / "org__core" / "14"
            alive_dir.mkdir(parents=True, exist_ok=True)
            (alive_dir / "watch.alive.codex").write_text(
                json.dumps({"ts": now_ts, "interval": 60, "pid": os.getpid()}), encoding="utf-8",
            )

            data = mr_dashboard.collect_mr_data(days=7, config_path=self.config_path, watcher_cache_dir=wcache, now=now_ts)
            self.assertEqual(data["counts"]["mergeable"], 1)
            self.assertEqual(data["counts"]["action_needed"], 1)
            self.assertEqual(data["counts"]["watched"], 1)
            self.assertEqual(data["counts"]["finished"], 1)

            card = mr_dashboard.build_mr_card(data)
            _assert_no_interactive_elements(self, card)
            card_str = json.dumps(card, ensure_ascii=False)
            self.assertIn("0 致命 0 严重 · 可合并", card_str)
            self.assertIn("评审未通过：致命 1、严重 2", card_str)
            self.assertIn("托管中：codex", card_str)
            self.assertIn("已完成重构", card_str)

            txt = mr_dashboard.format_mr_text(data)
            self.assertIn("可合并 1｜需处理 1｜托管中 1｜已完结 1", txt)

        # Meego 总览卡
        meego_data = self.root / "meego_dash_data.json"
        meego_writes = self.root / "meego_dash_writes.jsonl"
        meego_data.write_text(json.dumps({
            "todos": [
                {"todo_id": "t1", "project_key": "perception", "work_item_id": "2001", "title": "多模态延迟优化", "status": "进行中"},
                {"todo_id": "t2", "project_key": "perception", "work_item_id": "2002", "title": "已关闭工单", "status": "已关闭"},
            ],
            "workitems": {
                "perception:2001": {"work_item_attribute": {"work_item_id": "2001", "work_item_name": "多模态延迟优化", "work_item_status": "待复测"}},
                "perception:2002": {"work_item_attribute": {"work_item_id": "2002", "work_item_name": "已关闭工单", "work_item_status": "已关闭", "is_closed": True}},
            },
            "comments": {
                "perception:2001": [
                    {"comment_id": "c1", "creator": {"user_key": "u2", "name_cn": "李同事"},
                     "content": "@测试用户 麻烦复测验证一下延迟", "created_at": iso(2 * 86400)},
                ],
            },
        }, ensure_ascii=False), encoding="utf-8")
        fake_meegle = _make_fake_meegle(self.fake_bin, meego_data, meego_writes)

        mdata = meego_dashboard.collect_meego_data(
            config_path=self.config_path, state_base=self.state_dir, meegle_bin=str(fake_meegle),
        )
        self.assertEqual(mdata["counts"]["total"], 1)
        self.assertEqual(mdata["counts"]["urgent"], 1)
        mcard = meego_dashboard.build_meego_card(mdata)
        _assert_no_interactive_elements(self, mcard)
        mcard_str = json.dumps(mcard, ensure_ascii=False)
        self.assertIn("#2001", mcard_str)
        self.assertIn("麻烦复测验证一下延迟", mcard_str)
        self.assertNotIn("#2002", mcard_str)

    def test_reply_outward_r9_full_loop_gitlab_and_meego(self):
        """外发回帖经 dudu tool 走通 R9 闭环：首弹无按钮确认卡 → /同意并以后不再问建规则 → 同仓/同空间直放、跨仓/跨空间与绕过拦截。"""
        gl_posts = []

        def gl_handler(req):
            if req["method"] == "POST" and req["path"].endswith("/notes"):
                gl_posts.append({"path": unquote(req["path"]), "body": req["body"]})
                return 201, {"id": 700 + len(gl_posts), "body": (req["body"] or {}).get("body", "")}, {}
            return 404, {}, {}

        meego_data = self.root / "meego_r9_data.json"
        meego_writes = self.root / "meego_r9_writes.jsonl"
        meego_data.write_text(json.dumps({"todos": [], "workitems": {}, "comments": {}}), encoding="utf-8")
        fake_meegle = _make_fake_meegle(self.fake_bin, meego_data, meego_writes)

        # 本地 --dry-run 预览不发请求
        dry_gl = reply_outward.run_gitlab_reply(repo="org/design", iid="12", body="预览正文", dry_run=True, config_path=self.config_path)
        self.assertTrue(dry_gl["dry_run"])
        dry_mg = reply_outward.run_meego_reply(space="perception", work_item_id="1001", body="预览正文", dry_run=True, config_path=self.config_path)
        self.assertTrue(dry_mg["dry_run"])

        with _StubHTTPServer(gl_handler) as srv:
            self._gitlab_cfg(srv.base_url)
            with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False) as kernel:
                kernel.tools.add_tool(
                    "gitlab-reply",
                    command=["/usr/bin/python3", str(ROOT / "plugins/reply_outward.py"), "gitlab-reply"],
                    cwd=str(ROOT), description="GitLab MR 回帖",
                    outward=True, needs_credentials=True, path_params=["repo"], free_params=["iid", "body"],
                )
                kernel.tools.add_tool(
                    "meego-reply",
                    command=["/usr/bin/python3", str(ROOT / "plugins/reply_outward.py"), "meego-reply"],
                    cwd=str(ROOT), description="Meego 工单回帖",
                    outward=True, needs_credentials=True, params=["space"], free_params=["work-item-id", "body"],
                    env={"DUDU_MEEGLE_CLI": str(fake_meegle)},
                )

                # --- GitLab R9 闭环 ---
                out1 = io.StringIO()
                self.assertEqual(
                    cli_main(["tool", "gitlab-reply", "--repo", "org/design", "--iid", "12", "--body", "首次回帖内容"],
                             state_base=self.state_dir, stdout=out1),
                    0,
                )
                self.assertIn("需本人确认", out1.getvalue())
                self.assertEqual(len(gl_posts), 0)
                self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))

                sent1 = _sent_items(self.read_lark_store())
                self.assertEqual(sent1[-1]["msg_type"], "interactive")
                gl_card = json.loads(sent1[-1]["content"]) if isinstance(sent1[-1]["content"], str) else sent1[-1]["content"]
                self.assertEqual(gl_card["schema"], "2.0")
                gl_cols = [el for el in gl_card["body"]["elements"] if el.get("tag") == "column_set"]
                self.assertEqual(len(gl_cols), 1)
                self.assertEqual([c["elements"][0]["behaviors"][0]["value"]["decision"] for c in gl_cols[0]["columns"]], ["approve_once", "approve_always", "reject"])

                apr_gl = kernel.tools.list_approvals(statuses=("pending",))[0]["id"]
                msg_ok = kernel.feishu.accept_raw(_dm_msg("om_r9_gl_1", f"/同意并以后不再问 {apr_gl}", ts_ms=1797400001000))
                kernel.route_inbound(msg_ok)
                self.assertTrue(wait_until(
                    lambda: len(gl_posts) == 1 and (kernel.tools.get_approval(apr_gl) or {}).get("status") == "done",
                    timeout=6.0, on_tick=kernel.step,
                ))
                rule_gl = kernel.approvals.get(1)
                self.assertEqual(rule_gl["match"], {"tool": "gitlab-reply", "prefixes": {"repo": "org/design"}})

                # 同仓库二次调用（不同 iid 与 body）直接放行！
                out2 = io.StringIO()
                self.assertEqual(
                    cli_main(["tool", "gitlab-reply", "--repo", "org/design", "--iid", "15", "--body", "二次直放新回复"],
                             state_base=self.state_dir, stdout=out2),
                    0,
                )
                self.assertEqual(len(gl_posts), 2)
                self.assertIn("org/design/merge_requests/15/notes", gl_posts[1]["path"])
                self.assertEqual(kernel.approvals.get(1)["used_count"], 1)

                # 异仓库与路径穿越 / 未声明参数绕过全部拦截
                for bad_args in (
                    ["--repo", "org/other", "--iid", "12", "--body", "异仓库拦截"],
                    ["--repo", "org/design/../../other", "--iid", "12", "--body", "路径穿越"],
                    ["--repo", "org/design", "--iid", "12", "--body", "未声明参数", "--evil", "1"],
                ):
                    out_bad = io.StringIO()
                    self.assertEqual(cli_main(["tool", "gitlab-reply", *bad_args], state_base=self.state_dir, stdout=out_bad), 0)
                    self.assertIn("需本人确认", out_bad.getvalue(), msg=bad_args)
                self.assertEqual(len(gl_posts), 2)

                # --- Meego R9 闭环 ---
                out_m1 = io.StringIO()
                self.assertEqual(
                    cli_main(["tool", "meego-reply", "--space", "perception", "--work-item-id", "1001", "--body", "首次 Meego 回复"],
                             state_base=self.state_dir, stdout=out_m1),
                    0,
                )
                self.assertIn("需本人确认", out_m1.getvalue())
                self.assertFalse(meego_writes.exists())

                apr_mg = next(a["id"] for a in kernel.tools.list_approvals(statuses=("pending",)) if a["tool"] == "meego-reply")
                msg_m_ok = kernel.feishu.accept_raw(_dm_msg("om_r9_mg_1", f"/同意并以后不再问 {apr_mg}", ts_ms=1797400002000))
                kernel.route_inbound(msg_m_ok)
                self.assertTrue(wait_until(
                    lambda: meego_writes.is_file() and len(meego_writes.read_text("utf-8").splitlines()) == 1,
                    timeout=6.0, on_tick=kernel.step,
                ))
                rule_mg = kernel.approvals.get(2)
                self.assertEqual(rule_mg["match"], {"tool": "meego-reply", "params": {"space": "perception"}})

                # 同空间二次直放（不同工单与正文）
                out_m2 = io.StringIO()
                self.assertEqual(
                    cli_main(["tool", "meego-reply", "--space", "perception", "--work-item-id", "1002", "--body", "同空间二次直放"],
                             state_base=self.state_dir, stdout=out_m2),
                    0,
                )
                self.assertEqual(len(meego_writes.read_text("utf-8").splitlines()), 2)
                self.assertEqual(kernel.approvals.get(2)["used_count"], 1)

                # 跨空间拦截
                out_m3 = io.StringIO()
                self.assertEqual(
                    cli_main(["tool", "meego-reply", "--space", "other_space", "--work-item-id", "1001", "--body", "跨空间拦截"],
                             state_base=self.state_dir, stdout=out_m3),
                    0,
                )
                self.assertIn("需本人确认", out_m3.getvalue())
                self.assertEqual(len(meego_writes.read_text("utf-8").splitlines()), 2)

    def test_private_chat_mr_and_meego_routes_uninstalled_installed_and_crash_isolation(self):
        """私聊 /mr 与 /meego：未登记温和提示；已登记出纯展示卡（支持 --text 与天数）；插件报错不崩内核。"""
        base_ref = {}

        def gl_handler(req):
            p = req["path"]
            base = base_ref["url"]
            if p == "/api/v4/merge_requests":
                return 200, [
                    {"iid": 21, "title": "总览路由测试 MR", "state": "opened", "updated_at": "2026-12-16T10:00:00Z",
                     "references": {"full": "org/design!21"}, "web_url": f"{base}/org/design/-/merge_requests/21",
                     "detailed_merge_status": "mergeable"},
                ], {}
            if p.endswith("/notes"):
                return 200, [], {}
            return 404, {}, {}

        meego_data = self.root / "meego_route_data.json"
        meego_writes = self.root / "meego_route_writes.jsonl"
        meego_data.write_text(json.dumps({
            "todos": [{"todo_id": "t1", "project_key": "perception", "work_item_id": "3001", "title": "路由测试工单", "status": "进行中"}],
            "workitems": {"perception:3001": {"work_item_attribute": {"work_item_id": "3001", "work_item_name": "路由测试工单", "work_item_status": "进行中"}}},
            "comments": {"perception:3001": []},
        }, ensure_ascii=False), encoding="utf-8")
        fake_meegle = _make_fake_meegle(self.fake_bin, meego_data, meego_writes)

        with _StubHTTPServer(gl_handler) as srv:
            base_ref["url"] = srv.base_url
            self._gitlab_cfg(srv.base_url)

            with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False) as kernel:
                # 1) 未登记工具时温和回复
                for idx, cmd in enumerate(("/mr", "/meego"), 1):
                    msg = kernel.feishu.accept_raw(_dm_msg(f"om_uninst_{idx}", cmd, ts_ms=1797400010000 + idx))
                    kernel.route_inbound(msg)
                self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
                sent0 = _sent_items(self.read_lark_store())
                self.assertEqual(len(sent0), 2)
                self.assertIn("尚未启用该总览插件", sent0[0]["content"]["text"])
                self.assertIn("mr-dashboard", sent0[0]["content"]["text"])
                self.assertIn("尚未启用该总览插件", sent0[1]["content"]["text"])
                self.assertIn("meego-dashboard", sent0[1]["content"]["text"])

                # 2) 登记插件后，私聊 /mr 14 出纯展示卡、/mr --text 出纯文字、/meego 出纯展示卡
                kernel.tools.add_tool(
                    "mr-dashboard",
                    command=["/usr/bin/python3", str(ROOT / "plugins/mr_dashboard.py")],
                    cwd=str(ROOT), needs_credentials=True, description="MR 总览",
                )
                kernel.tools.add_tool(
                    "meego-dashboard",
                    command=["/usr/bin/python3", str(ROOT / "plugins/meego_dashboard.py")],
                    cwd=str(ROOT), needs_credentials=True, description="Meego 总览",
                    env={"DUDU_MEEGLE_CLI": str(fake_meegle)},
                )

                for idx, cmd in enumerate(("/mr 14", "/mr --text", "/meego"), 1):
                    msg = kernel.feishu.accept_raw(_dm_msg(f"om_inst_{idx}", cmd, ts_ms=1797400020000 + idx))
                    kernel.route_inbound(msg)
                self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
                sent1 = _sent_items(self.read_lark_store())[2:]
                self.assertEqual(len(sent1), 3)
                # /mr 14 -> interactive card without action buttons
                self.assertEqual(sent1[0]["msg_type"], "interactive")
                _assert_no_interactive_elements(self, sent1[0]["content"])
                self.assertIn("近 14 天", json.dumps(sent1[0]["content"], ensure_ascii=False))
                self.assertIn("总览路由测试 MR", json.dumps(sent1[0]["content"], ensure_ascii=False))
                # /mr --text -> plain text
                self.assertEqual(sent1[1]["msg_type"], "text")
                self.assertIn("MR 进度总览", sent1[1]["content"]["text"])
                # /meego -> interactive card without action buttons
                self.assertEqual(sent1[2]["msg_type"], "interactive")
                _assert_no_interactive_elements(self, sent1[2]["content"])
                self.assertIn("路由测试工单", json.dumps(sent1[2]["content"], ensure_ascii=False))

                # 3) 插件崩溃不影响内核继续处理 /状态
                bad_script = write_executable(self.root / "crash_dash.py", "import sys; sys.stderr.write('boom\\n'); sys.exit(2)\n")
                kernel.tools.add_tool("mr-dashboard", command=[str(bad_script)], needs_credentials=True)
                msg_crash = kernel.feishu.accept_raw(_dm_msg("om_crash_1", "/mr", ts_ms=1797400030001))
                kernel.route_inbound(msg_crash)
                msg_status = kernel.feishu.accept_raw(_dm_msg("om_status_1", "/状态", ts_ms=1797400030002))
                kernel.route_inbound(msg_status)
                self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
                tail = _sent_items(self.read_lark_store())[-2:]
                self.assertIn("执行失败", tail[0]["content"]["text"])
                self.assertIn("主理", tail[1]["content"]["text"])

    def test_example_configs_validate_and_kernel_has_no_plugin_imports(self):
        """示例配置可被 ToolStore 与 RoutineManager 合法校验；dudu_core/ 严禁 import plugins。"""
        tools_raw = json.loads((ROOT / "docs/examples/m4b_tools.json").read_text(encoding="utf-8"))
        self.assertEqual(
            set(tools_raw.keys()),
            {"triage-gitlab", "triage-meego", "mr-dashboard", "meego-dashboard", "gitlab-reply", "meego-reply"},
        )
        tstore = ToolStore(self.state_dir)
        for name, spec in tools_raw.items():
            entry = tstore.add_tool(
                name,
                command=spec["command"],
                cwd=spec.get("cwd", ""),
                description=spec.get("description", ""),
                sandbox_ok=spec.get("sandbox_ok", False),
                needs_credentials=spec.get("needs_credentials", False),
                outward=spec.get("outward", False),
                params=spec.get("params") or [],
                path_params=spec.get("path_params") or [],
                free_params=spec.get("free_params") or [],
                timeout_seconds=spec.get("timeout_seconds"),
            )
            self.assertEqual(entry["name"], name)
        self.assertEqual(tstore.get_tool("gitlab-reply")["path_params"], ["repo"])
        self.assertEqual(tstore.get_tool("meego-reply")["params"], ["space"])

        rt_raw = json.loads((ROOT / "docs/examples/m4b_routines.json").read_text(encoding="utf-8"))
        rows = validate_config_data(rt_raw)
        self.assertEqual([r["id"] for r in rows], ["triage-gitlab", "triage-meego"])
        self.assertTrue(all(r["enabled"] is False and r["schedule"] == {"every_minutes": 10} for r in rows))

        # 核实 dudu_core/ 严禁 import plugins
        for py in (ROOT / "dudu_core").rglob("*.py"):
            src = py.read_text(encoding="utf-8")
            self.assertNotIn("import plugins", src, msg=str(py))
            self.assertNotIn("from plugins", src, msg=str(py))

    def test_meegle_cli_strips_proxy_by_default(self):
        """MeegleCLI 默认剥离代理环境变量直连 project.feishu.cn；meego.use_proxy=True 时保留。"""
        from plugins.triage_meego import MeegleCLI

        fake_meegle = write_executable(
            self.root / "fake_meegle_proxy_check",
            """
            import json, os
            print(json.dumps({
                "authenticated": True,
                "host": "project.feishu.cn",
                "https_proxy": os.environ.get("HTTPS_PROXY", ""),
                "http_proxy": os.environ.get("http_proxy", ""),
                "all_proxy": os.environ.get("ALL_PROXY", ""),
            }))
            """,
        )
        old_env = {k: os.environ.get(k) for k in ("HTTPS_PROXY", "http_proxy", "ALL_PROXY")}
        os.environ.update({"HTTPS_PROXY": "http://127.0.0.1:18080", "http_proxy": "http://127.0.0.1:18080", "ALL_PROXY": "socks5h://127.0.0.1:18080"})
        try:
            res_direct = MeegleCLI({}, binary=str(fake_meegle)).check_auth()
            self.assertEqual(res_direct["https_proxy"], "")
            self.assertEqual(res_direct["http_proxy"], "")
            self.assertEqual(res_direct["all_proxy"], "")

            res_proxy = MeegleCLI({"meego": {"use_proxy": True}}, binary=str(fake_meegle)).check_auth()
            self.assertEqual(res_proxy["https_proxy"], "http://127.0.0.1:18080")
            self.assertEqual(res_proxy["http_proxy"], "http://127.0.0.1:18080")
            self.assertEqual(res_proxy["all_proxy"], "socks5h://127.0.0.1:18080")
        finally:
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_triage_card_cleans_markdown_noise_and_fallbacks_to_text(self):
        """分诊卡片清洗 ## / ** / HTML 注释噪音并按动作映射色带；卡片发送失败时降级发纯文本且幂等去重。"""
        fb = pcommon.fallback_triage_summary({
            "source": "gitlab",
            "action": "@你",
            "author": "review-bot",
            "title": "Draft: docs(proposal): 方案",
            "status": "opened",
            "body": "## 审查意见 **结论**: 建议修改 <!-- note:123 --> 请确认细节",
        })
        self.assertNotIn("【规则摘要】", fb["summary"])
        self.assertNotIn("##", fb["summary"])
        self.assertNotIn("**", fb["summary"])
        self.assertNotIn("<!--", fb["summary"])

        entry = {
            "inbox_id": "I9",
            "source": "gitlab",
            "space_or_repo": "org/design",
            "ref": "org/design !567",
            "title": "Draft: [提案] 通知方案",
            "action": "@你",
            "author": "review-bot",
            "status": "opened",
            "url": "https://gitlab.example.com/org/design/-/merge_requests/567",
            "summary": fb["summary"],
            "suggestion": fb["suggestion"],
            "draft": fb["draft"],
            "degraded": True,
            "reply_hint": 'dudu tool gitlab-reply --repo org/design --iid 567 --body "收到"',
        }
        card = pcommon.build_triage_card(entry)
        self.assertEqual(card["header"]["template"], "orange")
        self.assertIn("[I9] GitLab · @你", card["header"]["title"]["content"])
        card_json = json.dumps(card, ensure_ascii=False)
        self.assertIn("https://gitlab.example.com/org/design/-/merge_requests/567", card_json)
        self.assertIn("**[Draft: 【提案】 通知方案](https://gitlab.example.com/org/design/-/merge_requests/567)**", card_json)
        self.assertNotIn("<!--", card_json)
        self.assertFalse(any(el.get("tag") == "action" for el in card["elements"]))

        class _CardFailLark:
            def __init__(self):
                self.texts = []
            def send_card(self, *_args, **_kw):
                raise RuntimeError("card send unsupported")
            def send_text(self, chat_id, body, uuid_str):
                self.texts.append((chat_id, body, uuid_str))
                return {"message_id": "om_fb_1"}

        cfg = json.loads(self.config_path.read_text(encoding="utf-8"))
        cfg["feishu"]["dm_chat_id"] = "oc_dm_test"
        lark = _CardFailLark()
        store = pcommon.TriageStateStore(self.state_dir)
        r1 = pcommon.deliver_triage_dm(cfg, self.state_dir, "k-fb-1", entry, lark=lark, store=store)
        self.assertTrue(r1["sent"])
        self.assertEqual(len(lark.texts), 1)
        self.assertIn("\n\n", lark.texts[0][1])
        # 二次投递按 delivery_key 幂等去重
        r2 = pcommon.deliver_triage_dm(cfg, self.state_dir, "k-fb-1", entry, lark=lark, store=store)
        self.assertTrue(r2["duplicate"])
        self.assertEqual(len(lark.texts), 1)

    def test_meego_triage_and_dashboard_resolve_space_and_user_names(self):
        """Meego 分诊卡与总览卡将空间 ID 和 19 位 user_key 解析为中文实体名，并保留 reply_hint 原始空间 ID。"""
        from plugins import meego_dashboard, triage_meego

        fake_meegle = write_executable(
            self.fake_bin / "fake_meegle",
            """
            import json, sys
            args = sys.argv[1:]
            params = {}
            if "--params" in args:
                params = json.loads(args[args.index("--params") + 1])
            cmd = [a for a in args if not a.startswith("-") and a not in ("json", "table", "ndjson")]
            if cmd[:2] == ["auth", "status"]:
                print(json.dumps({"authenticated": True, "host": "project.feishu.cn"}))
            elif cmd[:2] == ["mywork", "todo"]:
                print(json.dumps({"list": [{
                    "project_key": "space_demo_01",
                    "work_item_id": "9000001",
                    "title": "【PA】条件提醒切换",
                    "author": {"user_key": "1000000000000000001"},
                    "status": "重新打开",
                    "occurred_at": 1765900000000,
                }]}))
            elif cmd[:2] == ["comment", "list"]:
                print(json.dumps({"list": [{
                    "comment_id": "cm_1",
                    "creator": {"user_key": "1000000000000000001"},
                    "content": "1000000000000000001: 请 @1000000000000000001 核对 #1328 复核结论",
                    "created_at": 1765900100000,
                }]}))
            elif cmd[:2] == ["workitem", "+batch-get"]:
                print(json.dumps({"results": [{
                    "work_item_id": "9000001",
                    "data": {"work_item_name": "【PA】条件提醒切换", "work_item_status": {"name": "重新打开", "is_closed": False}},
                }]}))
            elif cmd[:2] == ["project", "search"]:
                print(json.dumps({"projects": [{"project_key": "space_demo_01", "name": "核心研发空间", "simple_name": "demo_space"}]}))
            elif cmd[:2] == ["user", "search"]:
                print(json.dumps([{"user_key": "1000000000000000001", "name_cn": "林同事"}]))
            else:
                print(json.dumps({}))
            """,
        )
        cfg = json.loads(self.config_path.read_text(encoding="utf-8"))
        cfg["meego"] = {"spaces": ["space_demo_01"], "space_slug": "demo_space"}
        cfg["paths"]["meegle"] = str(fake_meegle)
        cfg["owner"]["meego_user_key"] = "9999999999999999999"
        self.write_config(cfg)

        res = triage_meego.run_triage(config_path=self.config_path, state_base=self.state_dir, meegle_bin=str(fake_meegle), dry_run=True)
        self.assertEqual(len(res["items"]), 1)
        item = res["items"][0]
        self.assertEqual(item["notify_mode"], "reminder")
        self.assertEqual(item["space_or_repo"], "核心研发空间")
        self.assertEqual(item["author"], "林同事")
        self.assertIn("林同事", item["summary"])
        self.assertNotIn("1000000000000000001", item["summary"])
        card_json = json.dumps(item["dm_card"], ensure_ascii=False)
        self.assertIn("**空间**：核心研发空间", card_json)
        self.assertIn("**触发人**：林同事", card_json)
        self.assertIn("林同事：", card_json)
        self.assertEqual(item["reply_hint"], "")
        self.assertNotIn("回复草稿", card_json)
        self.assertNotIn("外发命令", card_json)
        self.assertNotIn("meego-reply", card_json)

        # 向后兼容：显式 full 模式仍保留原始空间 ID 的 reply_hint
        res_full = triage_meego.run_triage(
            config_path=self.config_path, state_base=self.state_dir, meegle_bin=str(fake_meegle),
            dry_run=True, notify_mode="full",
        )
        self.assertEqual(res_full["items"][0]["notify_mode"], "full")
        self.assertIn("--space space_demo_01 --work-item-id 9000001", res_full["items"][0]["reply_hint"])

        dash = meego_dashboard.collect_meego_data(config_path=self.config_path, state_base=self.state_dir, meegle_bin=str(fake_meegle))
        self.assertEqual(dash["items"][0]["space_name"], "核心研发空间")
        self.assertEqual(dash["items"][0]["latest_comment"]["author"], "林同事")
        self.assertIn("林同事", meego_dashboard.format_meego_text(dash))
        self.assertIn("空间：核心研发空间", meego_dashboard.format_meego_text(dash))

        # 兜底：当 project/user search 失败时优雅回退原编号不崩溃
        cli = triage_meego.MeegleCLI(cfg, binary=str(fake_meegle))
        with patch.object(cli, "call", side_effect=pcommon.PluginError("unsupported")):
            self.assertEqual(cli.resolve_spaces(["space_demo_01"]), {})
            self.assertEqual(cli.resolve_users(["1000000000000000001"]), {})

    def test_meego_newly_entered_todo_skips_ancient_comments_merges_single_card_and_preserves_limit_overflow(self):
        """已初始化后新入待办：屏蔽陈年旧评论、过滤空评论、同单合并为 1 卡，limit 截断不吞未发评论游标。"""
        base_ts = 1797860000.0
        clk = FakeClock(base_ts)
        space = "space_demo_01"
        meego_data = self.root / "meego_burst_data.json"
        meego_writes = self.root / "meego_burst_writes.jsonl"
        meego_data.write_text(json.dumps({"todos": [], "workitems": {}, "comments": {}}, ensure_ascii=False), encoding="utf-8")
        fake_meegle = _make_fake_meegle(self.fake_bin, meego_data, meego_writes)
        self._gitlab_cfg("http://127.0.0.1:1")

        # 1) 基线初始化
        base_res = triage_meego.run_triage(
            config_path=self.config_path, state_base=self.state_dir, meegle_bin=str(fake_meegle),
            init_baseline=True, clock=clk,
        )
        self.assertEqual(base_res["baseline_marked"], 0)

        # 2) T0 + 10 分钟新增两张首次入待办的工单，均含 5 条 10 天前旧评论、1 条空正文无附件评论、2 条刚发的结单评论
        clk.advance(600.0)
        old_ms = int((base_ts - 10 * 86400) * 1000)
        empty_ms = int((base_ts + 500) * 1000)
        recent1_ms = int((base_ts + 540) * 1000)
        recent2_ms = int((base_ts + 550) * 1000)

        def _ticket_comments(prefix, author_name):
            rows = [
                {
                    "comment_id": f"{prefix}-old-{i}",
                    "creator": {"user_key": "uk_col", "name_cn": author_name},
                    "content": f"十天前的旧排查记录 {i}",
                    "created_at": old_ms + i * 1000,
                }
                for i in range(1, 6)
            ]
            rows.extend([
                {
                    "comment_id": f"{prefix}-empty",
                    "creator": {"user_key": "uk_col", "name_cn": author_name},
                    "content": "",
                    "file_url": "",
                    "created_at": empty_ms,
                },
                {
                    "comment_id": f"{prefix}-new-1",
                    "creator": {"user_key": "uk_col", "name_cn": author_name},
                    "content": "已修复并合入测试环境",
                    "created_at": recent1_ms,
                },
                {
                    "comment_id": f"{prefix}-new-2",
                    "creator": {"user_key": "uk_col", "name_cn": author_name},
                    "content": "请帮忙验收确认",
                    "created_at": recent2_ms,
                },
            ])
            return rows

        meego_data.write_text(json.dumps({
            "todos": [
                {"todo_id": "td-a", "project_key": space, "work_item_id": "9000003", "title": "工单 A", "status": "已解决", "occurred_at": recent2_ms},
                {"todo_id": "td-b", "project_key": space, "work_item_id": "9000004", "title": "工单 B", "status": "已解决", "occurred_at": recent2_ms},
            ],
            "workitems": {
                f"{space}:9000003": {"work_item_attribute": {"work_item_id": "9000003", "work_item_name": "工单 A", "work_item_status": "已解决"}},
                f"{space}:9000004": {"work_item_attribute": {"work_item_id": "9000004", "work_item_name": "工单 B", "work_item_status": "已解决"}},
            },
            "comments": {
                f"{space}:9000003": _ticket_comments("a", "张同事"),
                f"{space}:9000004": _ticket_comments("b", "李同事"),
            },
        }, ensure_ascii=False), encoding="utf-8")

        # 3) 首轮 limit=1：仅发 1 张合并卡（工单 A），绝不刷旧评论，空评论被过滤
        r1 = triage_meego.run_triage(
            config_path=self.config_path, state_base=self.state_dir, meegle_bin=str(fake_meegle),
            limit=1, clock=clk,
        )
        self.assertEqual(r1["count"], 1)
        it1 = r1["items"][0]
        self.assertEqual(it1["wid"], "9000003")
        self.assertEqual(it1["action"], "新待办")
        self.assertEqual(it1["author"], "张同事")
        self.assertIn("已修复并合入测试环境", it1["summary"])
        self.assertIn("请帮忙验收确认", it1["summary"])
        self.assertNotIn("十天前的旧排查记录", it1["summary"])
        self.assertEqual(len(self.read_lark_store().get("sent_messages") or []), 1)

        # 4) 次轮 limit=20：被截断的工单 B 仍完整保留 2 条近期结单评论并合并发 1 卡，仍不拉旧评论
        clk.advance(600.0)
        r2 = triage_meego.run_triage(
            config_path=self.config_path, state_base=self.state_dir, meegle_bin=str(fake_meegle),
            limit=20, clock=clk,
        )
        self.assertEqual(r2["count"], 1)
        it2 = r2["items"][0]
        self.assertEqual(it2["wid"], "9000004")
        self.assertEqual(it2["author"], "李同事")
        self.assertIn("已修复并合入测试环境", it2["summary"])
        self.assertIn("请帮忙验收确认", it2["summary"])
        self.assertNotIn("十天前的旧排查记录", it2["summary"])
        self.assertEqual(len(self.read_lark_store().get("sent_messages") or []), 2)

        # 5) 三轮运行：全部幂等去重
        clk.advance(600.0)
        r3 = triage_meego.run_triage(
            config_path=self.config_path, state_base=self.state_dir, meegle_bin=str(fake_meegle),
            limit=20, clock=clk,
        )
        self.assertEqual(r3["count"], 0)
        self.assertEqual(len(self.read_lark_store().get("sent_messages") or []), 2)

    def test_deepseek_summary_reads_keychain_when_env_stripped(self):
        """环境变量剥离且未配 api_key_file 时，摘要自动回退读取 macOS 钥匙串并携带 User-Agent。"""
        import subprocess

        captured = {}

        def handler(req):
            captured["auth"] = req["headers"].get("authorization")
            captured["ua"] = req["headers"].get("user-agent")
            return 200, {
                "choices": [{
                    "message": {
                        "content": '{"summary": "钥匙串摘要成功", "suggestion": "请验收", "draft": "收到，我来验收。"}',
                    },
                }],
            }, {}

        sample_item = {
            "source": "meego", "action": "新待办", "ref": "#9000002",
            "title": "待验收问题", "status": "已解决", "author": "李同事",
            "body": "已修复请验收",
        }
        with _StubHTTPServer(handler) as srv:
            cfg = json.loads(json.dumps(self.default_cfg))
            cfg["dsh"] = {"model": "deepseek-v4.1-flash-1214", "base_url": f"{srv.base_url}/v1", "api_key_env": "UNSET_KEY_VAR", "api_key_file": ""}
            cfg["relay"] = {"keychain_items": {"deepseek": "dudu-core.deepseek"}}
            fake_sec = subprocess.CompletedProcess(["/usr/bin/security"], 0, stdout="sk-keychain-triage\n", stderr="")
            with patch.dict(os.environ, {"DUDU_DISABLE_KEYCHAIN": "0", "USER": "testuser"}, clear=False):
                os.environ.pop("DEEPSEEK_API_KEY", None)
                os.environ.pop("RELAY_API_KEY", None)
                with patch("dudu_core.backends.dsh.sys.platform", "darwin"), patch("dudu_core.backends.dsh.subprocess.run", return_value=fake_sec) as mrun:
                    res = pcommon.summarize_with_deepseek(sample_item, cfg)

        self.assertFalse(res["degraded"])
        self.assertEqual(res["provider"], "deepseek")
        self.assertEqual(res["summary"], "钥匙串摘要成功")
        self.assertEqual(captured.get("auth"), "Bearer sk-keychain-triage")
        self.assertEqual(captured.get("ua"), "dudu-core-triage/1.0")
        self.assertTrue(any("dudu-core.deepseek" in a for a in mrun.call_args[0][0]))

    def test_triage_pure_reminder_mode_skips_deepseek_and_supports_config_and_cli_switches(self):
        """纯提醒模式：Meego 默认零 LLM 调用且隐去建议/草稿/外发命令；GitLab 默认完整并兼容切换；敏感键受保护。"""
        from dudu_core.config import ConfigError, set_config_value

        base_ref = {"gl_url": "", "dsh_url": ""}
        dsh_hits = []

        def dsh_handler(req):
            dsh_hits.append(req["path"])
            return 200, {
                "choices": [{
                    "message": {
                        "content": '{"summary": "模型生成摘要", "suggestion": "模型建议动作", "draft": "模型回复草稿"}',
                    },
                }],
            }, {}

        def gl_handler(req):
            base = base_ref["gl_url"]
            if req["path"] == "/api/v4/todos":
                return 200, [{
                    "id": 901,
                    "action_name": "mentioned",
                    "target_type": "MergeRequest",
                    "target_url": f"{base}/org/core/-/merge_requests/42#note_1",
                    "body": "麻烦看下这里的边界处理",
                    "created_at": "2026-12-16T08:00:00Z",
                    "author": {"name": "赵同事", "username": "zhaocol"},
                    "project": {"path_with_namespace": "org/core"},
                    "target": {"iid": 42, "title": "边界条件修复", "state": "opened"},
                }], {"X-Next-Page": ""}
            if req["path"].endswith("/notes"):
                return 200, [], {}
            if "/merge_requests/" in req["path"]:
                return 200, {"iid": 42, "state": "opened", "merged_at": None}, {}
            return 404, {}, {}

        meego_data = self.root / "meego_rem_data.json"
        meego_writes = self.root / "meego_rem_writes.jsonl"
        meego_data.write_text(json.dumps({
            "todos": [{
                "todo_id": "td-r1",
                "project_key": "perception",
                "work_item_id": "5001",
                "title": "纯提醒测试单",
                "status": "待处理",
                "created_at": "2026-12-16T09:00:00Z",
            }],
            "workitems": {
                "perception:5001": {
                    "work_item_attribute": {"work_item_id": "5001", "work_item_name": "纯提醒测试单", "work_item_status": "待处理"},
                    "work_item_fields": [{"field_key": "description", "value": "客观工单描述内容"}],
                },
            },
            "comments": {
                "perception:5001": [{
                    "comment_id": "cm-r1",
                    "creator": {"user_key": "uk_col", "name_cn": "孙同事"},
                    "content": "@测试用户 请核对日志时间窗",
                    "created_at": "2026-12-16T09:05:00Z",
                }],
            },
        }, ensure_ascii=False), encoding="utf-8")
        fake_meegle = _make_fake_meegle(self.fake_bin, meego_data, meego_writes)

        # build_reminder_summary 边界：去重作者前缀、跨作者回退 recent_comments、排除本人评论、空正文兜底
        s_dup = pcommon.build_reminder_summary({
            "source": "meego", "action": "新评论", "author": "孙同事", "body": "孙同事：已经补充日志",
        })
        self.assertEqual(s_dup["summary"], "孙同事：已经补充日志")
        self.assertEqual(s_dup["suggestion"], "")
        self.assertEqual(s_dup["draft"], "")
        self.assertTrue(s_dup["reminder_only"])
        s_rc = pcommon.build_reminder_summary({
            "source": "gitlab", "action": "新待办", "author": "Alice", "body": "",
            "recent_comments": [{"author": "Bob", "text": "请补边界测试"}],
        })
        self.assertEqual(s_rc["summary"], "Bob：请补边界测试")
        self.assertNotIn("Alice", s_rc["summary"])
        s_rc_excl = pcommon.build_reminder_summary({
            "source": "meego", "action": "新待办", "author": "Alice", "status": "处理中", "body": "",
            "recent_comments": [
                {"author": "测试用户", "author_key": "uk_owner_1", "text": "本人旧评论"},
                {"author": "王同事", "text": "他人最新评论"},
            ],
        }, exclude_authors={"uk_owner_1", "测试用户"})
        self.assertEqual(s_rc_excl["summary"], "王同事：他人最新评论")
        s_empty = pcommon.build_reminder_summary({
            "source": "meego", "action": "新待办", "author": "周同事", "status": "处理中", "body": "",
        })
        self.assertIn("周同事 触发「新待办」（状态：处理中）", s_empty["summary"])
        # _is_comment_like_entry 对无正文的 gitlab @你 不误标「原评论摘录」
        empty_mention_card = pcommon.build_triage_card({
            "inbox_id": "I7", "source": "gitlab", "event_type": "gitlab.mentioned",
            "title": "无正文提及", "action": "@你", "author": "Alice",
            "summary": "Alice 触发「@你」，请打开原链查看详情。", "reminder_only": True,
        })
        self.assertIn("**客观摘要**", json.dumps(empty_mention_card, ensure_ascii=False))
        # 非法 mode / 非 bool reminder_only 必须显式报错
        for bad_kwargs in (
            {"mode": ""},
            {"mode": "   "},
            {"reminder_only": "false"},
            {"cfg": {"gitlab": {"reminder_only": "true"}}},
            {"cfg": {"meego": {"reminder_only": 1}}},
        ):
            with self.assertRaises(pcommon.PluginError, msg=str(bad_kwargs)):
                pcommon.resolve_triage_notify_mode(
                    "gitlab" if "gitlab" in str(bad_kwargs) else "meego",
                    bad_kwargs.get("cfg"),
                    mode=bad_kwargs.get("mode"),
                    reminder_only=bad_kwargs.get("reminder_only"),
                )

        with _StubHTTPServer(dsh_handler) as dsh_srv, _StubHTTPServer(gl_handler) as gl_srv:
            base_ref["gl_url"] = gl_srv.base_url
            base_ref["dsh_url"] = dsh_srv.base_url
            self._gitlab_cfg(gl_srv.base_url)
            cfg = json.loads(self.config_path.read_text(encoding="utf-8"))
            cfg["dsh"] = {"model": "deepseek-chat", "base_url": f"{dsh_srv.base_url}/v1", "api_key_env": "TEST_DSH_KEY"}
            self.write_config(cfg)

            with patch.dict(os.environ, {"TEST_DSH_KEY": "sk-test-reminder"}, clear=False):
                # 1) Meego 默认 CLI 运行：零 DeepSeek 调用、无建议/草稿/外发命令
                buf = io.StringIO()
                with patch("sys.stdout", buf):
                    rc = triage_meego.main([
                        "--config", str(self.config_path), "--state", str(self.state_dir),
                        "--meegle-bin", str(fake_meegle), "--dry-run", "--json",
                    ])
                self.assertEqual(rc, 0)
                rep_m = json.loads(buf.getvalue())
                self.assertEqual(rep_m["notify_mode"], "reminder")
                self.assertEqual(len(dsh_hits), 0)
                it_m = rep_m["items"][0]
                self.assertEqual(it_m["provider"], "excerpt")
                self.assertEqual(it_m["suggestion"], "")
                self.assertEqual(it_m["draft"], "")
                self.assertEqual(it_m["reply_hint"], "")
                self.assertNotIn("模型建议动作", it_m["dm_text"])
                self.assertNotIn("回复草稿", json.dumps(it_m["dm_card"], ensure_ascii=False))
                self.assertNotIn("外发命令", json.dumps(it_m["dm_card"], ensure_ascii=False))
                self.assertIn("请核对日志时间窗", it_m["dm_text"])

                # 2) 参数冲突必须报错（含 --mode full --reminder-only 与互斥参数 --reminder-only --full）
                for bad_flags in (["--mode", "full", "--reminder-only"], ["--reminder-only", "--full"]):
                    err_buf = io.StringIO()
                    with patch("sys.stderr", err_buf):
                        try:
                            rc_bad = triage_meego.main([
                                "--config", str(self.config_path), "--state", str(self.state_dir),
                                "--meegle-bin", str(fake_meegle), *bad_flags, "--dry-run",
                            ])
                        except SystemExit as exc:
                            rc_bad = exc.code
                    self.assertNotEqual(rc_bad, 0, msg=bad_flags)

                # 2b) CLI --full 显式切到完整模式调用 DeepSeek
                mbuf_full = io.StringIO()
                with patch("sys.stdout", mbuf_full):
                    rc_mf = triage_meego.main([
                        "--config", str(self.config_path), "--state", str(self.state_dir),
                        "--meegle-bin", str(fake_meegle), "--full", "--dry-run", "--json",
                    ])
                self.assertEqual(rc_mf, 0)
                rep_cli_full = json.loads(mbuf_full.getvalue())
                self.assertEqual(rep_cli_full["notify_mode"], "full")
                self.assertEqual(len(dsh_hits), 1)
                self.assertIn("meego-reply", rep_cli_full["items"][0]["reply_hint"])

                # 2c) reminder_only=False 覆盖 notify_mode="reminder"
                cfg_rf = json.loads(self.config_path.read_text(encoding="utf-8"))
                cfg_rf["meego"]["notify_mode"] = "reminder"
                cfg_rf["meego"]["reminder_only"] = False
                self.write_config(cfg_rf)
                rep_rf = triage_meego.run_triage(
                    config_path=self.config_path, state_base=self.state_dir,
                    meegle_bin=str(fake_meegle), dry_run=True,
                )
                self.assertEqual(rep_rf["notify_mode"], "full")
                self.assertEqual(len(dsh_hits), 2)
                cfg_rf["meego"].pop("reminder_only", None)
                self.write_config(cfg_rf)

                # 3) Meego 显式配置 meego.notify_mode="full" 恢复调用 DeepSeek 与完整展示
                res_set = set_config_value("meego.notify_mode", "full", path=self.config_path)
                self.assertEqual(res_set["new_value"], "full")
                rep_m_full = triage_meego.run_triage(
                    config_path=self.config_path, state_base=self.state_dir,
                    meegle_bin=str(fake_meegle), dry_run=True,
                )
                self.assertEqual(rep_m_full["notify_mode"], "full")
                self.assertEqual(len(dsh_hits), 3)
                self.assertIn("模型建议动作", rep_m_full["items"][0]["dm_text"])
                self.assertIn("模型回复草稿", rep_m_full["items"][0]["dm_text"])
                self.assertIn("meego-reply", rep_m_full["items"][0]["reply_hint"])

                # 3b) reminder_only=True 优先级高于 notify_mode="full"，且 dry_run=False 落盘 notify_mode/reminder_only
                cfg2 = json.loads(self.config_path.read_text(encoding="utf-8"))
                cfg2["meego"]["reminder_only"] = True
                self.write_config(cfg2)
                rep_m_ovr = triage_meego.run_triage(
                    config_path=self.config_path, state_base=self.state_dir,
                    meegle_bin=str(fake_meegle), dry_run=False,
                )
                self.assertEqual(rep_m_ovr["notify_mode"], "reminder")
                self.assertEqual(len(dsh_hits), 3)
                st_m = json.loads((self.state_dir / "plugins" / "triage_state.json").read_text(encoding="utf-8"))
                saved_m = st_m["items"][rep_m_ovr["items"][0]["inbox_id"]]
                self.assertEqual(saved_m["notify_mode"], "reminder")
                self.assertTrue(saved_m["reminder_only"])

                # 4) GitLab 默认保持完整模式，CLI --reminder-only 与配置开关均可切至纯提醒
                rep_g_full = triage_gitlab.run_triage(
                    config_path=self.config_path, state_base=self.state_dir, dry_run=True,
                )
                self.assertEqual(rep_g_full["notify_mode"], "full")
                self.assertEqual(len(dsh_hits), 4)
                self.assertIn("gitlab-reply", rep_g_full["items"][0]["reply_hint"])

                gbuf = io.StringIO()
                with patch("sys.stdout", gbuf):
                    rc_g = triage_gitlab.main([
                        "--config", str(self.config_path), "--state", str(self.state_dir),
                        "--reminder-only", "--dry-run", "--json",
                    ])
                self.assertEqual(rc_g, 0)
                rep_g_rem = json.loads(gbuf.getvalue())
                self.assertEqual(rep_g_rem["notify_mode"], "reminder")
                self.assertEqual(len(dsh_hits), 4)
                self.assertEqual(rep_g_rem["items"][0]["reply_hint"], "")
                for rendered_g in (rep_g_rem["items"][0]["dm_text"], json.dumps(rep_g_rem["items"][0]["dm_card"], ensure_ascii=False)):
                    self.assertNotIn("建议", rendered_g)
                    self.assertNotIn("回复草稿", rendered_g)
                    self.assertNotIn("外发命令", rendered_g)
                    self.assertNotIn("gitlab-reply", rendered_g)

                # GitLab 互斥参数冲突校验
                with patch("sys.stderr", io.StringIO()):
                    try:
                        rc_gb = triage_gitlab.main([
                            "--config", str(self.config_path), "--state", str(self.state_dir),
                            "--reminder-only", "--full", "--dry-run",
                        ])
                    except SystemExit as exc:
                        rc_gb = exc.code
                self.assertNotEqual(rc_gb, 0)

                set_config_value("gitlab.notify_mode", "reminder", path=self.config_path)
                rep_g_cfg_rem = triage_gitlab.run_triage(
                    config_path=self.config_path, state_base=self.state_dir, dry_run=False,
                )
                self.assertEqual(rep_g_cfg_rem["notify_mode"], "reminder")
                self.assertEqual(len(dsh_hits), 4)
                st_g = json.loads((self.state_dir / "plugins" / "triage_state.json").read_text(encoding="utf-8"))
                saved_g = st_g["items"][rep_g_cfg_rem["items"][0]["inbox_id"]]
                self.assertEqual(saved_g["notify_mode"], "reminder")
                self.assertTrue(saved_g["reminder_only"])

        # 5) 安全护栏：敏感执行/代理/身份/链接/监控键不可经 set_config_value 越权篡改
        for bad_key, bad_val in (
            ("meego.cli", "/tmp/evil"),
            ("meego.profile", "evil"),
            ("meego.use_proxy", True),
            ("meego.owner_key", "999"),
            ("meego.owner_name", "evil"),
            ("meego.overview_url", "https://evil.example.com"),
            ("meego.space_slug", "../../evil"),
            ("meego.watch", 123),
            ("gitlab.use_proxy", True),
            ("gitlab.design_preview_prefix", "/evil"),
            ("gitlab.design_repos", ["evil/repo"]),
            ("gitlab.review_bots", ["evil-bot"]),
            ("gitlab.owner_usernames", ["alice"]),
            ("gitlab.owner_names", ["Alice"]),
        ):
            with self.assertRaises(ConfigError, msg=bad_key):
                set_config_value(bad_key, bad_val, path=self.config_path)


if __name__ == "__main__":
    unittest.main()
