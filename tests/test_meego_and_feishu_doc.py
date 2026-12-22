"""Meego 实时只读查询（meego_query）与飞书文档只读读取（feishu_doc_read）单元测试。"""
import json
import sys
import unittest
from unittest import mock

from dudu_core.config import ConfigError, is_protected_key, load_config, validate_config
from dudu_core.loop import Kernel
from dudu_core.runner import build_prompt
from dudu_core.social_fast import fast_social_triage
from plugins import feishu_doc_read, meego_query
from tests.helpers import IsolatedDuduTestCase


class TestMeegoQueryAndFeishuDocRead(IsolatedDuduTestCase):
    def setUp(self):
        super().setUp()
        self.cfg = json.loads(json.dumps(self.default_cfg))
        self.cfg["owner"]["open_id"] = "ou_owner_test"
        self.cfg["feishu"]["dm_chat_id"] = "oc_dm_test"
        self.cfg["feishu_docs"] = {"profile": "test_prof", "identity": "user", "max_chars": 8000, "lark_cli": ""}
        self.write_config(self.cfg)

    def test_config_protection_and_validation(self):
        for k in ("feishu_docs", "feishu_docs.profile", "feishu_docs.max_chars"):
            self.assertTrue(is_protected_key(k), k)
        good = load_config(self.config_path)
        good["feishu"]["social_groups"] = {
            "oc_s1": {"role": "交际花", "allowed_tools": ["meego-query", "feishu-doc-read"], "allowed_wiki_spaces": ["749167"]}
        }
        self.assertTrue(validate_config(good))
        for bad in (
            {**good, "feishu_docs": {**good["feishu_docs"], "identity": "invalid"}},
            {**good, "feishu_docs": {**good["feishu_docs"], "max_chars": 0}},
            {**good, "feishu": {**good["feishu"], "social_groups": {"oc_s1": {"role": "交际花", "allowed_wiki_spaces": "bad"}}}},
        ):
            with self.assertRaises(ConfigError):
                validate_config(bad)

    def test_meego_query_by_assignee_and_detail_and_ambiguous_users(self):
        captured_mql = []

        class FakeCli:
            def call(self, command, params=None, *, flags=()):
                if command == ("project", "search"):
                    return {"projects": [{"project_key": "pk1", "name": "核心研发空间", "simple_name": "demo_space"}]}
                if command == ("user", "search"):
                    uk = (params or {}).get("user_keys") or []
                    if uk == ["同名"]:
                        return {"users": [{"user_key": "101", "name_cn": "王某", "email": "a@x.com"}, {"user_key": "102", "name_cn": "王某2", "email": "b@x.com"}]}
                    return {"users": [{"user_key": "9000000000000000001", "name_cn": "陈某", "email": "cm@x.com"}]}
                if command == ("workitem", "query"):
                    captured_mql.append((params or {}).get("mql"))
                    return {
                        "list": [{"count": 42}],
                        "data": {"1": [{
                            "moql_field_list": [
                                {"key": "work_item_id", "value": {"long_value": 9000005}},
                                {"key": "name", "value": {"string_value": "端侧提示异常'测试"}},
                                {"key": "work_item_status", "value": {"key_label_value_list": [{"label": "开始"}]}},
                                {"key": "priority", "value": {"key_label_value": {"label": "P1"}}},
                                {"key": "current_status_operator", "value": {"user_value_list": [{"name_cn": "陈某"}]}},
                                {"key": "updated_at", "value": {"timestamp": 1797494400000}},
                            ]
                        }]},
                    }
                if command == ("workitem", "get"):
                    return {
                        "work_item_attribute": {
                            "work_item_name": "语音播报延迟",
                            "work_item_type_key": "issue",
                            "owned_project": {"name": "核心研发空间", "simple_name": "demo_space"},
                            "work_item_status": {"label": "待修复"},
                            "role_members": [{"name": "经办人", "members": [{"key": "9000000000000000001", "name": "陈某"}]}],
                            "update_time": "2026-12-17T17:00:00+08:00",
                        },
                        "work_item_fields": [{"field_key": "description", "value": "关联负责人 9000000000000000001 已确认复现"}],
                    }
                raise AssertionError(command)

            def comments(self, space, wid):
                return [{"operator": "9000000000000000001", "content": "明天修复 9000000000000000001"}]

            def resolve_spaces(self, spaces, cache=None):
                return {}

            def resolve_users(self, user_keys, cache=None):
                return {"9000000000000000001": "陈某"}

        cli = FakeCli()
        ns_q = meego_query.build_parser().parse_args(["--action", "query", "--assignee", "陈某", "--keyword", "test'quote_100%", "--priority", "p1"])
        out_q, txt_q = meego_query.action_query(ns_q, cfg=load_config(self.config_path), cli=cli)
        self.assertEqual(out_q["total_count"], 42)
        self.assertIn("共 42 条", txt_q)
        self.assertIn("#9000005", txt_q)
        self.assertIn("https://project.feishu.cn/demo_space/issue/detail/9000005", txt_q)
        self.assertIn("<id:9000000000000000001>", captured_mql[0])
        self.assertIn("test\\'quote\\_100\\%", captured_mql[0])
        self.assertIn("`是否完成` = false", captured_mql[0])

        ns_amb = meego_query.build_parser().parse_args(["--action", "query", "--assignee", "同名"])
        with self.assertRaises(meego_query.PluginError) as ctx:
            meego_query.action_query(ns_amb, cfg=load_config(self.config_path), cli=cli)
        self.assertIn("多位候选人", str(ctx.exception))

        ns_d = meego_query.build_parser().parse_args(["--action", "detail", "--id", "9000005"])
        _, txt_d = meego_query.action_detail(ns_d, cfg=load_config(self.config_path), cli=cli)
        self.assertIn("语音播报延迟", txt_d)
        self.assertIn("陈某: 明天修复 陈某", txt_d)
        self.assertNotIn("9000000000000000001", txt_d)

    def test_feishu_doc_read_url_guard_whitelist_and_truncation(self):
        with self.assertRaises(feishu_doc_read.PluginError):
            feishu_doc_read.validate_doc_locator("https://evil.example.com/docx/abc")

        def fake_lark(cli_bin, args_list, *, profile="", timeout=25):
            if args_list[:2] == ["drive", "+inspect"]:
                return {"title": "OS架构说明", "obj_type": "wiki", "obj_token": "doxcn123", "space_id": "sp_company_1"}
            if args_list[:2] == ["docs", "+fetch"]:
                return {"markdown": "# 架构\n" + ("内容段落。" * 300)}
            raise AssertionError(args_list)

        cfg = load_config(self.config_path)
        with mock.patch.object(feishu_doc_read, "_run_lark_json", side_effect=fake_lark):
            with self.assertRaises(feishu_doc_read.AuthError):
                feishu_doc_read.read_feishu_doc(
                    url="https://foo.feishu.cn/wiki/wikcn123",
                    allowed_wiki_spaces=["sp_other"],
                    cfg=cfg,
                    cli_bin="/usr/bin/true",
                )
            out_ok, txt_ok = feishu_doc_read.read_feishu_doc(
                url="https://foo.feishu.cn/wiki/wikcn123",
                allowed_wiki_spaces=["sp_company_1"],
                max_chars=500,
                cfg=cfg,
                cli_bin="/usr/bin/true",
            )
            self.assertTrue(out_ok["truncated"])
            self.assertIn("OS架构说明", txt_ok)
            self.assertIn("已截断", txt_ok)

    def test_social_ipc_doc_guards_and_prompts(self):
        tools_p = self.state_dir / "tools.json"
        tools_p.write_text(json.dumps({
            "meego-query": {"name": "meego-query", "command": [sys.executable, "plugins/meego_query.py"], "cwd": str(self.root), "needs_credentials": True, "outward": False},
            "feishu-doc-read": {"name": "feishu-doc-read", "command": [sys.executable, "plugins/feishu_doc_read.py"], "cwd": str(self.root), "needs_credentials": True, "outward": False},
        }, ensure_ascii=False), encoding="utf-8")

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False) as kernel:
            auth = {
                "role": "交际花", "is_social": True,
                "social_policy": {"allowed_tools": ["meego-query", "feishu-doc-read"], "allowed_wiki_spaces": ["sp_1", "sp_2"]},
            }
            for bad_flag in ("--config=/tmp/x", "--conf=/tmp/x", "--allowed-wiki-spaces=*", "--profile", "--lark-cli", "--u=https://evil.example/x"):
                with self.assertRaises(PermissionError):
                    kernel._ipc_tool_plan({"name": "feishu-doc-read", "args": ["--url", "https://a.feishu.cn/docx/1", bad_flag, "x"]}, auth)

            # fail-closed when allowed_wiki_spaces is empty and allow_all_feishu_docs is not True
            auth_empty_wl = {"role": "交际花", "is_social": True, "social_policy": {"allowed_tools": ["feishu-doc-read"], "allowed_wiki_spaces": []}}
            with self.assertRaises(PermissionError):
                kernel._ipc_tool_plan({"name": "feishu-doc-read", "args": ["--url", "https://a.feishu.cn/docx/1"]}, auth_empty_wl)

            with mock.patch.object(kernel.tools, "_execute_proxied", return_value={"mode": "proxied", "returncode": 0, "stdout": "ok"}) as mp:
                plan = kernel._ipc_tool_plan({"name": "feishu-doc-read", "args": ["--url", "https://a.feishu.cn/docx/1"]}, auth)
                self.assertEqual(plan["mode"], "proxied")
                argv_called = mp.call_args[0][1]
                self.assertIn("--allowed-wiki-spaces", argv_called)
                self.assertIn("sp_1,sp_2", argv_called)

            auth_opt_in = {"role": "交际花", "is_social": True, "social_policy": {"allowed_tools": ["feishu-doc-read"], "allowed_wiki_spaces": [], "allow_all_feishu_docs": True}}
            with mock.patch.object(kernel.tools, "_execute_proxied", return_value={"mode": "proxied", "returncode": 0, "stdout": "ok"}):
                plan_all = kernel._ipc_tool_plan({"name": "feishu-doc-read", "args": ["--url", "https://a.feishu.cn/docx/1"]}, auth_opt_in)
                self.assertEqual(plan_all["mode"], "proxied")

            # plugin allow_abbrev=False rejects --conf
            with self.assertRaises(SystemExit):
                feishu_doc_read.build_parser().parse_args(["--url", "https://a.feishu.cn/docx/1", "--conf", "/tmp/evil.json"])
            with self.assertRaises(SystemExit):
                meego_query.build_parser().parse_args(["--conf", "/tmp/evil.json"])

            # TriageStateStore() path regression (#13)
            from plugins.common import TriageStateStore
            st_obj = TriageStateStore()
            self.assertTrue(str(st_obj.path).endswith("/plugins/triage_state.json"))
            self.assertNotIn("triage_state.json/plugins/", str(st_obj.path))

        prompt = build_prompt(
            {"name": "交际花"},
            {"id": "L2", "text": "查缺陷和文档", "is_social": True, "social_policy": {"allowed_tools": ["meego-query", "feishu-doc-read"]}},
            (self.root / "ROLE.md", self.root / "MEMORY.md", self.root / "HANDOFF.md"),
            registered_tools=[],
        )
        self.assertIn("meego-query", prompt)
        self.assertIn("feishu-doc-read", prompt)

        with mock.patch("dudu_core.social_fast.resolve_relay_endpoint", return_value=("http://127.0.0.1:9/v1", "k", "m")):
            captured = {}

            class _FakeResp:
                def __enter__(self):
                    return self
                def __exit__(self, *a):
                    return False
                def read(self, size=-1):
                    raw = json.dumps({"choices": [{"message": {"content": '{"action":"ack_and_think","category":"serious","persona":"正经","text":"收到，我帮你查下数据，马上回。"}'}}]}).encode("utf-8")
                    return raw if size is None or size < 0 else raw[:size]

            def _fake_open(req, timeout=8.0):
                captured["body"] = json.loads(req.data.decode("utf-8"))
                return _FakeResp()

            with mock.patch("urllib.request.build_opener") as mbo:
                mbo.return_value.open.side_effect = _fake_open
                res = fast_social_triage(cfg=self.cfg, message="陈某还有多少缺陷未处理")
                self.assertEqual(res["action"], "ack_and_think")
                self.assertIn("多少缺陷未处理", captured["body"]["messages"][0]["content"])


if __name__ == "__main__":
    unittest.main()
