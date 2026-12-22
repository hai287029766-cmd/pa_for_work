"""脱敏定位、高德生活服务插件（life_lbs）与通用只读 MCP 桥接（mcp_bridge）单元测试。"""
import http.server
import json
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

from dudu_core.config import ConfigError, is_protected_key, load_config, validate_config
from dudu_core.loop import Kernel
from dudu_core.runner import build_prompt
from dudu_core.social_fast import fast_social_triage
from plugins import life_lbs, mcp_bridge
from tests.helpers import IsolatedDuduTestCase, write_executable


class TestLifeLbsAndMcpBridge(IsolatedDuduTestCase):
    def setUp(self):
        super().setUp()
        self.key_file = self.root / "amap.key"
        self.key_file.write_text("dummy_amap_key_for_test_only\n", encoding="utf-8")
        self.cfg = json.loads(json.dumps(self.default_cfg))
        self.cfg["owner"]["open_id"] = "ou_owner_test"
        self.cfg["feishu"]["dm_chat_id"] = "oc_dm_test"
        self.cfg["amap"] = {"api_key_env": "AMAP_API_KEY", "api_key_file": str(self.key_file)}
        self.cfg["location"] = {"mode": "blurred", "default_city": "", "default_coords": "", "helper_bin": ""}
        self.write_config(self.cfg)

    def test_config_protection_and_mcp_validation(self):
        for k in ("amap.api_key_file", "amap.api_key_env", "location", "location.mode", "mcp_servers", "mcp_servers.12306"):
            self.assertTrue(is_protected_key(k), k)

        good = load_config(self.config_path)
        good["mcp_servers"] = {
            "12306": {"transport": "stdio", "command": ["npx", "-y", "12306-mcp"], "timeout_seconds": 30},
            "variflight": {"transport": "http", "url": "https://ai.variflight.com/servers/aviation/mcp", "headers": {"Accept": "application/json"}},
        }
        good["feishu"]["social_groups"] = {
            "oc_s1": {"role": "交际花", "allowed_tools": ["life-lbs", "mcp-bridge"], "allowed_mcp_servers": ["12306"]}
        }
        self.assertTrue(validate_config(good))

        bad_cases = [
            {**good, "location": {"mode": "invalid"}},
            {**good, "mcp_servers": {"bad": {"transport": "grpc"}}},
            {**good, "mcp_servers": {"bad": {"transport": "stdio", "command": []}}},
            {**good, "mcp_servers": {"bad": {"transport": "http", "url": ""}}},
            {**good, "feishu": {**good["feishu"], "social_groups": {"oc_s1": {"role": "交际花", "allowed_mcp_servers": "12306"}}}},
        ]
        for bad in bad_cases:
            with self.assertRaises(ConfigError):
                validate_config(bad)

    def test_blurred_location_hides_exact_coords_while_around_and_route_use_exact_coords(self):
        exact_coords = "116.397128,39.916527"
        seen_calls = []

        def fake_amap_get(path, params, *, cfg, timeout=10.0):
            seen_calls.append((path, dict(params)))
            if path == "/v3/geocode/regeo":
                return {
                    "status": "1",
                    "regeocode": {
                        "formatted_address": "北京市东城区示例路1号",
                        "addressComponent": {
                            "province": "北京市",
                            "city": [],
                            "district": "朝阳区",
                            "township": "望京街道",
                            "adcode": "110105",
                            "citycode": "010",
                            "businessAreas": [{"name": "望京"}, {"name": "酒仙桥"}],
                        },
                    },
                }
            if path == "/v3/place/around":
                return {
                    "status": "1",
                    "pois": [{
                        "name": "瑞幸咖啡(中心广场店)",
                        "type": "餐饮服务;咖啡厅;咖啡厅",
                        "distance": "185",
                        "adname": "朝阳区",
                        "business_area": "望京",
                        "address": "示例路1号中心广场A座",
                        "biz_ext": {"rating": "4.6", "cost": "15.0"},
                        "tel": "",
                    }],
                }
            if path == "/v3/weather/weatherInfo":
                if params.get("extensions") == "base":
                    return {"status": "1", "lives": [{"city": "朝阳区", "weather": "晴", "temperature": "3", "winddirection": "北", "windpower": "3", "humidity": "28", "reporttime": "2026-12-17 18:00:00"}]}
                return {"status": "1", "forecasts": [{"casts": [{"date": "2026-12-17", "dayweather": "晴", "nightweather": "晴", "daytemp": "3", "nighttemp": "-5"}]}]}
            if path == "/v3/geocode/geo":
                return {"status": "1", "geocodes": [{"location": "116.378517,39.865246", "city": "北京市", "district": "丰台区", "adcode": "110106", "citycode": "010"}]}
            if path == "/v3/direction/transit/integrated":
                return {"status": "1", "route": {"taxi_cost": "68", "transits": [{"distance": "21400", "duration": "3120", "cost": "6.0", "segments": [{"bus": {"buslines": [{"name": "地铁14号线(善各庄--张郭庄)"}]}}]}]}}
            raise AssertionError(f"unexpected amap path: {path}")

        loc_res = {"coords": exact_coords, "source": "corelocation", "ip_meta": {}}
        ns = life_lbs.build_parser().parse_args(["--action", "location"])
        with mock.patch.object(life_lbs, "_resolve_exact_coords", return_value=loc_res), \
             mock.patch.object(life_lbs, "_amap_get", side_effect=fake_amap_get):
            out_loc, text_loc = life_lbs.action_location(ns, cfg=load_config(self.config_path))
            self.assertNotIn("116.397128", text_loc)
            self.assertNotIn("39.916527", text_loc)
            self.assertNotIn("示例路1号", text_loc)
            self.assertNotIn("coords", out_loc)
            self.assertIn("望京", text_loc)

            ns_around = life_lbs.build_parser().parse_args(["--action", "around", "--keyword", "瑞幸咖啡"])
            out_ar, text_ar = life_lbs.action_around(ns_around, cfg=load_config(self.config_path))
            around_call = next(p for path, p in seen_calls if path == "/v3/place/around")
            self.assertEqual(around_call["location"], exact_coords)
            self.assertNotIn("116.397128", text_ar)
            self.assertIn("瑞幸咖啡(中心广场店)", text_ar)
            self.assertIn("185m", text_ar)

            ns_w = life_lbs.build_parser().parse_args(["--action", "weather"])
            _, text_w = life_lbs.action_weather(ns_w, cfg=load_config(self.config_path))
            self.assertIn("朝阳区天气", text_w)
            self.assertIn("3℃", text_w)

            ns_r = life_lbs.build_parser().parse_args(["--action", "route", "--to", "北京南站"])
            _, text_r = life_lbs.action_route(ns_r, cfg=load_config(self.config_path))
            tr_call = next(p for path, p in seen_calls if path == "/v3/direction/transit/integrated")
            self.assertEqual(tr_call["origin"], exact_coords)
            self.assertNotIn("116.397128", text_r)
            self.assertIn("地铁14号线", text_r)

    def test_calendar_drama_brand_deals_and_express_and_error_scrub(self):
        ns_cal = life_lbs.build_parser().parse_args(["--action", "calendar", "--date", "2026-12-17"])
        out_cal, text_cal = life_lbs.action_calendar(ns_cal, cfg={})
        self.assertEqual(out_cal["next_holiday"]["name"], "元旦")
        self.assertEqual(out_cal["next_holiday"]["days_until"], 15)
        self.assertIn("正常工作日", text_cal)

        fake_search = {"ok": True, "query": "红果短剧", "engine": "bing", "count": 1, "results": [{"title": "热门短剧榜", "url": "https://example.com/1", "snippet": "逆袭甜宠"}]}
        with mock.patch.object(life_lbs, "run_search", return_value=fake_search):
            ns_dr = life_lbs.build_parser().parse_args(["--action", "drama", "--genre", "甜宠"])
            _, text_dr = life_lbs.action_drama(ns_dr)
            self.assertIn("热门短剧榜", text_dr)

            ns_bd = life_lbs.build_parser().parse_args(["--action", "brand-deals", "--brand", "麦当劳"])
            _, text_bd = life_lbs.action_brand_deals(ns_bd)
            self.assertIn("麦当劳", text_bd)

        ns_ex = life_lbs.build_parser().parse_args(["--action", "express", "--number", "SF123456"])
        with self.assertRaises(life_lbs.PluginError) as ctx:
            life_lbs.action_express(ns_ex, cfg=load_config(self.config_path))
        self.assertIn("快递查询 API Key", str(ctx.exception))

        scrubbed = life_lbs._scrub_key("GET https://restapi.amap.com/v3/ip?key=dummy_amap_key_for_test_only&foo=1", "dummy_amap_key_for_test_only")
        self.assertNotIn("dummy_amap_key_for_test_only", scrubbed)
        self.assertIn("[已脱敏]", scrubbed)

        mcp_scrubbed = mcp_bridge._scrub_secret("POST https://api.kuaidi100.com/mcp/streamable?key=secret_k100&foo=1", "secret_k100")
        self.assertNotIn("secret_k100", mcp_scrubbed)
        self.assertIn("key=[已脱敏]", mcp_scrubbed)

    def test_default_coords_prioritized_over_ip_geolocation(self):
        cfg = load_config(self.config_path)
        cfg["location"]["default_coords"] = "116.300000,40.050000"
        with mock.patch.object(life_lbs, "_helper_location", return_value=("", "")), \
             mock.patch.object(life_lbs, "_amap_get") as mock_ip:
            res = life_lbs._resolve_exact_coords(cfg)
            self.assertEqual(res["source"], "default_coords")
            self.assertEqual(res["coords"], "116.300000,40.050000")
            mock_ip.assert_not_called()

    def test_mcp_bridge_stdio_and_http_transports(self):
        fake_stdio = self.root / "fake_mcp_stdio.py"
        write_executable(
            fake_stdio,
            f"""#!{sys.executable}
import json, sys
print("banner log ignore me", flush=True)
for line in sys.stdin:
    msg = json.loads(line)
    mid = msg.get("id")
    m = msg.get("method")
    if m == "initialize":
        print(json.dumps({{"jsonrpc":"2.0","id":mid,"result":{{"protocolVersion":"2024-11-05","capabilities":{{}}}}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({{"jsonrpc":"2.0","id":mid,"result":{{"tools":[{{"name":"get-tickets","description":"查余票","inputSchema":{{"type":"object","properties":{{"date":{{"type":"string"}}}},"required":["date"]}}}},{{"name":"secret-op","description":"blocked"}}]}}}}), flush=True)
    elif m == "tools/call":
        args = (msg.get("params") or {{}}).get("arguments") or {{}}
        print(json.dumps({{"jsonrpc":"2.0","id":mid,"result":{{"content":[{{"type":"text","text":"G1 北京南->上海虹桥 date=" + str(args.get("date"))}}]}}}}), flush=True)
""",
        )

        # HTTP SSE + Session mock server
        received_headers = {}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                received_headers["auth"] = self.headers.get("X-TEST-KEY")
                length = int(self.headers.get("Content-Length") or "0")
                req = json.loads(self.rfile.read(length).decode("utf-8"))
                mid = req.get("id")
                m = req.get("method")
                if mid is None:
                    self.send_response(202)
                    self.end_headers()
                    return
                if m == "initialize":
                    body = json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05"}}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Mcp-Session-Id", "sess-abc")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if m == "tools/list":
                    sse = ("event: message\ndata: " + json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"tools": [{"name": "flight-status", "description": "查航班"}]}}) + "\n\n").encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Content-Length", str(len(sse)))
                    self.end_headers()
                    self.wfile.write(sse)
                    return

            def log_message(self, *args):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            mcp_key = self.root / "mcp.key"
            mcp_key.write_text("secret-http-key\n", encoding="utf-8")
            cfg = load_config(self.config_path)
            cfg["mcp_servers"] = {
                "12306": {"transport": "stdio", "command": [str(fake_stdio)], "allowed_tools": ["get-tickets"]},
                "variflight": {"transport": "http", "url": f"http://127.0.0.1:{srv.server_port}/mcp", "api_key_file": str(mcp_key), "auth_header": "X-TEST-KEY", "auth_prefix": ""},
            }

            out_list, txt_list = mcp_bridge.run_mcp(server="12306", list_tools=True, cfg=cfg)
            self.assertEqual(out_list["count"], 1)
            self.assertIn("get-tickets", txt_list)
            self.assertNotIn("secret-op", txt_list)

            with self.assertRaises(mcp_bridge.PluginError):
                mcp_bridge.run_mcp(server="12306", tool_name="secret-op", cfg=cfg)

            _, txt_call = mcp_bridge.run_mcp(server="12306", tool_name="get-tickets", tool_args='{"date":"2026-12-18"}', cfg=cfg)
            self.assertIn("G1 北京南->上海虹桥 date=2026-12-18", txt_call)

            _, txt_http = mcp_bridge.run_mcp(server="variflight", list_tools=True, cfg=cfg)
            self.assertIn("flight-status", txt_http)
            self.assertEqual(received_headers.get("auth"), "secret-http-key")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_social_ipc_mcp_server_allowlist_and_prompts(self):
        tools_p = self.state_dir / "tools.json"
        tools_p.write_text(json.dumps({
            "mcp-bridge": {"name": "mcp-bridge", "command": [sys.executable, "plugins/mcp_bridge.py"], "cwd": str(self.root), "needs_credentials": True, "outward": False},
            "life-lbs": {"name": "life-lbs", "command": [sys.executable, "plugins/life_lbs.py"], "cwd": str(self.root), "needs_credentials": True, "outward": False},
        }, ensure_ascii=False), encoding="utf-8")

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False) as kernel:
            auth = {"role": "交际花", "is_social": True, "social_policy": {"allowed_tools": ["mcp-bridge", "life-lbs"], "allowed_mcp_servers": ["12306"]}}

            plan = kernel._ipc_tool_plan({"name": "mcp-bridge", "args": ["--server", "12306", "--list"]}, auth)
            self.assertEqual(plan["tool"], "mcp-bridge")

            with self.assertRaises(PermissionError):
                kernel._ipc_tool_plan({"name": "mcp-bridge", "args": ["--server", "evil", "--list"]}, auth)

            with self.assertRaises(PermissionError):
                kernel._ipc_tool_plan({"name": "mcp-bridge", "args": ["--server", "12306", "--list"]}, {"role": "交际花", "is_social": True, "social_policy": {"allowed_tools": ["mcp-bridge"], "allowed_mcp_servers": []}})

        prompt = build_prompt(
            {"name": "交际花"},
            {"id": "L1", "text": "查瑞幸和12306", "is_social": True, "social_policy": {"allowed_tools": ["life-lbs", "mcp-bridge"], "allowed_mcp_servers": ["12306"]}},
            (self.root / "ROLE.md", self.root / "MEMORY.md", self.root / "HANDOFF.md"),
            registered_tools=[],
        )
        self.assertIn("life-lbs", prompt)
        self.assertIn("mcp-bridge", prompt)
        self.assertIn("12306", prompt)
        self.assertIn("去 AI 味与真人聊天感", prompt)

        with mock.patch("dudu_core.social_fast.resolve_relay_endpoint", return_value=("http://127.0.0.1:9/v1", "k", "m")):
            captured = {}

            class _FakeResp:
                def __enter__(self):
                    return self
                def __exit__(self, *a):
                    return False
                def read(self, size=-1):
                    raw = json.dumps({"choices": [{"message": {"content": '{"action":"ack_and_think","category":"serious","persona":"正经","text":"等我翻一下附近看看"}'}}]}).encode("utf-8")
                    return raw if size is None or size < 0 else raw[:size]

            def _fake_open(req, timeout=8.0):
                captured["body"] = json.loads(req.data.decode("utf-8"))
                return _FakeResp()

            with mock.patch("urllib.request.build_opener") as mbo:
                mbo.return_value.open.side_effect = _fake_open
                res = fast_social_triage(cfg=self.cfg, message="附近有瑞幸吗", has_location=True)
                self.assertEqual(res["action"], "ack_and_think")
                sys_msg = captured["body"]["messages"][0]["content"]
                user_msg = captured["body"]["messages"][1]["content"]
                self.assertIn("12306", sys_msg)
                self.assertIn("不承诺结果", sys_msg)
                self.assertIn("严禁反问", user_msg)
                self.assertIn("已内置用户常用定位", user_msg)


if __name__ == "__main__":
    unittest.main()
