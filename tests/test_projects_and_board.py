"""M3 项目层（R1/R2/R4/R5）与 Agent 管理看板（R8：成本、飞书 /看板 卡片与回调、只读本机网页）单元测试。"""
import io
import json
import os
import stat
import time
import urllib.error
import urllib.request
from pathlib import Path

from dudu_core.cli import main as cli_main
from dudu_core.loop import Kernel
from dudu_core.paths import board_token_path, projects_state_path
from dudu_core.usage import record_usage
from tests.helpers import IsolatedDuduTestCase, wait_until, write_executable


def _http_get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", "replace"), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace"), dict(exc.headers)


def _http_request(url, method="POST", headers=None):
    req = urllib.request.Request(url, headers=headers or {}, method=method, data=b"{}" if method in ("POST", "PUT", "PATCH") else None)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


class TestProjectsAndBoard(IsolatedDuduTestCase):
    def test_yaml_registry_readonly_merge_and_projects_json_overlay(self):
        """项目登记：只读加载 project.yaml，补充字段只写 projects.json，绝不回写原 yaml。"""
        yaml_file = self.projects_registry / "org" / "eval" / "project.yaml"
        yaml_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        original_yaml = (
            "id: eval\n"
            "name: 质量评测\n"
            "cwd: ~/Projects/eval-demo\n"
            "doc_entry: README.md\n"
            "department: 研发部\n"
            "test_command: [pytest -q]\n"
        )
        yaml_file.write_text(original_yaml, encoding="utf-8")
        before_mtime = yaml_file.stat().st_mtime_ns

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            kernel.roles.add_role("研发部", backend="codex", duty="研发。")
            kernel.roles.add_role("跑批员", backend="gemini", duty="跑批。")

            proj = kernel.projects.get_project("eval")
            self.assertIsNotNone(proj)
            self.assertEqual(proj["name"], "质量评测")
            self.assertEqual(proj["departments"], ["研发部"])
            self.assertEqual(proj["source"], "yaml")

            # link 新部门、unlink 原部门：只写 projects.json，不动 project.yaml
            buf = io.StringIO()
            self.assertEqual(cli_main(["project", "link", "eval", "跑批员"], state_base=self.state_dir, stdout=buf), 0)
            self.assertEqual(cli_main(["project", "unlink", "eval", "研发部"], state_base=self.state_dir, stdout=buf), 0)

            updated = kernel.projects.get_project("eval")
            self.assertEqual(updated["departments"], ["跑批员"])
            self.assertIn("eval", kernel.roles.get_role("跑批员")["projects"])
            self.assertNotIn("eval", kernel.roles.get_role("研发部")["projects"])

        # 原 yaml 字节与修改时间完全不变
        self.assertEqual(yaml_file.read_text(encoding="utf-8"), original_yaml)
        self.assertEqual(yaml_file.stat().st_mtime_ns, before_mtime)
        # projects.json 存了内核补充字段
        saved = json.loads(projects_state_path(self.state_dir).read_text(encoding="utf-8"))
        self.assertEqual(saved["projects"]["eval"]["departments"], ["跑批员"])

    def test_project_add_card_template_no_overwrite_and_permissions(self):
        """dudu project add/show/list/link/unlink：建模板不覆盖已有 PROJECT.md；部门无写权限。"""
        # 预先放一份已有项目卡，验证不会被覆盖
        pre_dir = self.knowledge_dir / "项目" / "既有项目"
        pre_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        pre_card = pre_dir / "PROJECT.md"
        pre_card.write_text("# 既有项目\n\n手工保留内容\n", encoding="utf-8")

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            kernel.roles.add_role("研发部", backend="gemini", duty="负责研发。")
            out = io.StringIO()
            err = io.StringIO()

            # 新建全新项目 → 生成 6 节模板 + log/YYYY-MM.md
            rc = cli_main(
                ["project", "add", "alpha", "--name", "阿尔法", "--paths", "/tmp/a,/tmp/b", "--department", "研发部"],
                state_base=self.state_dir, stdout=out, stderr=err,
            )
            self.assertEqual(rc, 0, msg=err.getvalue())
            proj = kernel.projects.get_project("alpha")
            self.assertTrue(Path(proj["card_path"]).is_file())
            self.assertTrue(Path(proj["log_path"]).is_file())
            card_text = Path(proj["card_path"]).read_text(encoding="utf-8")
            for heading in ("## 目标与范围", "## 关键决策", "## 当前进度", "## 待办与排期", "## 工具与配置", "## 相关部门"):
                self.assertIn(heading, card_text)
            self.assertIn("研发部", card_text)

            # 新建同名已有卡项目 → 不覆盖原 PROJECT.md
            rc2 = cli_main(["project", "add", "existing", "--name", "既有项目"], state_base=self.state_dir, stdout=out, stderr=err)
            self.assertEqual(rc2, 0, msg=err.getvalue())
            self.assertIn("手工保留内容", pre_card.read_text(encoding="utf-8"))

            # show 与 list
            out_show = io.StringIO()
            self.assertEqual(cli_main(["project", "show", "阿尔法"], state_base=self.state_dir, stdout=out_show), 0)
            self.assertIn("alpha", out_show.getvalue())
            self.assertIn("研发部", out_show.getvalue())

            # 部门角色令牌调 project add/link 被拒，但 project list 允许
            dept_tok = kernel.tokens.issue(role="研发部", lead=False, letter_id="m-1", run_id="r-1")
            try:
                os.environ["DUDU_ROLE"] = "研发部"
                os.environ["DUDU_TOKEN"] = dept_tok
                err_dept = io.StringIO()
                self.assertEqual(
                    cli_main(["project", "add", "illegal", "--name", "越权"], state_base=self.state_dir, stdout=io.StringIO(), stderr=err_dept),
                    1,
                )
                self.assertIn("部门不能修改项目", err_dept.getvalue())
                self.assertEqual(cli_main(["project", "list"], state_base=self.state_dir, stdout=io.StringIO()), 0)
            finally:
                os.environ.pop("DUDU_ROLE", None)
                os.environ.pop("DUDU_TOKEN", None)
                kernel.tokens.revoke(dept_tok)

    def test_prompts_project_overview_and_card_update_yellow_warning(self):
        """主理带总览全文和项目卡路径；部门带所挂项目卡路径与更新要求；未更新标黄不阻塞，更新后标黄消除。"""
        prompts_log = self.root / "prompts.jsonl"
        write_executable(
            self.fake_bin / "fake_agy",
            f"""
            import json, os, sys, time
            from pathlib import Path
            role = os.environ.get("DUDU_ROLE", "")
            prompt = next((a[3:] for a in sys.argv[1:] if a.startswith("-p=")), "")
            with Path({json.dumps(str(prompts_log))}).open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({{"role": role, "prompt": prompt}}, ensure_ascii=False) + "\\n")
            if role == "研发部" and "请更新项目卡" in prompt:
                # 定位提示里的 PROJECT.md 路径并写入新进度
                for ln in prompt.splitlines():
                    if "PROJECT.md:" in ln:
                        card_path = ln.split("PROJECT.md:", 1)[1].split("｜", 1)[0].strip()
                        log_path = ln.split("进展流水:", 1)[1].strip()
                        time.sleep(0.02)
                        txt = Path(card_path).read_text(encoding="utf-8")
                        txt = txt.replace("- 本周在做：（待补充）", "- 本周在做：已完成核心接口联调")
                        Path(card_path).write_text(txt, encoding="utf-8")
                        with Path(log_path).open("a", encoding="utf-8") as lf:
                            lf.write("- 2026-12-16 16:00｜研发部｜完成核心接口联调\\n")
                        break
                resp = "研发部已完成并更新项目卡。"
            elif role == "研发部":
                resp = "研发部已完成（故意未改项目卡）。"
            else:
                resp = "主理汇总完毕。"
            print(json.dumps({{"event": "result", "result": {{
                "status": "SUCCESS", "conversation_id": f"c-{{role}}", "response": resp,
                "usage": {{"input_tokens": 100, "output_tokens": 50}}
            }}}}, ensure_ascii=False))
            """,
        )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            kernel.roles.add_role("研发部", backend="gemini", duty="研发。")
            proj = kernel.projects.add_project("demo", name="示范项目", department="研发部")
            kernel.roles.set_role("研发部", ops=[{"field": "projects", "op": "add", "value": "demo"}])

            # 第 1 轮：部门未更新项目卡 → 不阻塞交付，但看板标黄
            l1 = kernel.mailbox.enqueue("研发部", "先查一下现状", sender="主理", project="demo")
            self.assertTrue(wait_until(
                lambda: kernel.mailbox.get_letter("研发部", l1["id"])["status"] == "done",
                timeout=6.0, on_tick=kernel.step,
            ))
            snap1 = kernel.board_builder.snapshot()
            dev1 = next(a for a in snap1["agents"] if a["profile"]["name"] == "研发部")
            proj1 = next(p for p in snap1["projects"] if p["id"] == "demo")
            self.assertTrue(dev1["now"]["card_warning"])
            self.assertEqual(dev1["health"]["status"], "warning")
            self.assertTrue(proj1["card_warning"])
            self.assertFalse(dev1["recent"][0]["card_updated"])

            # 第 2 轮：部门更新项目卡并追 log → 标黄消除，项目总览更新，主理提示中可见最新进度
            l2 = kernel.mailbox.enqueue("研发部", "请更新项目卡并汇报", sender="主理", project="demo")
            self.assertTrue(wait_until(
                lambda: kernel.mailbox.get_letter("研发部", l2["id"])["status"] == "done",
                timeout=6.0, on_tick=kernel.step,
            ))
            # 等主理收到交付结果并跑完一轮
            self.assertTrue(wait_until(
                lambda: len(self.read_lark_store().get("sent_messages") or []) >= 2,
                timeout=6.0, on_tick=kernel.step,
            ))
            snap2 = kernel.board_builder.snapshot()
            dev2 = next(a for a in snap2["agents"] if a["profile"]["name"] == "研发部")
            proj2 = next(p for p in snap2["projects"] if p["id"] == "demo")
            self.assertFalse(dev2["now"]["card_warning"])
            self.assertFalse(proj2["card_warning"])
            self.assertIn("已完成核心接口联调", proj2["progress"])

        records = [json.loads(ln) for ln in prompts_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
        dept_prompts = [r["prompt"] for r in records if r["role"] == "研发部"]
        lead_prompts = [r["prompt"] for r in records if r["role"] == "主理"]
        self.assertTrue(any(proj["card_path"] in p and "更新所挂项目卡" in p for p in dept_prompts))
        self.assertTrue(any("独立代码审查" in p for p in dept_prompts))
        self.assertTrue(any("【项目总览】" in p and "已完成核心接口联调" in p and proj["card_path"] in p for p in lead_prompts))
        self.assertTrue(any("独立代码审查" in p for p in lead_prompts))

    def test_board_usage_cost_windows_subscription_unpriced_and_web_feishu(self):
        """R8：价目/订阅/缺价目成本核算、/看板 飞书卡片与回调（刷新/看详情）、只读本机网页与令牌鉴权。"""
        cfg = dict(self.default_cfg)
        cfg["pricing"] = {
            "currency": "USD",
            "subscriptions": ["claude"],
            "models": {
                "gpt-6.2-sol": {"input": 2.0, "output": 10.0, "cache": 0.5},
            },
        }
        self.write_config(cfg)

        now = time.time()
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=True) as kernel:
            kernel.roles.add_role("研发部", backend="codex", duty="研发交付。", projects=["p1"])
            kernel.roles.add_role("分析部", backend="deepseek", duty="数据分析。")
            kernel.projects.add_project("p1", name="项目一", department="研发部")

            # 写入多时间窗口用量：今日定价模型（含任务会话归到研发部和 p1）、3 天前订阅制、15 天前无价目、40 天前（应排除）
            record_usage(
                self.state_dir, run_id="r-1", letter_id="m-1", role="研发部", project="p1",
                backend="codex", model="gpt-6.2-sol",
                raw_usage={"input_tokens": 500_000, "output_tokens": 100_000, "cache_tokens": 200_000},
                timestamp=now - 60,
            )  # 成本 = 0.5*2 + 0.1*10 + 0.2*0.5 = $2.10
            record_usage(
                self.state_dir, run_id="r-2", letter_id="t-1", role="研发部", project="p1",
                backend="codex", model="gpt-6.2-sol",
                raw_usage={"input_tokens": 500_000, "output_tokens": 0, "cache_tokens": 0},
                timestamp=now - 30,
            )  # 任务会话，归研发部/p1，成本 = $1.00 -> 今日总计 $3.10
            record_usage(
                self.state_dir, run_id="r-3", letter_id="m-2", role="主理", project="p1",
                backend="claude", model="claude-opus-5-5-high",
                raw_usage={"input_tokens": 100_000, "output_tokens": 20_000},
                timestamp=now - 3 * 86400,
            )  # 订阅内
            record_usage(
                self.state_dir, run_id="r-4", letter_id="m-3", role="分析部", project=None,
                backend="deepseek", model="deepseek-v4-pro",
                raw_usage={"input_tokens": 50_000, "output_tokens": 10_000},
                timestamp=now - 15 * 86400,
            )  # 无价目：只显示 token
            record_usage(
                self.state_dir, run_id="r-old", letter_id="m-old", role="研发部", project="p1",
                backend="codex", model="gpt-6.2-sol",
                raw_usage={"input_tokens": 1_000_000, "output_tokens": 1_000_000},
                timestamp=now - 40 * 86400,
            )  # 超过 30 天，不计入

            # 1) 验证成本汇总
            snap = kernel.board_builder.snapshot()
            self.assertAlmostEqual(snap["usage"]["overall"]["today"]["cost_amount"], 3.10, places=4)
            self.assertEqual(snap["usage"]["overall"]["today"]["cost_text"], "$3.10")
            self.assertIn("订阅内", snap["usage"]["overall"]["7d"]["cost_text"])
            self.assertEqual(snap["usage"]["by_role"]["主理"]["7d"]["cost_text"], "订阅内")
            self.assertEqual(snap["usage"]["by_role"]["分析部"]["30d"]["cost_text"], "—")
            self.assertEqual(snap["usage"]["by_role"]["分析部"]["30d"]["total_tokens"], 60_000)
            self.assertAlmostEqual(snap["usage"]["by_project"]["p1"]["today"]["cost_amount"], 3.10, places=4)

            # 2) 验证 `dudu board --url` + 本机只读 HTTP 服务 + 令牌校验
            url_buf = io.StringIO()
            self.assertEqual(cli_main(["board", "--url"], state_base=self.state_dir, stdout=url_buf), 0)
            board_url = url_buf.getvalue().strip()
            self.assertTrue(board_url.startswith("http://127.0.0.1:"))
            self.assertIn("?token=", board_url)
            self.assertEqual(stat.S_IMODE(board_token_path(self.state_dir).stat().st_mode), 0o600)

            base_url, token_val = board_url.split("?token=", 1)
            # 无令牌 / 错令牌必须被拒
            code_no, _, _ = _http_get(base_url)
            code_bad, _, _ = _http_get(f"{base_url}?token=wrong-token")
            code_api_no, _, _ = _http_get(f"{base_url}api/board")
            self.assertEqual(code_no, 401)
            self.assertEqual(code_bad, 401)
            self.assertEqual(code_api_no, 401)
            # 写操作必须被拒（405）
            code_post, _ = _http_request(board_url, method="POST")
            self.assertEqual(code_post, 405)

            # 带令牌访问首页、index.html、项目页、用量页、授权页（返回 v3 SPA 壳且不泄露 token、不重复扫盘）
            orig_snapshot = kernel.board_builder.snapshot
            snap_calls = []

            def _counting_snapshot(*, project_filter=None):
                snap_calls.append(project_filter)
                return orig_snapshot(project_filter=project_filter)

            kernel.board_builder.snapshot = _counting_snapshot
            try:
                for route in ("", "index.html", "projects", "usage", "approvals"):
                    code_r, body_r, hdrs_r = _http_get(f"{base_url}{route}?token={token_val}")
                    self.assertEqual(code_r, 200, msg=f"route={route}")
                    self.assertEqual(hdrs_r.get("Cache-Control"), "no-store")
                    self.assertIn("Dudu 指挥台", body_r)
                    self.assertIn('id="kpi-strip"', body_r)
                    self.assertIn('id="team-groups-root"', body_r)
                    self.assertIn('id="detail-drawer"', body_r)
                    self.assertIn("--hero-bg", body_r)
                    self.assertIn("--bg-sunken", body_r)
                    self.assertIn("ROLE_GROUPS", body_r)
                    self.assertNotIn('<meta http-equiv="refresh"', body_r)
                    self.assertNotIn(token_val, body_r)
                self.assertEqual(snap_calls, [])

                c_api_full, body_api_full, _ = _http_get(f"{base_url}api/board", headers={"X-Dudu-Token": token_val})
                self.assertEqual(c_api_full, 200)
                self.assertIn("研发部", body_api_full)
                self.assertIn("$3.10", body_api_full)
                self.assertIn("项目一", body_api_full)
                self.assertIn("订阅内", body_api_full)
                self.assertIn("60.0k", body_api_full)

                c_api_bearer, _, _ = _http_get(f"{base_url}api/board", headers={"Authorization": f"Bearer {token_val}"})
                self.assertEqual(c_api_bearer, 200)

                c_api, body_api, _ = _http_get(f"{base_url}api/board?project=p1", headers={"X-Dudu-Token": token_val})
                self.assertEqual(c_api, 200)
                api_data = json.loads(body_api)
                names = [a["profile"]["name"] for a in api_data["agents"]]
                self.assertIn("主理", names)
                self.assertIn("研发部", names)
                self.assertNotIn("分析部", names)
                self.assertEqual(snap_calls, [None, None, "p1"])
            finally:
                kernel.board_builder.snapshot = orig_snapshot

            # 3) 验证私聊 /看板 发出纯展示 interactive 卡片（不含按钮），以及 /看板 <角色名> 查看员工卡详情
            kernel.route_inbound({
                "message_id": "om_board_1", "chat_id": "oc_dm_test", "sender_id": "ou_owner_test",
                "msg_type": "text", "text": "/看板", "attachments": [], "create_time_ms": int(now * 1000),
            })
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            sent = self.read_lark_store().get("sent_messages") or []
            self.assertEqual(len(sent), 1)
            self.assertEqual(sent[0]["data"]["msg_type"], "interactive")
            card_obj = json.loads(sent[0]["data"]["content"])
            card_str = json.dumps(card_obj, ensure_ascii=False)
            self.assertIn("研发部", card_str)
            self.assertIn("$3.10", card_str)
            self.assertIn("项目一", card_str)
            self.assertFalse(any(el.get("tag") == "action" for el in card_obj.get("elements") or []))

            kernel.route_inbound({
                "message_id": "om_board_detail_1", "chat_id": "oc_dm_test", "sender_id": "ou_owner_test",
                "msg_type": "text", "text": "/看板 研发部", "attachments": [], "create_time_ms": int(now * 1000) + 100,
            })
            self.assertTrue(wait_until(
                lambda: len(self.read_lark_store().get("sent_messages") or []) >= 2,
                timeout=6.0, on_tick=kernel.step,
            ))
            st_after = self.read_lark_store()
            detail_msg = st_after["sent_messages"][1]
            self.assertEqual(detail_msg["data"]["msg_type"], "text")
            detail_body = json.loads(detail_msg["data"]["content"])["text"]
            self.assertIn("【员工卡：研发部】", detail_body)
            self.assertIn("ROLE.md", detail_body)
            self.assertIn("$3.10", detail_body)

    def test_active_projects_prioritized_and_usage_breakdown_in_card_and_html(self):
        """活跃已建卡项目置顶展示并折叠静默项目；用量与成本在今日/7天/30天全量拆输入、缓存、输出与思考。"""
        from dudu_core.board import build_board_card, render_board_html

        now = time.time()
        cfg = dict(self.default_cfg)
        cfg["pricing"] = {
            "currency": "USD",
            "models": {"gpt-6.3-astra": {"input": 2.0, "cache": 0.5, "output": 10.0, "thinking": 5.0}},
        }
        self.write_config(cfg)

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False, enable_board=False) as kernel:
            kernel.roles.add_role("内容运营", backend="gemini", duty="负责专题写作。")
            # 10 个字母靠前的未建卡静默项目
            for idx in range(1, 11):
                pa = kernel.projects.add_project(f"a{idx:02d}", name=f"静默项目{idx}", paths=[str(self.projects_dir)])
                Path(pa["card_path"]).unlink(missing_ok=True)
            # 字母靠后但已建卡且挂靠部门的「写文章」项目
            p_w = kernel.projects.add_project("writing", name="写文章", paths=[str(self.projects_dir)], department="内容运营")
            Path(p_w["card_path"]).write_text(
                "# 项目卡：写文章（writing）\n\n- 当前进度：已核盘准备动笔\n- 当前卡点：等待选题确认\n- 最近更新：2026-12-16 23:16\n",
                encoding="utf-8",
            )
            record_usage(
                self.state_dir, run_id="r-bd-1", letter_id="m-bd-1", role="内容运营", project="writing",
                backend="codex", model="gpt-6.3-astra",
                raw_usage={"input_tokens": 500_000, "cache_tokens": 2_000_000, "output_tokens": 100_000, "thinking_tokens": 40_000},
                timestamp=now,
            )

            snap = kernel.board_builder.snapshot()
            self.assertEqual(snap["projects"][0]["id"], "writing")
            u_today = snap["usage"]["overall"]["today"]
            self.assertIn("入 500.0k / 缓 2.00M / 出 100.0k / 思 40.0k", u_today["tokens_breakdown_text"])
            self.assertAlmostEqual(u_today["input_cost"], 1.0, places=4)
            self.assertAlmostEqual(u_today["cache_cost"], 1.0, places=4)
            self.assertAlmostEqual(u_today["output_cost"], 1.0, places=4)
            self.assertAlmostEqual(u_today["thinking_cost"], 0.2, places=4)
            self.assertIn("入 $1.00 / 缓 $1.00 / 出 $1.00 / 思 $0.2000", u_today["cost_breakdown_text"])

            card_str = json.dumps(build_board_card(snap), ensure_ascii=False)
            self.assertIn("**写文章**（writing｜内容运营）", card_str)
            self.assertIn("其余 3 个未建卡/静默项目已折叠", card_str)
            self.assertIn("入 500.0k / 缓 2.00M / 出 100.0k / 思 40.0k", card_str)
            self.assertIn("入 $1.00 / 缓 $1.00 / 出 $1.00 / 思 $0.2000", card_str)

            import re
            import dudu_core.board as board_mod

            ui_path = Path(board_mod.__file__).with_name("board_ui.html")
            self.assertTrue(ui_path.is_file())
            html_str = render_board_html(snap, token="tok-secret-check")
            self.assertNotIn("tok-secret-check", html_str)
            self.assertEqual(re.findall(r"https?://[^\s\"'<>)]+", html_str), [])
            self.assertEqual(re.findall(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]", html_str), [])
            api_json = json.dumps(snap, ensure_ascii=False)
            self.assertIn("入 500.0k / 缓 2.00M / 出 100.0k / 思 40.0k", api_json)
            self.assertIn("入 $1.00 / 缓 $1.00 / 出 $1.00 / 思 $0.2000", api_json)

    def test_card_warning_fades_out_after_24h(self):
        from dudu_core.board import record_health_event

        now = time.time()
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, wall_clock=lambda: now) as kernel:
            kernel.roles.add_role("策略产品", backend="codex", duty="策略。", projects=["p_old", "p_new"])
            kernel.projects.add_project("p_old", name="旧项目")
            kernel.projects.add_project("p_new", name="新项目")
            record_health_event(
                self.state_dir, role="策略产品", project="p_old", kind="card_not_updated",
                level="warning", message="完成信件 m-old 后未更新项目卡（PROJECT.md）", timestamp=now - 86401,
            )
            snap_old = kernel.board_builder.snapshot()
            ag_old = next(a for a in snap_old["agents"] if a["profile"]["name"] == "策略产品")
            p_old = next(p for p in snap_old["projects"] if p["id"] == "p_old")
            self.assertFalse(ag_old["now"]["card_warning"])
            self.assertFalse(p_old["card_warning"])

            record_health_event(
                self.state_dir, role="策略产品", project="p_new", kind="card_not_updated",
                level="warning", message="完成信件 m-new 后未更新项目卡（PROJECT.md）", timestamp=now - 60,
            )
            snap_new = kernel.board_builder.snapshot()
            ag_new = next(a for a in snap_new["agents"] if a["profile"]["name"] == "策略产品")
            p_new = next(p for p in snap_new["projects"] if p["id"] == "p_new")
            self.assertTrue(ag_new["now"]["card_warning"])
            self.assertTrue(p_new["card_warning"])
            self.assertEqual(ag_new["now"]["card_warning_project"], "p_new")

            # Non-numeric / inf / bool timestamps must fail-closed outside 24h window and not crash sorting
            kernel.roles.add_role("坏时间角色", backend="codex", duty="测试。", projects=["p_old"])
            for bad_ts in ("bad-time", float("inf"), True):
                record_health_event(
                    self.state_dir, role="坏时间角色", project="p_old", kind="card_not_updated",
                    level="warning", message="bad ts", timestamp=now + 10,
                )
                hp = kernel.base / "health.jsonl"
                rows = [json.loads(ln) for ln in hp.read_text(encoding="utf-8").splitlines() if ln.strip()]
                rows[-1]["time"] = bad_ts
                hp.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n", encoding="utf-8")
                snap_bad = kernel.board_builder.snapshot()
                ag_bad = next(a for a in snap_bad["agents"] if a["profile"]["name"] == "坏时间角色")
                p_bad = next(p for p in snap_bad["projects"] if p["id"] == "p_old")
                self.assertFalse(ag_bad["now"]["card_warning"])
                self.assertFalse(p_bad["card_warning"])


if __name__ == "__main__":
    import unittest
    unittest.main()
