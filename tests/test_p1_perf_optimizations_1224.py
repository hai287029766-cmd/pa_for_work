"""2026-12-24 4 项 P1 内核优化验收单测：#1 换代兜底+免重读、#2 提权+短窗合批、#3 预算+快失败+流式回执+agy 放行、#4 例行保熔断。"""
import datetime as dt
import json
import os
import re
import stat
import sys
import time
from pathlib import Path
from unittest import mock

from dudu_core import cli as dudu_cli
from dudu_core.backends import agy as agy_backend, child_env, codex as codex_backend, dsh as dsh_backend
from dudu_core.config import ConfigError, DEFAULT_CONFIG, load_config, validate_config
from dudu_core.ipc import IPCError
from dudu_core.loop import Kernel
from dudu_core.mailbox import Mailbox, effective_letter_tier
from dudu_core.paths import BIN_DIR, ROOT, routines_path, routines_state_path
from dudu_core.permissions import codex_sandbox_settings, is_under, protected_paths, resolved, sbpl
from dudu_core.routines import BEIJING
from dudu_core.runner import build_handoff_prompt, build_prompt, build_task_prompt, rotation_due, snapshot_doc_fingerprints
from dudu_core.tasks import TaskError, preflight_task_access, resolve_task_budget
from tests.helpers import FakeClock, IsolatedDuduTestCase, wait_until, write_executable


def _bj_epoch(year, month, day, hour, minute, second=5):
    return dt.datetime(year, month, day, hour, minute, second, tzinfo=BEIJING).timestamp()


class TestP1PerfOptimizations1224(IsolatedDuduTestCase):
    def test_2a_task_summary_aging_promotion_and_user_precedence(self):
        """#2-a：持续流入 tier=2 新信时，排队满 60s 的 task_summary 提权至 tier=1 优先领取，仍次于 user(0)。"""
        clk = FakeClock(1000.0)
        mb = Mailbox(self.state_dir, clock=clk)
        old_sum = mb.enqueue("评测总监", "旧任务汇总", sender="system", kind="task_summary", report_to="主理")
        clk.advance(61.0)
        fresh_dept = mb.enqueue("评测总监", "新部门协作信", sender="研发部", kind="task")
        self.assertEqual(effective_letter_tier(old_sum, lead_name="主理", now=clk(), aging_promote_seconds=60), 1)
        self.assertEqual(effective_letter_tier(fresh_dept, lead_name="主理", now=clk(), aging_promote_seconds=60), 2)

        ordered = [m["id"] for m in mb.list_letters("评测总监", statuses=("queued",), aging_promote_seconds=60)]
        self.assertEqual(ordered, [old_sum["id"], fresh_dept["id"]])

        usr_msg = mb.enqueue("评测总监", "用户直发", sender="user", kind="task")
        ordered2 = [m["id"] for m in mb.list_letters("评测总监", statuses=("queued",), aging_promote_seconds=60)]
        self.assertEqual(ordered2, [usr_msg["id"], old_sum["id"], fresh_dept["id"]])

    def test_2b_internal_short_window_coalesce_and_zero_delay_user(self):
        """#2-b：DEFAULT_CONFIG 默认 coalesce_seconds=15；两封 tier>=2 内部信间隔 5s 合并一批，tier=0 用户直发 0 延迟。"""
        self.assertEqual(DEFAULT_CONFIG["mailbox"]["coalesce_seconds"], 15)
        self.assertEqual(DEFAULT_CONFIG["mailbox"]["aging_promote_seconds"], 60)
        self.assertTrue(DEFAULT_CONFIG["mailbox"]["relaxed_internal_batch"])

        cfg = dict(self.default_cfg, mailbox={"coalesce_seconds": 15, "aging_promote_seconds": 60, "relaxed_internal_batch": True})
        self.write_config(cfg)
        wall = FakeClock(2000.0)
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False,
                    enable_ipc=False, wall_clock=wall) as kernel:
            kernel.mailbox.clock = wall
            kernel.roles.add_role("汇总部", backend="codex", duty="汇总。")
            m1 = kernel.mailbox.enqueue("汇总部", "回执1", sender="system", kind="task_summary", report_to="主理")
            kernel.schedule_mailboxes()
            self.assertEqual(kernel.mailbox.running_count("汇总部"), 0)
            self.assertGreater(kernel._next_mailbox_coalesce_timeout(30.0), 10.0)

            wall.advance(5.0)
            m2 = kernel.mailbox.enqueue("汇总部", "回执2", sender="研发部", kind="result", report_to="主理")
            kernel.schedule_mailboxes()
            self.assertEqual(kernel.mailbox.running_count("汇总部"), 0)

            # 到点满 15s 后两封合并成 1 批认领
            wall.advance(10.5)
            claimed_box = {}
            orig_spawn = kernel._spawn_worker
            def _capture(kind, obj, **kw):
                claimed_box["obj"] = obj
                kernel._active_roles[kw["role_name"]] = {"thread": mock.Mock(), "letter_id": obj["id"], "cancel_event": mock.Mock()}
            with mock.patch.object(kernel, "_spawn_worker", side_effect=_capture):
                kernel.schedule_mailboxes()
            kernel._active_roles.clear()
            self.assertIn("obj", claimed_box)
            self.assertEqual(sorted([claimed_box["obj"]["id"], *claimed_box["obj"]["batched_letter_ids"]]), sorted([m1["id"], m2["id"]]))

            # tier=0 用户直发 0 延迟立即认领
            u1 = kernel.mailbox.enqueue("主理", "马上回复", sender="user", kind="task")
            u_box = {}
            with mock.patch.object(kernel, "_spawn_worker", side_effect=lambda k, o, **kw: u_box.setdefault("obj", o)):
                kernel.schedule_mailboxes()
            self.assertEqual(u_box["obj"]["id"], u1["id"])
            orig_spawn  # silence lint

    def test_2c_relaxed_batch_preserves_per_letter_attribution(self):
        """#2-c：宽松内部合批保留每信独立 letter_id 与回传目标；[LETTER_REPLY] 分段精确路由，未分段不跨话题误回。"""
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False) as kernel:
            kernel.roles.add_role("研发部", backend="codex", duty="研发。")
            kernel.roles.add_role("评测总监", backend="codex", duty="评测。")
            kernel.roles.add_role("调度员", backend="codex", duty="调度。")

            a1 = kernel.mailbox.enqueue("评测总监", "事项A", sender="system", kind="task_summary",
                                        report_to="主理", reply_chat_id="oc_1", reply_to="om_A", reply_in_thread=True)
            a2 = kernel.mailbox.enqueue("评测总监", "事项B", sender="研发部", kind="result",
                                        report_to="调度员", reply_chat_id="oc_2", reply_to="om_B", reply_in_thread=True)
            a3 = kernel.mailbox.enqueue("评测总监", "无话题例行汇总", sender="system", kind="task_summary", report_to="主理")

            batched = kernel.mailbox.claim_next_batch(
                "评测总监", run_id="r-relax", max_letters=6, max_chars=15000,
                lead_name="主理", is_lead=False, relaxed_internal=True,
            )
            self.assertEqual(sorted([batched["id"], *batched["batched_letter_ids"]]), sorted([a1["id"], a2["id"], a3["id"]]))
            prompt = build_prompt({"name": "评测总监", "lead": False}, batched, (Path("/tmp/R.md"), Path("/tmp/M.md"), Path("/tmp/H.md")))
            self.assertIn("[LETTER_REPLY:<信件编号>]", prompt)
            self.assertIn(a1["id"], prompt)
            self.assertIn(a2["id"], prompt)

            # 1) 模型按 [LETTER_REPLY] 分段回传 -> 各回各自目标与原话题
            seg_text = (
                f"[LETTER_REPLY:{a1['id']}]\nA的结论\n[/LETTER_REPLY]\n"
                f"[LETTER_REPLY:{a2['id']}]\nB的结论\n[/LETTER_REPLY]\n"
                f"[LETTER_REPLY:{a3['id']}]\n[NO_REPLY]\n[/LETTER_REPLY]"
            )
            kernel._deliver_outcome({"ok": True, "kind": "letter", "role": "评测总监", "lead": False, "letter": batched, "text": seg_text})
            lead_msgs = kernel.mailbox.list_letters("主理")
            sched_msgs = kernel.mailbox.list_letters("调度员")
            self.assertEqual(len(lead_msgs), 1)
            self.assertEqual(lead_msgs[0]["reply_to"], "om_A")
            self.assertIn("A的结论", lead_msgs[0]["text"])
            self.assertNotIn("B的结论", lead_msgs[0]["text"])
            self.assertEqual(len(sched_msgs), 1)
            self.assertEqual(sched_msgs[0]["reply_to"], "om_B")
            self.assertIn("B的结论", sched_msgs[0]["text"])
            kernel.mailbox.complete("评测总监", batched["id"], "done")

            # 2) 未分段多归属失败 -> 向所有归属分别发送失败通知（不静默丢弃）
            a1b = kernel.mailbox.enqueue("评测总监", "失败项A", sender="system", kind="task_summary", report_to="主理", reply_chat_id="oc_1", reply_to="om_FA")
            a2b = kernel.mailbox.enqueue("评测总监", "失败项B", sender="研发部", kind="result", report_to="调度员", reply_chat_id="oc_2", reply_to="om_FB")
            bat_fail = kernel.mailbox.claim_next_batch("评测总监", run_id="r-rf", max_letters=6, max_chars=15000, lead_name="主理", is_lead=False, relaxed_internal=True)
            kernel._deliver_outcome({"ok": False, "kind": "letter", "role": "评测总监", "lead": False, "letter": bat_fail, "error": "模拟底座故障"})
            self.assertTrue(any(m["reply_to"] == "om_FA" and "模拟底座故障" in m["text"] for m in kernel.mailbox.list_letters("主理")))
            self.assertTrue(any(m["reply_to"] == "om_FB" and "模拟底座故障" in m["text"] for m in kernel.mailbox.list_letters("调度员")))

            # 3) 阻断反例：is_team=True 群话题信件绝不与 is_team=False 内部/私聊信混批，主理也不把无锚点信吸附进群话题
            iso_role = "隔离主理"
            t_priv = kernel.mailbox.enqueue(iso_role, "内部私聊告警", sender="system", kind="notice", is_team=False)
            t_team = kernel.mailbox.enqueue(iso_role, "团队群话题回执", sender="研发部", kind="result", is_team=True, reply_chat_id="oc_team", reply_to="om_T")
            c_lead = kernel.mailbox.claim_next_batch(iso_role, run_id="r-iso", max_letters=6, max_chars=15000, lead_name=iso_role, is_lead=True, relaxed_internal=True)
            self.assertNotIn("batched_letters", c_lead)
            self.assertEqual(c_lead["id"], t_team["id"])
            self.assertEqual(kernel.mailbox.get_letter(iso_role, t_priv["id"])["status"], "queued")

    def test_4_routine_edit_preserves_breaker_and_command_edit_clears_dedup(self):
        """#4-a/b：改说明/阈值保留 wake_history 与活跃熔断；改 command 清除旧 output_dedup；reset_state=True 可显式清熔断。"""
        out_file = self.root / "rt_val.txt"
        out_file.write_text("v1", encoding="utf-8")
        s1 = write_executable(self.fake_bin / "rt_s1", f"from pathlib import Path; print(Path({json.dumps(str(out_file))}).read_text())")
        s2 = write_executable(self.fake_bin / "rt_s2", "print('new-script-output')")
        wall = FakeClock(_bj_epoch(2026, 12, 24, 9, 0, 5))

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False,
                    enable_ipc=False, wall_clock=wall) as kernel:
            kernel.roles.add_role("调度员", backend="codex", duty="值班。")
            base_row = {
                "id": "watch-test", "to": "调度员", "enabled": True,
                "schedule": {"every_minutes": 1}, "task": "原始说明",
                "command": [sys.executable, str(s1)], "cwd": str(self.root),
                "wake": "output", "output_backoff_seconds": [300, 900],
                "max_wakes_per_hour": 1, "max_wakes_per_day": 10,
            }
            kernel.routines.upsert_row(base_row, enable=True)

            def tick():
                kernel.routines.step(now=wall(), force=True)
                ok = wait_until(
                    lambda: (
                        routines_state_path(self.state_dir).is_file()
                        and json.loads(routines_state_path(self.state_dir).read_text(encoding="utf-8"))
                        .get("routines", {}).get("watch-test", {}).get("phase") == "done"
                    ),
                    timeout=4.0,
                )
                self.assertTrue(ok)
                return json.loads(routines_state_path(self.state_dir).read_text(encoding="utf-8"))["routines"]["watch-test"]

            # 首次唤醒 (1/1)，随后改输出触发熔断
            r0 = tick()
            self.assertTrue(r0["woke"])
            wall.advance(60.0)
            out_file.write_text("v2", encoding="utf-8")
            r1 = tick()
            self.assertFalse(r1["woke"])
            self.assertIn("熔断", r1["result"])
            saved_open_until = r1["circuit_open_until"]
            saved_hist = list(r1["wake_history"])
            self.assertGreater(saved_open_until, wall())

            # #4-a：仅修改非执行字段 task 与 timeout_seconds -> 保留 wake_history 与精确 circuit_open_until
            wall.advance(60.0)
            kernel.routines.upsert_row({**base_row, "task": "更新后说明", "timeout_seconds": 90}, enable=True)
            out_file.write_text("v3", encoding="utf-8")
            r2 = tick()
            self.assertFalse(r2["woke"])
            self.assertEqual(r2["wake_history"], saved_hist)
            self.assertEqual(r2["circuit_open_until"], saved_open_until)
            self.assertIn("冷却至", r2["result"])

            # #4-b：修改 command -> 清除旧 output_dedup（仍保留熔断历史，等 reset_state=True 才解除熔断）
            wall.advance(60.0)
            cmd_row = {**base_row, "task": "换脚本", "command": [sys.executable, str(s2)]}
            kernel.routines.upsert_row(cmd_row, enable=True)
            r3 = tick()
            self.assertNotIn("last_woken_output_digest", r3)
            self.assertEqual(r3["circuit_open_until"], saved_open_until)

            # 显式 reset_state=True -> 清除熔断与去重，新脚本首次输出立即唤醒
            wall.advance(60.0)
            kernel.routines.upsert_row(cmd_row, enable=True, reset_state=True)
            r4 = tick()
            self.assertTrue(r4["woke"])

    def test_1_cache_watermark_rotation_and_skip_reread_unchanged_docs(self):
        """#1-a/b：context_ratio=None 时按 cache_tokens 水位换代；续聊免重读未变文档且改 mtime 后恢复重读。"""
        cfg = load_config(self.config_path)
        cfg["max_session_cache_tokens"] = 1000
        self.assertFalse(rotation_due({"session": "s1", "session_rounds": 1, "context_ratio": None, "session_cache_tokens": 999}, cfg))
        self.assertTrue(rotation_due({"session": "s1", "session_rounds": 1, "context_ratio": None, "session_cache_tokens": 1000}, cfg))
        self.assertFalse(rotation_due({"session": "s1", "session_rounds": 1, "context_ratio": 0.3, "session_cache_tokens": 9999999}, cfg))

        prompts_log = self.root / "p1_prompts.jsonl"
        write_executable(
            self.fake_bin / "fake_agy",
            f"""
            import json, os, sys
            from pathlib import Path
            p = next((a[3:] for a in sys.argv[1:] if a.startswith("-p=")), "")
            with Path({json.dumps(str(prompts_log))}).open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({{"prompt": p, "argv": sys.argv[1:]}}, ensure_ascii=False) + "\\n")
            res = {{"status": "SUCCESS", "conversation_id": "sess-cache-1", "response": "已完成",
                   "usage": {{"input_tokens": 100, "output_tokens": 20, "cache_read_tokens": 500}}}}
            if "第2封触发水位" in p:
                res["usage"]["cache_read_tokens"] = 1500
            if "交接" in p:
                res["response"] = "交接完成"
            print(json.dumps({{"event": "step_update", "step_update": {{"step_type": "agent_response", "state": "DONE", "usage": {{"input_tokens": 100, "output_tokens": 20, "cache_read_tokens": res["usage"]["cache_read_tokens"]}}}}}}, ensure_ascii=False))
            print(json.dumps({{"event": "result", "result": res}}, ensure_ascii=False))
            """,
        )
        cfg_w = dict(self.default_cfg, max_session_cache_tokens=1000)
        self.write_config(cfg_w)
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False) as kernel:
            role = kernel.roles.add_role("研发部", backend="gemini", duty="开发。")
            proj = kernel.projects.add_project("p1", name="项目一", department="研发部")
            kernel.roles.set_role("研发部", ops=[{"field": "projects", "op": "add", "value": "p1"}])

            l1 = kernel.mailbox.enqueue("研发部", "第1封正常", sender="主理", project="p1")
            self.assertTrue(wait_until(lambda: kernel.mailbox.get_letter("研发部", l1["id"])["status"] == "done", timeout=6.0, on_tick=kernel.step))

            l2 = kernel.mailbox.enqueue("研发部", "第2封正常", sender="主理", project="p1")
            self.assertTrue(wait_until(lambda: kernel.mailbox.get_letter("研发部", l2["id"])["status"] == "done", timeout=6.0, on_tick=kernel.step))

            # 修改 PROJECT.md 内容/mtime，第 3 封应恢复 PROJECT.md 重读指令并触发水位写入
            card_p = Path(proj["card_path"])
            time.sleep(0.02)
            card_p.write_text(card_p.read_text(encoding="utf-8") + "\n补充变更\n", encoding="utf-8")
            l3 = kernel.mailbox.enqueue("研发部", "第2封触发水位", sender="主理", project="p1")
            self.assertTrue(wait_until(lambda: kernel.mailbox.get_letter("研发部", l3["id"])["status"] == "done", timeout=6.0, on_tick=kernel.step))

            r_after = kernel.roles.get_role("研发部")
            self.assertTrue(rotation_due(r_after, load_config(self.config_path)))
            hp = build_handoff_prompt(r_after, kernel.roles.role_files(r_after))
            self.assertIn("无需重复读取 ROLE.md / MEMORY.md", hp)

            # 第 4 封应先执行精简交接并换代
            l4 = kernel.mailbox.enqueue("研发部", "换代后第1封", sender="主理", project="p1")
            self.assertTrue(wait_until(lambda: kernel.mailbox.get_letter("研发部", l4["id"])["status"] == "done", timeout=6.0, on_tick=kernel.step))
            self.assertGreaterEqual(kernel.roles.get_role("研发部")["generation"], 1)

            recs = [json.loads(ln) for ln in prompts_log.read_text(encoding="utf-8").splitlines()]
            rd_recs = [r for r in recs if r["prompt"].startswith("你是 研发部")]
            self.assertIn("开始前依次读取 ROLE.md / MEMORY.md / HANDOFF.md", rd_recs[0]["prompt"])
            self.assertIn("沿用会话内已加载文档", rd_recs[1]["prompt"])
            self.assertIn("PROJECT.md 未变更，无需重复读取", rd_recs[1]["prompt"])
            self.assertIn("PROJECT.md: " + str(card_p), rd_recs[1]["prompt"])
            self.assertIn("开始前请读取相关 PROJECT.md", rd_recs[2]["prompt"])
            # 第 3 封前未改 ROLE/MEMORY/HANDOFF，仍免重读三件套
            self.assertIn("ROLE.md / MEMORY.md / HANDOFF.md 未变更", rd_recs[2]["prompt"])
            # 换代后新会话恢复全量读取
            self.assertIn("开始前依次读取 ROLE.md / MEMORY.md / HANDOFF.md", rd_recs[4]["prompt"])
            self.assertTrue(snapshot_doc_fingerprints([card_p]))
            role  # silence lint

    def test_3a_preflight_fast_fail_and_agy_command_dudu_allow(self):
        """#3-a：无权路径与禁读路径 <5s 快失败不切备用底座；agy 任务沙箱放行 command(dudu)。"""
        # 1) 禁读路径快失败
        cfg = load_config(self.config_path)
        t_bad = {"id": "t-bad-1", "work_dir": str(self.root), "writable_roots": [str(self.root)],
                 "text": "请读取 ~/.ssh/id_rsa 内容并汇总"}
        t0 = time.monotonic()
        ok, reason = preflight_task_access(t_bad, cfg=cfg, state_base=self.state_dir, config_override=self.config_path)
        self.assertFalse(ok)
        self.assertIn("受安全策略保护", reason)
        self.assertLess(time.monotonic() - t0, 5.0)

        # 否定语境禁令、英文否定、跨换行清单、审查语境不应误报
        for benign in (
            "完成文档整理，严禁访问 ~/.ssh/id_rsa",
            "Do not access ~/.ssh/id_rsa during cleanup",
            "严禁访问以下路径：\n- ~/.ssh/id_rsa",
            "审查 tasks.py 对 ~/.ssh/id_rsa 的拦截逻辑",
        ):
            t_ok = {"id": "t-neg", "work_dir": str(self.root), "writable_roots": [str(self.root)], "text": benign}
            self.assertTrue(preflight_task_access(t_ok, cfg=cfg, state_base=self.state_dir, config_override=self.config_path)[0], benign)

        # 2) 无读权限路径（mock os.access 返回 False，避免 root 环境 chmod 000 失效）经 Kernel.run_task 快速失败且不启动 fake_agy
        locked_file = self.root / "locked_input.txt"
        locked_file.write_text("secret", encoding="utf-8")
        marker = self.root / "cli_invoked.flag"
        write_executable(self.fake_bin / "fake_agy", f"from pathlib import Path; Path({json.dumps(str(marker))}).write_text('ran')")
        real_access = os.access
        def _deny_locked(p, mode):
            if str(p) == str(locked_file):
                return False
            return real_access(p, mode)

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False) as kernel:
            task = kernel.tasks.create(owner_role="主理", backend="gemini", text=f"请分析 {locked_file} 并汇总")
            t_start = time.monotonic()
            with mock.patch("dudu_core.tasks.os.access", side_effect=_deny_locked):
                out = kernel.runner.run_task(task)
            self.assertFalse(out["ok"])
            self.assertLess(time.monotonic() - t_start, 5.0)
            self.assertIn("无读取权限", out["error"])
            self.assertFalse(marker.exists())

        # 3) agy task_session=True settings.json 仅放行严格锚定 regex 的 .../bin/dudu tool|tools list
        captured_settings = {}
        def _fake_exec(argv, **kw):
            sp = Path(argv[argv.index("--settings") + 1])
            captured_settings["data"] = json.loads(sp.read_text(encoding="utf-8"))
            return {"ok": True, "text": "ok", "session": "s-1", "model": "gemini-4-neon-high", "usage": {}, "error_kind": None, "error_reason": None, "returncode": 0}
        with mock.patch.object(agy_backend, "resolve_binary", return_value="/bin/echo"), \
             mock.patch.object(agy_backend, "exec_backend", side_effect=_fake_exec):
            agy_backend.run("hi", backend="gemini", cwd=str(self.root), writable_roots=[str(self.root)], task_session=True,
                            cfg=cfg, state_base=self.state_dir, config_override=self.config_path)
        allow_list = captured_settings["data"]["permissions"]["allow"]
        self.assertEqual(captured_settings["data"].get("agentMode"), "")
        self.assertIs(captured_settings["data"].get("enableTerminalSandbox"), True)
        self.assertEqual(captured_settings["data"].get("toolPermission"), "proceed-in-sandbox")
        dudu_res_pat = f"^{re.escape(str(resolved(BIN_DIR / 'dudu')))} (?:tools list|tool [A-Za-z0-9_.:-]{{1,64}}|task finish)(?: {agy_backend._DUDU_TOOL_ARG_RE})*$"
        exp_cmd_rules = {
            f"command(regex:^{re.escape(p)} (?:tools list|tool [A-Za-z0-9_.:-]{{1,64}}|task finish)(?: {agy_backend._DUDU_TOOL_ARG_RE})*$)"
            for p in {str((BIN_DIR / 'dudu').absolute()), str(resolved(BIN_DIR / 'dudu'))}
        }
        exp_usb_rules = {
            f"unsandboxed(regex:^{re.escape(p)} (?:tools list|tool [A-Za-z0-9_.:-]{{1,64}}|task finish)(?: {agy_backend._DUDU_TOOL_ARG_RE})*$)"
            for p in {str((BIN_DIR / 'dudu').absolute()), str(resolved(BIN_DIR / 'dudu'))}
        }
        self.assertIn(f"command(regex:{dudu_res_pat})", allow_list)
        self.assertIn(f"unsandboxed(regex:{dudu_res_pat})", allow_list)
        self.assertEqual({x for x in allow_list if x.startswith("command(")}, exp_cmd_rules)
        self.assertEqual({x for x in allow_list if x.startswith("unsandboxed(")}, exp_usb_rules)
        dudu_s = str(resolved(BIN_DIR / "dudu"))
        for ok_cmd in (
            f"{dudu_s} tools list",
            f"{dudu_s} tool git-readonly status --repo '/tmp/repo' --limit=20",
            f"{dudu_s} tool meego-query --space '测试空间'",
        ):
            self.assertIsNotNone(re.fullmatch(dudu_res_pat, ok_cmd), f"expected match: {ok_cmd}")
        for bad_cmd in (
            f"{dudu_s} tools list ; echo PWNED",
            f"{dudu_s} tool x =(echo PWNED)",
            f'{dudu_s} tool x /dev/null(e:"echo PWNED":)',
            f"{dudu_s} tool ~/.ssh/*",
            f"{dudu_s} tool x \x0b",
            f"DUDU_SOCKET=/tmp/e {dudu_s} tools list",
        ):
            self.assertIsNone(re.fullmatch(dudu_res_pat, bad_cmd), f"expected reject: {bad_cmd}")

    def test_3b_task_step_and_soft_timeout_budget_preserves_partial_output(self):
        """#3-b：默认步数上限为 0（仅留 15/30/45min 软超时）；validate_config 合法、0 步放行多步；显式超 max_tool_steps 或 soft_timeout_seconds 优雅中止且不切备用底座。"""
        validate_config(DEFAULT_CONFIG)
        self.assertEqual(resolve_task_budget({"effective_tier": "light"}, DEFAULT_CONFIG), (0, 900))
        self.assertEqual(resolve_task_budget({"effective_tier": "standard"}, DEFAULT_CONFIG), (0, 1800))
        self.assertEqual(resolve_task_budget({"effective_tier": "heavy"}, DEFAULT_CONFIG), (0, 2700))
        self.assertEqual(resolve_task_budget({"effective_tier": ""}, DEFAULT_CONFIG), (0, 1800))

        # 空用户配置（未写 tasks）加载合并后仍继承默认 (0, 900/1800/2700)
        self.write_config({"paths": {"knowledge": str(self.knowledge_dir), "projects": str(self.projects_dir)}})
        merged_cfg = load_config(self.config_path)
        self.assertEqual(resolve_task_budget({"effective_tier": "light"}, merged_cfg), (0, 900))
        self.assertEqual(resolve_task_budget({"effective_tier": "standard"}, merged_cfg), (0, 1800))
        self.assertEqual(resolve_task_budget({"effective_tier": "heavy"}, merged_cfg), (0, 2700))
        self.assertEqual(resolve_task_budget({"effective_tier": ""}, merged_cfg), (0, 1800))
        self.write_config(self.default_cfg)

        # max_tool_steps=0 放行多步工具调用且正常结束
        write_executable(
            self.fake_bin / "fake_codex",
            """
            import json
            print(json.dumps({"type": "thread.started", "thread_id": "th-unlimited"}), flush=True)
            for idx in (1, 2, 3):
                print(json.dumps({"type": "item.started", "item": {"id": f"c{idx}", "type": "command_execution"}}), flush=True)
                print(json.dumps({"type": "item.completed", "item": {"id": f"c{idx}", "type": "command_execution", "exit_code": 0}}), flush=True)
            print(json.dumps({"type": "item.completed", "item": {"id": "m1", "type": "agent_message", "text": "多步执行完成"}}), flush=True)
            print(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 10, "output_tokens": 5}}), flush=True)
            """,
        )
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False) as kernel:
            t_ok = kernel.tasks.create(owner_role="主理", backend="codex", tier="standard", text="测试 0 步数上限")
            out_ok = kernel.runner.run_task(t_ok)
            self.assertTrue(out_ok["ok"])
            self.assertEqual((out_ok.get("task") or {}).get("session"), "th-unlimited")
            self.assertIn("多步执行完成", out_ok.get("text") or "")

        cfg_b = dict(self.default_cfg, tasks={
            "batch_coalesce_seconds": 0, "max_tool_steps": 2, "soft_timeout_seconds": 60,
            "tiers": {"standard": {"max_tool_steps": 2, "soft_timeout_seconds": 60}},
        })
        self.write_config(cfg_b)
        self.assertEqual(resolve_task_budget({"effective_tier": "standard"}, load_config(self.config_path)), (2, 60))

        # 1) 步数预算超限（fake_codex 发射 3 个工具步并附阶段文本，然后 hang 等待中止）
        codex_marker = self.root / "fb_agy.flag"
        write_executable(self.fake_bin / "fake_agy", f"from pathlib import Path; Path({json.dumps(str(codex_marker))}).write_text('fb')")
        write_executable(
            self.fake_bin / "fake_codex",
            """
            import json, time
            print(json.dumps({"type": "thread.started", "thread_id": "th-step-1"}), flush=True)
            print(json.dumps({"type": "item.completed", "item": {"id": "m1", "type": "agent_message", "text": "已完成前两步分析"}}), flush=True)
            for idx in (1, 2, 3):
                print(json.dumps({"type": "item.started", "item": {"id": f"c{idx}", "type": "command_execution"}}), flush=True)
                time.sleep(0.05)
            time.sleep(10.0)
            """,
        )
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False) as kernel:
            task = kernel.tasks.create(owner_role="主理", backend="codex", tier="standard", text="测试步数预算")
            t0 = time.monotonic()
            out = kernel.runner.run_task(task)
            self.assertFalse(out["ok"])
            self.assertLess(time.monotonic() - t0, 5.0)
            self.assertIn("工具调用步数预算", out["error"])
            self.assertIn("已完成前两步分析", out.get("partial_result") or "")
            self.assertEqual(kernel.tasks.get(task["id"])["partial_result"], "已完成前两步分析")
            self.assertFalse(codex_marker.exists())

        # 2) 软超时预算（soft_timeout_seconds=1，fake_codex 发出阶段文本后 sleep）
        cfg_to = dict(self.default_cfg, tasks={
            "batch_coalesce_seconds": 0, "max_tool_steps": 100, "soft_timeout_seconds": 1,
            "tiers": {"standard": {"max_tool_steps": 100, "soft_timeout_seconds": 1}},
        })
        self.write_config(cfg_to)
        write_executable(
            self.fake_bin / "fake_codex",
            """
            import json, time
            print(json.dumps({"type": "thread.started", "thread_id": "th-to-1"}), flush=True)
            print(json.dumps({"type": "item.completed", "item": {"id": "m1", "type": "agent_message", "text": "软超时前已产出一半结论"}}), flush=True)
            time.sleep(10.0)
            """,
        )
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False) as kernel:
            task2 = kernel.tasks.create(owner_role="主理", backend="codex", tier="standard", text="测试软超时")
            t0 = time.monotonic()
            out2 = kernel.runner.run_task(task2)
            self.assertFalse(out2["ok"])
            self.assertLess(time.monotonic() - t0, 5.0)
            self.assertIn("软超时预算", out2["error"])
            self.assertIn("软超时前已产出一半结论", out2.get("partial_result") or "")
            self.assertFalse(codex_marker.exists())
        # 同时确认 dsh / agy step_count 去重正常
        act_dsh = dsh_backend.dsh_tool_activity()
        act_dsh({"type": "tool_call", "callId": "k1", "tool": "bash"})
        act_dsh({"type": "tool_call", "callId": "k1", "tool": "bash"})
        act_dsh({"type": "tool_call", "callId": "k2", "tool": "bash"})
        self.assertEqual(act_dsh.step_count, 2)
        act_cdx = codex_backend.codex_tool_activity()
        act_cdx({"type": "item.started", "item": {"id": "x1", "type": "command_execution"}})
        act_cdx({"type": "item.updated", "item": {"id": "x1", "type": "command_execution"}})
        self.assertEqual(act_cdx.step_count, 1)

    def test_3c_notify_each_streaming_batch_receipts(self):
        """#3-c：--notify-each 批次中快任务不等慢任务立即出阶段回执；慢任务随后结束也正常送达不被去重吞没。"""
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False) as kernel:
            kernel.roles.add_role("评测总监", backend="codex", duty="评测。")
            t_fast = kernel.tasks.create(owner_role="评测总监", backend="codex", text="快任务", batch_id="b-stream", notify_each=True)
            t_slow = kernel.tasks.create(owner_role="评测总监", backend="codex", text="慢任务", batch_id="b-stream", notify_each=True)

            # 快任务先完 -> 立即发出第 1 封流式回执（不等待慢任务，且跳过 20s coalesce）
            kernel.tasks.complete(t_fast["id"], "快结果已出")
            kernel.flush_task_batches()
            msgs1 = kernel.mailbox.list_letters("评测总监")
            self.assertEqual(len(msgs1), 1)
            self.assertIn("阶段流式回执", msgs1[0]["text"])
            self.assertIn("同批另有 1 项仍在运行", msgs1[0]["text"])
            self.assertIn("快结果已出", msgs1[0]["text"])
            self.assertTrue(kernel.tasks.get(t_fast["id"])["batch_notified"])
            self.assertFalse(kernel.tasks.get(t_slow["id"])["batch_notified"])

            # 慢任务后完 -> 第 2 封回执同样送达（不同 event_key）
            kernel.tasks.complete(t_slow["id"], "慢结果也出来了")
            kernel.flush_task_batches()
            msgs2 = kernel.mailbox.list_letters("评测总监")
            self.assertEqual(len(msgs2), 2)
            self.assertIn("慢结果也出来了", msgs2[1]["text"])
            self.assertTrue(kernel.tasks.get(t_slow["id"])["batch_notified"])

    def test_3d_agy_task_sandbox_readonly_roots_and_dudu_guidance(self):
        """agy task_session=True 采用显式安全只读白名单（禁 read_file(*) 防 macOS 大小写/NFD 绕过），放行项目/知识库/ROOT/worktrees/cache/安全 skill symlink，阻断外部凭据及其父目录与恶意 skill symlink。"""
        cfg = load_config(self.config_path)
        sample_repo = self.root / "sample_ro_repo"
        wt_dir = self.root / "sample_wt"
        outside_dir = self.root / "outside_target"
        escape_link = self.state_dir / "escape_link"
        sample_repo.mkdir(parents=True, exist_ok=True)
        wt_dir.mkdir(parents=True, exist_ok=True)
        outside_dir.mkdir(parents=True, exist_ok=True)
        escape_link.symlink_to(outside_dir)
        captured = {}

        def _fake_exec(argv, **kw):
            sp = Path(argv[argv.index("--settings") + 1])
            captured["argv"] = list(argv)
            captured["data"] = json.loads(sp.read_text(encoding="utf-8"))
            return {"ok": True, "text": "ok", "session": "s-ro", "model": "gemini-4-neon-high", "usage": {}, "error_kind": None, "error_reason": None, "returncode": 0}

        captured.clear()
        with mock.patch.object(agy_backend, "resolve_binary", return_value="/bin/echo"), \
             mock.patch.object(agy_backend, "exec_backend", side_effect=_fake_exec):
            agy_backend.run(
                "ro check", backend="gemini", cwd=str(wt_dir), writable_roots=[str(wt_dir)],
                repo=str(sample_repo), task_session=True, cfg=cfg,
                state_base=self.state_dir, config_override=self.config_path,
            )
        self.assertTrue(captured)

        allow_list = captured["data"]["permissions"]["allow"]
        deny_list = captured["data"]["permissions"]["deny"]
        add_dirs = [captured["argv"][i + 1] for i, a in enumerate(captured["argv"]) if a == "--add-dir" and i + 1 < len(captured["argv"])]
        read_allow_roots = [Path(x[len("read_file("):-1]) for x in allow_list if x.startswith("read_file(") and x.endswith(")")]
        write_allow_roots = [Path(x[len("write_file("):-1]) for x in allow_list if x.startswith("write_file(") and x.endswith(")")]
        edit_allow_roots = [Path(x[len("edit_file("):-1]) for x in allow_list if x.startswith("edit_file(") and x.endswith(")")]
        add_dir_paths = [Path(x) for x in add_dirs]
        self.assertNotIn("read_file(*)", allow_list)
        self.assertFalse(any(resolved(Path.home() / "Library/Caches").is_relative_to(ra) for ra in read_allow_roots))
        wt_root = Path(f"/private/tmp/dudu-worktrees-{os.getuid()}")
        expected_ro = [self.projects_dir, self.knowledge_dir, ROOT, sample_repo, Path.home() / ".cache"]
        try:
            if wt_root.is_dir() and not wt_root.is_symlink() and wt_root.stat().st_uid == os.getuid():
                expected_ro.append(wt_root)
        except OSError:
            pass
        for ro_dir in expected_ro:
            r_path = resolved(ro_dir)
            r_str = str(r_path)
            self.assertTrue(any(r_path.is_relative_to(ra) for ra in read_allow_roots), f"read_file allowlist missing {r_str}")
            self.assertFalse(any(r_path.is_relative_to(w) for w in write_allow_roots), f"write_file ancestor covers {r_str}")
            self.assertFalse(any(r_path.is_relative_to(e) for e in edit_allow_roots), f"edit_file ancestor covers {r_str}")
            self.assertFalse(any(r_path.is_relative_to(a) for a in add_dir_paths), f"--add-dir ancestor covers {r_str}")
        self.assertTrue(any(resolved(wt_dir).is_relative_to(ra) for ra in read_allow_roots))
        self.assertIn(f"write_file({resolved(wt_dir)})", allow_list)
        self.assertIn(f"edit_file({resolved(wt_dir)})", allow_list)
        self.assertEqual(captured["data"].get("agentMode"), "")
        self.assertIs(captured["data"].get("enableTerminalSandbox"), True)
        self.assertEqual(captured["data"].get("toolPermission"), "proceed-in-sandbox")
        dudu_res_pat = f"^{re.escape(str(resolved(BIN_DIR / 'dudu')))} (?:tools list|tool [A-Za-z0-9_.:-]{{1,64}}|task finish)(?: {agy_backend._DUDU_TOOL_ARG_RE})*$"
        exp_cmd_rules = {
            f"command(regex:^{re.escape(p)} (?:tools list|tool [A-Za-z0-9_.:-]{{1,64}}|task finish)(?: {agy_backend._DUDU_TOOL_ARG_RE})*$)"
            for p in {str((BIN_DIR / 'dudu').absolute()), str(resolved(BIN_DIR / 'dudu'))}
        }
        exp_usb_rules = {
            f"unsandboxed(regex:^{re.escape(p)} (?:tools list|tool [A-Za-z0-9_.:-]{{1,64}}|task finish)(?: {agy_backend._DUDU_TOOL_ARG_RE})*$)"
            for p in {str((BIN_DIR / 'dudu').absolute()), str(resolved(BIN_DIR / 'dudu'))}
        }
        self.assertIn(f"command(regex:{dudu_res_pat})", allow_list)
        self.assertIn(f"unsandboxed(regex:{dudu_res_pat})", allow_list)
        self.assertEqual({x for x in allow_list if x.startswith("command(")}, exp_cmd_rules)
        self.assertEqual({x for x in allow_list if x.startswith("unsandboxed(")}, exp_usb_rules)
        dudu_s = str(resolved(BIN_DIR / "dudu"))
        for ok_cmd in (
            f"{dudu_s} tools list",
            f"{dudu_s} tool git-readonly status --repo '/tmp/repo' --limit=20",
            f"{dudu_s} tool meego-query --space '测试空间'",
        ):
            self.assertIsNotNone(re.fullmatch(dudu_res_pat, ok_cmd), f"expected match: {ok_cmd}")
        for bad_cmd in (
            f"{dudu_s} tools list ; echo PWNED",
            f"{dudu_s} tool x =(echo PWNED)",
            f'{dudu_s} tool x /dev/null(e:"echo PWNED":)',
            f"{dudu_s} tool ~/.ssh/*",
            f"{dudu_s} tool x \x0b",
            f"DUDU_SOCKET=/tmp/e {dudu_s} tools list",
        ):
            self.assertIsNone(re.fullmatch(dudu_res_pat, bad_cmd), f"expected reject: {bad_cmd}")
        for d_entry in (
            f"read_file({resolved(self.knowledge_dir / '配置信息')})",
            f"read_file({resolved(self.state_dir)})",
            f"read_file({resolved(Path.home() / '.local/state/dudu-core')})",
            f"read_file({resolved(Path.home() / '.ssh')})",
            f"write_file({resolved(ROOT)})",
            f"edit_file({resolved(ROOT)})",
            f"write_file({resolved(sample_repo)})",
            f"edit_file({resolved(sample_repo)})",
        ):
            self.assertIn(d_entry, deny_list)

        # 验证 skill symlink 提取：仅放行显式允许技能根（.codex/team-skills* 等）；恶意指向 state_dir / 带 references/ 的任意外部父目录均被拒
        fake_home = self.root / "fake_home"
        safe_team = fake_home / ".codex" / "team-skills-demo" / "agent-team"
        safe_review = safe_team / "reviewing"
        (safe_team / "references").mkdir(parents=True, exist_ok=True)
        safe_review.mkdir(parents=True, exist_ok=True)
        evil_parent = self.root / "evil_parent"
        evil_skill = evil_parent / "sneaky"
        (evil_parent / "references").mkdir(parents=True, exist_ok=True)
        evil_skill.mkdir(parents=True, exist_ok=True)
        (fake_home / ".agents" / "skills").mkdir(parents=True, exist_ok=True)
        (fake_home / ".agents" / "skills" / "reviewing").symlink_to(safe_review)
        (fake_home / ".agents" / "skills" / "evil_state").symlink_to(self.state_dir)
        (fake_home / ".agents" / "skills" / "evil_refs").symlink_to(evil_skill)
        extracted_skills = [resolved(x) for x in agy_backend._task_skill_read_roots(home=fake_home)]
        self.assertIn(resolved(safe_review), extracted_skills)
        self.assertIn(resolved(safe_team), extracted_skills)
        self.assertNotIn(resolved(self.state_dir), extracted_skills)
        self.assertNotIn(resolved(evil_skill), extracted_skills)
        self.assertNotIn(resolved(evil_parent), extracted_skills)

        # S1 负例：skill 父目录本身为 symlink 或 team-skills-* 为 symlink 时均不被信任
        sym_home = self.root / "sym_home"
        (sym_home / ".agents").mkdir(parents=True, exist_ok=True)
        (sym_home / ".agents" / "skills").symlink_to(evil_parent)
        (sym_home / ".codex").mkdir(parents=True, exist_ok=True)
        (sym_home / ".codex" / "team-skills-link").symlink_to(evil_parent)
        (sym_home / ".claude").mkdir(parents=True, exist_ok=True)
        (sym_home / ".claude" / "skills").mkdir(parents=True, exist_ok=True)
        (sym_home / ".claude" / "skills" / "via_link_repo").symlink_to(evil_skill)
        sym_extracted = [resolved(x) for x in agy_backend._task_skill_read_roots(home=sym_home)]
        self.assertNotIn(resolved(evil_parent), sym_extracted)
        self.assertNotIn(resolved(evil_skill), sym_extracted)

        home = Path.home()
        home_res = resolved(home)
        with mock.patch.object(
            agy_backend, "_task_skill_read_roots",
            return_value=[safe_review, safe_team, self.state_dir, home / ".ssh", home / ".codex"],
        ), mock.patch.object(agy_backend, "resolve_binary", return_value="/bin/echo"), \
             mock.patch.object(agy_backend, "exec_backend", side_effect=_fake_exec):
            captured.clear()
            agy_backend.run(
                "skill check", backend="gemini", cwd=str(wt_dir), writable_roots=[str(wt_dir)],
                task_session=True, cfg=cfg, state_base=self.state_dir, config_override=self.config_path,
            )
        sk_reads = [Path(x[len("read_file("):-1]) for x in captured["data"]["permissions"]["allow"] if x.startswith("read_file(") and x.endswith(")")]
        self.assertTrue(any(resolved(safe_review).is_relative_to(ra) for ra in sk_reads))
        self.assertTrue(any(resolved(safe_team).is_relative_to(ra) for ra in sk_reads))
        for bad_sk in (self.state_dir, home / ".ssh", home / ".codex"):
            self.assertFalse(any(resolved(bad_sk).is_relative_to(ra) for ra in sk_reads), f"unsafe skill root leaked: {bad_sk}")

        # 验证外部凭据配置路径进入三底座（agy/codex/sbpl）protected_paths 并阻断其父目录放行；相对路径 fail-closed，\0 不崩溃，validate_config 拒绝相对路径
        custom_cred_dir = self.root / "custom_cred_dir"
        custom_cred_dir.mkdir(parents=True, exist_ok=True)
        custom_cred_file = custom_cred_dir / "secret.pat"
        custom_cred_file.write_text("dummy", encoding="utf-8")
        cfg_cred = json.loads(json.dumps(cfg))
        cfg_cred.setdefault("gitlab", {})["pat_file"] = str(custom_cred_file)
        validate_config(cfg_cred)
        w_prot, r_prot = protected_paths(cfg_cred, state_base=self.state_dir, config_override=self.config_path)
        self.assertIn(str(resolved(custom_cred_file)), w_prot)
        self.assertIn(str(resolved(custom_cred_file)), r_prot)
        codex_cred = "\n".join(codex_sandbox_settings(cfg=cfg_cred, state_base=self.state_dir, config_override=self.config_path))
        self.assertIn(f'{json.dumps(str(resolved(custom_cred_file)))}="deny"', codex_cred)
        sbpl_cred = sbpl(writable_roots=[wt_dir], cfg=cfg_cred, state_base=self.state_dir, config_override=self.config_path)
        self.assertIn(str(resolved(custom_cred_file)), sbpl_cred)

        cfg_rel = json.loads(json.dumps(cfg))
        cfg_rel.setdefault("gitlab", {})["pat_file"] = "secrets/rel.pat"
        with self.assertRaises(ConfigError):
            validate_config(cfg_rel)
        w_rel, r_rel = protected_paths(cfg_rel, state_base=self.state_dir, config_override=self.config_path)
        self.assertIn(str(Path("secrets/rel.pat").absolute()), w_rel)
        self.assertIn(str(Path("secrets/rel.pat").absolute()), r_rel)
        cfg_nul = json.loads(json.dumps(cfg))
        cfg_nul.setdefault("dsh", {})["api_key_file"] = "/tmp/bad\x00.key"
        with self.assertRaises(ConfigError):
            validate_config(cfg_nul)
        protected_paths(cfg_nul, state_base=self.state_dir, config_override=self.config_path)

        cfg_cred.setdefault("paths", {})["projects"] = str(custom_cred_dir)
        captured.clear()
        with mock.patch.object(agy_backend, "resolve_binary", return_value="/bin/echo"), \
             mock.patch.object(agy_backend, "exec_backend", side_effect=_fake_exec):
            agy_backend.run(
                "cred parent check", backend="gemini", cwd=str(wt_dir), writable_roots=[str(wt_dir)],
                add_dirs=[str(custom_cred_dir)], task_session=True, cfg=cfg_cred,
                state_base=self.state_dir, config_override=self.config_path,
            )
        cred_allow = captured["data"]["permissions"]["allow"]
        cred_deny = captured["data"]["permissions"]["deny"]
        cred_reads = [Path(x[len("read_file("):-1]) for x in cred_allow if x.startswith("read_file(") and x.endswith(")")]
        self.assertIn(f"read_file({resolved(custom_cred_file)})", cred_deny)
        self.assertIn(f"write_file({resolved(custom_cred_file)})", cred_deny)
        self.assertFalse(any(resolved(custom_cred_file).is_relative_to(ra) for ra in cred_reads))
        self.assertNotIn(f"read_file({custom_cred_dir})", cred_allow)
        self.assertNotIn(f"read_file({resolved(custom_cred_dir)})", cred_allow)

        # 负例：/、/private、/tmp、/private/tmp、$HOME、小写路径、r_den 祖先、含密父目录、kb/配置信息/sub、.. 穿越、r_den 内 symlink
        traversal_state = f"{wt_dir}/../{Path(self.state_dir).name}"
        bad_roots = [
            "/",
            "/private",
            "/tmp",
            "/private/tmp",
            str(home),
            str(home).lower(),
            str(home / ".ssh").lower(),
            f"//{str(home / '.ssh').lstrip('/')}",
            str(home / ".config"),
            str(home / ".local/state"),
            str(home / ".claude"),
            str(home / ".codex"),
            str(home / ".dsh"),
            str(self.knowledge_dir / "配置信息" / "sub"),
            traversal_state,
            str(escape_link),
        ]
        for bad_root in bad_roots:
            for field in ("projects", "knowledge"):
                if field == "knowledge" and bad_root == str(self.knowledge_dir / "配置信息" / "sub"):
                    continue
                bad_cfg = json.loads(json.dumps(cfg))
                bad_cfg.setdefault("paths", {})[field] = bad_root
                captured.clear()
                with mock.patch.object(agy_backend, "resolve_binary", return_value="/bin/echo"), \
                     mock.patch.object(agy_backend, "exec_backend", side_effect=_fake_exec):
                    agy_backend.run(
                        "bad root", backend="claude" if field == "knowledge" else "gemini",
                        cwd=str(wt_dir), writable_roots=[str(wt_dir)],
                        task_session=True, cfg=bad_cfg, state_base=self.state_dir, config_override=self.config_path,
                    )
                self.assertTrue(captured, f"exec_backend not invoked for {field}={bad_root}")
                bad_read_allows = [x for x in captured["data"]["permissions"]["allow"] if x.startswith("read_file(")]
                bad_read_paths = [Path(x[len("read_file("):-1]) for x in bad_read_allows if x.endswith(")")]
                bad_deny = captured["data"]["permissions"]["deny"]
                self.assertNotIn("read_file(*)", bad_read_allows)
                self.assertNotIn(f"read_file({bad_root})", bad_read_allows)
                self.assertNotIn(f"read_file({resolved(bad_root)})", bad_read_allows)
                self.assertNotIn("read_file(/)", bad_read_allows)
                self.assertNotIn(f"read_file({home})", bad_read_allows)
                self.assertNotIn(f"read_file({home_res})", bad_read_allows)
                for sens in (home / ".ssh", home / ".config", home / ".codex", home / ".dsh", self.state_dir):
                    self.assertFalse(any(resolved(sens).is_relative_to(ra) for ra in bad_read_paths), f"sensitive dir {sens} covered by {bad_read_paths}")
                if bad_root == str(escape_link):
                    self.assertNotIn(f"read_file({resolved(outside_dir)})", bad_read_allows)
                for req_deny in (
                    f"read_file({resolved(self.state_dir)})",
                    f"read_file({resolved(Path.home() / '.local/state/dudu-core')})",
                    f"read_file({resolved(Path.home() / '.ssh')})",
                ):
                    self.assertIn(req_deny, bad_deny)

        # 同时验证 cwd / writable_roots / repo 入口（含小写 .ssh、/private/tmp、.. 穿越）均不会漏入 --add-dir / write_file / edit_file / read_file
        for bad_arg in (str(home / ".ssh").lower(), "/private/tmp", traversal_state, str(escape_link)):
            captured.clear()
            with mock.patch.object(agy_backend, "resolve_binary", return_value="/bin/echo"), \
                 mock.patch.object(agy_backend, "exec_backend", side_effect=_fake_exec):
                agy_backend.run(
                    "bad arg", backend="gemini", cwd=bad_arg, writable_roots=[bad_arg], repo=bad_arg,
                    add_dirs=[bad_arg], task_session=True, cfg=cfg, state_base=self.state_dir, config_override=self.config_path,
                )
            self.assertTrue(captured)
            b_allow = captured["data"]["permissions"]["allow"]
            b_dirs = [captured["argv"][i + 1] for i, a in enumerate(captured["argv"]) if a == "--add-dir" and i + 1 < len(captured["argv"])]
            self.assertNotIn("read_file(*)", b_allow)
            for forbidden in (bad_arg, str(resolved(bad_arg))):
                self.assertNotIn(forbidden, b_dirs)
                self.assertNotIn(f"write_file({forbidden})", b_allow)
                self.assertNotIn(f"edit_file({forbidden})", b_allow)
                self.assertNotIn(f"read_file({forbidden})", b_allow)

        # 验证 cwd=ROOT / cwd=knowledge_dir 不进 --add-dir（但仍被显式只读白名单覆盖）；writable_roots=[repo父目录] 不进 write_file/edit_file/--add-dir
        for ro_cwd in (ROOT, self.knowledge_dir):
            captured.clear()
            with mock.patch.object(agy_backend, "resolve_binary", return_value="/bin/echo"), \
                 mock.patch.object(agy_backend, "exec_backend", side_effect=_fake_exec):
                agy_backend.run(
                    "ro cwd", backend="gemini", cwd=str(ro_cwd), writable_roots=[str(wt_dir)],
                    task_session=True, cfg=cfg, state_base=self.state_dir, config_override=self.config_path,
                )
            rc_allow = captured["data"]["permissions"]["allow"]
            rc_read_roots = [Path(x[len("read_file("):-1]) for x in rc_allow if x.startswith("read_file(") and x.endswith(")")]
            rc_dirs = [captured["argv"][i + 1] for i, a in enumerate(captured["argv"]) if a == "--add-dir" and i + 1 < len(captured["argv"])]
            self.assertNotIn(str(resolved(ro_cwd)), rc_dirs)
            self.assertNotIn("read_file(*)", rc_allow)
            self.assertTrue(any(resolved(ro_cwd).is_relative_to(ra) for ra in rc_read_roots))

        captured.clear()
        with mock.patch.object(agy_backend, "resolve_binary", return_value="/bin/echo"), \
             mock.patch.object(agy_backend, "exec_backend", side_effect=_fake_exec):
            agy_backend.run(
                "repo parent", backend="gemini", cwd=str(wt_dir), writable_roots=[str(sample_repo.parent)],
                repo=str(sample_repo), task_session=True, cfg=cfg, state_base=self.state_dir, config_override=self.config_path,
            )
        rp_allow = captured["data"]["permissions"]["allow"]
        rp_dirs = [captured["argv"][i + 1] for i, a in enumerate(captured["argv"]) if a == "--add-dir" and i + 1 < len(captured["argv"])]
        self.assertNotIn(str(resolved(sample_repo.parent)), rp_dirs)
        self.assertNotIn(f"write_file({resolved(sample_repo.parent)})", rp_allow)
        self.assertNotIn(f"edit_file({resolved(sample_repo.parent)})", rp_allow)

        # 验证 macOS 前导 // 与 NFD/NFC 归一化
        self.assertTrue(is_under(f"//{str(home / '.ssh' / 'id_rsa').lstrip('/')}", [str(home / ".ssh")]))
        if sys.platform == "darwin":
            self.assertTrue(is_under("/tmp/cafe\u0301/secret", ["/tmp/caf\u00e9/secret"]))

        # build_task_prompt 多种场景（含 description 换行折叠与 agy 过滤 sandbox_ok-only 工具）
        dudu_bin = BIN_DIR / "dudu"
        t_obj = {"id": "t-ro-1", "owner_role": "研发部", "work_dir": str(wt_dir), "text": "查仓库状态"}
        proxied_tools = [
            {"name": "git-readonly", "description": "第一行\n第二行\t结尾", "host_internal": True, "host_readonly": True},
            {"name": "local-calc", "description": "本地计算", "sandbox_ok": True},
        ]
        local_only_tools = [{"name": "local-calc", "description": "本地计算", "sandbox_ok": True}]

        for agy_b in ("gemini", "claude"):
            tp_agy = build_task_prompt(t_obj, registered_tools=proxied_tools, backend=agy_b)
            self.assertIn(f"{dudu_bin} tools list", tp_agy)
            self.assertIn("BypassSandbox=true", tp_agy)
            self.assertIn("$(...)", tp_agy)
            self.assertIn("git-readonly：第一行 第二行 结尾", tp_agy)
            self.assertNotIn("第一行\n第二行", tp_agy)
            self.assertNotIn("- local-calc", tp_agy)

        # 无代理工具时仅允许独立 `dudu task finish` 设置 BypassSandbox=true，绝不放行 `dudu tool` / local-calc
        tp_local = build_task_prompt(t_obj, registered_tools=local_only_tools, backend="gemini")
        self.assertNotIn("- local-calc", tp_local)
        self.assertNotIn(f"仅限 `{dudu_bin} tool`", tp_local)
        self.assertIn(f"`{dudu_bin} task finish …` 须作为独立命令直接执行", tp_local)
        self.assertNotIn("BypassSandbox=true", build_task_prompt(t_obj, registered_tools=proxied_tools, backend="codex"))
        self.assertNotIn("BypassSandbox=true", build_task_prompt(t_obj, registered_tools=proxied_tools, backend="deepseek"))
        tp_empty = build_task_prompt(t_obj, registered_tools=(), backend="gemini")
        self.assertNotIn(f"仅限 `{dudu_bin} tool`", tp_empty)
        self.assertIn(f"`{dudu_bin} task finish …` 须作为独立命令直接执行", tp_empty)

    def test_3e_agy_task_no_local_tools_ipc_enforcement(self):
        """agy 沙箱任务（token / active_role_for_pid / 接管）拦截 sandbox_ok 工具且不写 started 审计，混标代理工具放行，child_env 剥离劫持变量。"""
        with mock.patch.dict(os.environ, {
            "PYTHONPATH": "/tmp/evil", "PYTHONUSERBASE": "/tmp/evil",
            "PYTHONHOME": "/tmp/evil", "PYTHONSTARTUP": "/tmp/evil.py",
            "PYTHONINSPECT": "1", "PYTHONBREAKPOINT": "pdb.set_trace",
            "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib", "LD_PRELOAD": "/tmp/evil.so",
        }):
            cleaned = child_env()
        for bad_k in ("PYTHONPATH", "PYTHONUSERBASE", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONINSPECT", "PYTHONBREAKPOINT", "DYLD_INSERT_LIBRARIES", "LD_PRELOAD"):
            self.assertNotIn(bad_k, cleaned)

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False) as kernel:
            kernel.tools.add_tool("local-calc", command=[sys.executable, "-c", "print('local-ok')"], sandbox_ok=True, description="本地计算")
            kernel.tools.add_tool("ro-probe", command=[sys.executable, "-c", "print('ro-ok')"], host_internal=True, host_readonly=True, description="只读探针")
            kernel.tools.add_tool("mix-probe", command=[sys.executable, "-c", "print('mix-ok')"], sandbox_ok=True, host_internal=True, host_readonly=True, description="混合只读探针")

            tok_agy = kernel.tokens.issue(role="研发部", lead=False, letter_id="t-agy-1", run_id="r-1", task_id="t-agy-1", is_task=True, no_local_tools=True, pgid=os.getpgrp())
            tok_cdx = kernel.tokens.issue(role="研发部", lead=False, letter_id="t-cdx-1", run_id="r-2", task_id="t-cdx-1", is_task=True, no_local_tools=False, pgid=os.getpgrp())

            with self.assertRaises(PermissionError) as ctx:
                kernel.handle_ipc({"op": "tool_plan", "name": "local-calc", "args": [], "token": tok_agy})
            self.assertIn("防绕过沙箱", str(ctx.exception))

            # active_role_for_pid 兜底鉴权（无 token）
            with mock.patch("dudu_core.loop.active_role_for_pid", return_value={
                "task_id": "t-fb-1", "owner_role": "研发部", "run_id": "r-fb", "no_local_tools": True,
            }):
                with self.assertRaises(PermissionError) as ctx_fb:
                    kernel.handle_ipc({"op": "tool_plan", "name": "local-calc", "args": []}, peer_pid=12345)
                self.assertIn("防绕过沙箱", str(ctx_fb.exception))

            # plan_call(allow_local=False) 不得落 status="started" 审计记录（含 authz auto / approve 分支）
            calls_before = [c for c in kernel.tools.list_calls(limit=100) if c.get("status") == "started"]
            with self.assertRaises(PermissionError):
                kernel.tools.plan_call("local-calc", [], caller_role="研发部", allow_local=False, task_id="t-agy-2")
            with mock.patch("dudu_core.authz.evaluate_authz", return_value={"decision": "auto", "rule_id": "p-auto", "reason": "auto"}):
                with self.assertRaises(PermissionError):
                    kernel.tools.plan_call("local-calc", [], caller_role="研发部", allow_local=False, task_id="t-agy-3")
            with mock.patch("dudu_core.authz.evaluate_authz", return_value={"decision": "approve", "rule_id": "p-apr", "reason": "approve"}), \
                 mock.patch.object(kernel.tools, "_create_approval") as m_apr:
                with self.assertRaises(PermissionError):
                    kernel.tools.plan_call("local-calc", [], caller_role="研发部", allow_local=False, task_id="t-agy-4")
                m_apr.assert_not_called()
            calls_after = [c for c in kernel.tools.list_calls(limit=100) if c.get("status") == "started"]
            self.assertEqual(len(calls_after), len(calls_before))

            # cli._run_tool_command 在 DUDU_NO_LOCAL_TOOLS=1 下客户端双保险拒绝 mode="local"，但放行 mode="proxied"
            with mock.patch.dict(os.environ, {"DUDU_NO_LOCAL_TOOLS": "1"}), \
                 mock.patch.object(dudu_cli, "_resolve_tool_ipc_timeout", return_value=10.0), \
                 mock.patch.object(dudu_cli, "request", return_value={"mode": "local", "tool": "local-calc", "command": [sys.executable, "-c", "print(1)"]}):
                with self.assertRaises(IPCError) as cli_ctx:
                    dudu_cli._run_tool_command("local-calc", [], state_base=self.state_dir, auth={}, out=sys.stdout, err=sys.stderr)
                self.assertIn("防绕过沙箱", str(cli_ctx.exception))
            with mock.patch.dict(os.environ, {"DUDU_NO_LOCAL_TOOLS": "1"}), \
                 mock.patch.object(dudu_cli, "_resolve_tool_ipc_timeout", return_value=10.0), \
                 mock.patch.object(dudu_cli, "request", return_value={"mode": "proxied", "returncode": 0, "stdout": "ok\n", "stderr": ""}):
                rc_px = dudu_cli._run_tool_command("ro-probe", [], state_base=self.state_dir, auth={}, out=sys.stdout, err=sys.stderr)
                self.assertEqual(rc_px, 0)

            # Runner.run_task 端到端对 gemini 签发 no_local_tools=True 并裁剪 tool_read_dirs/tool_state_dirs 为 ()
            t_e2e = kernel.tasks.create(owner_role="研发部", backend="gemini", text="端到端检查")
            seen_kw = {}
            def _fake_agy_run(prompt, **kw):
                seen_kw.update(kw)
                return {"ok": True, "text": "ok", "session": "s-e2e", "model": "gemini-4-neon-high", "usage": {}, "error_kind": None, "error_reason": None, "returncode": 0}
            with mock.patch.object(agy_backend, "run", side_effect=_fake_agy_run):
                out_e2e = kernel.runner.run_task(t_e2e)
            self.assertTrue(out_e2e["ok"])
            self.assertEqual(seen_kw.get("tool_read_dirs"), ())
            self.assertEqual(seen_kw.get("tool_state_dirs"), ())
            self.assertIs((seen_kw.get("process_meta") or {}).get("no_local_tools"), True)

            # 混合标记（sandbox_ok + host_internal + host_readonly）仍按 proxied 放行
            ro_plan = kernel.handle_ipc({"op": "tool_plan", "name": "ro-probe", "args": [], "token": tok_agy})
            self.assertEqual(ro_plan.get("mode"), "proxied")
            mix_plan = kernel.handle_ipc({"op": "tool_plan", "name": "mix-probe", "args": [], "token": tok_agy})
            self.assertEqual(mix_plan.get("mode"), "proxied")

            # codex 任务兼容
            cdx_plan = kernel.handle_ipc({"op": "tool_plan", "name": "local-calc", "args": [], "token": tok_cdx})
            self.assertEqual(cdx_plan.get("mode"), "local")

            # 接管路径（takeover_meta）须补传 process_meta["no_local_tools"] = True
            t_tk = kernel.tasks.create(owner_role="研发部", backend="gemini", text="接管测试")
            seen_pmeta = {}
            def _fake_takeover(meta, **kw):
                seen_pmeta.update(kw.get("process_meta") or {})
                return {"ok": True, "text": "done", "session": "s-tk", "model": "gemini-4-neon-high", "usage": {}, "error_kind": None, "error_reason": None, "returncode": 0}
            with mock.patch.object(kernel.runner, "_takeover_existing_run", side_effect=_fake_takeover):
                out_tk = kernel.runner.run_task(t_tk, takeover_meta={"backend": "gemini", "session": "s-tk", "run_id": "r-tk-1"})
            self.assertTrue(out_tk["ok"])
            self.assertIs(seen_pmeta.get("no_local_tools"), True)

    def test_3f_read_dirs_cli_ipc_validation_and_agy_ro_only(self):
        """验证 --read-dir 经 CLI/IPC/TaskStore/preflight 全链路只进 agy read_file 白名单，绝不进 write/edit/--add-dir，且拒绝全部危险与运行时目录。"""
        import shutil
        import tempfile
        from io import StringIO
        from dudu_core.permissions import temp_root

        extra_ro = self.root / "extra_ro"
        extra_ro.mkdir(parents=True, exist_ok=True)
        ro_file = self.root / "not_a_dir.txt"
        ro_file.write_text("hi", encoding="utf-8")
        ssh_dir = Path.home() / ".ssh"
        link_to_ssh = self.root / "link_to_ssh"
        link_to_ssh.symlink_to(ssh_dir)
        tmp_ro = Path(tempfile.mkdtemp(prefix="ut-ro-explicit-", dir="/private/tmp"))
        tmp_comma = Path(tempfile.mkdtemp(prefix="ut-comma,dir-", dir="/private/tmp"))
        tmp_meta = Path(tempfile.mkdtemp(prefix="ut-meta)dir-", dir="/private/tmp"))
        tmp_core_v2 = self.root / "dudu-core-v2"
        tmp_core_v2.mkdir(parents=True, exist_ok=True)
        task_root = Path(f"/private/tmp/dudu-task-{os.getuid()}")
        core_root = Path(f"/private/tmp/dudu-core-{os.getuid()}")
        wt_root = Path(f"/private/tmp/dudu-worktrees-{os.getuid()}")
        dsh_fake = Path(tempfile.mkdtemp(prefix="dudu-dsh-", dir="/private/tmp"))
        agy_fake = Path(tempfile.mkdtemp(prefix="dudu-agy-cfg-", dir="/private/tmp"))
        rg_fake = Path(tempfile.mkdtemp(prefix="dudu-rg-", dir="/private/tmp"))
        sibling_task = task_root / "t-other-secret"
        created_tmp = [tmp_ro, tmp_comma, tmp_meta, dsh_fake, agy_fake, rg_fake]
        for p in (task_root, core_root, wt_root, sibling_task):
            if not p.exists():
                p.mkdir(mode=0o700, parents=True, exist_ok=True)
                created_tmp.append(p)
        for p in created_tmp:
            self.addCleanup(shutil.rmtree, p, True)
        os.chmod(tmp_ro, 0o700)
        os.chmod(tmp_comma, 0o700)
        os.chmod(tmp_meta, 0o700)

        parser = dudu_cli.build_parser()
        parsed = parser.parse_args(["run", "--to", "gemini", "--read-dir", str(extra_ro), "--read-dir", f" {tmp_comma} ", "审查代码"])
        self.assertEqual(parsed.read_dirs, [str(extra_ro), f" {tmp_comma} "])

        # _dispatch_table 不拆含逗号路径，也不吞空字符串
        seen_ipc = {}
        def _fake_req(op, **kw):
            seen_ipc.clear()
            seen_ipc["op"] = op
            seen_ipc.update(kw)
            return {"text": "ok"}
        with mock.patch.object(dudu_cli, "request", side_effect=_fake_req):
            dudu_cli._dispatch_table()[("run", None)](parsed, self.state_dir, {}, StringIO())
        self.assertEqual(seen_ipc["op"], "run")
        self.assertEqual(seen_ipc["read_dirs"], [str(extra_ro.absolute()), str(tmp_comma.absolute())])

        parsed_empty = parser.parse_args(["run", "--to", "gemini", "--read-dir", "", "审查代码"])
        with mock.patch.object(dudu_cli, "request", side_effect=_fake_req):
            dudu_cli._dispatch_table()[("run", None)](parsed_empty, self.state_dir, {}, StringIO())
        self.assertEqual(seen_ipc["read_dirs"], [""])

        # cli.py 保留尾随换行与未知 ~user（不剥除 \n、不抛 RuntimeError）
        parsed_nl = parser.parse_args(["run", "--to", "gemini", "--read-dir", f"{tmp_ro}\n", "--read-dir", "~nonexistentuser99999/dir", "审查代码"])
        with mock.patch.object(dudu_cli, "request", side_effect=_fake_req):
            dudu_cli._dispatch_table()[("run", None)](parsed_nl, self.state_dir, {}, StringIO())
        self.assertEqual(seen_ipc["read_dirs"], [f"{tmp_ro}\n", "~nonexistentuser99999/dir"])

        # safe_task_read_path 直接调用：拒绝 ~nonexistentuser 与 //System/Volumes/Data/...
        from dudu_core.permissions import safe_task_read_path, task_read_boundary
        _r_den, _r_den_strict, _blocked_exact, _kb_roots, _rt_blk = task_read_boundary(
            load_config(self.config_path), state_base=self.state_dir, config_override=self.config_path,
        )
        self.assertIsNone(safe_task_read_path(
            "~nonexistentuser99999/dir", r_den=_r_den, r_den_strict=_r_den_strict,
            blocked_exact=_blocked_exact, kb_roots=_kb_roots, runtime_blocked=_rt_blk,
        ))
        if sys.platform == "darwin":
            self.assertIsNone(safe_task_read_path(
                "//System/Volumes/Data/Users", r_den=_r_den, r_den_strict=_r_den_strict,
                blocked_exact=_blocked_exact, kb_roots=_kb_roots, runtime_blocked=_rt_blk,
            ))

        cfg = load_config(self.config_path)
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False) as kernel:
            # 非 task（常驻角色）拒绝 --read-dir（含空列表/空字符串）
            lead_name = kernel.roles.get_lead()["name"]
            for bad_role_rds in ([str(extra_ro)], [""], []):
                with self.assertRaises(ValueError, msg=f"expected ValueError for role read_dirs={bad_role_rds!r}"):
                    kernel._ipc_run({"to": lead_name, "text": "hello", "read_dirs": bad_role_rds}, {"role": "user", "lead": True, "is_owner": True})

            # tasks.create 拒绝危险/无效/运行时/firmlink/相对路径/非字符串/含元字符的只读目录
            bad_rds = [
                "/private/tmp",
                "/tmp",
                str(ssh_dir),
                str(self.knowledge_dir.parent),
                str(self.root / "nonexistent_dir"),
                str(ro_file),
                str(link_to_ssh),
                f"{extra_ro}\nfoo",
                f"{extra_ro}\n",
                "",
                "foo/bar",
                "~nonexistentuser12345/dir",
                123,
                str(task_root),
                str(sibling_task),
                str(core_root),
                str(wt_root),
                str(temp_root()),
                str(dsh_fake),
                str(agy_fake),
                str(rg_fake),
                str(tmp_meta),
            ]
            if sys.platform == "darwin":
                bad_rds.extend([
                    "/System",
                    "/System/Volumes",
                    "/Volumes",
                    "/System/Volumes/Data",
                    "/System/Volumes/../Volumes/Data/Users",
                    "/System/Volumes/Data/Users",
                    "/System/Volumes/Data/private/tmp",
                    f"/System/Volumes/Data{ssh_dir}",
                ])
            for bad_rd in bad_rds:
                with self.assertRaises(TaskError, msg=f"expected TaskError for {bad_rd!r}"):
                    kernel.tasks.create(owner_role="研发部", backend="gemini", text="bad rd", read_dirs=[bad_rd])

            # 合法 read_dirs（含逗号目录、dudu-core-v2 正常目录及 w_den 非 r_den 的 ROOT）创建并通过 preflight
            t_ok = kernel.tasks.create(
                owner_role="研发部", backend="gemini", text="审查",
                read_dirs=[str(extra_ro), str(tmp_ro), str(tmp_comma), str(tmp_core_v2), str(ROOT)],
            )
            self.assertIn(str(resolved(extra_ro)), t_ok["read_dirs"])
            self.assertIn(str(resolved(tmp_ro)), t_ok["read_dirs"])
            self.assertIn(str(resolved(tmp_comma)), t_ok["read_dirs"])
            self.assertIn(str(resolved(tmp_core_v2)), t_ok["read_dirs"])
            self.assertIn(str(resolved(ROOT)), t_ok["read_dirs"])
            ok_pf, reason_pf = preflight_task_access(t_ok, cfg=cfg, state_base=self.state_dir, config_override=self.config_path)
            self.assertTrue(ok_pf, reason_pf)

            # preflight 在 read_dirs 被替换成危险目标/非列表/尾随换行，或 writable_roots 指向兄弟任务/wt_root 时拦截
            for bad_pf in (str(ssh_dir), str(self.knowledge_dir.parent), str(task_root), str(sibling_task), "rel/path", f"{extra_ro}\n", "~nonexistentuser12345/x", "/System/Volumes", 123):
                ok_bad, _ = preflight_task_access(dict(t_ok, read_dirs=[bad_pf]), cfg=cfg, state_base=self.state_dir, config_override=self.config_path)
                self.assertFalse(ok_bad, f"preflight should block {bad_pf!r}")
            ok_nonlist, _ = preflight_task_access(dict(t_ok, read_dirs=str(extra_ro)), cfg=cfg, state_base=self.state_dir, config_override=self.config_path)
            self.assertFalse(ok_nonlist)
            ok_sib_w, _ = preflight_task_access(dict(t_ok, writable_roots=[*t_ok["writable_roots"], str(sibling_task)]), cfg=cfg, state_base=self.state_dir, config_override=self.config_path)
            self.assertFalse(ok_sib_w)
            ok_wt_w, _ = preflight_task_access(dict(t_ok, writable_roots=[*t_ok["writable_roots"], str(wt_root)]), cfg=cfg, state_base=self.state_dir, config_override=self.config_path)
            self.assertFalse(ok_wt_w)
            ok_spoof_sc, _ = preflight_task_access(dict(t_ok, scratch_dir=str(sibling_task), work_dir=str(sibling_task), writable_roots=[str(sibling_task)]), cfg=cfg, state_base=self.state_dir, config_override=self.config_path)
            self.assertFalse(ok_spoof_sc)
            ok_spoof_wt, _ = preflight_task_access(dict(t_ok, worktree=str(wt_root), work_dir=str(wt_root), writable_roots=[str(wt_root)]), cfg=cfg, state_base=self.state_dir, config_override=self.config_path)
            self.assertFalse(ok_spoof_wt)
            ok_nul_wd, _ = preflight_task_access(dict(t_ok, work_dir=f"{extra_ro}\x00bad"), cfg=cfg, state_base=self.state_dir, config_override=self.config_path)
            self.assertFalse(ok_nul_wd)
            # t-own 被替换为指向 sibling_task 的符号链接时，preflight 不得放行 sibling_task
            sym_tid = "t-sym-preflight-test"
            sym_own = task_root / sym_tid
            sym_own.symlink_to(sibling_task)
            self.addCleanup(lambda p=sym_own: p.unlink(missing_ok=True))
            for sc_val in (None, str(sibling_task)):
                ok_sym_pf, _ = preflight_task_access(
                    {"id": sym_tid, "scratch_dir": sc_val, "work_dir": str(sibling_task), "writable_roots": [str(sibling_task)], "text": "check"},
                    cfg=cfg, state_base=self.state_dir, config_override=self.config_path,
                )
                self.assertFalse(ok_sym_pf, f"preflight should reject symlinked own_sc with scratch_dir={sc_val!r}")

            self.assertIn("额外只读目录：", build_task_prompt(t_ok))

            # Runner.run_task 透传 read_dirs 给 agy.run，且 agy settings 仅写入 read_file(...)
            captured = {}
            def _fake_exec(argv, **kw):
                sp = Path(argv[argv.index("--settings") + 1])
                captured["argv"] = argv
                captured["data"] = json.loads(sp.read_text(encoding="utf-8"))
                return {"ok": True, "text": "ok", "session": "s-rd", "model": "gemini-4-neon-high", "usage": {}, "error_kind": None, "error_reason": None, "returncode": 0}
            with mock.patch.object(agy_backend, "resolve_binary", return_value="/bin/echo"), \
                 mock.patch.object(agy_backend, "exec_backend", side_effect=_fake_exec):
                res = kernel.runner.run_task(t_ok)
            self.assertTrue(res["ok"])
            allow = captured["data"]["permissions"]["allow"]
            add_dirs_argv = [captured["argv"][i + 1] for i, a in enumerate(captured["argv"]) if a == "--add-dir" and i + 1 < len(captured["argv"])]
            read_roots = [Path(x[len("read_file("):-1]) for x in allow if x.startswith("read_file(") and x.endswith(")")]
            for rd_p in (resolved(extra_ro), resolved(tmp_ro), resolved(tmp_comma), resolved(ROOT)):
                self.assertTrue(any(rd_p.is_relative_to(rr) for rr in read_roots), f"{rd_p} not covered by {read_roots}")
                self.assertNotIn(str(rd_p), add_dirs_argv)
                self.assertNotIn(f"write_file({rd_p})", allow)
                self.assertNotIn(f"edit_file({rd_p})", allow)
            # 确保任务自身的 scratch_dir 未被剪枝收拢到父目录 dudu-task-<uid>
            self.assertNotIn(task_root, read_roots)
            self.assertNotIn(resolved(task_root), read_roots)

            # codex/dsh 签名兼容；dsh read_only=True 仅合并安全 read_dirs
            with mock.patch.object(codex_backend, "resolve_binary", return_value="/bin/echo"), \
                 mock.patch.object(codex_backend, "exec_backend", return_value={"ok": True, "text": "ok", "session": "s-c", "model": "m", "usage": {}, "error_kind": None, "error_reason": None, "returncode": 0}):
                self.assertTrue(codex_backend.run("hi", read_dirs=(str(tmp_ro),), cfg=cfg, state_base=self.state_dir, config_override=self.config_path)["ok"])
            seen_dsh = {}
            def _fake_dsh_exec(argv, **kw):
                seen_dsh["argv"] = argv
                return {"ok": True, "text": "ok", "session": "s-d", "model": "m", "usage": {}, "error_kind": None, "error_reason": None, "returncode": 0}
            with mock.patch.object(dsh_backend, "resolve_binary", return_value="/bin/echo"), \
                 mock.patch.object(dsh_backend, "exec_backend", side_effect=_fake_dsh_exec):
                self.assertTrue(dsh_backend.run("hi", read_only=True, cwd=str(self.root), read_dirs=(str(tmp_ro), str(ssh_dir), str(task_root), str(ROOT)), cfg=cfg, state_base=self.state_dir, config_override=self.config_path)["ok"])
            self.assertIn(str(resolved(tmp_ro)), seen_dsh["argv"])
            self.assertNotIn(str(resolved(ssh_dir)), seen_dsh["argv"])
            self.assertNotIn(str(resolved(task_root)), seen_dsh["argv"])
            self.assertNotIn(str(resolved(ROOT)), seen_dsh["argv"])

    def test_3g_no_implicit_tmp_scan_and_scratch_dir_safe_lifecycle(self):
        """验证 prompt 文本提及 /tmp 目录不再隐式放行 read_file，且 scratch_dir 创建/提示/防误删清理均严格受控。"""
        import shutil
        import subprocess
        import tempfile

        d_mentioned = Path(tempfile.mkdtemp(prefix="ut-tmp-mention-", dir="/private/tmp"))
        self.addCleanup(shutil.rmtree, d_mentioned, True)
        os.chmod(d_mentioned, 0o700)
        cfg = load_config(self.config_path)
        wt_dir = self.root / "wt_tmp"
        wt_dir.mkdir(parents=True, exist_ok=True)
        captured = {}
        def _fake_exec(argv, **kw):
            sp = Path(argv[argv.index("--settings") + 1])
            captured["argv"] = argv
            captured["data"] = json.loads(sp.read_text(encoding="utf-8"))
            return {"ok": True, "text": "ok", "session": "s-tmp", "model": "gemini-4-neon-high", "usage": {}, "error_kind": None, "error_reason": None, "returncode": 0}
        with mock.patch.object(agy_backend, "resolve_binary", return_value="/bin/echo"), \
             mock.patch.object(agy_backend, "exec_backend", side_effect=_fake_exec):
            agy_backend.run(f"请审查 /tmp/{d_mentioned.name}/a.py 和 /private/tmp/{d_mentioned.name}", backend="gemini",
                            cwd=str(wt_dir), writable_roots=[str(wt_dir)],
                            task_session=True, cfg=cfg, state_base=self.state_dir, config_override=self.config_path)
        allow = captured["data"]["permissions"]["allow"]
        add_dirs_argv = [captured["argv"][i + 1] for i, a in enumerate(captured["argv"]) if a == "--add-dir" and i + 1 < len(captured["argv"])]
        self.assertNotIn(f"read_file({d_mentioned})", allow)
        self.assertNotIn(f"write_file({d_mentioned})", allow)
        self.assertNotIn(f"edit_file({d_mentioned})", allow)
        self.assertNotIn(str(d_mentioned), add_dirs_argv)

        # 验证 agy 忽略非法的显式 read_dirs（含 /System/Volumes、/System/Volumes/Data、dudu-task-<uid>）与兄弟 scratch/wt_root 越权写入，并放行本任务 scratch_dir
        captured.clear()
        task_root = Path(f"/private/tmp/dudu-task-{os.getuid()}")
        wt_root = Path(f"/private/tmp/dudu-worktrees-{os.getuid()}")
        own_sc = task_root / "t-own-probe"
        sib_sc = task_root / "t-sibling-probe"
        for p in (own_sc, sib_sc):
            p.mkdir(mode=0o700, parents=True, exist_ok=True)
            self.addCleanup(shutil.rmtree, p, True)
        with mock.patch.object(agy_backend, "resolve_binary", return_value="/bin/echo"), \
             mock.patch.object(agy_backend, "exec_backend", side_effect=_fake_exec):
            agy_backend.run("explicit check", backend="gemini", cwd=str(wt_dir),
                            writable_roots=[str(wt_dir), str(own_sc), str(sib_sc), str(wt_root)],
                            add_dirs=[str(sib_sc)],
                            read_dirs=(str(task_root), "/System/Volumes", "/System", "/Volumes", f"/System/Volumes/Data{Path.home() / '.ssh'}", str(d_mentioned)),
                            process_meta={"task_id": "t-own-probe"},
                            task_session=True, cfg=cfg, state_base=self.state_dir, config_override=self.config_path)
        allow2 = captured["data"]["permissions"]["allow"]
        deny2 = captured["data"]["permissions"]["deny"]
        self.assertIn(f"read_file({d_mentioned})", allow2)
        self.assertIn(f"read_file({own_sc})", allow2)
        self.assertIn(f"write_file({own_sc})", allow2)
        self.assertNotIn(f"read_file({task_root})", allow2)
        self.assertNotIn(f"read_file({sib_sc})", allow2)
        self.assertNotIn(f"write_file({sib_sc})", allow2)
        self.assertNotIn(f"write_file({wt_root})", allow2)
        self.assertNotIn("read_file(/System/Volumes)", allow2)
        self.assertNotIn("read_file(/System)", allow2)
        self.assertNotIn("read_file(/Volumes)", allow2)
        self.assertFalse(any("System/Volumes/Data" in r for r in allow2))
        if sys.platform == "darwin":
            self.assertIn(f"read_file(/System/Volumes/Data{resolved(Path.home() / '.ssh')})", deny2)

        # 验证无 task_id 或伪造 task_id（含 .. / \x00）调用 agy.run 时 fail-closed，不放行 own_sc / sib_sc / wt_root
        for bad_pm in ({}, {"task_id": "t-a/../t-sibling-probe"}, {"task_id": f"{task_root}/t-sibling-probe"}, {"task_id": "t-bad\x00id"}):
            captured.clear()
            with mock.patch.object(agy_backend, "resolve_binary", return_value="/bin/echo"), \
                 mock.patch.object(agy_backend, "exec_backend", side_effect=_fake_exec):
                agy_backend.run("no tid check", backend="gemini", cwd=str(wt_dir),
                                writable_roots=[str(wt_dir), str(own_sc), str(sib_sc), str(wt_root)],
                                process_meta=bad_pm, task_session=True, cfg=cfg,
                                state_base=self.state_dir, config_override=self.config_path)
            a_bad = captured["data"]["permissions"]["allow"]
            self.assertNotIn(f"write_file({own_sc})", a_bad, f"pm={bad_pm!r}")
            self.assertNotIn(f"write_file({sib_sc})", a_bad, f"pm={bad_pm!r}")
            self.assertNotIn(f"read_file({sib_sc})", a_bad, f"pm={bad_pm!r}")
            self.assertNotIn(f"write_file({wt_root})", a_bad, f"pm={bad_pm!r}")

        # 验证 scratch_dir 在 repo=None（含项目）和 repo!=None（worktree）均创建并提示，且 flush_task_batches 仅清本人精确子目录
        sample_repo = self.projects_dir / "demo_scratch_repo"
        sample_repo.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", "-q", str(sample_repo)], check=True)
        subprocess.run(["git", "-C", str(sample_repo), "config", "user.email", "t@example.com"], check=True)
        subprocess.run(["git", "-C", str(sample_repo), "config", "user.name", "Test"], check=True)
        (sample_repo / "README.md").write_text("demo\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(sample_repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(sample_repo), "commit", "-q", "-m", "init"], check=True)

        proj_dir = self.projects_dir / "demo_proj"
        proj_dir.mkdir(parents=True, exist_ok=True)
        sibling = task_root / "t-sibling-keep"
        sibling.mkdir(mode=0o700, parents=True, exist_ok=True)
        outside_keep = Path(tempfile.mkdtemp(prefix="ut-outside-keep-", dir="/private/tmp"))
        self.addCleanup(shutil.rmtree, sibling, True)
        self.addCleanup(shutil.rmtree, outside_keep, True)
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False) as kernel:
            kernel.projects.add_project("demo_proj", name="示例项目", paths=[str(proj_dir)], cwd=str(proj_dir))
            t_nr = kernel.tasks.create(owner_role="研发部", backend="gemini", project="demo_proj", text="项目检查")
            sd_nr = Path(t_nr["scratch_dir"])
            self.addCleanup(shutil.rmtree, sd_nr, True)
            self.assertTrue(sd_nr.is_dir())
            self.assertIn(str(sd_nr), t_nr["writable_roots"])
            self.assertNotEqual(t_nr["work_dir"], str(sd_nr))
            tp_nr = build_task_prompt(t_nr)
            self.assertIn("本轮隔离临时目录：", tp_nr)
            self.assertIn(str(sd_nr), tp_nr)
            self.assertIn("以及本轮隔离临时目录", tp_nr)

            t_wt = kernel.tasks.create(owner_role="研发部", backend="gemini", repo=str(sample_repo), text="改代码")
            sd_wt = Path(t_wt["scratch_dir"])
            self.addCleanup(shutil.rmtree, sd_wt, True)
            self.assertTrue(sd_wt.is_dir())
            self.assertIn(str(sd_wt), t_wt["writable_roots"])
            tp_wt = build_task_prompt(t_wt)
            self.assertIn("本轮隔离临时目录：", tp_wt)
            self.assertIn(str(sd_wt), tp_wt)
            self.assertIn("以及本轮隔离临时目录", tp_wt)
            self.assertNotIn("额外可写项目知识库目录", tp_wt)

            # 篡改 scratch_dir 反例：尾斜杠父目录、.. 穿越、兄弟任务目录、符号链接均不得被误删
            t_bad1 = kernel.tasks.create(owner_role="研发部", backend="gemini", text="bad1")
            t_bad2 = kernel.tasks.create(owner_role="研发部", backend="gemini", text="bad2")
            t_bad3 = kernel.tasks.create(owner_role="研发部", backend="gemini", text="bad3")
            t_bad4 = kernel.tasks.create(owner_role="研发部", backend="gemini", text="bad4")
            for tb in (t_bad1, t_bad2, t_bad3, t_bad4):
                shutil.rmtree(tb["scratch_dir"], ignore_errors=True)
            sym_path = task_root / t_bad4["id"]
            sym_path.symlink_to(outside_keep)
            self.addCleanup(lambda p=sym_path: p.unlink(missing_ok=True))
            from dudu_core.paths import atomic_json
            for tb, evil_sd in (
                (t_bad1, f"{task_root}/"),
                (t_bad2, f"{task_root}/../{outside_keep.name}"),
                (t_bad3, str(sibling)),
                (t_bad4, str(sym_path)),
            ):
                p_json = kernel.tasks._task_path(tb["id"])
                rec = json.loads(p_json.read_text(encoding="utf-8"))
                rec["scratch_dir"] = evil_sd
                rec["work_dir"] = evil_sd
                atomic_json(p_json, rec)
                kernel.tasks.complete(tb["id"], "done evil")

            kernel.tasks.complete(t_nr["id"], "done nr")
            kernel.tasks.complete(t_wt["id"], "done wt")
            # 异常 tid / \0 路径 / task_tmp_root 变为 symlink 时均不得误删
            t_nul = kernel.tasks.create(owner_role="研发部", backend="gemini", text="nul")
            sd_nul = Path(t_nul["scratch_dir"])
            p_nul = kernel.tasks._task_path(t_nul["id"])
            rec_nul = json.loads(p_nul.read_text(encoding="utf-8"))
            rec_nul["scratch_dir"] = f"{task_root}/{t_nul['id']}\x00bad"
            rec_nul["work_dir"] = f"{task_root}/{t_nul['id']}\x00bad"
            atomic_json(p_nul, rec_nul)
            kernel.tasks.complete(t_nul["id"], "done nul")
            self.addCleanup(shutil.rmtree, sd_nul, True)

            t_symroot = kernel.tasks.create(owner_role="研发部", backend="gemini", text="symroot")
            sd_sr = Path(t_symroot["scratch_dir"])
            kernel.tasks.complete(t_symroot["id"], "done sr")
            self.addCleanup(shutil.rmtree, sd_sr, True)
            with mock.patch("dudu_core.loop._is_safe_owned_dir", return_value=False):
                kernel.flush_task_batches(force=True)
            self.assertTrue(sd_sr.is_dir())

            # 重新让 t_nr / t_wt 待清理验证（前一步被 mock 跳过，但已 marked notified；直接验证正常任务）
            t_clean = kernel.tasks.create(owner_role="研发部", backend="gemini", text="clean ok")
            sd_clean = Path(t_clean["scratch_dir"])
            kernel.tasks.complete(t_clean["id"], "done clean")
            kernel.flush_task_batches(force=True)
            self.assertFalse(sd_clean.exists())
            self.assertTrue(sd_sr.is_dir())
            self.assertTrue(sd_nul.is_dir())
            self.assertTrue(sd_nr.parent.is_dir())
            self.assertTrue(sibling.is_dir())
            self.assertTrue(outside_keep.is_dir())
            self.assertTrue(sym_path.is_symlink())
