"""2026-12-24 4 项 P1 内核优化验收单测：#1 换代兜底+免重读、#2 提权+短窗合批、#3 预算+快失败+流式回执+agy 放行、#4 例行保熔断。"""
import datetime as dt
import json
import os
import stat
import sys
import time
from pathlib import Path
from unittest import mock

from dudu_core.backends import agy as agy_backend, codex as codex_backend, dsh as dsh_backend
from dudu_core.config import DEFAULT_CONFIG, load_config
from dudu_core.loop import Kernel
from dudu_core.mailbox import Mailbox, effective_letter_tier
from dudu_core.paths import routines_path, routines_state_path
from dudu_core.routines import BEIJING
from dudu_core.runner import build_handoff_prompt, build_prompt, rotation_due, snapshot_doc_fingerprints
from dudu_core.tasks import preflight_task_access, resolve_task_budget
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

        # 3) agy task_session=True settings.json 仅放行绝对路径 command(.../bin/dudu) / command(.../bin/pa)，不含裸名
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
        self.assertTrue(any(x.startswith("command(") and x.endswith("/bin/dudu)") for x in allow_list))
        self.assertTrue(any(x.startswith("command(") and x.endswith("/bin/pa)") for x in allow_list))
        self.assertNotIn("command(dudu)", allow_list)
        self.assertNotIn("command(pa)", allow_list)

    def test_3b_task_step_and_soft_timeout_budget_preserves_partial_output(self):
        """#3-b：超 max_tool_steps 或 soft_timeout_seconds 优雅中止、不切备用底座、回执保留阶段输出。"""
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
