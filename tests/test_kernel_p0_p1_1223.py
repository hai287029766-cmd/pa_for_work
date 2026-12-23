"""12-23 P0/P1 内核机制改造单测：输出型例行退避与熔断、4级优先级+折叠+批量合读、任务短窗聚合、host_internal 受控档位。"""
import datetime as dt
import io
import json
import sys
import time
from pathlib import Path
from unittest import mock

from dudu_core.board import format_status_text
from dudu_core.cli import main as cli_main
from dudu_core.config import load_config
from dudu_core.loop import Kernel
from dudu_core.mailbox import Mailbox
from dudu_core.paths import routines_path, routines_state_path
from dudu_core.routines import BEIJING
from dudu_core.runner import build_prompt
from dudu_core.tools_reg import ToolError
from tests.helpers import FakeClock, IsolatedDuduTestCase, wait_until, write_executable


def _bj_epoch(year, month, day, hour, minute, second=5):
    return dt.datetime(year, month, day, hour, minute, second, tzinfo=BEIJING).timestamp()


class TestKernelP0P1Upgrades(IsolatedDuduTestCase):
    def test_p0_routine_output_digest_backoff_and_circuit_breaker(self):
        """P0-1：wake=output 相同 stdout 按退避冷却去重，变化或静默恢复立即唤醒；超小时上限触发熔断降频并只向主理告警 1 次。"""
        out_file = self.root / "tick_out.txt"
        script = write_executable(
            self.fake_bin / "fake_tick",
            f"""
            from pathlib import Path
            txt = Path({json.dumps(str(out_file))}).read_text(encoding="utf-8")
            if txt:
                print(txt)
            """,
        )
        wall = FakeClock(_bj_epoch(2026, 12, 23, 10, 0, 5))
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False,
                    enable_ipc=False, wall_clock=wall) as kernel:
            kernel.roles.add_role("调度员", backend="codex", duty="值班。")
            routines_path(self.state_dir).write_text(json.dumps([{
                "id": "perception-tick-test",
                "to": "调度员",
                "enabled": True,
                "schedule": {"every_minutes": 1},
                "task": "处理新回执",
                "command": [sys.executable, str(script)],
                "cwd": str(self.root),
                "wake": "output",
                "output_backoff_seconds": [300, 900, 3600],
                "max_wakes_per_hour": 3,
                "max_wakes_per_day": 10,
            }], ensure_ascii=False), encoding="utf-8")

            def step_and_wait():
                kernel.routines.step(now=wall())
                ok = wait_until(
                    lambda: (
                        routines_state_path(self.state_dir).is_file()
                        and json.loads(routines_state_path(self.state_dir).read_text(encoding="utf-8"))
                        .get("routines", {}).get("perception-tick-test", {}).get("phase") == "done"
                    ),
                    timeout=4.0,
                )
                self.assertTrue(ok)
                return json.loads(routines_state_path(self.state_dir).read_text(encoding="utf-8"))["routines"]["perception-tick-test"]

            # 1) 首次有 stdout -> 唤醒 1 次
            out_file.write_text("mail_line=30200 mail_end=30239", encoding="utf-8")
            r0 = step_and_wait()
            self.assertTrue(r0["woke"])

            # 2) +1m / +4m 相同 stdout -> 退避冷却中（300s），不重复唤醒
            for _ in range(4):
                wall.advance(60.0)
                rx = step_and_wait()
                self.assertFalse(rx["woke"])
                self.assertIn("退避冷却中", rx["result"])

            # 3) +5m 达第一级退避 -> 兜底唤醒（第 2 次唤醒），streak 升至 1（下一级 900s）
            wall.advance(60.0)
            r5 = step_and_wait()
            self.assertTrue(r5["woke"])
            self.assertEqual(r5["same_output_streak"], 1)

            # 4) +6m (+1m since r5) 仍在 900s 冷却内 -> 不唤醒
            wall.advance(60.0)
            r6 = step_and_wait()
            self.assertFalse(r6["woke"])

            # 5) 输出摘要变化 -> 忽略冷却立即唤醒（第 3 次唤醒）
            wall.advance(60.0)
            out_file.write_text("mail_line=30239 mail_end=30240", encoding="utf-8")
            r7 = step_and_wait()
            self.assertTrue(r7["woke"])
            self.assertEqual(r7["same_output_streak"], 0)

            # 6) 先静默再出旧内容 -> 视为新事件，本该唤醒，但此时已达 max_wakes_per_hour=3，触发熔断并只给主理发 1 封告警
            wall.advance(60.0)
            out_file.write_text("", encoding="utf-8")
            r8 = step_and_wait()
            self.assertFalse(r8["woke"])

            wall.advance(60.0)
            out_file.write_text("mail_line=30239 mail_end=30240", encoding="utf-8")
            r9 = step_and_wait()
            self.assertFalse(r9["woke"])
            self.assertIn("触发唤醒熔断", r9["result"])

            wall.advance(60.0)
            out_file.write_text("mail_line=30240 mail_end=30241", encoding="utf-8")
            r10 = step_and_wait()
            self.assertFalse(r10["woke"])
            self.assertIn("冷却至", r10["result"])

            lead_msgs = kernel.mailbox.list_letters("主理")
            breaker_msgs = [m for m in lead_msgs if m.get("supersede_key") == "routine-breaker:perception-tick-test"]
            self.assertEqual(len(breaker_msgs), 1)
            self.assertEqual(breaker_msgs[0]["priority"], "high")
            # 调度员信箱因 supersede_key="routine:perception-tick-test"，未读旧例行信被自动折叠为 1 封
            sched_active = kernel.mailbox.list_letters("调度员", statuses=("queued",))
            self.assertEqual(len(sched_active), 1)
            self.assertEqual(sched_active[0]["superseded_count"], 2)

    def test_p0_mailbox_tiers_supersede_batch_coalescing_and_recovery(self):
        """P0-2：4 级优先级排序、supersede_key 折叠、claim_next_batch 安全打包内部信且不混 user/跨话题、状态展示与崩溃重入队一致。"""
        mb = Mailbox(self.state_dir)
        # 1) 4 级优先级：user(0) > 主理/高优(1) > 常规部门(2) > system汇总/routine(3)
        m_sys = mb.enqueue("评测总监", "后台汇总1", sender="system", kind="task_summary", project="p1")
        m_rt = mb.enqueue("评测总监", "例行巡检1", sender="routine", kind="routine")
        m_dept = mb.enqueue("评测总监", "研发部协作消息", sender="研发部", kind="result", report_to="主理")
        m_lead = mb.enqueue("评测总监", "主理加急指令", sender="主理", kind="task", from_lead=True)
        m_usr = mb.enqueue("评测总监", "老板直发消息", sender="user", kind="task")
        ordered = [m["id"] for m in mb.list_letters("评测总监", statuses=("queued",))]
        self.assertEqual(ordered, [m_usr["id"], m_lead["id"], m_dept["id"], m_sys["id"], m_rt["id"]])

        # 2) supersede_key 折叠同类未读旧信并归档为 superseded
        s1 = mb.enqueue("主理", "磁盘剩余 35G", sender="system", kind="notice", supersede_key="disk-low")
        s2 = mb.enqueue("主理", "磁盘剩余 29G", sender="system", kind="notice", supersede_key="disk-low")
        self.assertEqual(mb.get_letter("主理", s1["id"])["status"], "superseded")
        self.assertEqual(mb.get_letter("主理", s2["id"])["superseded_count"], 1)
        self.assertEqual(len(mb.list_letters("主理", statuses=("queued",))), 1)

        # 3) user 直发信绝不与内部信混批
        c_usr = mb.claim_next_batch("评测总监", run_id="r-usr", max_letters=6, max_chars=15000, lead_name="主理", is_lead=False)
        self.assertEqual(c_usr["id"], m_usr["id"])
        self.assertNotIn("batched_letters", c_usr)
        mb.complete("评测总监", c_usr["id"], "已回老板")

        # 4) 内部信按回传目标兼容打包；跨话题（reply_to 不同）不得混入同一批
        mb2 = Mailbox(self.state_dir)
        role_name = "合并部"
        a1 = mb2.enqueue(role_name, "汇总A", sender="system", kind="task_summary", report_to="主理", project="proj-a")
        a2 = mb2.enqueue(role_name, "汇总B", sender="system", kind="task_summary", report_to="主理")
        a_diff_anchor = mb2.enqueue(role_name, "不同话题消息", sender="system", kind="task_summary", report_to="主理", reply_chat_id="oc_1", reply_to="om_999")
        a_user_facing = mb2.enqueue(role_name, "要直接回user的汇总", sender="system", kind="task_summary", report_to="user")
        # a_user_facing tier=1 排最前，单独认领不与内部汇总混批
        c_uf = mb2.claim_next_batch(role_name, run_id="r-uf", max_letters=6, max_chars=15000, lead_name="主理", is_lead=False)
        self.assertEqual(c_uf["id"], a_user_facing["id"])
        self.assertNotIn("batched_letters", c_uf)
        mb2.complete(role_name, c_uf["id"], "已回user")

        # a1 + a2 同锚点同目标合并；a_diff_anchor 留在 queued
        c_bat = mb2.claim_next_batch(role_name, run_id="r-bat", max_letters=6, max_chars=15000, lead_name="主理", is_lead=False)
        self.assertEqual(c_bat["id"], a1["id"])
        self.assertEqual(c_bat["batched_letter_ids"], [a2["id"]])
        self.assertEqual(c_bat["project"], "proj-a")
        self.assertEqual(c_bat["batch_reply_target"], "主理")
        self.assertEqual(mb2.running_count(role_name), 1)
        prompt = build_prompt({"name": role_name, "lead": False}, c_bat, (Path("/tmp/R.md"), Path("/tmp/M.md"), Path("/tmp/H.md")))
        self.assertIn("本轮合并处理 2 封内部信件", prompt)
        self.assertIn("汇总A", prompt)
        self.assertIn("汇总B", prompt)

        # 崩溃恢复拆包：主信与附属信全部无损回退 queued 且清除 bundled_into / batched_letter_ids
        mb2.mark_stalled_requeue(role_name, c_bat["id"])
        a1_q = mb2.get_letter(role_name, a1["id"])
        a2_q = mb2.get_letter(role_name, a2["id"])
        self.assertEqual(a1_q["status"], "queued")
        self.assertEqual(a2_q["status"], "queued")
        self.assertNotIn("batched_letter_ids", a1_q)
        self.assertNotIn("bundled_into", a2_q)

        # 重新认领并 complete：主信与附属信一并归档 done
        c_bat2 = mb2.claim_next_batch(role_name, run_id="r-bat2", max_letters=6, max_chars=15000, lead_name="主理", is_lead=False)
        mb2.complete(role_name, c_bat2["id"], "已统筹处理")
        self.assertEqual(mb2.get_letter(role_name, a1["id"])["status"], "done")
        self.assertEqual(mb2.get_letter(role_name, a2["id"])["status"], "done")
        self.assertEqual(len(mb2.list_letters(role_name, statuses=("queued",))), 1)
        self.assertEqual(mb2.list_letters(role_name, statuses=("queued",))[0]["id"], a_diff_anchor["id"])

        # dudu status 展示不把合批附属信误报成“2 个并行子会话”
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False) as k:
            k.roles.add_role("合读部", backend="codex", duty="测试。")
            k.mailbox.enqueue("合读部", "项1", sender="system", kind="task_summary", report_to="主理")
            k.mailbox.enqueue("合读部", "项2", sender="system", kind="task_summary", report_to="主理")
            k.mailbox.claim_next_batch("合读部", run_id="r-st", max_letters=6, max_chars=15000, lead_name="主理", is_lead=False)
            st_txt = format_status_text(k.roles, k.mailbox, k.tasks, cfg=load_config(self.config_path))
            self.assertNotIn("并行子会话", st_txt)

    def test_p1_task_batches_short_window_coalescing(self):
        """P1-3：并发多单任务批次在 20s 窗内合并成 1 封 task_summary；单批且无其他在途任务时 0 延迟立即投递。"""
        wall = FakeClock(1000.0)
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False,
                    enable_ipc=False, wall_clock=wall) as kernel:
            kernel.roles.add_role("评测总监", backend="codex", duty="统筹。")
            # 1) 三个独立批次同时在途：完成前两个时因仍有第 3 个在途且未满 20s，先聚合等待
            t1 = kernel.tasks.create(owner_role="评测总监", backend="codex", text="片1", batch_id="b1")
            t2 = kernel.tasks.create(owner_role="评测总监", backend="codex", text="片2", batch_id="b2")
            t3 = kernel.tasks.create(owner_role="评测总监", backend="codex", text="片3", batch_id="b3")
            kernel.tasks.complete(t1["id"], "结果1")
            wall.advance(2.0)
            kernel.tasks.complete(t2["id"], "结果2")
            kernel.flush_task_batches()
            self.assertEqual(len(kernel.mailbox.list_letters("评测总监")), 0)

            # 第 3 个完成后无其他在途任务，立即合并成 1 封信投递
            wall.advance(2.0)
            kernel.tasks.complete(t3["id"], "结果3")
            kernel.flush_task_batches()
            msgs = kernel.mailbox.list_letters("评测总监")
            self.assertEqual(len(msgs), 1)
            self.assertIn("短窗合并 3 个批次", msgs[0]["text"])
            for txt in ("结果1", "结果2", "结果3"):
                self.assertIn(txt, msgs[0]["text"])

            # 2) 刚刚冲刷过不足 20s 内又完成一个单独批次 -> 进入冷却窗口暂不碎片唤醒；满 20s 后冲刷
            wall.advance(3.0)
            t4 = kernel.tasks.create(owner_role="评测总监", backend="codex", text="补片4", batch_id="b4")
            kernel.tasks.complete(t4["id"], "结果4")
            kernel.flush_task_batches()
            self.assertEqual(len(kernel.mailbox.list_letters("评测总监")), 1)
            wall.advance(21.0)
            kernel.flush_task_batches()
            self.assertEqual(len(kernel.mailbox.list_letters("评测总监")), 2)

            # 3) 空闲超 20s 后单个独立批次完成 -> 0 延迟立即投递
            wall.advance(60.0)
            t5 = kernel.tasks.create(owner_role="评测总监", backend="codex", text="独立5", batch_id="b5")
            kernel.tasks.complete(t5["id"], "结果5")
            kernel.flush_task_batches()
            self.assertEqual(len(kernel.mailbox.list_letters("评测总监")), 3)

    def test_p1_host_internal_tier_whitelist_no_approval_and_audit(self):
        """P1-4：host_internal 工具免人工审批由内核代跑并写 host_internal_proxied 审计；越界参数/位置参数/只读角色写操作全部拒绝。"""
        echo_tool = write_executable(
            self.fake_bin / "fake_cursor_ack",
            """
            import json, sys
            print(json.dumps({"ok": True, "argv": sys.argv[1:]}))
            """,
        )
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            kernel.roles.add_role("调度员", backend="codex", duty="调度。")
            kernel.roles.add_role("只读员", backend="codex", duty="只读。", read_only=True)

            # CLI 登记 host_internal 状态写工具 + host_readonly 只读工具
            self.assertEqual(cli_main([
                "tools", "add", "test-cursor-ack",
                "--cmd", sys.executable, str(echo_tool),
                "--host-internal", "--needs-credentials", "--strip-proxy",
                "--subcmd", "ack", "--subcmd", "check",
                "--param-name", "ack-mail", "--int-range", "ack_mail=1..500",
                "--bool-param", "dry-run", "--timeout", "120",
            ], state_base=self.state_dir, stdout=io.StringIO()), 0)
            self.assertEqual(cli_main([
                "tools", "add", "test-host-ro",
                "--cmd", sys.executable, str(echo_tool),
                "--host-internal", "--host-readonly", "--needs-credentials",
                "--param-name", "pool", "--bool-param", "dry-run",
            ], state_base=self.state_dir, stdout=io.StringIO()), 0)

            # 1) 合法调用免审批直接内核代跑并记录 host_internal_proxied
            res = kernel.tools.plan_call("test-cursor-ack", ["ack", "--ack-mail", "120", "--dry-run"], caller_role="调度员")
            self.assertEqual(res["mode"], "proxied")
            self.assertEqual(res["returncode"], 0)
            self.assertEqual(kernel.tools.list_approvals(statuses=("pending",)), [])
            calls = kernel.tools.list_calls(limit=5)
            self.assertEqual(calls[0]["mode"], "host_internal_proxied")
            self.assertEqual(calls[0]["status"], "ok")

            # 2) 非法子命令 / 未声明选项 / 短参数 / 位置参数 / -- / 整数越界全部抛 ToolError
            for bad_args in (
                ["delete", "--ack-mail", "10"],
                ["ack", "--unknown", "1"],
                ["ack", "-m", "10"],
                ["ack", "extra_pos"],
                ["ack", "--", "--ack-mail", "10"],
                ["ack", "--ack-mail", "999"],
                ["ack", "--ack-mail", "0"],
            ):
                with self.assertRaises(ToolError, msg=str(bad_args)):
                    kernel.tools.plan_call("test-cursor-ack", bad_args, caller_role="调度员")

            # 3) 只读角色可调 host_readonly，禁止调非 host_readonly 的 host_internal 状态修改工具
            ro_auth = {
                "role": "只读员", "lead": False, "is_owner": False, "readonly_only": False,
                "is_task": False, "is_social": False, "social_policy": None, "role_read_only": True,
                "task_id": None, "run_id": "r-ro", "letter_id": "m-ro", "project": None,
            }
            self.assertEqual(kernel._ipc_tool_plan({"name": "test-host-ro", "args": ["--pool", "warm", "--dry-run"]}, ro_auth)["mode"], "proxied")
            with self.assertRaises(PermissionError):
                kernel._ipc_tool_plan({"name": "test-cursor-ack", "args": ["ack", "--ack-mail", "10"]}, ro_auth)

            # 4) 外部普通群禁止调用非 host_readonly 的 host_internal 工具
            soc_auth = {
                **ro_auth, "role_read_only": False, "is_social": True,
                "social_policy": {"allowed_tools": ["test-cursor-ack"]},
            }
            with self.assertRaises(PermissionError):
                kernel._ipc_tool_plan({"name": "test-cursor-ack", "args": ["ack", "--ack-mail", "10"]}, soc_auth)
            # 5) 一次性任务会话可调 host_readonly，禁止调非 host_readonly 的 host_internal 状态修改工具
            task_auth = {**ro_auth, "role_read_only": False, "is_task": True, "task_id": "t-sec-1"}
            self.assertEqual(kernel._ipc_tool_plan({"name": "test-host-ro", "args": ["--pool", "warm", "--dry-run"]}, task_auth)["mode"], "proxied")
            with self.assertRaises(PermissionError):
                kernel._ipc_tool_plan({"name": "test-cursor-ack", "args": ["ack", "--ack-mail", "10"]}, task_auth)
            # 6) 外部普通群 tool_meta 不暴露白名单外工具存在性
            meta_soc = kernel.handle_ipc({"op": "tool_meta", "name": "test-cursor-ack"})
            self.assertTrue(meta_soc["exists"])
            self.assertEqual(kernel._ipc_handlers["tool_meta"]({"name": "test-cursor-ack"}, {**soc_auth, "social_policy": {"allowed_tools": []}}), {"exists": False, "timeout_seconds": None})
            # 7) host_internal path_params 必须配置 allowed_path_roots 且拦截软链接逃逸与敏感目录
            with self.assertRaises(ToolError):
                kernel.tools.add_tool("bad-hi-path", command=[sys.executable, str(echo_tool)], host_internal=True, params=["file"], path_params=["file"])
            allow_dir = (self.root / "hi_allowed").resolve()
            allow_dir.mkdir(parents=True, exist_ok=True)
            inside = allow_dir / "ok.txt"
            inside.write_text("ok", encoding="utf-8")
            esc_link = allow_dir / "escape.txt"
            esc_link.symlink_to("/etc/hosts")
            kernel.tools.add_tool(
                "ok-hi-path", command=[sys.executable, str(echo_tool)], host_internal=True,
                params=["file"], path_params=["file"], allowed_path_roots=[str(allow_dir)],
            )
            self.assertEqual(kernel.tools.plan_call("ok-hi-path", ["--file", str(inside)], caller_role="调度员")["mode"], "proxied")
            with self.assertRaises(ToolError):
                kernel.tools.plan_call("ok-hi-path", ["--file", str(esc_link)], caller_role="调度员")
            # 8) parse_call_params 在 allow_positional=False 下拒绝裸 key=value 与 --key=--val（允许 --key=-5）
            with self.assertRaises(ToolError):
                kernel.tools.plan_call("test-cursor-ack", ["ack", "ack-mail=10"], caller_role="调度员")
            with self.assertRaises(ToolError):
                kernel.tools.plan_call("ok-hi-path", ["--file=--evil"], caller_role="调度员")
            # 9) host_internal path_params 禁相对路径（防与 tool.cwd 错位）、禁设 HOME/敏感目录为根
            with self.assertRaises(ToolError):
                kernel.tools.plan_call("ok-hi-path", ["--file", "ok.txt"], caller_role="调度员")
            with self.assertRaises(ToolError):
                kernel.tools.add_tool("bad-home-root", command=[sys.executable, str(echo_tool)], host_internal=True, params=["file"], path_params=["file"], allowed_path_roots=[str(Path.home())])
            with self.assertRaises(ToolError):
                kernel.tools.add_tool("bad-sens-root", command=[sys.executable, str(echo_tool)], host_internal=True, params=["file"], path_params=["file"], allowed_path_roots=[str(self.state_dir)])
            from dudu_core.approvals import parse_call_params
            parsed_neg, ok_neg = parse_call_params(["--offset=-5"], declared_params=["offset"], allow_positional=False)
            self.assertTrue(ok_neg)
            self.assertEqual(parsed_neg["offset"], ["-5"])

    def test_p0_audit_regressions_supersede_isolation_batch_cancel_and_breaker_recovery(self):
        """独审回归：跨发送方 supersede_key 隔离、保留前缀拦截、routine 不与部门混批、附属信禁单独取消、熔断探测按上限节流可自动恢复、并发 flush 加锁。"""
        import threading as _th
        mb = Mailbox(self.state_dir)
        # 1) 跨发送方/类型/锚点 supersede_key 不得互相覆盖吞告警
        alert = mb.enqueue("主理", "熔断告警", sender="system", kind="notice", priority="high", supersede_key="routine-breaker:j1")
        spoof = mb.enqueue("主理", "伪造", sender="研发部", kind="result", priority="normal", supersede_key="routine-breaker:j1")
        self.assertEqual(mb.get_letter("主理", alert["id"])["status"], "queued")
        self.assertEqual(mb.get_letter("主理", spoof["id"])["status"], "queued")

        # 2) 非主理角色不得把 routine(report_to=None) 与部门任务(rt=部门A)混批
        m_dept = mb.enqueue("调度员", "部门请求", sender="评测总监", kind="task")
        m_rt = mb.enqueue("调度员", "例行静默", sender="routine", kind="routine")
        c1 = mb.claim_next_batch("调度员", run_id="r-iso1", max_letters=6, max_chars=15000, lead_name="主理", is_lead=False)
        self.assertEqual(c1["id"], m_dept["id"])
        self.assertNotIn("batched_letters", c1)
        mb.complete("调度员", c1["id"], "done")
        c2 = mb.claim_next_batch("调度员", run_id="r-iso2", max_letters=6, max_chars=15000, lead_name="主理", is_lead=False)
        self.assertEqual(c2["id"], m_rt["id"])
        mb.complete("调度员", c2["id"], "done")

        # 3) 取消运行中的合批附属信必须拒批并提示主批编号
        b1 = mb.enqueue("合批部", "批1", sender="system", kind="task_summary", report_to="主理")
        b2 = mb.enqueue("合批部", "批2", sender="system", kind="task_summary", report_to="主理")
        cb = mb.claim_next_batch("合批部", run_id="r-can", max_letters=6, max_chars=15000, lead_name="主理", is_lead=False)
        self.assertEqual(cb["batched_letter_ids"], [b2["id"]])
        with self.assertRaises(ValueError) as ctx_can:
            mb.cancel(b2["id"])
        self.assertIn(b1["id"], str(ctx_can.exception))
        mb.cancel(b1["id"])
        self.assertEqual(mb.get_letter("合批部", b1["id"])["status"], "cancelled")
        self.assertEqual(mb.get_letter("合批部", b2["id"])["status"], "cancelled")

        # 4) IPC run 禁止占用 routine:/routine-breaker: 保留 supersede_key 前缀（含控制字符绕过）
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            for bad_sk in ("routine-breaker:perception-tick", "\x00routine-breaker:x", "\x1froutine:x"):
                with self.assertRaises((PermissionError, ValueError), msg=repr(bad_sk)):
                    kernel._ipc_run(
                        {"to": "主理", "text": "恶意覆盖", "supersede_key": bad_sk},
                        {"role": "研发部", "lead": False, "is_owner": False, "letter_id": None, "project": None, "origin_from": None},
                    )
            with self.assertRaises(ValueError):
                mb.enqueue("主理", "ctrl", sender="system", kind="notice", supersede_key="\x00routine-breaker:x")

            # 5) 并发 flush_task_batches 只能投递 1 封合并通知（不重复投递）
            kernel.roles.add_role("并发部", backend="codex", duty="测试。")
            t1 = kernel.tasks.create(owner_role="并发部", backend="codex", text="x1", batch_id="cb1")
            t2 = kernel.tasks.create(owner_role="并发部", backend="codex", text="x2", batch_id="cb2")
            kernel.tasks.complete(t1["id"], "ok1")
            kernel.tasks.complete(t2["id"], "ok2")
            errs = []
            def _fl():
                try:
                    kernel.flush_task_batches(force=True)
                except Exception as exc:
                    errs.append(exc)
            threads = [_th.Thread(target=_fl) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=3.0)
            self.assertEqual(errs, [])
            self.assertEqual(len(kernel.mailbox.list_letters("并发部")), 1)

        # 6) 例行熔断 cooldown=60s 且 max_h=3 时探测间隔自动抬高至 >= 1200s，且过期后可自动恢复
        cfg = json.loads(self.config_path.read_text(encoding="utf-8"))
        cfg.setdefault("routines", {})["breaker_cooldown_seconds"] = 60
        self.config_path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
        wall = FakeClock(_bj_epoch(2026, 12, 23, 12, 0, 5))
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False,
                    enable_ipc=False, wall_clock=wall) as kernel:
            kernel.roles.add_role("值班部", backend="codex", duty="值班。")
            routines_path(self.state_dir).write_text(json.dumps([{
                "id": "fast-msg-rt", "to": "值班部", "enabled": True,
                "schedule": {"every_minutes": 1}, "task": "提醒",
                "max_wakes_per_hour": 3, "max_wakes_per_day": 10,
            }], ensure_ascii=False), encoding="utf-8")
            for _ in range(3):
                kernel.routines.step(now=wall())
                wall.advance(60.0)
            kernel.routines.step(now=wall())
            rt_tripped = json.loads(routines_state_path(self.state_dir).read_text(encoding="utf-8"))["routines"]["fast-msg-rt"]
            self.assertTrue(rt_tripped.get("circuit_episode_active"))
            # 有效冷却 >= ceil(86400/10)=8640s，不会在 60s 后反复每分钟放行
            self.assertGreaterEqual(rt_tripped["circuit_open_until"] - wall(), 8600.0)
            # 推进超过 24 小时后历史清空，自动恢复正常唤醒并清除 circuit_episode_active
            wall.advance(90000.0)
            kernel.routines.step(now=wall())
            rt_rec = json.loads(routines_state_path(self.state_dir).read_text(encoding="utf-8"))["routines"]["fast-msg-rt"]
            self.assertFalse(rt_rec.get("circuit_episode_active", False))
            self.assertTrue(rt_rec["woke"])
