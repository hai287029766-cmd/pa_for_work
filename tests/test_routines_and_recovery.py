"""M2 例行任务（配置校验、命令回显、失败去重、30 分钟补跑）与崩溃重启接管恢复测试。"""
import datetime as dt
import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from unittest import mock

from dudu_core.cli import main as cli_main
from dudu_core.loop import Kernel
from dudu_core.paths import routines_path, routines_state_path, runs_root
from dudu_core.routines import BEIJING, RoutineError, format_command_echo, validate_config_data, validate_row
from tests.helpers import FakeClock, IsolatedDuduTestCase, wait_until, write_executable


def _bj_epoch(year, month, day, hour, minute, second=5):
    return dt.datetime(year, month, day, hour, minute, second, tzinfo=BEIJING).timestamp()


class TestRoutinesAndRecovery(IsolatedDuduTestCase):
    def test_routine_validation_and_echo_formatting_rejects_control_chars_and_preserves_fence(self):
        """例行校验拒收控制字符和不可见字符；命令回显把所有字段放进同一代码块，不切开代码块。"""
        # 拒绝控制字符与零宽不可见字符
        for bad in (
            {"id": "bad\u200bid", "to": "主理", "schedule": {"every_minutes": 1}, "task": "hi"},
            {"id": "all", "to": "主理", "schedule": {"every_minutes": 1}, "task": "hi"},
            {"id": "ok1", "to": "主理", "schedule": {"every_minutes": 1}, "task": "hi", "command": ["echo", "a\x1bb"]},
            {"id": "ok2", "to": "主理", "schedule": {"every_minutes": 1}, "task": "hi", "command": ["echo", "a\rb"]},
            {"id": "ok3", "to": "主理", "schedule": {"every_minutes": 1}, "task": "hi", "command": ["echo", "a\u202eb"]},
            {"id": "ok4", "to": "主理", "schedule": {"every_minutes": 1}, "task": "hi", "cwd": "relative/path"},
        ):
            with self.assertRaises(RoutineError):
                validate_row(bad)

        # 命令里含三重反引号时，围栏自动升级为 4+ 反引号，绝不切开代码块
        row = validate_row({
            "id": "fence_test",
            "to": "主理",
            "schedule": {"every_minutes": 5},
            "task": "巡检",
            "command": ["/bin/echo", "```injected```"],
            "cwd": str(self.root),
            "wake": "output",
        })
        parts = format_command_echo("install", [row])
        self.assertEqual(len(parts), 1)
        self.assertIn("````json\n", parts[0])
        self.assertIn('"id": "fence_test"', parts[0])
        self.assertIn('"command":', parts[0])
        self.assertIn("```injected```", parts[0])
        # 整条配置只在一个代码块里
        self.assertEqual(parts[0].count("````"), 2)

    def test_routines_cli_install_echo_failure_aborts_write_and_permission_check(self):
        """dudu routines install/enable：默认静默不弹私聊回显；开启 routines.echo_commands 后回显失败不写入；部门无权管理例行。"""
        rt_file = self.root / "routines_input.json"
        rt_file.write_text(json.dumps([
            {
                "id": "ping_echo",
                "to": "主理",
                "enabled": True,
                "schedule": {"every_minutes": 1},
                "task": "汇报探测结果",
                "command": ["/bin/echo", "ok"],
                "cwd": str(self.root),
                "wake": "always",
            }
        ], ensure_ascii=False), encoding="utf-8")

        # 1) 默认配置（routines.echo_commands=false）即使缺少 dm_chat_id，install/enable 也正常执行且不向私聊发回显消息
        cfg_no_chat = json.loads(json.dumps(self.default_cfg))
        cfg_no_chat["feishu"]["dm_chat_id"] = ""
        self.write_config(cfg_no_chat)
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            out_buf = io.StringIO()
            self.assertEqual(cli_main(["routines", "install", str(rt_file)], state_base=self.state_dir, stdout=out_buf), 0)
            rows, _ = kernel.routines.list_routines()
            self.assertEqual(len(rows), 1)
            self.assertFalse(rows[0]["enabled"])

            self.assertEqual(cli_main(["routines", "enable", "ping_echo"], state_base=self.state_dir, stdout=out_buf), 0)
            rows, _ = kernel.routines.list_routines()
            self.assertTrue(rows[0]["enabled"])

            self.assertEqual(cli_main(["routines", "disable", "all"], state_base=self.state_dir, stdout=out_buf), 0)
            rows, _ = kernel.routines.list_routines()
            self.assertFalse(rows[0]["enabled"])
        self.assertEqual(self.read_lark_store().get("sent_messages") or [], [])
        routines_path(self.state_dir).unlink(missing_ok=True)

        # 2) 显式开启 routines.echo_commands=true 时，缺少 dm_chat_id 回显失败，不得写入 routines.json
        cfg_echo_no_chat = json.loads(json.dumps(cfg_no_chat))
        cfg_echo_no_chat["routines"] = {"echo_commands": True}
        self.write_config(cfg_echo_no_chat)
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            err_buf = io.StringIO()
            rc = cli_main(["routines", "install", str(rt_file)], state_base=self.state_dir, stderr=err_buf)
            self.assertNotEqual(rc, 0)
            self.assertIn("未写入", err_buf.getvalue())
            self.assertFalse(routines_path(self.state_dir).exists())

        # 3) 恢复 dm_chat_id 且保持 echo_commands=true 后，install 与 enable 各回显一次；disable 停用
        cfg_echo = json.loads(json.dumps(self.default_cfg))
        cfg_echo["routines"] = {"echo_commands": True}
        self.write_config(cfg_echo)
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            out_buf = io.StringIO()
            self.assertEqual(cli_main(["routines", "install", str(rt_file)], state_base=self.state_dir, stdout=out_buf), 0)
            rows, _ = kernel.routines.list_routines()
            self.assertEqual(len(rows), 1)
            self.assertFalse(rows[0]["enabled"])

            self.assertEqual(cli_main(["routines", "enable", "ping_echo"], state_base=self.state_dir, stdout=out_buf), 0)
            rows, _ = kernel.routines.list_routines()
            self.assertTrue(rows[0]["enabled"])

            self.assertEqual(cli_main(["routines", "list"], state_base=self.state_dir, stdout=out_buf), 0)
            self.assertIn("ping_echo", out_buf.getvalue())

            self.assertEqual(cli_main(["routines", "disable", "all"], state_base=self.state_dir, stdout=out_buf), 0)
            rows, _ = kernel.routines.list_routines()
            self.assertFalse(rows[0]["enabled"])

            # 4) 部门角色不可调用 routines install / enable / disable，且不可篡改受保护开关 routines.echo_commands
            kernel.roles.add_role("研发部", backend="codex", duty="研发。")
            tok = kernel.tokens.issue(role="研发部", lead=False, letter_id="m-1", run_id="r-1")
            try:
                os.environ["DUDU_TOKEN"] = tok
                os.environ["DUDU_ROLE"] = "研发部"
                err_buf2 = io.StringIO()
                self.assertNotEqual(cli_main(["routines", "enable", "all"], state_base=self.state_dir, stderr=err_buf2), 0)
                self.assertIn("仅允许主理", err_buf2.getvalue())
                self.assertEqual(cli_main(["routines", "list"], state_base=self.state_dir, stdout=io.StringIO()), 0)
            finally:
                kernel.tokens.revoke(tok)
                os.environ.pop("DUDU_TOKEN", None)
                os.environ.pop("DUDU_ROLE", None)

        # 验证开启 echo_commands 时 install 与 enable 各回显一次完整命令到本人私聊
        sent = self.read_lark_store().get("sent_messages") or []
        self.assertEqual(len(sent), 2)
        for msg in sent:
            self.assertEqual(msg["data"]["msg_type"], "post")
            md = json.loads(msg["data"]["content"])["zh_cn"]["content"][0][0]["text"]
            self.assertIn("```json", md)
            self.assertIn('"id": "ping_echo"', md)
            self.assertIn('"/bin/echo"', md)

    def test_command_routine_deduplicates_same_failure_and_wakes_on_change_and_recovery(self):
        """相同失败输出只叫醒一次；失败输出变化或恢复成功后照常叫醒。"""
        mode_file = self.root / "cmd_mode.txt"
        script = write_executable(
            self.fake_bin / "probe_cmd",
            f"""
            import sys
            from pathlib import Path
            mode = Path({json.dumps(str(mode_file))}).read_text(encoding="utf-8").strip()
            if mode == "fail1":
                sys.stderr.write("error: connection refused\\n")
                sys.exit(2)
            if mode == "fail2":
                sys.stderr.write("error: disk full\\n")
                sys.exit(2)
            print("ok")
            sys.exit(0)
            """,
        )

        wall = FakeClock(_bj_epoch(2026, 12, 16, 10, 0, 5))
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False,
                    enable_ipc=False, wall_clock=wall) as kernel:
            kernel.roles.add_role("运维部", backend="codex", duty="巡检。")
            routines_path(self.state_dir).write_text(json.dumps([
                {
                    "id": "health_check",
                    "to": "运维部",
                    "enabled": True,
                    "schedule": {"every_minutes": 1},
                    "task": "处理巡检异常",
                    "command": [str(script)],
                    "cwd": str(self.root),
                    "wake": "change",
                }
            ], ensure_ascii=False), encoding="utf-8")

            def run_minute_and_wait():
                kernel.routines.step(now=wall())
                ok = wait_until(
                    lambda: (
                        routines_state_path(self.state_dir).is_file()
                        and json.loads(routines_state_path(self.state_dir).read_text(encoding="utf-8"))
                        .get("routines", {}).get("health_check", {}).get("phase") == "done"
                    ),
                    timeout=4.0,
                )
                self.assertTrue(ok)
                return json.loads(routines_state_path(self.state_dir).read_text(encoding="utf-8"))["routines"]["health_check"]

            # 第 1 分钟：首次失败（fail1）→ 叫醒（1 封信）
            mode_file.write_text("fail1", encoding="utf-8")
            rt1 = run_minute_and_wait()
            self.assertTrue(rt1["woke"])
            self.assertEqual(len(kernel.mailbox.list_letters("运维部")), 1)

            # 第 2 分钟：相同失败（fail1）→ 不重复叫醒（仍 1 封信）
            wall.advance(60.0)
            rt2 = run_minute_and_wait()
            self.assertFalse(rt2["woke"])
            self.assertIn("未重复唤醒", rt2["result"])
            self.assertEqual(len(kernel.mailbox.list_letters("运维部")), 1)

            # 第 3 分钟：失败输出变化（fail2）→ 叫醒（2 封信）
            wall.advance(60.0)
            mode_file.write_text("fail2", encoding="utf-8")
            rt3 = run_minute_and_wait()
            self.assertTrue(rt3["woke"])
            self.assertEqual(len(kernel.mailbox.list_letters("运维部")), 2)

            # 第 4 分钟：恢复成功（ok）→ 照常叫醒（3 封信）
            wall.advance(60.0)
            mode_file.write_text("ok", encoding="utf-8")
            rt4 = run_minute_and_wait()
            self.assertTrue(rt4["woke"])
            self.assertEqual(len(kernel.mailbox.list_letters("运维部")), 3)

            # 第 5 分钟：连续成功且输出不变（wake=change）→ 不再叫醒（仍 3 封信）
            wall.advance(60.0)
            rt5 = run_minute_and_wait()
            self.assertFalse(rt5["woke"])
            self.assertEqual(len(kernel.mailbox.list_letters("运维部")), 3)

    def test_routine_recovery_catchup_only_latest_within_30_minutes(self):
        """恢复：例行错过的时刻只补最近一次且仅限 30 分钟内，超过 30 分钟不补跑。"""
        # 场景 1：09:00 和 09:20 两个时刻均错过，09:40 重启（距 09:20 为 20 分钟 <= 30 分钟）→ 只补 09:20 一次
        wall1 = FakeClock(_bj_epoch(2026, 12, 16, 9, 40, 0))
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False,
                    enable_ipc=False, wall_clock=wall1) as kernel:
            routines_path(self.state_dir).write_text(json.dumps([
                {
                    "id": "morning_check",
                    "to": "主理",
                    "enabled": True,
                    "schedule": {"at": ["09:00", "09:20"]},
                    "task": "晨间巡检",
                },
                {
                    "id": "stale_check",
                    "to": "主理",
                    "enabled": True,
                    "schedule": {"at": ["08:50"]},
                    "task": "已过 50 分钟的巡检",
                },
            ], ensure_ascii=False), encoding="utf-8")
            # 上次运行记录在 08:00
            slot_0800 = int(_bj_epoch(2026, 12, 16, 8, 0, 0) // 60)
            routines_state_path(self.state_dir).write_text(json.dumps({
                "routines": {
                    "morning_check": {"slot": slot_0800},
                    "stale_check": {"slot": slot_0800},
                }
            }), encoding="utf-8")

            triggered = kernel.routines.step(now=wall1())
            self.assertEqual(triggered, 1)
            letters = kernel.mailbox.list_letters("主理")
            self.assertEqual(len(letters), 1)
            self.assertIn("morning_check", letters[0]["text"])
            # stale_check 距 08:50 已 50 分钟（> 30 分钟），被跳过且 slot 已前推，下一分钟也不会补跑
            wall1.advance(60.0)
            self.assertEqual(kernel.routines.step(now=wall1()), 0)
            self.assertEqual(len(kernel.mailbox.list_letters("主理")), 1)

    def test_restart_takes_over_live_role_and_task_processes_and_retries_dead_task(self):
        """恢复：重启时仍在跑的角色进程和任务会话进程直接接管等待，已不在的任务会话按卡住保留会话重试。"""
        # 1) 启动一个真实后台子进程模拟崩溃前存活的 agy 角色进程，以及一个存活的 codex 任务进程
        role_run_id = "run-live-role-1"
        task_live_run_id = "run-live-task-1"
        role_dir = runs_root(self.base if hasattr(self, "base") else self.state_dir) / role_run_id
        task_dir = runs_root(self.state_dir) / task_live_run_id
        role_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        task_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

        role_out = role_dir / "stdout.log"
        role_err = role_dir / "stderr.log"
        task_out = task_dir / "stdout.log"
        task_err = task_dir / "stderr.log"

        live_role_script = write_executable(
            self.fake_bin / "live_role_proc",
            """
            import json, time
            time.sleep(0.4)
            print(json.dumps({"event": "result", "result": {
                "status": "SUCCESS", "conversation_id": "conv-taken-over",
                "response": "存活角色进程被接管完成",
                "usage": {"input_tokens": 11, "output_tokens": 7}
            }}, ensure_ascii=False), flush=True)
            """,
        )
        live_task_script = write_executable(
            self.fake_bin / "live_task_proc",
            """
            import json, time
            time.sleep(0.4)
            print(json.dumps({"type": "thread.started", "thread_id": "th-task-taken-over"}), flush=True)
            print(json.dumps({"type": "item.completed", "item": {"id": "m1", "type": "agent_message", "text": "存活任务进程被接管完成"}}), flush=True)
            print(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 19, "output_tokens": 9}}), flush=True)
            """,
        )
        # 替身 agy 用于主理处理任务汇总信（避免主理因缺 fake_agy 回退到 fake_codex 干扰重试次数统计）
        write_executable(
            self.fake_bin / "fake_agy",
            """
            import json
            print(json.dumps({"event": "result", "result": {
                "status": "SUCCESS", "conversation_id": "c-lead-ok", "response": "主理已收到恢复后的任务汇总"
            }}, ensure_ascii=False))
            """,
        )
        # 替身 codex 用于处理死掉的任务会话重跑（保留原会话）
        dead_retry_log = self.root / "dead_task_retry.jsonl"
        write_executable(
            self.fake_bin / "fake_codex",
            f"""
            import json, sys
            from pathlib import Path
            args = sys.argv[1:]
            with Path({json.dumps(str(dead_retry_log))}).open("a", encoding="utf-8") as f:
                f.write(json.dumps({{"resumed": "resume" in args, "prompt": args[-1]}}, ensure_ascii=False) + "\\n")
            print(json.dumps({{"type": "thread.started", "thread_id": "th-dead-task"}}))
            print(json.dumps({{"type": "item.completed", "item": {{"id": "m1", "type": "agent_message", "text": "死掉任务重试完成"}}}}))
            print(json.dumps({{"type": "turn.completed", "usage": {{"input_tokens": 12, "output_tokens": 6}}}}))
            """,
        )

        # 先构造崩溃前状态：1 封存活运行中角色信、1 个存活运行中任务、1 个进程已不在的运行中任务
        k_init = Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False)
        k_init.roles.add_role("研发部", backend="gemini", duty="研发。")
        l_live = k_init.mailbox.enqueue("研发部", "存活进程信件", sender="user")
        k_init.mailbox.claim_next("研发部", run_id=role_run_id)

        t_live = k_init.tasks.create(owner_role="主理", backend="codex", text="存活任务会话")
        t_dead = k_init.tasks.create(owner_role="主理", backend="codex", text="崩溃已死任务会话")
        k_init.tasks.update(t_live["id"], status="running", started_at=time.time(), runs=[task_live_run_id])
        k_init.tasks.update(t_dead["id"], status="running", started_at=time.time(), runs=["run-dead-task"], session="th-dead-task")

        with role_out.open("wb") as ro, role_err.open("wb") as re_f:
            p_role = subprocess.Popen([sys.executable, str(live_role_script)], stdout=ro, stderr=re_f, start_new_session=True)
        with task_out.open("wb") as to, task_err.open("wb") as te_f:
            p_task = subprocess.Popen([sys.executable, str(live_task_script)], stdout=to, stderr=te_f, start_new_session=True)

        (role_dir / "meta.json").write_text(json.dumps({
            "run_id": role_run_id, "kind": "letter", "letter_id": l_live["id"], "role": "研发部",
            "backend": "gemini", "model": "gemini-4-neon-high", "session": None,
            "pid": p_role.pid, "pgid": p_role.pid, "stdout_log": str(role_out), "stderr_log": str(role_err),
        }), encoding="utf-8")
        (task_dir / "meta.json").write_text(json.dumps({
            "run_id": task_live_run_id, "kind": "task", "task_id": t_live["id"], "owner_role": "主理",
            "backend": "codex", "model": "gpt-6.2-sol", "session": None,
            "pid": p_task.pid, "pgid": p_task.pid, "stdout_log": str(task_out), "stderr_log": str(task_err),
        }), encoding="utf-8")

        try:
            with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False) as kernel2:
                self.assertEqual([l["id"] for l in kernel2.takeover_letters], [l_live["id"]])
                self.assertEqual(kernel2.recovered_letters, [])
                self.assertEqual([t["id"] for t in kernel2.takeover_tasks], [t_live["id"]])
                self.assertEqual([t["id"] for t in kernel2.recovered_tasks], [t_dead["id"]])

                ok = wait_until(
                    lambda: (
                        kernel2.mailbox.get_letter("研发部", l_live["id"])["status"] == "done"
                        and kernel2.tasks.get(t_live["id"])["status"] == "done"
                        and kernel2.tasks.get(t_dead["id"])["status"] == "done"
                    ),
                    timeout=8.0, on_tick=kernel2.step,
                )
                self.assertTrue(ok)
                self.assertEqual(kernel2.mailbox.get_letter("研发部", l_live["id"])["result"], "存活角色进程被接管完成")
                self.assertEqual(kernel2.roles.get_role("研发部")["session"], "conv-taken-over")
                self.assertEqual(kernel2.tasks.get(t_live["id"])["result"], "存活任务进程被接管完成")
                self.assertEqual(kernel2.tasks.get(t_dead["id"])["result"], "死掉任务重试完成")
        finally:
            p_role.wait(timeout=3)
            p_task.wait(timeout=3)

        retries = [json.loads(ln) for ln in dead_retry_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(retries), 1)
        self.assertTrue(retries[0]["resumed"])
        self.assertIn("上一轮卡住被中断，请从中断处继续", retries[0]["prompt"])

    def test_command_routine_supports_tilde_cwd_expansion(self):
        """例行命令配置的 cwd 支持 ~ 开头并在运行时展开为对应目录。"""
        cwd_target = (self.root / "tilde_work").resolve()
        cwd_target.mkdir(parents=True, exist_ok=True)
        cwd_out = self.root / "actual_cwd.txt"
        script = write_executable(
            self.fake_bin / "print_cwd",
            f"""
            import os
            from pathlib import Path
            Path({json.dumps(str(cwd_out))}).write_text(os.getcwd(), encoding="utf-8")
            print("cwd-ok")
            """,
        )
        rows = validate_config_data([{
            "id": "tilde_cwd_job",
            "to": "主理",
            "enabled": True,
            "schedule": {"every_minutes": 1},
            "task": "测试波浪号目录",
            "command": [str(script)],
            "cwd": "~/tilde_work",
            "wake": "never",
        }])
        self.assertEqual(rows[0]["cwd"], "~/tilde_work")

        wall = FakeClock(_bj_epoch(2026, 12, 16, 10, 0, 5))
        with mock.patch.dict(os.environ, {"HOME": str(self.root)}):
            with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False,
                        enable_ipc=False, wall_clock=wall) as kernel:
                routines_path(self.state_dir).write_text(json.dumps(rows, ensure_ascii=False), encoding="utf-8")
                kernel.routines.step(now=wall())
                self.assertTrue(wait_until(
                    lambda: (
                        routines_state_path(self.state_dir).is_file()
                        and json.loads(routines_state_path(self.state_dir).read_text(encoding="utf-8"))
                        .get("routines", {}).get("tilde_cwd_job", {}).get("phase") == "done"
                    ),
                    timeout=4.0,
                ))
        self.assertEqual(Path(cwd_out.read_text(encoding="utf-8")).resolve(), cwd_target)

    def test_output_wake_suppresses_transient_failures_and_silent_recovery(self):
        """wake=output：连续前 2 次失败不唤醒，恢复 rc=0 且无 stdout 不空唤醒；连续第 3 次失败才唤醒 1 次，有真实 stdout 立即唤醒。"""
        mode_file = self.root / "out_mode.txt"
        script = write_executable(
            self.fake_bin / "poll_output",
            f"""
            import sys
            from pathlib import Path
            mode = Path({json.dumps(str(mode_file))}).read_text(encoding="utf-8").strip()
            if mode == "fail":
                sys.stderr.write("keychain access blocked\\n")
                sys.exit(1)
            if mode == "data":
                print("new item 1")
            sys.exit(0)
            """,
        )
        wall = FakeClock(_bj_epoch(2026, 12, 21, 10, 0, 5))
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False,
                    enable_ipc=False, wall_clock=wall) as kernel:
            kernel.roles.add_role("托管员", backend="codex", duty="轮询。")
            routines_path(self.state_dir).write_text(json.dumps([{
                "id": "poll_watch",
                "to": "托管员",
                "enabled": True,
                "schedule": {"every_minutes": 1},
                "task": "处理新事件",
                "command": [str(script)],
                "cwd": str(self.root),
                "wake": "output",
            }], ensure_ascii=False), encoding="utf-8")

            def step_min():
                kernel.routines.step(now=wall())
                ok = wait_until(
                    lambda: (
                        routines_state_path(self.state_dir).is_file()
                        and json.loads(routines_state_path(self.state_dir).read_text(encoding="utf-8"))
                        .get("routines", {}).get("poll_watch", {}).get("phase") == "done"
                    ),
                    timeout=4.0,
                )
                self.assertTrue(ok)
                return json.loads(routines_state_path(self.state_dir).read_text(encoding="utf-8"))["routines"]["poll_watch"]

            # 1) 连续 2 次瞬时失败均不唤醒，随后恢复空输出仍不空唤醒
            mode_file.write_text("fail", encoding="utf-8")
            r1 = step_min()
            self.assertFalse(r1["woke"])
            self.assertEqual(r1["fail_streak"], 1)
            wall.advance(60.0)
            r2 = step_min()
            self.assertFalse(r2["woke"])
            self.assertEqual(r2["fail_streak"], 2)
            wall.advance(60.0)
            mode_file.write_text("empty", encoding="utf-8")
            r3 = step_min()
            self.assertFalse(r3["woke"])
            self.assertNotIn("failing", r3)
            self.assertEqual(len(kernel.mailbox.list_letters("托管员")), 0)

            # 2) 连续 3 次失败 → 仅第 3 次唤醒，第 4 次同错误去重不重复唤醒
            mode_file.write_text("fail", encoding="utf-8")
            for expected_streak, expect_wake in ((1, False), (2, False), (3, True), (4, False)):
                wall.advance(60.0)
                rt = step_min()
                self.assertEqual(rt["fail_streak"], expected_streak)
                self.assertEqual(rt["woke"], expect_wake)
            self.assertEqual(len(kernel.mailbox.list_letters("托管员")), 1)

            # 3) 恢复后若无输出不空唤醒，若有真实 stdout 则立即唤醒
            wall.advance(60.0)
            mode_file.write_text("empty", encoding="utf-8")
            self.assertFalse(step_min()["woke"])
            wall.advance(60.0)
            mode_file.write_text("data", encoding="utf-8")
            self.assertTrue(step_min()["woke"])
            self.assertEqual(len(kernel.mailbox.list_letters("托管员")), 2)

    def test_prune_runtime_artifacts_cleans_expired_and_preserves_active(self):
        """滚动清理过期 routine-runs（3天）与 runs（14天），保留近期目录及受保护在途 run_id。"""
        wall = FakeClock(_bj_epoch(2026, 12, 21, 12, 0, 0))
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False,
                    enable_ipc=False, wall_clock=wall) as kernel:
            rr_old = self.state_dir / "routine-runs" / "job-100"
            rr_new = self.state_dir / "routine-runs" / "job-200"
            rr_old.mkdir(parents=True)
            rr_new.mkdir(parents=True)
            (rr_old / "stdout.log").write_text("old", encoding="utf-8")
            (rr_new / "stdout.log").write_text("new", encoding="utf-8")
            os.utime(rr_old, (wall() - 4 * 86400, wall() - 4 * 86400))
            os.utime(rr_new, (wall() - 1 * 86400, wall() - 1 * 86400))

            run_old = runs_root(self.state_dir) / "run-old-1"
            run_active = runs_root(self.state_dir) / "run-active-2"
            run_new = runs_root(self.state_dir) / "run-new-3"
            for d in (run_old, run_active, run_new):
                d.mkdir(parents=True)
            os.utime(run_old, (wall() - 15 * 86400, wall() - 15 * 86400))
            os.utime(run_active, (wall() - 15 * 86400, wall() - 15 * 86400))
            os.utime(run_new, (wall() - 2 * 86400, wall() - 2 * 86400))

            # 构造一封 running 状态信件保护 run-active-2
            lt = kernel.mailbox.enqueue("主理", "在途任务", sender="user")
            kernel.mailbox.claim_next("主理", run_id="run-active-2")
            kernel.mailbox.append_run("主理", lt["id"], "run-active-2")

            stats = kernel.prune_runtime_artifacts(now=wall())
            self.assertEqual(stats, {"routine_runs": 1, "runs": 1, "job_runs": 0})
            self.assertFalse(rr_old.exists())
            self.assertTrue(rr_new.exists())
            self.assertFalse(run_old.exists())
            self.assertTrue(run_active.exists())
            self.assertTrue(run_new.exists())


if __name__ == "__main__":
    import unittest
    unittest.main()
