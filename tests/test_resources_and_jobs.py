"""重资源声明式互斥组 / 错峰门禁与长耗时后台作业原生托管单测。"""
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

from dudu_core import cli
from dudu_core.approvals import ApprovalsStore
from dudu_core.config import set_config_value
from dudu_core.jobs import (
    JobError, JobManager, is_same_process_alive, parse_soft_deadline, redact_receipt_value,
)
from dudu_core.loop import Kernel
from dudu_core.mailbox import Mailbox, _letter_tier
from dudu_core.resources import ResourceCoordinator, validate_gate
from dudu_core.roles import RoleStore
from dudu_core.routines import CATCHUP_SECONDS, RoutineError, RoutineManager, validate_row
from dudu_core.tasks import TaskStore
from dudu_core.tools_reg import _sensitive_host_roots


class FakeClock:
    def __init__(self, start=1798030000.0):
        self.now = float(start)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += float(seconds)


class FakeFeishu:
    def __init__(self):
        self.sent = []
        self.cards = []
        self._ev = {}

    def send(self, key, text):
        self.sent.append((key, text))
        return {"message_id": f"om_{len(self.sent)}"}

    def send_md(self, key, text):
        return self.send(key, text)

    def send_card(self, key, card):
        self.cards.append((key, card))
        return {"message_id": f"om_card_{len(self.cards)}"}

    def send_reply(self, key, chat_id, reply_to, text, reply_in_thread=True):
        return self.send(key, text)

    def send_reply_md(self, key, chat_id, reply_to, text, reply_in_thread=True):
        return self.send(key, text)

    def send_reply_card(self, key, chat_id, reply_to, card, reply_in_thread=True):
        return self.send_card(key, card)

    def send_echo_parts(self, key, parts, operation=""):
        for p in parts:
            self.send(key, p)

    def step_receive(self):
        return []

    def flush_outbox(self):
        pass

    def wait_outbox(self, timeout=2.0):
        pass

    def start(self):
        pass

    def stop(self):
        pass

    def verify_owner_evidence(self, ev_id, *, tool, consume=False):
        return None

    def record_approval_evidence(self, *args, **kwargs):
        pass


class FakeLark:
    def send_text(self, *args, **kwargs):
        return {"message_id": "om_fake"}

    def pin_message(self, *args, **kwargs):
        pass

    def unpin_message(self, *args, **kwargs):
        pass


def _wait_until(pred, timeout=5.0, interval=0.05):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(interval)
    return bool(pred())


class TestResourcesAndJobs(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dudu-rj-"))
        self.state_dir = self.tmp / "state"
        cfg_dir = self.tmp / "cfg"
        cfg_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.cfg_path = cfg_dir / "config.json"
        self.cfg_path.write_text(json.dumps({
            "owner": {"open_id": "ou_owner"},
            "feishu": {"dm_chat_id": "oc_dm", "profile": "dudu"},
            "paths": {"knowledge": str(self.tmp / "kb"), "projects": str(self.tmp / "proj")},
            "resources": {"default_max_defer_seconds": 7200, "exclusive_aging_seconds": 60},
            "jobs": {"retention_days": 7, "max_concurrent": 4},
            "board": {"enabled": False},
        }), encoding="utf-8")
        self.clock = FakeClock(1798030000.0)
        self.feishu = FakeFeishu()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _make_kernel(self, *, load_probe=None, disk_probe=None):
        k = Kernel(
            self.state_dir, config_override=self.cfg_path, lark=FakeLark(),
            enable_feishu_listener=False, enable_ipc=False, enable_board=False,
            clock=self.clock, wall_clock=self.clock,
        )
        k.feishu = self.feishu
        if load_probe is not None:
            k.resources._load_probe = load_probe
        if disk_probe is not None:
            k.resources._disk_probe = disk_probe
        return k

    def test_shared_exclusive_mutex_and_writer_aging(self):
        released = []
        rc = ResourceCoordinator(
            self.state_dir, config_override=self.cfg_path, wall_clock=self.clock,
            on_release=lambda: released.append(1),
        )
        self.assertEqual(rc.try_acquire("job:formal", ["disk_heavy"], mode="shared", label="formal"), (True, ""))
        self.assertEqual(rc.try_acquire("job:sampling", ["disk_heavy"], mode="shared", label="sampling"), (True, ""))
        ok_cl, reason_cl = rc.try_acquire("routine:cleanup", ["disk_heavy"], mode="exclusive", label="cleanup", track_wait=True)
        self.assertFalse(ok_cl)
        self.assertIn("disk_heavy", reason_cl)

        # 未满老化阈值时新的 shared 仍可进入
        self.clock.advance(30)
        self.assertEqual(rc.try_acquire("job:ma", ["disk_heavy"], mode="shared", label="ma"), (True, ""))

        # 超过 exclusive_aging_seconds (60s) 后，新 shared 让行给久候独占者
        self.clock.advance(40)
        ok_late, reason_late = rc.try_acquire("job:late", ["disk_heavy"], mode="shared", label="late")
        self.assertFalse(ok_late)
        self.assertIn("优先让行", reason_late)

        # 现有 shared 全部释放后，独占任务顺利获取并串行阻塞第二个独占任务
        rc.release("job:formal")
        rc.release("job:sampling")
        rc.release("job:ma")
        self.assertGreaterEqual(len(released), 3)
        self.assertEqual(rc.try_acquire("routine:cleanup", ["disk_heavy"], mode="exclusive", label="cleanup"), (True, ""))
        ok_cl2, _ = rc.try_acquire("routine:cleanup2", ["disk_heavy"], mode="exclusive", label="cleanup2")
        self.assertFalse(ok_cl2)
        rc.release("routine:cleanup")
        self.assertEqual(rc.try_acquire("routine:cleanup2", ["disk_heavy"], mode="exclusive", label="cleanup2"), (True, ""))

    def test_gate_load_disk_and_cleanup_deadlock_guard(self):
        with self.assertRaises(ValueError):
            validate_gate({"min_free_gb": 40.0, "is_cleanup": True})
        with self.assertRaises(ValueError):
            validate_gate({"min_free_pct": 10.0}, is_cleanup=True)

        load_val = [24.0]
        free_val = [20.0]
        rc = ResourceCoordinator(
            self.state_dir, config_override=self.cfg_path, wall_clock=self.clock,
            load_probe_fn=lambda: (load_val[0], 8),
            disk_probe_fn=lambda _p: (free_val[0], 500.0),
        )
        ok1, r1 = rc.check_gate({"max_load_per_cpu": 2.0})
        self.assertFalse(ok1)
        self.assertIn("负载过高", r1)

        load_val[0] = 8.0
        ok2, r2 = rc.check_gate({"max_load_per_cpu": 2.0, "min_free_gb": 40.0})
        self.assertFalse(ok2)
        self.assertIn("可用空间不足", r2)

        # 清理任务即使显式传 is_cleanup 也不会被低磁盘空间卡死
        ok3, _ = rc.check_gate({"max_load_per_cpu": 2.0, "min_free_gb": 40.0}, is_cleanup=True)
        self.assertTrue(ok3)

    def test_routine_validate_preserves_legacy_rows_byte_identical(self):
        legacy = {
            "id": "perception-watchdog",
            "to": "调度员",
            "enabled": True,
            "schedule": {"every_minutes": 2},
            "task": "巡检",
            "wake": "output",
            "command": ["/usr/bin/python3", "w.py"],
            "cwd": "/tmp",
        }
        out = validate_row(legacy)
        self.assertEqual(set(out.keys()), set(legacy.keys()))
        for bad in (
            {**legacy, "mutex_groups": ["bad group!"]},
            {**legacy, "mutex_mode": "invalid"},
            {**legacy, "on_conflict": "drop"},
            {**legacy, "gate": {"min_free_gb": 30, "is_cleanup": True}},
        ):
            with self.assertRaises(RoutineError):
                validate_row(bad)

    def test_routine_deferred_coalesces_beyond_catchup_and_expires(self):
        roles = RoleStore(self.state_dir, config_override=self.cfg_path)
        roles.ensure_lead()
        mb = Mailbox(self.state_dir, clock=self.clock)
        rc = ResourceCoordinator(self.state_dir, config_override=self.cfg_path, wall_clock=self.clock)
        rm = RoutineManager(
            self.state_dir, roles=roles, mailbox=mb, feishu=self.feishu,
            config_override=self.cfg_path, wall_clock=self.clock, resources=rc,
        )
        rm.install_data([
            {
                "id": "cleanup-job",
                "to": roles.get_lead()["name"],
                "schedule": {"every_minutes": 1},
                "task": "重磁盘清理",
                "wake": "always",
                "mutex_groups": ["disk_heavy"],
                "mutex_mode": "exclusive",
                "on_conflict": "defer",
                "max_defer_seconds": 3600,
                "gate": {"is_cleanup": True},
            },
            {
                "id": "skip-job",
                "to": roles.get_lead()["name"],
                "schedule": {"every_minutes": 1},
                "task": "忙时跳过",
                "wake": "always",
                "mutex_groups": ["disk_heavy"],
                "mutex_mode": "exclusive",
                "on_conflict": "skip",
            },
        ])
        rm.set_enabled("all", True)
        rc.try_acquire("job:batch", ["disk_heavy"], mode="shared", label="sampling")

        # 新例行首扫仅初始化时间基线（不误报错过 30 分钟补跑窗口），随后推进到下一周期再触发
        rm.step(now=self.clock())
        self.clock.advance(600)
        # 初次触发：两项都因互斥被拦，0 次 LLM 唤醒
        rm.step(now=self.clock())
        self.assertEqual(mb.list_letters(roles.get_lead()["name"], statuses=("queued",)), [])
        _, st = rm.list_routines()
        self.assertEqual(st["cleanup-job"]["phase"], "deferred")
        self.assertEqual(st["skip-job"]["phase"], "skipped")

        # 超过 30 分钟补跑窗口（40 分钟 = 2400s），仍在 max_defer_seconds=3600 内，期间多个 slot 合并为 1 次
        self.clock.advance(CATCHUP_SECONDS + 600)
        rm.step(now=self.clock())
        self.assertEqual(mb.list_letters(roles.get_lead()["name"], statuses=("queued",)), [])

        # 释放锁后，仅补发 1 封合并信件
        rc.release("job:batch")
        rm.step(now=self.clock(), force=True)
        q = mb.list_letters(roles.get_lead()["name"], statuses=("queued",))
        self.assertEqual(len(q), 1)
        self.assertIn("cleanup-job", q[0]["text"])

        # 验证超 max_defer_seconds 后自动过期跳过
        rc.try_acquire("job:batch2", ["disk_heavy"], mode="shared", label="formal")
        self.clock.advance(600)
        rm.step(now=self.clock())
        self.clock.advance(3700)
        rm.step(now=self.clock())
        _, st2 = rm.list_routines()
        self.assertEqual(st2["cleanup-job"]["phase"], "skipped")
        self.assertIn("超限", st2["cleanup-job"]["result"])

    def test_task_claim_non_head_of_line_blocking_and_prune_mutex(self):
        k = self._make_kernel()
        lead_name = k.roles.get_lead()["name"]
        t1 = k.tasks.create(owner_role=lead_name, backend="codex", text="heavy", mutex_groups=["disk_heavy"], mutex_mode="exclusive")
        t2 = k.tasks.create(owner_role=lead_name, backend="codex", text="light")
        k.resources.try_acquire("job:batch", ["disk_heavy"], mode="shared", label="batch")

        # prune_runtime_artifacts 遇 disk_heavy 忙碌时跳过
        pr = k.prune_runtime_artifacts(now=self.clock())
        self.assertTrue(pr.get("skipped"))

        acq = lambda t: k.resources.try_acquire(f"task:{t['id']}", t.get("mutex_groups") or (), mode=t.get("mutex_mode", "exclusive"), owner_kind="task", label=t["id"])
        claimed = k.tasks.claim_next("r-1", acquire_fn=acq)
        self.assertEqual(claimed["id"], t2["id"])
        self.assertIsNone(k.tasks.claim_next("r-2", acquire_fn=acq))

        k.resources.release("job:batch")
        pr2 = k.prune_runtime_artifacts(now=self.clock())
        self.assertFalse(pr2.get("skipped"))
        claimed2 = k.tasks.claim_next("r-3", acquire_fn=acq)
        self.assertEqual(claimed2["id"], t1["id"])

    def test_sensitive_host_roots_includes_write_protected_dirs(self):
        roots = _sensitive_host_roots(state_base=self.state_dir, config_override=self.cfg_path)
        repo_root = str(Path(__file__).resolve().parents[1].resolve())
        self.assertIn(repo_root, roots)

    def test_soft_deadline_parser_and_redaction(self):
        base = 1798030000.0
        self.assertAlmostEqual(parse_soft_deadline("+90m", now_ts=base), base + 5400.0)
        self.assertGreater(parse_soft_deadline("23:59", now_ts=base), base)
        self.assertGreater(parse_soft_deadline("2026-12-24T01:30:00+08:00", now_ts=base), base)
        with self.assertRaises(JobError):
            parse_soft_deadline("2020-01-01T00:00:00+08:00", now_ts=base)

        red = redact_receipt_value({
            "summary": "联系 13812345678，key=sk-1234567890abcdefghijkl token: abcdef1234567890",
            "api_key": "topsecretvalue",
        })
        self.assertNotIn("13812345678", red["summary"])
        self.assertIn("1**********", red["summary"])
        self.assertNotIn("sk-1234567890abcdefghijkl", red["summary"])
        self.assertEqual(red["api_key"], "[REDACTED]")

    def test_job_cooperative_soft_deadline_and_redacted_receipt(self):
        script = self.tmp / "coop_job.py"
        script.write_text(textwrap.dedent("""
            import json, os, pathlib, sys, time
            ctrl = pathlib.Path(os.environ["DUDU_JOB_CONTROL_FILE"])
            flag = pathlib.Path(os.environ["DUDU_JOB_DRAIN_FLAG"])
            rcpt = pathlib.Path(os.environ["DUDU_JOB_RECEIPT_FILE"])
            deadline = time.monotonic() + 8.0
            while not flag.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            ctrl_data = json.loads(ctrl.read_text(encoding="utf-8"))
            rcpt.write_text(json.dumps({
                "planned": 10,
                "completed": 10,
                "stopped": bool(ctrl_data.get("stop_new_dispatch")),
                "counts": {"通过": 10},
                "summary": "phone 13900112233 key=sk-abcdefghijklmnopqrstuvwx",
            }), encoding="utf-8")
            print("graceful done", flush=True)
        """), encoding="utf-8")

        roles = RoleStore(self.state_dir, config_override=self.cfg_path)
        roles.ensure_lead()
        lead_name = roles.get_lead()["name"]
        mb = Mailbox(self.state_dir, clock=self.clock)
        rc = ResourceCoordinator(self.state_dir, config_override=self.cfg_path, wall_clock=self.clock)
        jm = JobManager(
            self.state_dir, resources=rc, mailbox=mb, roles=roles,
            config_override=self.cfg_path, wall_clock=self.clock,
        )
        try:
            job = jm.submit(
                owner_role=lead_name, callback_role=lead_name,
                tool_name="coop-test", command=[sys.executable, str(script)],
                mutex_groups=["disk_heavy"], mutex_mode="shared",
                soft_deadline="+30m", soft_signal="none", title="协作软止损测试",
            )
            self.assertEqual(job["status"], "running")
            self.assertIsNotNone(job["pid"])

            # 推进时钟到软止损时间：应只写 control.json + DRAIN，不发 kill
            self.clock.advance(1805)
            jm.step(now=self.clock())
            self.assertTrue(_wait_until(lambda: (jm.get(job["id"]) or {}).get("status") == "done", timeout=6.0))
            done = jm.get(job["id"])
            self.assertTrue(done["soft_deadline_triggered"])
            self.assertEqual(done["returncode"], 0)
            self.assertEqual(done["receipt"]["schema"], "dudu.job_receipt.v1")
            self.assertTrue(done["receipt"]["stopped"])
            self.assertNotIn("13900112233", done["receipt"]["summary"])
            self.assertNotIn("sk-abcdefghijklmnopqrstuvwx", done["receipt"]["summary"])
            self.assertIn("1**********", done["receipt"]["summary"])

            # 退出后锁已释放且收到 1 封默认 tier=3（60s 后提权 tier=1）的 job_result 回调信件
            from dudu_core.mailbox import effective_letter_tier
            self.assertEqual(rc.snapshot(now=self.clock())["groups"], [])
            letters = mb.list_letters(lead_name, statuses=("queued",))
            self.assertEqual(len(letters), 1)
            self.assertEqual(letters[0]["kind"], "job_result")
            self.assertEqual(_letter_tier(letters[0], lead_name=lead_name), 3)
            self.assertEqual(effective_letter_tier(letters[0], lead_name=lead_name, now=letters[0]["created"] + 61, aging_promote_seconds=60), 1)
        finally:
            jm.stop_watchers()

    def test_kernel_restart_preserves_job_and_mutex_lease_zero_vacuum(self):
        script = self.tmp / "long_job.py"
        ready_file = self.tmp / "ready"
        stop_file = self.tmp / "stop"
        script.write_text(textwrap.dedent(f"""
            import pathlib, sys, time
            pathlib.Path({str(ready_file)!r}).write_text("1")
            while not pathlib.Path({str(stop_file)!r}).exists():
                time.sleep(0.05)
            pathlib.Path(sys.argv[1]).write_text("ok")
        """), encoding="utf-8")
        out_marker = self.tmp / "done_marker"

        k1 = self._make_kernel()
        lead_name = k1.roles.get_lead()["name"]
        k1.routines.install_data([{
            "id": "disk-cleanup",
            "to": lead_name,
            "schedule": {"every_minutes": 1},
            "task": "模拟重磁盘清理",
            "wake": "always",
            "mutex_groups": ["disk_heavy"],
            "mutex_mode": "exclusive",
            "on_conflict": "defer",
            "gate": {"is_cleanup": True},
        }])
        k1.routines.set_enabled("disk-cleanup", True)

        job = k1.jobs.submit(
            owner_role=lead_name, callback_role=lead_name, tool_name="long-batch",
            command=[sys.executable, str(script), str(out_marker)],
            mutex_groups=["disk_heavy"], mutex_mode="shared", title="长跑批",
        )
        self.assertTrue(_wait_until(ready_file.exists, timeout=3.0))
        pid, lstart = job["pid"], job["lstart"]

        # 停止 k1（模拟 launchctl kickstart -k）：托管作业进程必须依然存活！
        k1.stop()
        self.assertTrue(is_same_process_alive(pid, lstart))

        # 启动 k2：recover_on_startup 必须先于 routines.step 恢复 disk_heavy:shared 租约
        k2 = self._make_kernel()
        try:
            k2.routines.step(now=self.clock(), force=True)
            _, st = k2.routines.list_routines()
            self.assertEqual(st["disk-cleanup"]["phase"], "deferred")
            self.assertEqual(k2.mailbox.list_letters(lead_name, statuses=("queued",)), [])

            # 让孤儿作业自然退出：k2 通过 kqueue/回退感知退出、释锁、发回调并放行延迟例行
            stop_file.write_text("go")
            self.assertTrue(_wait_until(lambda: (k2.jobs.get(job["id"]) or {}).get("status") in ("done", "exited"), timeout=5.0))
            self.assertEqual(out_marker.read_text(), "ok")
            k2.routines.step(now=self.clock(), force=True)
            _, st2 = k2.routines.list_routines()
            self.assertEqual(st2["disk-cleanup"]["phase"], "done")
            kinds = [lt["kind"] for lt in k2.mailbox.list_letters(lead_name, statuses=("queued",))]
            self.assertIn("routine", kinds)
            # 脱离期间退出无明确退出码（status=exited, rc=None）按 fail-closed 记为 failed/needs_lead=true 并入主理信箱
            done_j = k2.jobs.get(job["id"])
            self.assertEqual(done_j["status"], "exited")
            self.assertEqual(done_j["receipt"]["envelope"]["status"], "failed")
            self.assertTrue(done_j["receipt"]["envelope"]["needs_lead"])
            self.assertFalse(done_j["receipt"]["envelope"]["needs_owner"])
            self.assertIn("job_result", kinds)
        finally:
            if is_same_process_alive(pid, lstart):
                os.kill(pid, signal.SIGTERM)
            k2.stop()

    def test_ipc_permissions_and_outward_approval_job_launch(self):
        k = self._make_kernel()
        try:
            helper = self.tmp / "echo_tool.py"
            helper.write_text("import sys; print(' '.join(sys.argv[1:]))\n", encoding="utf-8")
            k.tools.add_tool("local-only", command=[sys.executable, str(helper)], sandbox_ok=True)
            k.tools.add_tool("outward-batch", command=[sys.executable, str(helper)], outward=True, params=["mode"])
            k.roles.add_role("研发部", backend="codex", duty="研发")
            k.roles.add_role("只读观察", backend="deepseek", duty="只读", read_only=True)

            # sandbox_ok 工具不允许非 owner 提权为宿主后台作业
            with self.assertRaises(PermissionError):
                k.handle_ipc({"op": "job_submit", "tool": "local-only", "token": "bad"}, None)
            tok_dev = k.tokens.issue(role="研发部", lead=False, letter_id="m-dev", run_id="r-dev", pgid=os.getpgid(0))
            tok_ro = k.tokens.issue(role="只读观察", lead=False, letter_id="m-ro", run_id="r-ro", role_read_only=True, pgid=os.getpgid(0))
            tok_soc = k.tokens.issue(role="只读观察", lead=False, letter_id="m-soc", run_id="r-soc", is_social=True, social_policy={"allowed_tools": []}, pgid=os.getpgid(0))
            tok_task = k.tokens.issue(role="研发部", lead=False, letter_id="m-task", run_id="r-task", is_task=True, task_id="t-1", pgid=os.getpgid(0))

            with self.assertRaises(PermissionError):
                k.handle_ipc({"op": "job_submit", "tool": "local-only", "token": tok_dev}, os.getpid())
            with self.assertRaises(PermissionError):
                k.handle_ipc({"op": "job_adopt", "pid": os.getpid(), "token": tok_dev}, os.getpid())
            with self.assertRaises(PermissionError):
                k.handle_ipc({"op": "job_submit", "tool": "outward-batch", "token": tok_ro}, os.getpid())
            with self.assertRaises(PermissionError):
                k.handle_ipc({"op": "job_list", "token": tok_soc}, os.getpid())
            with self.assertRaises(PermissionError):
                k.handle_ipc({"op": "job_list", "token": tok_task}, os.getpid())

            # outward 无长期授权时转审批卡；本人同意后启动后台托管作业
            res = k.handle_ipc(
                {"op": "job_submit", "tool": "outward-batch", "args": ["--mode", "sampling"], "mutex_groups": ["disk_heavy"], "mutex_mode": "shared", "token": tok_dev},
                os.getpid(),
            )
            self.assertEqual(res["mode"], "pending_approval")
            apr_id = res["approval"]["id"]
            self.assertTrue(k.feishu.cards)
            self.assertIn("后台原生托管作业", json.dumps(k.feishu.cards[-1][1], ensure_ascii=False))

            k._handle_outward_decision(apr_id, approve=True, reply_key="k-apr")
            apr_after = k.tools.get_approval(apr_id)
            self.assertEqual(apr_after["status"], "launched")
            jid = apr_after["job_id"]
            self.assertTrue(_wait_until(lambda: (k.jobs.get(jid) or {}).get("status") == "done", timeout=5.0))
            self.assertIn("--mode sampling", (k.jobs.get(jid)["receipt"]["stdout_tail"]))
        finally:
            k.stop()

    def test_cli_job_parser_handles_remainder_flags(self):
        parser = cli.build_parser()
        args = parser.parse_args(["job", "submit", "--tool", "perception-batch-run", "--mutex", "disk_heavy", "--mutex-mode", "shared", "--soft-deadline", "+60m", "--", "sampling", "--apply"])
        self.assertEqual(args.command, "job")
        self.assertEqual(args.subcmd, "submit")
        self.assertEqual(args.tool, "perception-batch-run")
        self.assertEqual(args.mutex_groups, ["disk_heavy"])
        self.assertEqual(args.mutex_mode, "shared")
        self.assertEqual(args.soft_deadline, "+60m")
        self.assertEqual(args.tool_args, ["--", "sampling", "--apply"])

        args2 = parser.parse_args(["job", "submit", "--tool", "perception-batch-run", "--", "--apply", "--limit", "10"])
        self.assertEqual(args2.tool_args, ["--", "--apply", "--limit", "10"])

    def test_archived_job_drain_cancel_no_deadlock_and_public_projection(self):
        k = self._make_kernel()
        try:
            helper = self.tmp / "quick_secret.py"
            helper.write_text("print('done')\n", encoding="utf-8")
            job = k.jobs.submit(
                owner_role="研发部", callback_role=k.roles.get_lead()["name"],
                tool_name="secret-tool", command=[sys.executable, str(helper), "--token=abc123def456"],
                env={"MY_SECRET_TOKEN": "ultra-secret-value"}, title="敏感作业",
            )
            self.assertTrue(_wait_until(lambda: (k.jobs.get(job["id"]) or {}).get("status") == "done", timeout=5.0))

            # 对已归档作业执行 drain / cancel / dudu cancel 均不得 flock 自死锁
            d_job, d_ch = k.jobs.drain(job["id"])
            self.assertFalse(d_ch)
            self.assertEqual(d_job["status"], "done")
            c_job, c_prev = k.jobs.cancel(job["id"])
            self.assertEqual(c_prev, "done")
            self.assertEqual(c_job["status"], "done")
            res_c = k._cancel_item(job["id"], caller_name=k.roles.get_lead()["name"], caller_is_lead=True)
            self.assertFalse(res_c["cancelled"])
            self.assertNotIn("env", res_c["job"])
            self.assertNotIn("command", res_c["job"])

            # job_list / job_show / board_snapshot 均不暴露 env，且 command 脱敏或省略
            snap = k.board_builder.snapshot()
            self.assertTrue(snap["recent_jobs"])
            for rj in snap["recent_jobs"]:
                self.assertNotIn("env", rj)
                self.assertNotIn("command", rj)
            k.roles.add_role("研发部", backend="codex", duty="研发")
            k.roles.add_role("设计部", backend="gemini", duty="设计")
            tok_other = k.tokens.issue(role="设计部", lead=False, letter_id="m-o", run_id="r-o", pgid=os.getpgid(0))
            listed = k.handle_ipc({"op": "job_list", "include_done": True, "token": tok_other}, os.getpid())
            self.assertEqual(listed["jobs"], [])
            with self.assertRaises(PermissionError):
                k.handle_ipc({"op": "job_show", "id": job["id"], "token": tok_other}, os.getpid())
            tok_dev = k.tokens.issue(role="研发部", lead=False, letter_id="m-d", run_id="r-d", pgid=os.getpgid(0))
            shown = k.handle_ipc({"op": "job_show", "id": job["id"], "token": tok_dev}, os.getpid())
            self.assertNotIn("env", shown["job"])
            self.assertNotIn("abc123def456", json.dumps(shown["job"]))

            # 已归档 TaskStore.cancel 不得 flock 自死锁
            t_arch = k.tasks.create(owner_role=k.roles.get_lead()["name"], backend="codex", text="归档取消测试")
            k.tasks.complete(t_arch["id"], "ok")
            k.tasks.mark_batch_notified(t_arch["batch_id"])
            ct, cprev = k.tasks.cancel(t_arch["id"])
            self.assertEqual(cprev, "done")
            self.assertEqual(ct["status"], "done")

            # FIFO 命名管道读取必须立即返回，不得阻塞
            from dudu_core.jobs import _read_business_receipt, _tail_text
            fifo_p = self.tmp / "trap.fifo"
            os.mkfifo(fifo_p)
            self.assertEqual(_tail_text(fifo_p), "")
            self.assertEqual(_read_business_receipt(fifo_p), {})
        finally:
            k.stop()

    def test_adopted_group_leader_cancel_does_not_kill_sibling_and_empty_lstart_guard(self):
        # 启动一个独立进程组（start_new_session=True）并派生兄弟子进程，纳管组长后 cancel 仅终止组长 PID
        ready_marker = self.tmp / "leader_ready"
        sibling_marker = self.tmp / "sibling_alive"
        leader_script = self.tmp / "grp_leader.py"
        leader_script.write_text(textwrap.dedent(f"""
            import pathlib, subprocess, sys, time
            sib = subprocess.Popen([sys.executable, "-c", "import time, pathlib; time.sleep(0.8); pathlib.Path({str(sibling_marker)!r}).write_text('alive')"])
            pathlib.Path({str(ready_marker)!r}).write_text(str(sib.pid))
            while True:
                time.sleep(0.1)
        """), encoding="utf-8")
        proc = subprocess.Popen([sys.executable, str(leader_script)], start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        k = self._make_kernel()
        try:
            self.assertTrue(_wait_until(ready_marker.exists, timeout=3.0))
            job = k.jobs.adopt(pid=proc.pid, owner_role=k.roles.get_lead()["name"], title="纳管组长")
            self.assertTrue(job["adopted"])
            self.assertEqual(job["pid"], job["pgid"])

            # 并发重复 adopt 同一 PID 应被锁内二次校验拒绝
            with self.assertRaises(JobError):
                k.jobs.adopt(pid=proc.pid, owner_role=k.roles.get_lead()["name"], title="重复纳管")

            # 空 lstart 绝不发信号
            self.assertFalse(k.jobs._signal_job({"id": "j-empty", "pid": proc.pid, "pgid": proc.pid, "lstart": "", "adopted": False}, signal.SIGTERM))

            k.jobs.cancel(job["id"], reason="测试只杀组长")
            self.assertTrue(_wait_until(sibling_marker.exists, timeout=2.5))
            self.assertEqual(sibling_marker.read_text(), "alive")
        finally:
            try:
                proc.kill()
                proc.wait(timeout=1.0)
            except Exception:
                pass
            k.stop()

    def test_redaction_extended_patterns_and_nan_deadline_guard(self):
        with self.assertRaises(JobError):
            parse_soft_deadline(float("nan"), now_ts=1798030000.0)
        red = redact_receipt_value({
            "token": "ghs_short123",
            "api-key": "secret123",
            "access_key": "ak_val_1",
            "access-key": "ak_val_2",
            "pass": "p_val_3",
            "authorization": "Basic dXNlcjpwYXNz",
            "cookie": "sid=abcdef123456",
            "private_key": "-----BEGIN",
            "argv": ["python3", "run.py", "--api-key", "super_argv_secret", "--secret-key", "super_sec_key", "--pass=eq_pass_4", "--bearer=eq_bearer_5"],
            "summary": "access_token=my_real_secret client_secret: supersecret db_password=hunter2 pass=kv_pass_6 bearer=kv_bearer_7 {\"bearer\":\"jb_8\",\"pass\":\"jp_9\"} https://user:superpass@example.com/api postgres://admin:p@ssw0rd@db:5432/app redis://:empty_u_pw@127.0.0.1:6379/0 Authorization: Bearer shorttok {\"token\": \"abc123def\"} bypass=keep_me",
        })
        dumped_red = json.dumps(red)
        for leaked in ("ghs_short123", "secret123", "ak_val_1", "ak_val_2", "p_val_3", "dXNlcjpwYXNz", "abcdef123456", "BEGIN", "super_argv_secret", "super_sec_key", "eq_pass_4", "eq_bearer_5", "my_real_secret", "supersecret", "hunter2", "kv_pass_6", "kv_bearer_7", "jb_8", "jp_9", "superpass", "ssw0rd", "empty_u_pw", "shorttok", "abc123def"):
            self.assertNotIn(leaked, dumped_red)
        self.assertIn("bypass=keep_me", dumped_red)
        from dudu_core.jobs import public_job_view
        pv = public_job_view({"id": "j-1", "env": {"K": "v"}, "command": ["python3", "run.py", "--token", "split_tok_99"]}, include_command=True)
        self.assertNotIn("env", pv)
        self.assertNotIn("split_tok_99", json.dumps(pv))

        # pending_approval 返回体也必须剔除 env 并脱敏 command / args / args_summary
        k = self._make_kernel()
        try:
            helper = self.tmp / "sec_out.py"
            helper.write_text("print('ok')\n", encoding="utf-8")
            k.tools.add_tool("sec-out", command=[sys.executable, str(helper)], outward=True, params=["api_key"], env={"ENV_TOK": "env_secret_77"})
            k.roles.add_role("研发部", backend="codex", duty="研发")
            tok_dev = k.tokens.issue(role="研发部", lead=False, letter_id="m-d", run_id="r-d", pgid=os.getpgid(0))
            res = k.handle_ipc({"op": "job_submit", "tool": "sec-out", "args": ["--api-key", "arg_secret_88"], "token": tok_dev}, os.getpid())
            apr_s = json.dumps(res["approval"], ensure_ascii=False)
            self.assertNotIn("env", res["approval"])
            for leak in ("env_secret_77", "arg_secret_88"):
                self.assertNotIn(leak, apr_s)
        finally:
            k.stop()

    def test_outward_approval_prevalidates_options_and_preserves_perception_strip_proxy(self):
        k = self._make_kernel()
        try:
            env_dump = self.tmp / "env_dump.json"
            helper = self.tmp / "dump_env.py"
            helper.write_text(f"import json, os, pathlib; pathlib.Path({str(env_dump)!r}).write_text(json.dumps(dict(os.environ)))\n", encoding="utf-8")
            k.tools.add_tool("perception-batch-sim", command=[sys.executable, str(helper)], outward=True, params=["mode"])
            k.roles.add_role("研发部", backend="codex", duty="研发")
            tok_dev = k.tokens.issue(role="研发部", lead=False, letter_id="m-d", run_id="r-d", pgid=os.getpgid(0))

            # 非法软止损/互斥参数在建审批卡前即被拦截
            with self.assertRaises(JobError):
                k.handle_ipc({"op": "job_submit", "tool": "perception-batch-sim", "soft_deadline": "bad-fmt", "token": tok_dev}, os.getpid())
            self.assertEqual(k.feishu.cards, [])

            # 相对 soft_deadline 在审批卡中正确展示，且仅发 1 条同意消息并保留 perception-* 代理剥离
            res = k.handle_ipc({"op": "job_submit", "tool": "perception-batch-sim", "args": ["--mode", "sampling"], "soft_deadline": "+45m", "token": tok_dev}, os.getpid())
            apr_id = res["approval"]["id"]
            self.assertIn("+45m", json.dumps(k.feishu.cards[-1][1], ensure_ascii=False))

            os.environ["HTTP_PROXY"] = "http://127.0.0.1:7897"
            try:
                before_sent = len(k.feishu.sent)
                k._handle_outward_decision(apr_id, approve=True, reply_key="k-single")
                self.assertEqual(len(k.feishu.sent) - before_sent, 1)
                jid = k.tools.get_approval(apr_id)["job_id"]
                self.assertTrue(_wait_until(lambda: (k.jobs.get(jid) or {}).get("status") == "done", timeout=5.0))
                dumped = json.loads(env_dump.read_text(encoding="utf-8"))
                self.assertNotIn("HTTP_PROXY", dumped)
            finally:
                os.environ.pop("HTTP_PROXY", None)
        finally:
            k.stop()

    def test_routine_notify_resource_released_wakes_without_force(self):
        k = self._make_kernel()
        try:
            lead_name = k.roles.get_lead()["name"]
            k.routines.install_data([{
                "id": "deferred-cmd",
                "to": lead_name,
                "schedule": {"every_minutes": 1},
                "task": "延迟测试",
                "wake": "always",
                "command": [sys.executable, "-c", "print('ran')"],
                "mutex_groups": ["disk_heavy"],
                "mutex_mode": "exclusive",
                "on_conflict": "defer",
            }])
            k.routines.set_enabled("deferred-cmd", True)
            k.resources.try_acquire("job:holder", ["disk_heavy"], mode="shared", label="holder")
            k.routines.step(now=self.clock())
            self.assertEqual(k.routines.list_routines()[1]["deferred-cmd"]["phase"], "deferred")
            # 释放资源触发 notify_resource_released()，无需 force=True 或等 15s 节流即立刻补跑
            k.resources.release("job:holder")
            k.routines.step(now=self.clock(), force=False)
            self.assertTrue(_wait_until(lambda: k.routines.list_routines()[1]["deferred-cmd"]["phase"] == "done", timeout=5.0))
        finally:
            k.stop()


if __name__ == "__main__":
    unittest.main()
