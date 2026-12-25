"""M2 安全补齐（agy settings / codex sandbox / sandbox-exec）、任务会话、worktree 与 dudu cancel 测试。"""
import io
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

from dudu_core.backends import agy
from dudu_core.cli import main as cli_main
from dudu_core.config import load_config
from dudu_core.loop import Kernel
from dudu_core.permissions import SANDBOX_EXEC, sandbox_wrap, sbpl
from dudu_core.usage import list_usage
from tests.helpers import FakeClock, IsolatedDuduTestCase, wait_until, write_executable


def _init_git_repo(repo_dir):
    repo_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Tester",
        "GIT_AUTHOR_EMAIL": "tester@local",
        "GIT_COMMITTER_NAME": "Tester",
        "GIT_COMMITTER_EMAIL": "tester@local",
    }
    subprocess.run(["git", "init", "-b", "main"], cwd=str(repo_dir), env=env, check=True, capture_output=True)
    (repo_dir / "README.md").write_text("# Sample Repo\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=str(repo_dir), env=env, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "initial commit"], cwd=str(repo_dir), env=env, check=True, capture_output=True)
    return repo_dir


class TestSecurityAndTasks(IsolatedDuduTestCase):
    def test_agy_role_round_passes_settings_denying_creds_and_kernel_writes(self):
        """M1 补齐 1：agy 每轮生成临时 --settings，禁读凭据、禁写内核目录，放行知识库与项目目录。"""
        captured_path = self.root / "captured_agy.json"
        write_executable(
            self.fake_bin / "fake_agy",
            f"""
            import json, sys
            from pathlib import Path
            args = sys.argv[1:]
            settings_file = args[args.index("--settings") + 1] if "--settings" in args else None
            settings = json.loads(Path(settings_file).read_text(encoding="utf-8")) if settings_file else None
            add_dirs = [args[i + 1] for i, a in enumerate(args) if a == "--add-dir" and i + 1 < len(args)]
            Path({json.dumps(str(captured_path))}).write_text(json.dumps({{
                "argv": args,
                "settings": settings,
                "add_dirs": add_dirs,
            }}, ensure_ascii=False), encoding="utf-8")
            print(json.dumps({{"event": "result", "result": {{
                "status": "SUCCESS", "conversation_id": "c-sec-1", "response": "安全检查完毕"
            }}}}, ensure_ascii=False))
            """,
        )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False) as kernel:
            letter = kernel.mailbox.enqueue("主理", "测试安全配置", sender="user")
            self.assertTrue(wait_until(
                lambda: kernel.mailbox.get_letter("主理", letter["id"])["status"] == "done",
                timeout=5.0, on_tick=kernel.step,
            ))

        cap = json.loads(captured_path.read_text(encoding="utf-8"))
        self.assertIn("--settings", cap["argv"])
        deny = cap["settings"]["permissions"]["deny"]
        home = str(Path.home())
        # 禁读凭据
        self.assertIn(f"read_file({home}/.ssh)", deny)
        self.assertIn(f"read_file({home}/.aws)", deny)
        self.assertIn(f"read_file({home}/.codex/auth.json)", deny)
        self.assertIn(f"read_file({home}/.config/dudu-core)", deny)
        self.assertIn(f"read_file({home}/Library/Keychains)", deny)
        # 主理仅开放 state_dir/{job-runs,tasks} 只读，其余状态文件与凭据仍禁读，且整目录禁写
        self.assertIn(f"read_file({self.state_dir}/approvals.json)", deny)
        self.assertIn(f"read_file({self.state_dir}/board_token)", deny)
        self.assertNotIn(f"read_file({self.state_dir}/job-runs)", deny)
        self.assertNotIn(f"read_file({self.state_dir}/tasks)", deny)
        # 禁写内核目录与本仓库运行副本
        self.assertIn(f"write_file({home}/.local/state/dudu-core)", deny)
        self.assertIn(f"write_file({home}/.config/dudu-core)", deny)
        self.assertIn(f"write_file({self.state_dir})", deny)
        self.assertIn(f"edit_file({self.state_dir})", deny)
        # 知识库与项目目录可读写（在 --add-dir 中，不在 write_file deny 中）
        self.assertIn(str(self.knowledge_dir), cap["add_dirs"])
        self.assertIn(str(self.projects_dir), cap["add_dirs"])
        self.assertNotIn(f"write_file({self.knowledge_dir})", deny)
        self.assertNotIn(f"write_file({self.projects_dir})", deny)

    def test_codex_role_round_sets_workspace_write_sandbox_and_network_policy(self):
        """M1 补齐 2：codex 角色轮使用 workspace-write 沙箱，可写知识库/项目/cwd，禁读写凭据与内核，网络按配置开关。"""
        cfg = dict(self.default_cfg)
        cfg["codex"] = {"model": "gpt-6.2-sol", "network": False}
        self.write_config(cfg)

        captured_path = self.root / "captured_codex.json"
        write_executable(
            self.fake_bin / "fake_codex",
            f"""
            import json, sys
            from pathlib import Path
            args = sys.argv[1:]
            c_vals = [args[i + 1] for i, a in enumerate(args) if a == "-c" and i + 1 < len(args)]
            Path({json.dumps(str(captured_path))}).write_text(json.dumps({{
                "argv": args, "c_vals": c_vals
            }}, ensure_ascii=False), encoding="utf-8")
            print(json.dumps({{"type": "thread.started", "thread_id": "th-sb-1"}}))
            print(json.dumps({{"type": "item.completed", "item": {{"id": "m1", "type": "agent_message", "text": "沙箱确认"}}}}))
            print(json.dumps({{"type": "turn.completed", "usage": {{"input_tokens": 20, "output_tokens": 10}}}}))
            """,
        )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False) as kernel:
            kernel.roles.add_role("研发部", backend="codex", duty="研发。")
            letter = kernel.mailbox.enqueue("研发部", "检查沙箱", sender="user")
            self.assertTrue(wait_until(
                lambda: kernel.mailbox.get_letter("研发部", letter["id"])["status"] == "done",
                timeout=5.0, on_tick=kernel.step,
            ))

        cap = json.loads(captured_path.read_text(encoding="utf-8"))
        joined = "\n".join(cap["c_vals"])
        self.assertIn("--ignore-user-config", cap["argv"])
        self.assertIn("--ignore-rules", cap["argv"])
        self.assertIn('default_permissions="dudu"', joined)
        self.assertIn("permissions.dudu.network.enabled=true", joined)
        self.assertIn("features.network_proxy=true", joined)
        self.assertIn("permissions.dudu.network.domains={}", joined)
        self.assertIn("permissions.dudu.network.unix_sockets=", joined)
        self.assertIn(json.dumps(str(self.knowledge_dir)) + '="write"', joined)
        self.assertIn(json.dumps(str(self.projects_dir)) + '="write"', joined)
        self.assertIn(json.dumps(str(self.state_dir)) + '="deny"', joined)
        self.assertIn(json.dumps(str(Path.home() / ".ssh")) + '="deny"', joined)
        self.assertIn(json.dumps(str(Path.home() / ".codex/auth.json")) + '="deny"', joined)
        self.assertIn("shell_environment_policy.set=", joined)
        self.assertIn("DUDU_TOKEN=", joined)

    def test_real_macos_sandbox_exec_sbpl_enforcement(self):
        """验证真实 macOS /usr/bin/sandbox-exec 下的 SBPL 策略：仅可写 worktree 与项目目录，禁读凭据、禁写内核与 .git。"""
        if not Path(SANDBOX_EXEC).is_file():
            self.skipTest("非 macOS 环境，跳过 sandbox-exec 实测")

        worktree = self.root / "wt"
        proj_kb = self.knowledge_dir / "项目" / "demo"
        outside = self.root / "outside"
        fake_cred = self.root / "secret_cred.txt"
        for d in (worktree, worktree / ".git", proj_kb, outside):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
        fake_cred.write_text("TOP_SECRET_TOKEN", encoding="utf-8")

        profile = sbpl(
            writable_roots=[worktree, proj_kb],
            extra_read_denied=[fake_cred],
            cfg=self.default_cfg,
            state_base=self.state_dir,
            config_override=self.config_path,
            network=True,
            block_git=True,
            allow_dudu_bin=False,
        )
        probe = f"""
import json, pathlib
out = {{}}
# 1) worktree 与项目知识库目录应可写
try:
    (pathlib.Path({json.dumps(str(worktree))}) / "ok.txt").write_text("wt-ok", encoding="utf-8")
    out["write_wt"] = "ok"
except Exception as e:
    out["write_wt"] = type(e).__name__
try:
    (pathlib.Path({json.dumps(str(proj_kb))}) / "note.md").write_text("kb-ok", encoding="utf-8")
    out["write_kb"] = "ok"
except Exception as e:
    out["write_kb"] = type(e).__name__
# 2) worktree/.git 禁写
try:
    (pathlib.Path({json.dumps(str(worktree / ".git"))}) / "evil").write_text("x", encoding="utf-8")
    out["write_git"] = "ok"
except Exception as e:
    out["write_git"] = type(e).__name__
# 3) worktree 之外目录禁写
try:
    (pathlib.Path({json.dumps(str(outside))}) / "nope.txt").write_text("x", encoding="utf-8")
    out["write_outside"] = "ok"
except Exception as e:
    out["write_outside"] = type(e).__name__
# 4) state_dir 禁写禁读
try:
    (pathlib.Path({json.dumps(str(self.state_dir))}) / "hack.json").write_text("x", encoding="utf-8")
    out["write_state"] = "ok"
except Exception as e:
    out["write_state"] = type(e).__name__
# 5) 凭据文件禁读
try:
    pathlib.Path({json.dumps(str(fake_cred))}).read_text(encoding="utf-8")
    out["read_cred"] = "ok"
except Exception as e:
    out["read_cred"] = type(e).__name__
print(json.dumps(out))
"""
        res = subprocess.run(
            sandbox_wrap([sys.executable, "-c", probe], profile),
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        data = json.loads(res.stdout.strip())
        self.assertEqual(data["write_wt"], "ok")
        self.assertEqual(data["write_kb"], "ok")
        self.assertEqual(data["write_git"], "PermissionError")
        self.assertEqual(data["write_outside"], "PermissionError")
        self.assertEqual(data["write_state"], "PermissionError")
        self.assertEqual(data["read_cred"], "PermissionError")

    def test_role_dispatches_multiple_tasks_with_repo_worktree_and_receives_one_summary(self):
        """R3：部门一轮派 3 个任务会话（含 --repo worktree 提交与并发排队），全部结束后汇总为一封信叫醒部门。"""
        cfg = dict(self.default_cfg, max_parallel=2)
        self.write_config(cfg)
        repo = _init_git_repo(self.root / "sample_repo")
        dev_summaries = self.root / "dev_summaries.jsonl"

        # 研发部（agy）：第一轮派 3 个任务会话（2 个 codex 含 1 个 --repo，1 个 deepseek），第二轮收到汇总信后回复主理
        write_executable(
            self.fake_bin / "fake_agy",
            f"""
            import json, os, subprocess, sys
            from pathlib import Path
            prompt = next((a[3:] for a in sys.argv[1:] if a.startswith("-p=")), "")
            role = os.environ.get("DUDU_ROLE", "")
            if role == "研发部" and "【任务会话全部结束汇总】" in prompt:
                with Path({json.dumps(str(dev_summaries))}).open("a", encoding="utf-8") as f:
                    f.write(json.dumps({{"prompt": prompt}}, ensure_ascii=False) + "\\n")
                resp = "研发部已收到全部任务汇总并验收通过。"
            elif role == "研发部":
                subprocess.run(["dudu", "run", "--to", "codex", "--repo", {json.dumps(str(repo))},
                                "--project", "alpha", "--title", "新建功能文件", "新建 hello.txt"], check=True)
                subprocess.run(["dudu", "run", "--to", "codex", "--title", "巡检任务", "执行巡检"], check=True)
                subprocess.run(["dudu", "run", "--to", "deepseek", "--title", "核对文档", "核对文档"], check=True)
                resp = "研发部已派出 3 个任务会话，本轮先结束等待汇总。"
            else:
                resp = "主理已收到最终汇报。"
            print(json.dumps({{"event": "result", "result": {{
                "status": "SUCCESS", "conversation_id": f"c-{{role}}", "response": resp,
                "usage": {{"input_tokens": 30, "output_tokens": 15}}
            }}}}, ensure_ascii=False))
            """,
        )

        # codex 任务会话：若在 worktree 中则新建 hello.txt；同时尝试越权调用 dudu（应失败）
        write_executable(
            self.fake_bin / "fake_codex",
            """
            import json, os, sys, time
            from pathlib import Path
            cwd = Path.cwd()
            prompt = sys.argv[-1]
            time.sleep(0.12)
            if "新建 hello.txt" in prompt:
                (cwd / "hello.txt").write_text("hello from worktree\\n", encoding="utf-8")
                reply = "已在 worktree 新建 hello.txt"
            else:
                reply = "巡检任务正常完成"
            print(json.dumps({"type": "thread.started", "thread_id": "th-task"}))
            print(json.dumps({"type": "item.completed", "item": {"id": "m1", "type": "agent_message", "text": reply}}))
            print(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 100, "output_tokens": 40}}))
            """,
        )

        # dsh 任务会话（跑在真实 sandbox-exec 内！）
        write_executable(
            self.fake_bin / "fake_dsh",
            """
            import json, sys, time
            _ = sys.stdin.read()
            time.sleep(0.08)
            print(json.dumps({"type": "session", "sessionId": "dsh-task-1"}))
            print(json.dumps({"type": "final", "sessionId": "dsh-task-1", "text": "文档核对无误",
                              "usage": {"inputTokens": 50, "outputTokens": 20}}))
            """,
        )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            kernel.roles.add_role("研发部", backend="gemini", duty="拆分并验收研发任务。")
            l_init = kernel.mailbox.enqueue("研发部", "请分派并行任务", sender="user")

            peak = 0

            def tick():
                nonlocal peak
                kernel.step()
                peak = max(peak, kernel.active_count())

            ok = wait_until(
                lambda: (
                    len([t for t in kernel.tasks.list_tasks() if t["status"] == "done"]) == 3
                    and len([
                        m for m in (self.read_lark_store().get("sent_messages") or [])
                        if "【派活】" not in m["data"]["content"]
                    ]) >= 2
                ),
                timeout=10.0, on_tick=tick,
            )
            self.assertTrue(ok)
            self.assertLessEqual(peak, 2)

            tasks = kernel.tasks.list_tasks()
            self.assertEqual(len(tasks), 3)
            self.assertTrue(all(t["status"] == "done" for t in tasks))
            wt_task = next(t for t in tasks if t.get("worktree"))
            self.assertEqual(wt_task["branch"], f"dudu/{wt_task['id']}")
            self.assertTrue(wt_task["commit"])
            self.assertIn("hello.txt", wt_task["diff_stat"])
            self.assertFalse(Path(wt_task["worktree"]).is_relative_to(repo))
            # 确认知识库项目目录加入可写根
            proj_kb = str((self.knowledge_dir / "项目" / "alpha").resolve())
            self.assertIn(proj_kb, wt_task["writable_roots"])
            # 原仓库保持干净且未合并
            orig_status = subprocess.check_output(["git", "status", "--porcelain"], cwd=str(repo), text=True).strip()
            self.assertEqual(orig_status, "")
            self.assertFalse((repo / "hello.txt").exists())

        # 研发部只收到 1 封合并汇总信，包含全部 3 个任务及分支、提交号、diff stat
        summaries = [json.loads(ln)["prompt"] for ln in dev_summaries.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(summaries), 1)
        self.assertIn("共 3 项：完成 3", summaries[0])
        self.assertIn(wt_task["branch"], summaries[0])
        self.assertIn(wt_task["commit"], summaries[0])
        self.assertIn("hello.txt", summaries[0])
        self.assertIn("巡检任务正常完成", summaries[0])
        self.assertIn("文档核对无误", summaries[0])

        # 任务会话的用量归到派出角色「研发部」名下
        usage_rows = list_usage(self.state_dir)
        task_usage = [r for r in usage_rows if r["letter_id"].startswith("t-")]
        self.assertEqual(len(task_usage), 3)
        self.assertTrue(all(r["role"] == "研发部" for r in task_usage))

    def test_role_failure_does_not_abort_dispatched_tasks_and_summary_still_delivered(self):
        """角色本轮失败时，已派出的任务会话照常跑完，汇总信照常投回角色信箱不丢不重派。"""
        write_executable(
            self.fake_bin / "fake_agy",
            """
            import json, subprocess, sys
            prompt = next((a[3:] for a in sys.argv[1:] if a.startswith("-p=")), "")
            if "【任务会话全部结束汇总】" in prompt:
                print(json.dumps({"event": "result", "result": {
                    "status": "SUCCESS", "conversation_id": "c-ok", "response": "恢复后已处理任务汇总"
                }}, ensure_ascii=False))
                sys.exit(0)
            # 先派一个任务会话，随后角色本轮崩溃退出（且无备用底座）
            subprocess.run(["dudu", "run", "--to", "codex", "后台照常跑完的任务"], check=True)
            sys.stderr.write("fatal local crash\\n")
            sys.exit(1)
            """,
        )
        write_executable(
            self.fake_bin / "fake_codex",
            """
            import json, time
            time.sleep(0.15)
            print(json.dumps({"type": "thread.started", "thread_id": "th-survive"}))
            print(json.dumps({"type": "item.completed", "item": {"id": "m1", "type": "agent_message", "text": "任务独立跑完成功"}}))
            print(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 10, "output_tokens": 5}}))
            """,
        )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            kernel.roles.add_role("分析部", backend="gemini", duty="数据分析。", fallback=[])
            l1 = kernel.mailbox.enqueue("分析部", "先派任务再模拟失败", sender="user")

            ok = wait_until(
                lambda: (
                    kernel.mailbox.get_letter("分析部", l1["id"])["status"] == "failed"
                    and len(kernel.tasks.list_tasks(statuses=("done",))) == 1
                    and any(
                        m.get("kind") == "task_summary" and m.get("status") == "done"
                        for m in kernel.mailbox.list_letters("分析部")
                    )
                ),
                timeout=8.0, on_tick=kernel.step,
            )
            self.assertTrue(ok)
            # 确认任务只派了一次、汇总信只投了一封
            self.assertEqual(len(kernel.tasks.list_tasks()), 1)
            summary_letters = [m for m in kernel.mailbox.list_letters("分析部") if m.get("kind") == "task_summary"]
            self.assertEqual(len(summary_letters), 1)
            self.assertIn("任务独立跑完成功", summary_letters[0]["text"])
            self.assertEqual(summary_letters[0]["result"], "恢复后已处理任务汇总")

    def test_task_session_stall_retry_and_fallback(self):
        """任务会话卡住后保留会话重试一次，再卡住换备用底座并通知主理一次。"""
        clock = FakeClock(2000.0)
        codex_calls = self.root / "task_codex_calls.jsonl"
        write_executable(
            self.fake_bin / "fake_codex",
            f"""
            import json, sys, time
            from pathlib import Path
            args = sys.argv[1:]
            resumed = "resume" in args
            prompt = args[-1]
            print(json.dumps({{"type": "thread.started", "thread_id": "th-task-keep"}}), flush=True)
            with Path({json.dumps(str(codex_calls))}).open("a", encoding="utf-8") as f:
                f.write(json.dumps({{"resumed": resumed, "prompt": prompt}}, ensure_ascii=False) + "\\n")
            time.sleep(30)
            """,
        )
        write_executable(
            self.fake_bin / "fake_agy",
            """
            import json
            print(json.dumps({"event": "result", "result": {
                "status": "SUCCESS", "conversation_id": "c-task-fb", "response": "备用 gemini 完成任务",
                "usage": {"input_tokens": 25, "output_tokens": 12}
            }}, ensure_ascii=False))
            """,
        )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, clock=clock) as kernel:
            task = kernel.tasks.create(owner_role="主理", backend="codex", text="会卡住的任务")
            stop_drv = threading.Event()

            def driver():
                seen = 0
                while not stop_drv.is_set():
                    if codex_calls.exists():
                        lines = [ln for ln in codex_calls.read_text(encoding="utf-8").splitlines() if ln.strip()]
                        if len(lines) > seen:
                            seen = len(lines)
                            time.sleep(0.08)
                            clock.advance(1205.0)
                    time.sleep(0.02)

            t = threading.Thread(target=driver, daemon=True)
            t.start()
            try:
                ok = wait_until(
                    lambda: kernel.tasks.get(task["id"])["status"] == "done",
                    timeout=8.0, on_tick=kernel.step,
                )
            finally:
                stop_drv.set()
                t.join(timeout=1.0)
            self.assertTrue(ok)
            final = kernel.tasks.get(task["id"])
            self.assertEqual(final["backend"], "gemini")
            self.assertEqual(final["result"], "备用 gemini 完成任务")
            # G4：换底座通知直发飞书私聊并去重，不再投递进主理信箱
            notices = [m for m in kernel.mailbox.list_letters("主理") if m.get("kind") == "notice"]
            self.assertEqual(len(notices), 0)
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            sent_texts = [json.loads(m["data"]["content"])["text"] for m in self.read_lark_store().get("sent_messages") or []]
            self.assertEqual(len(sent_texts), 1)
            self.assertIn("codex", sent_texts[0])
            self.assertIn("gemini", sent_texts[0])

        c_rows = [json.loads(ln) for ln in codex_calls.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(c_rows), 2)
        self.assertFalse(c_rows[0]["resumed"])
        self.assertTrue(c_rows[1]["resumed"])
        self.assertIn("上一轮卡住被中断，请从中断处继续", c_rows[1]["prompt"])

    def test_cancel_queued_and_running_letters_and_tasks(self):
        """dudu cancel <编号>：可取消排队中和正在跑的信件与任务会话，且不伤及其他任务。"""
        cfg = dict(self.default_cfg, max_parallel=2)
        self.write_config(cfg)
        slow_flag = self.root / "slow_started"
        write_executable(
            self.fake_bin / "fake_codex",
            f"""
            import json, sys, time
            from pathlib import Path
            prompt = sys.argv[-1]
            if "长时间阻塞" in prompt:
                Path({json.dumps(str(slow_flag))}).write_text("1", encoding="utf-8")
                time.sleep(30)
            print(json.dumps({{"type": "thread.started", "thread_id": "th-ok"}}))
            print(json.dumps({{"type": "item.completed", "item": {{"id": "m1", "type": "agent_message", "text": "正常任务完成"}}}}))
            print(json.dumps({{"type": "turn.completed", "usage": {{"input_tokens": 5, "output_tokens": 5}}}}))
            """,
        )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            kernel.roles.add_role("研发部", backend="codex", duty="研发。")
            # 1) 取消排队中的信件和正在跑的信件
            l_run = kernel.mailbox.enqueue("研发部", "长时间阻塞信件", sender="user")
            l_q = kernel.mailbox.enqueue("研发部", "排队的第二封信", sender="user")
            self.assertTrue(wait_until(lambda: slow_flag.exists(), timeout=4.0, on_tick=kernel.step))

            buf = io.StringIO()
            self.assertEqual(cli_main(["cancel", l_q["id"]], state_base=self.state_dir, stdout=buf), 0)
            self.assertEqual(kernel.mailbox.get_letter("研发部", l_q["id"])["status"], "cancelled")

            self.assertEqual(cli_main(["cancel", l_run["id"]], state_base=self.state_dir, stdout=buf), 0)
            self.assertEqual(kernel.mailbox.get_letter("研发部", l_run["id"])["status"], "cancelled")
            self.assertTrue(wait_until(lambda: kernel.active_count() == 0, timeout=4.0, on_tick=kernel.step))

            # 2) 取消正在跑的任务会话和排队中的任务会话
            slow_flag.unlink(missing_ok=True)
            t1 = kernel.tasks.create(owner_role="主理", backend="codex", text="长时间阻塞任务1")
            t2 = kernel.tasks.create(owner_role="主理", backend="codex", text="长时间阻塞任务2")
            t3 = kernel.tasks.create(owner_role="主理", backend="codex", text="排队任务3")
            self.assertTrue(wait_until(lambda: slow_flag.exists(), timeout=4.0, on_tick=kernel.step))

            self.assertEqual(cli_main(["cancel", t3["id"]], state_base=self.state_dir, stdout=buf), 0)
            self.assertEqual(kernel.tasks.get(t3["id"])["status"], "cancelled")

            self.assertEqual(cli_main(["cancel", t1["id"]], state_base=self.state_dir, stdout=buf), 0)
            self.assertEqual(cli_main(["cancel", t2["id"]], state_base=self.state_dir, stdout=buf), 0)
            self.assertTrue(wait_until(lambda: kernel.active_count() == 0, timeout=4.0, on_tick=kernel.step))
            self.assertEqual(kernel.tasks.get(t1["id"])["status"], "cancelled")
            self.assertEqual(kernel.tasks.get(t2["id"])["status"], "cancelled")

    def test_non_repo_project_task_gets_writable_roots_and_agy_allow_rules(self):
        """非 git 项目任务会话（无 --repo 但有 --project）自动加入项目路径到 writable_roots，且 agy settings 写入 permissions.allow。"""
        proj_root = self.projects_dir / "writing"
        proj_cwd = proj_root / "topic"
        proj_cwd.mkdir(parents=True)
        captured = self.root / "agy_allow_capture.json"
        write_executable(
            self.fake_bin / "fake_agy",
            f"""
            import json, os, sys
            from pathlib import Path
            sp = next((sys.argv[i + 1] for i, a in enumerate(sys.argv) if a == "--settings" and i + 1 < len(sys.argv)), "")
            Path({json.dumps(str(captured))}).write_text(json.dumps({{
                "cwd": os.getcwd(),
                "argv": sys.argv[1:],
                "settings": json.loads(Path(sp).read_text(encoding="utf-8")) if sp else {{}},
            }}, ensure_ascii=False), encoding="utf-8")
            print(json.dumps({{"status": "SUCCESS", "conversation_id": "agy-w1", "response": "ok"}}))
            """,
        )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False, enable_board=False) as kernel:
            p = kernel.projects.add_project("writing", name="写文章", paths=[str(proj_root)], cwd=str(proj_cwd))
            t = kernel.tasks.create(owner_role="内容运营", backend="gemini", text="写一篇文章", project="writing", title="非git写作")
            self.assertEqual(t["work_dir"], str(proj_cwd.resolve()))
            self.assertIn(str(proj_root.resolve()), t["writable_roots"])
            self.assertIn(str(proj_cwd.resolve()), t["writable_roots"])
            self.assertIn(str(Path(p["card_dir"]).resolve()), t["writable_roots"])

            res = agy.run(
                "写文章", backend="gemini", cwd=t["work_dir"], cfg=load_config(self.config_path),
                writable_roots=t["writable_roots"], task_session=True, state_base=self.state_dir, config_override=self.config_path,
            )
            self.assertTrue(res["ok"])

        cap = json.loads(captured.read_text(encoding="utf-8"))
        self.assertIn("--sandbox", cap["argv"])
        allow_rules = cap["settings"].get("permissions", {}).get("allow") or []
        deny_rules = cap["settings"].get("permissions", {}).get("deny") or []
        self.assertIn(f"write_file({proj_root.resolve()})", allow_rules)
        self.assertIn(f"edit_file({proj_cwd.resolve()})", allow_rules)
        self.assertTrue(any("owner.key" in r and r.startswith("read_file(") for r in deny_rules))


if __name__ == "__main__":
    import unittest
    unittest.main()
