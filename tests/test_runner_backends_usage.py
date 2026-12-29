"""运行器、三类底座适配器（agy/codex/dsh）、卡住检测、故障切换、会话换代与用量记录测试。

覆盖验收项：5、6、8、9 及会话满换代、工具协议残留清理。
"""
import json
import threading
import time

from dudu_core.backends import clean_protocol_residue
from dudu_core.mailbox import Mailbox
from dudu_core.roles import RoleStore
from dudu_core.runner import Runner
from dudu_core.usage import UNREPORTED, list_usage
from tests.helpers import FakeClock, IsolatedDuduTestCase, write_executable


class TestRunnerBackendsUsage(IsolatedDuduTestCase):
    def test_stall_20_minutes_retries_same_session_then_switches_fallback_and_notifies_lead_once(self):
        """验收 5 & 8：无输出 20 分钟（假时钟）→ 同会话重试一次 → 再卡住换备用底座并通知主理一次；新会话仍要求读三份文件。"""
        clock = FakeClock(1000.0)
        agy_calls = self.root / "agy_calls.jsonl"
        codex_calls = self.root / "codex_calls.jsonl"

        # 替身 agy：收到调用后记录参数，随后一直睡眠不输出任何字节
        write_executable(
            self.fake_bin / "fake_agy",
            f"""
            import json, sys, time
            from pathlib import Path
            args = sys.argv[1:]
            session = args[args.index("-r") + 1] if "-r" in args else None
            prompt = next((a[3:] for a in args if a.startswith("-p=")), "")
            with Path({json.dumps(str(agy_calls))}).open("a", encoding="utf-8") as f:
                f.write(json.dumps({{"session": session, "prompt": prompt}}, ensure_ascii=False) + "\\n")
            time.sleep(30)
            """,
        )
        # 替身 codex：记录新会话提示词并成功返回
        write_executable(
            self.fake_bin / "fake_codex",
            f"""
            import json, sys
            from pathlib import Path
            args = sys.argv[1:]
            resumed = "resume" in args
            prompt = args[-1]
            with Path({json.dumps(str(codex_calls))}).open("a", encoding="utf-8") as f:
                f.write(json.dumps({{"resumed": resumed, "prompt": prompt}}, ensure_ascii=False) + "\\n")
            print(json.dumps({{"type": "thread.started", "thread_id": "th-fallback-1"}}))
            print(json.dumps({{"type": "item.completed", "item": {{"id": "m1", "type": "agent_message", "text": "备用底座接手完成"}}}}))
            print(json.dumps({{"type": "turn.completed", "usage": {{"input_tokens": 120, "output_tokens": 45}}}}))
            """,
        )

        from dudu_core.feishu import FeishuChannel
        roles = RoleStore(self.state_dir, config_override=self.config_path)
        lead = roles.ensure_lead()
        roles.add_role("研发部", backend="claude", duty="负责代码。", fallback=["codex", "gemini"])
        roles.update_session("研发部", expected_backend="claude", expected_generation=0, session="conv-keep-99", session_rounds=1)
        mailbox = Mailbox(self.state_dir)
        feishu = FeishuChannel(self.state_dir, config_override=self.config_path, enable_listener=False)
        feishu.start()
        runner = Runner(roles, mailbox, feishu=feishu, state_base=self.state_dir, config_override=self.config_path, clock=clock)

        letter = mailbox.enqueue("研发部", "请核查模块接口", sender="主理")
        claimed = mailbox.claim_next("研发部", run_id="run-init")

        # 后台线程监控 agy_calls：每次替身 agy 启动后推进假时钟 20 分钟（1205 秒）触发卡住检测
        stop_driver = threading.Event()

        def advance_driver():
            seen = 0
            while not stop_driver.is_set():
                if agy_calls.exists():
                    lines = [ln for ln in agy_calls.read_text(encoding="utf-8").splitlines() if ln.strip()]
                    if len(lines) > seen:
                        seen = len(lines)
                        time.sleep(0.06)
                        clock.advance(1205.0)
                time.sleep(0.02)

        t = threading.Thread(target=advance_driver, daemon=True)
        t.start()
        try:
            outcome = runner.run_letter("研发部", claimed)
        finally:
            stop_driver.set()
            t.join(timeout=1.0)

        self.assertTrue(outcome["ok"])
        self.assertEqual(outcome["text"], "备用底座接手完成")

        a_rows = [json.loads(ln) for ln in agy_calls.read_text(encoding="utf-8").splitlines() if ln.strip()]
        c_rows = [json.loads(ln) for ln in codex_calls.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(a_rows), 2)
        self.assertEqual(len(c_rows), 1)

        # 第一次跑原会话，第二次保留原会话重试并加中断提示
        self.assertEqual(a_rows[0]["session"], "conv-keep-99")
        self.assertNotIn("上一轮卡住被中断", a_rows[0]["prompt"])
        self.assertEqual(a_rows[1]["session"], "conv-keep-99")
        self.assertIn("上一轮卡住被中断，请从中断处继续", a_rows[1]["prompt"])

        # 验收 8：换备用底座后开启新会话，且提示里仍然要求读三份文件（绝对路径）
        self.assertFalse(c_rows[0]["resumed"])
        role_md, mem_md, handoff_md = roles.role_files(roles.get_role("研发部"))
        self.assertIn(str(role_md), c_rows[0]["prompt"])
        self.assertIn(str(mem_md), c_rows[0]["prompt"])
        self.assertIn(str(handoff_md), c_rows[0]["prompt"])

        # G4：换底座通知由内核直接发飞书私聊（按底座+原因+小时去重），不投递进主理信箱触发额外主理轮
        self.assertTrue(feishu.wait_outbox(timeout=3.0))
        feishu.stop()
        notices = mailbox.list_letters(lead["name"], statuses=("queued",))
        self.assertEqual(len(notices), 0)
        sent_msgs = [json.loads(m["data"]["content"])["text"] for m in self.read_lark_store().get("sent_messages") or []]
        self.assertEqual(len(sent_msgs), 1)
        self.assertIn("研发部", sent_msgs[0])
        self.assertIn("codex", sent_msgs[0])

    def test_tool_running_prevents_stall_while_codex_todo_list_still_stalls(self):
        """验收 5（续）：工具在跑时超过 20 分钟不算卡住；codex 的 todo_list / reasoning 不算工具。"""
        # 1) command_execution 工具运行期间推进假时钟 2500 秒（> 20 分钟），不应判卡住
        clock1 = FakeClock(5000.0)
        flag_started = self.root / "cmd_started"
        flag_finish = self.root / "cmd_finish"
        write_executable(
            self.fake_bin / "fake_codex",
            f"""
            import json, sys, time
            from pathlib import Path
            print(json.dumps({{"type": "thread.started", "thread_id": "th-tool-ok"}}), flush=True)
            print(json.dumps({{"type": "item.started", "item": {{"id": "c1", "type": "command_execution", "command": "pytest"}}}}), flush=True)
            Path({json.dumps(str(flag_started))}).write_text("1", encoding="utf-8")
            while not Path({json.dumps(str(flag_finish))}).exists():
                time.sleep(0.02)
            print(json.dumps({{"type": "item.completed", "item": {{"id": "c1", "type": "command_execution", "status": "completed"}}}}), flush=True)
            print(json.dumps({{"type": "item.completed", "item": {{"id": "m1", "type": "agent_message", "text": "长工具顺利完成"}}}}), flush=True)
            print(json.dumps({{"type": "turn.completed", "usage": {{"input_tokens": 30, "output_tokens": 12}}}}), flush=True)
            """,
        )

        roles = RoleStore(self.state_dir, config_override=self.config_path)
        roles.ensure_lead()
        roles.add_role("测试部", backend="codex", duty="跑长测试。", fallback=[])
        mailbox = Mailbox(self.state_dir)
        runner1 = Runner(roles, mailbox, state_base=self.state_dir, config_override=self.config_path, clock=clock1)
        l1 = mailbox.enqueue("测试部", "执行长耗时回归", sender="user")
        claimed1 = mailbox.claim_next("测试部", run_id="run-t1")

        def driver1():
            while not flag_started.exists():
                time.sleep(0.02)
            time.sleep(0.08)
            clock1.advance(2500.0)  # 超过 40 分钟，但因有活跃工具不应被杀
            time.sleep(0.08)
            flag_finish.write_text("1", encoding="utf-8")

        t1 = threading.Thread(target=driver1, daemon=True)
        t1.start()
        out1 = runner1.run_letter("测试部", claimed1)
        t1.join(timeout=1.0)
        self.assertTrue(out1["ok"])
        self.assertEqual(out1["text"], "长工具顺利完成")

        # 2) todo_list 与 reasoning 一直挂着，无输出 20 分钟必须判卡住
        clock2 = FakeClock(9000.0)
        todo_events = self.root / "todo_calls.jsonl"
        write_executable(
            self.fake_bin / "fake_codex",
            f"""
            import json, time
            from pathlib import Path
            print(json.dumps({{"type": "thread.started", "thread_id": "th-todo-stall"}}), flush=True)
            print(json.dumps({{"type": "item.started", "item": {{"id": "td1", "type": "todo_list"}}}}), flush=True)
            print(json.dumps({{"type": "item.started", "item": {{"id": "rs1", "type": "reasoning"}}}}), flush=True)
            with Path({json.dumps(str(todo_events))}).open("a", encoding="utf-8") as f:
                f.write("started\\n")
            time.sleep(30)
            """,
        )
        runner2 = Runner(roles, mailbox, state_base=self.state_dir, config_override=self.config_path, clock=clock2)
        l2 = mailbox.enqueue("测试部", "挂着 todo_list 发呆", sender="user")
        claimed2 = mailbox.claim_next("测试部", run_id="run-t2")

        stop2 = threading.Event()

        def driver2():
            seen = 0
            while not stop2.is_set():
                if todo_events.exists():
                    cnt = len(todo_events.read_text(encoding="utf-8").splitlines())
                    if cnt > seen:
                        seen = cnt
                        time.sleep(0.08)
                        clock2.advance(1205.0)
                time.sleep(0.02)

        t2 = threading.Thread(target=driver2, daemon=True)
        t2.start()
        try:
            out2 = runner2.run_letter("测试部", claimed2)
        finally:
            stop2.set()
            t2.join(timeout=1.0)

        self.assertFalse(out2["ok"])
        # 初次卡住 + 同会话重试一次 = 共启动 2 次后判定连续两次卡住
        self.assertEqual(len(todo_events.read_text(encoding="utf-8").splitlines()), 2)

    def test_unavailable_backends_switch_immediately_while_agent_saying_failed_is_normal(self):
        """验收 6：额度、429、CLI 不存在直接换备用底座；角色自己在交付里写「失败」不换底座。"""
        agy_count = self.root / "agy_unavail_count"
        # agy 第一次报 429 限流，不应同底座重试，直接切备用底座
        write_executable(
            self.fake_bin / "fake_agy",
            f"""
            import sys
            from pathlib import Path
            p = Path({json.dumps(str(agy_count))})
            n = int(p.read_text() if p.exists() else "0") + 1
            p.write_text(str(n))
            sys.stderr.write("HTTP 429 Too Many Requests: rate_limit_exceeded\\n")
            sys.exit(1)
            """,
        )
        # dsh 返回包含「失败」「需要用户定」的正常正文，不得误判故障
        write_executable(
            self.fake_bin / "fake_dsh",
            """
            import json, sys
            _ = sys.stdin.read()
            print(json.dumps({"type": "session", "sessionId": "dsh-sess-1"}))
            print(json.dumps({"type": "step", "phase": "step_end", "usage": {"inputTokens": 88, "outputTokens": 22, "cacheReadTokens": 10}}))
            print(json.dumps({"type": "final", "sessionId": "dsh-sess-1", "text": "失败：测试环境缺少密钥，需要用户定。"}))
            """,
        )

        # codex 故意不创建可执行文件，验证 CLI 不存在时也直接跳往链中下一备用底座 deepseek
        roles = RoleStore(self.state_dir, config_override=self.config_path)
        roles.ensure_lead()
        roles.add_role("归因部", backend="claude", duty="归因分析。", fallback=["codex", "deepseek"])
        mailbox = Mailbox(self.state_dir)
        runner = Runner(roles, mailbox, state_base=self.state_dir, config_override=self.config_path)

        l1 = mailbox.enqueue("归因部", "核查流水线错误", sender="user")
        claimed1 = mailbox.claim_next("归因部", run_id="run-u1")
        out1 = runner.run_letter("归因部", claimed1)
        self.assertTrue(out1["ok"])
        self.assertIn("需要用户定", out1["text"])
        # claude(429) 只跑了 1 次（直接换底座，无卡住重试），codex(CLI不存在) 跳过，切到 deepseek 成功
        self.assertEqual(int(agy_count.read_text()), 1)
        self.assertEqual(roles.get_role("归因部")["backend"], "deepseek")
        self.assertEqual(roles.get_role("归因部")["session"], "dsh-sess-1")

        # 再跑一封信，角色返回「失败：...」，底座保持 deepseek 不切换
        roles.set_role("归因部", fallback=["gemini"])
        l2 = mailbox.enqueue("归因部", "再次核查", sender="user")
        claimed2 = mailbox.claim_next("归因部", run_id="run-u2")
        out2 = runner.run_letter("归因部", claimed2)
        self.assertTrue(out2["ok"])
        self.assertEqual(roles.get_role("归因部")["backend"], "deepseek")

    def test_usage_recording_and_unreported_marker(self):
        """验收 9：用量写入 usage/YYYY-MM.jsonl；读不到的字段记「未上报」，不估算。"""
        mode_file = self.root / "usage_mode"
        write_executable(
            self.fake_bin / "fake_agy",
            f"""
            import json
            from pathlib import Path
            mode = Path({json.dumps(str(mode_file))}).read_text().strip()
            if mode == "full":
                usage = {{"input_tokens": 1000, "output_tokens": 250, "cache_read_tokens": 400, "thinking_tokens": 80}}
                res = {{"status": "SUCCESS", "conversation_id": "c-1", "response": "完整用量回复", "usage": usage}}
            else:
                res = {{"status": "SUCCESS", "conversation_id": "c-1", "response": "无用量回复"}}
            print(json.dumps({{"event": "result", "result": res}}, ensure_ascii=False))
            """,
        )

        roles = RoleStore(self.state_dir, config_override=self.config_path)
        lead = roles.ensure_lead()
        mailbox = Mailbox(self.state_dir)
        runner = Runner(roles, mailbox, state_base=self.state_dir, config_override=self.config_path)

        mode_file.write_text("full", encoding="utf-8")
        l1 = mailbox.enqueue(lead["name"], "第一轮", sender="user")
        runner.run_letter(lead["name"], mailbox.claim_next(lead["name"], "r1"))

        mode_file.write_text("none", encoding="utf-8")
        l2 = mailbox.enqueue(lead["name"], "第二轮", sender="user")
        runner.run_letter(lead["name"], mailbox.claim_next(lead["name"], "r2"))

        rows = list_usage(self.state_dir)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["input_tokens"], 1000)
        self.assertEqual(rows[0]["output_tokens"], 250)
        self.assertEqual(rows[0]["cache_tokens"], 400)
        self.assertEqual(rows[0]["thinking_tokens"], 80)
        self.assertEqual(rows[0]["usage_status"], "已上报")

        self.assertEqual(rows[1]["input_tokens"], UNREPORTED)
        self.assertEqual(rows[1]["output_tokens"], UNREPORTED)
        self.assertEqual(rows[1]["cache_tokens"], UNREPORTED)
        self.assertEqual(rows[1]["thinking_tokens"], UNREPORTED)
        self.assertEqual(rows[1]["usage_status"], "未上报")

    def test_session_rotation_writes_handoff_before_starting_fresh_session(self):
        """会话满（上下文 >= 70% 或满 20 轮）时先让当前会话写 HANDOFF.md 再换代。"""
        calls_file = self.root / "rot_calls.jsonl"
        write_executable(
            self.fake_bin / "fake_agy",
            f"""
            import json, re, sys
            from pathlib import Path
            args = sys.argv[1:]
            session = args[args.index("-r") + 1] if "-r" in args else None
            prompt = next((a[3:] for a in args if a.startswith("-p=")), "")
            with Path({json.dumps(str(calls_file))}).open("a", encoding="utf-8") as f:
                f.write(json.dumps({{"session": session, "is_handoff": "换代前的交接" in prompt}}, ensure_ascii=False) + "\\n")
            if "换代前的交接" in prompt:
                m = re.search(r"HANDOFF\\.md: (\\S+)", prompt)
                if m:
                    Path(m.group(1)).write_text("# 会话交接\\n- 已写入换代交接记录\\n", encoding="utf-8")
                cid = session or "old"
                resp = "交接完成"
            else:
                cid = "conv-fresh-gen2"
                resp = "新代次执行完毕"
            print(json.dumps({{"event": "result", "result": {{"status": "SUCCESS", "conversation_id": cid, "response": resp}}}}, ensure_ascii=False))
            """,
        )

        roles = RoleStore(self.state_dir, config_override=self.config_path)
        roles.ensure_lead()
        roles.add_role("研发部", backend="claude", duty="研发。")
        roles.update_session(
            "研发部",
            expected_backend="claude",
            expected_generation=0,
            session="conv-old-full",
            session_rounds=10,
            context_ratio=0.75,
        )
        mailbox = Mailbox(self.state_dir)
        runner = Runner(roles, mailbox, state_base=self.state_dir, config_override=self.config_path)

        letter = mailbox.enqueue("研发部", "换代后的新任务", sender="user")
        out = runner.run_letter("研发部", mailbox.claim_next("研发部", "r-rot"))
        self.assertTrue(out["ok"])
        self.assertEqual(out["text"], "新代次执行完毕")

        calls = [json.loads(ln) for ln in calls_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0], {"session": "conv-old-full", "is_handoff": True})
        self.assertEqual(calls[1], {"session": None, "is_handoff": False})

        _, _, handoff_md = roles.role_files(roles.get_role("研发部"))
        self.assertIn("已写入换代交接记录", handoff_md.read_text(encoding="utf-8"))
        updated_role = roles.get_role("研发部")
        self.assertEqual(updated_role["session"], "conv-fresh-gen2")
        self.assertEqual(updated_role["generation"], 1)

    def test_clean_protocol_residue(self):
        dirty = (
            "结论：任务已完成。\n"
            "<function_calls><invoke name=\"bash\"><parameter name=\"cmd\">ls</parameter></invoke></function_calls>\n"
            "<|tool_call|>{\"name\":\"read_file\"}<|im_end|>\n"
            "```agent-receipt\n{\"summary\":\"internal\"}\n```\n"
            "下一步：等待验收。"
        )
        cleaned = clean_protocol_residue(dirty)
        self.assertIn("结论：任务已完成。", cleaned)
        self.assertIn("下一步：等待验收。", cleaned)
        self.assertNotIn("function_calls", cleaned)
        self.assertNotIn("tool_call", cleaned)
        self.assertNotIn("agent-receipt", cleaned)

    def test_codex_default_model_effort_and_fallback_chain(self):
        """codex.effort 独立配置默认 medium，默认模型 gpt-6.3-astra，默认主理 claude、降级链 gemini -> codex。"""
        from dudu_core.config import DEFAULT_CONFIG, set_config_value

        self.assertEqual(DEFAULT_CONFIG["lead"]["backend"], "claude")
        self.assertEqual(DEFAULT_CONFIG["lead"]["fallback"], ["gemini", "codex"])
        self.assertEqual(DEFAULT_CONFIG["codex"]["model"], "gpt-6.3-astra")
        self.assertEqual(DEFAULT_CONFIG["codex"]["effort"], "medium")

        captured = []
        write_executable(
            self.fake_bin / "fake_codex",
            f"""
            import json, sys
            from pathlib import Path
            args = sys.argv[1:]
            Path({json.dumps(str(self.root / "codex_eff.jsonl"))}).open("a", encoding="utf-8").write(json.dumps(args) + "\\n")
            print(json.dumps({{"type": "thread.started", "thread_id": "th-eff-1"}}))
            print(json.dumps({{"type": "item.completed", "item": {{"id": "m1", "type": "agent_message", "text": "ok"}}}}))
            print(json.dumps({{"type": "turn.completed", "usage": {{"input_tokens": 10, "output_tokens": 5}}}}))
            """,
        )

        roles = RoleStore(self.state_dir, config_override=self.config_path)
        roles.ensure_lead()
        roles.add_role("测试部", backend="codex", duty="测试。")
        mailbox = Mailbox(self.state_dir)
        runner = Runner(roles, mailbox, state_base=self.state_dir, config_override=self.config_path)
        mailbox.enqueue("测试部", "run 1", sender="user")
        out1 = runner.run_letter("测试部", mailbox.claim_next("测试部", "r-eff-1"))
        self.assertTrue(out1["ok"])

        set_config_value("codex.effort", "high", path=self.config_path)
        mailbox.enqueue("测试部", "run 2", sender="user")
        out2 = runner.run_letter("测试部", mailbox.claim_next("测试部", "r-eff-2"))
        self.assertTrue(out2["ok"])

        rows = [json.loads(ln) for ln in (self.root / "codex_eff.jsonl").read_text("utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(rows), 2)
        self.assertIn("gpt-6.3-astra", rows[0])
        self.assertIn('model_reasoning_effort="medium"', rows[0])
        self.assertIn('model_reasoning_effort="high"', rows[1])

    def test_codex_effort_precedence_roles_tasks_and_status_consistency(self):
        """config codex.effort=medium 时，角色与任务显式 low/medium/high/xhigh 一律优先，未指定才回落全局；状态面板与实跑 argv/meta 一致。"""
        import io
        from pathlib import Path
        from dudu_core import cli
        from dudu_core.board import BoardBuilder, format_status_text
        from dudu_core.config import load_config, set_config_value
        from dudu_core.loop import Kernel
        from dudu_core.paths import roles_path, runs_root
        from dudu_core.projects import ProjectStore
        from dudu_core.skills import SkillStore
        from dudu_core.tasks import TaskStore
        from dudu_core.tools_reg import ToolStore

        set_config_value("codex.model", "gpt-6.3-astra", path=self.config_path)
        set_config_value("codex.effort", "medium", path=self.config_path)

        argv_log = self.root / "codex_precedence.jsonl"
        write_executable(
            self.fake_bin / "fake_codex",
            f"""
            import json, sys
            from pathlib import Path
            args = sys.argv[1:]
            Path({json.dumps(str(argv_log))}).open("a", encoding="utf-8").write(json.dumps(args, ensure_ascii=False) + "\\n")
            print(json.dumps({{"type": "thread.started", "thread_id": "th-prec-1"}}))
            print(json.dumps({{"type": "item.completed", "item": {{"id": "m1", "type": "agent_message", "text": "ok"}}}}))
            print(json.dumps({{"type": "turn.completed", "usage": {{"input_tokens": 10, "output_tokens": 5}}}}))
            """,
        )

        roles = RoleStore(self.state_dir, config_override=self.config_path)
        roles.ensure_lead()
        role_cases = [
            ("研发高", "high", "high"),
            ("研发中", "medium", "medium"),
            ("研发极高", "xhigh", "xhigh"),
            ("研发低", "low", "low"),
            ("研发默认", None, "medium"),
        ]
        for rname, explicit_eff, _exp in role_cases:
            if explicit_eff is None:
                roles.add_role(rname, backend="codex", duty=f"{rname}职责。")
            else:
                roles.add_role(rname, backend="codex", duty=f"{rname}职责。", effort=explicit_eff)

        # Also inject a raw roles.json row with no "effort" key at all
        raw_rows = json.loads(roles_path(self.state_dir).read_text(encoding="utf-8"))
        raw_rows.append({
            "name": "研发缺省键", "lead": False, "backend": "codex", "model": "",
            "duty": "缺少 effort 字段。", "projects": [], "skills": [], "fallback": ["gemini"],
        })
        roles_path(self.state_dir).write_text(json.dumps(raw_rows, ensure_ascii=False), encoding="utf-8")
        role_cases.append(("研发缺省键", None, "medium"))

        mailbox = Mailbox(self.state_dir)
        tasks = TaskStore(self.state_dir, config_override=self.config_path)
        projects = ProjectStore(self.state_dir, config_override=self.config_path)
        skills = SkillStore(self.state_dir)
        tools = ToolStore(self.state_dir)
        board = BoardBuilder(
            state_base=self.state_dir, roles=roles, mailbox=mailbox, tasks=tasks,
            projects=projects, skills=skills, tools=tools, config_override=self.config_path,
        )
        runner = Runner(roles, mailbox, tasks=tasks, state_base=self.state_dir, config_override=self.config_path)

        cfg = load_config(self.config_path)
        status_txt = format_status_text(roles, mailbox, tasks, cfg=cfg)
        snap = board.snapshot()
        ag_map = {a["profile"]["name"]: a["profile"] for a in snap["agents"]}
        for rname, _explicit, exp in role_cases:
            self.assertIn(f"{rname}｜底座：codex（gpt-6.3-astra｜强度：{exp}）", status_txt)
            self.assertEqual(ag_map[rname]["effort"], exp)
            self.assertEqual(ag_map[rname]["backend_spec"], f"codex（gpt-6.3-astra｜强度：{exp}）")

            mailbox.enqueue(rname, f"run {rname}", sender="user")
            out = runner.run_letter(rname, mailbox.claim_next(rname, f"r-{rname}"))
            self.assertTrue(out["ok"])
            self.assertEqual(out["effort"], exp)
            last_argv = json.loads(argv_log.read_text(encoding="utf-8").splitlines()[-1])
            self.assertIn(f'model_reasoning_effort="{exp}"', last_argv)
            lt_done = mailbox.recent_finished(rname, limit=1)[0]
            meta = json.loads((runs_root(self.state_dir) / lt_done["runs"][-1] / "meta.json").read_text(encoding="utf-8"))
            self.assertEqual(meta["effort"], exp)

        # Flip global codex.effort=high: explicit medium stays medium, unspecified moves to high
        set_config_value("codex.effort", "high", path=self.config_path)
        cfg2 = load_config(self.config_path)
        status_txt2 = format_status_text(roles, mailbox, tasks, cfg=cfg2)
        self.assertIn("研发中｜底座：codex（gpt-6.3-astra｜强度：medium）", status_txt2)
        self.assertIn("研发默认｜底座：codex（gpt-6.3-astra｜强度：high）", status_txt2)
        self.assertIn("研发缺省键｜底座：codex（gpt-6.3-astra｜强度：high）", status_txt2)
        mailbox.enqueue("研发中", "stay medium", sender="user")
        out_m = runner.run_letter("研发中", mailbox.claim_next("研发中", "r-stay-m"))
        self.assertEqual(out_m["effort"], "medium")
        self.assertIn('model_reasoning_effort="medium"', json.loads(argv_log.read_text(encoding="utf-8").splitlines()[-1]))
        mailbox.enqueue("研发默认", "follow high", sender="user")
        out_d = runner.run_letter("研发默认", mailbox.claim_next("研发默认", "r-follow-h"))
        self.assertEqual(out_d["effort"], "high")
        self.assertIn('model_reasoning_effort="high"', json.loads(argv_log.read_text(encoding="utf-8").splitlines()[-1]))

        # Switch back to codex.effort=medium and verify tasks (TaskStore.create + CLI IPC)
        set_config_value("codex.effort", "medium", path=self.config_path)
        task_cases = [
            ("高强任务", "high", "high"),
            ("中强任务", "medium", "medium"),
            ("极高任务", "xhigh", "xhigh"),
            ("低强任务", "low", "low"),
            ("默认任务", None, "medium"),
        ]
        created = []
        for title, explicit_eff, exp in task_cases:
            kw = {"owner_role": "研发高", "backend": "codex", "text": title, "title": title}
            if explicit_eff is not None:
                kw["effort"] = explicit_eff
            created.append((tasks.create(**kw), exp))

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=True, enable_board=False) as kernel:
            for argv, _lbl in (
                (["run", "--to", "codex", "--title", "CLI默认任务", "CLI默认任务"], "medium"),
                (["run", "--to", "codex", "--effort", "high", "--title", "CLI高强任务", "CLI高强任务"], "high"),
            ):
                buf = io.StringIO()
                err = io.StringIO()
                rc = cli.main(argv, state_base=self.state_dir, stdout=buf, stderr=err)
                self.assertEqual(rc, 0, err.getvalue())
            cli_tasks = {t["title"]: t for t in tasks.list_tasks(statuses=("queued", "running"))}
            created.append((cli_tasks["CLI默认任务"], "medium"))
            created.append((cli_tasks["CLI高强任务"], "high"))

            cfg_t = load_config(self.config_path)
            t_status = format_status_text(roles, mailbox, tasks, cfg=cfg_t)
            t_snap = board.snapshot()
            snap_tasks = {
                t["id"]: t
                for ag in t_snap["agents"]
                for t in ag["now"]["active_tasks"]
            }
            for rec, exp in created:
                self.assertIn(f"任务 {rec['id']}：{rec['owner_role']} → codex（gpt-6.3-astra｜强度：{exp}）", t_status)
                self.assertEqual(snap_tasks[rec["id"]]["effort"], exp)
                self.assertEqual(snap_tasks[rec["id"]]["backend_spec"], f"codex（gpt-6.3-astra｜强度：{exp}）")

        for rec, exp in created:
            out_t = runner.run_task(rec)
            self.assertTrue(out_t["ok"])
            last_argv = json.loads(argv_log.read_text(encoding="utf-8").splitlines()[-1])
            self.assertIn(f'model_reasoning_effort="{exp}"', last_argv)
            t_latest = tasks.get(rec["id"])
            meta = json.loads((runs_root(self.state_dir) / t_latest["runs"][-1] / "meta.json").read_text(encoding="utf-8"))
            self.assertEqual(meta["effort"], exp)

    def test_first_byte_stall_90s_retries_then_switches_fallback(self):
        """默认 first_byte_stall_seconds=90 下，首包 0 字节挂死 91s 即触发同会话重试并切换备用底座。"""
        from unittest import mock
        from dudu_core.backends import _monitor_logs as _orig_mon

        base_clock = FakeClock(1000.0)
        enter_lock = threading.Lock()
        enter_count = 0
        entered_events = [threading.Event(), threading.Event()]
        in_first = [False]

        def tracked_clock():
            nonlocal enter_count
            val = base_clock()
            if in_first[0]:
                with enter_lock:
                    if enter_count < len(entered_events):
                        entered_events[enter_count].set()
                        enter_count += 1
                    in_first[0] = False
            return val

        def _sync_mon(*args, **kw):
            in_first[0] = True
            return _orig_mon(*args, **kw)

        agy_calls = self.root / "fb_agy_calls.jsonl"
        write_executable(
            self.fake_bin / "fake_agy",
            f"""
            import json, sys, time
            from pathlib import Path
            args = sys.argv[1:]
            session = args[args.index("-r") + 1] if "-r" in args else None
            prompt = next((a[3:] for a in args if a.startswith("-p=")), "")
            with Path({json.dumps(str(agy_calls))}).open("a", encoding="utf-8") as f:
                f.write(json.dumps({{"session": session, "prompt": prompt}}, ensure_ascii=False) + "\\n")
            time.sleep(30)
            """,
        )
        write_executable(
            self.fake_bin / "fake_codex",
            """
            import json
            print(json.dumps({"type": "thread.started", "thread_id": "th-fb-fast"}))
            print(json.dumps({"type": "item.completed", "item": {"id": "m1", "type": "agent_message", "text": "快速切备成功"}}))
            print(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 10, "output_tokens": 5}}))
            """,
        )

        from dudu_core.feishu import FeishuChannel
        roles = RoleStore(self.state_dir, config_override=self.config_path)
        roles.ensure_lead()
        roles.add_role("研发部", backend="gemini", duty="负责代码。", fallback=["codex"])
        roles.update_session("研发部", expected_backend="gemini", expected_generation=0, session="conv-fb-1", session_rounds=1)
        mailbox = Mailbox(self.state_dir)
        feishu = FeishuChannel(self.state_dir, config_override=self.config_path, enable_listener=False)
        feishu.start()
        runner = Runner(roles, mailbox, feishu=feishu, state_base=self.state_dir, config_override=self.config_path, clock=tracked_clock)

        mailbox.enqueue("研发部", "检查首包挂死", sender="主理")
        claimed = mailbox.claim_next("研发部", run_id="run-fb-init")
        stop_driver = threading.Event()

        def advance_driver():
            for idx, ev in enumerate(entered_events):
                if not ev.wait(timeout=3.0) or stop_driver.is_set():
                    return
                # 同时等待 fake_agy 完成本轮调用落盘再推进 91s，避免杀在落盘前
                dl = time.monotonic() + 3.0
                while not stop_driver.is_set() and time.monotonic() < dl:
                    if agy_calls.exists():
                        cnt = len([ln for ln in agy_calls.read_text(encoding="utf-8").splitlines() if ln.strip()])
                        if cnt >= idx + 1:
                            break
                    time.sleep(0.01)
                base_clock.advance(91.0)

        t = threading.Thread(target=advance_driver, daemon=True)
        t.start()
        try:
            with mock.patch("dudu_core.backends._monitor_logs", side_effect=_sync_mon):
                outcome = runner.run_letter("研发部", claimed)
        finally:
            stop_driver.set()
            t.join(timeout=1.0)
            feishu.wait_outbox(timeout=3.0)
            feishu.stop()

        self.assertTrue(outcome["ok"])
        self.assertEqual(outcome["text"], "快速切备成功")
        a_rows = [json.loads(ln) for ln in agy_calls.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(a_rows), 2)
        self.assertEqual(a_rows[0]["session"], "conv-fb-1")
        self.assertEqual(a_rows[1]["session"], "conv-fb-1")
        self.assertIn("上一轮卡住被中断", a_rows[1]["prompt"])

    def test_first_byte_stall_not_cleared_by_stderr_or_partial_non_json(self):
        """未出首帧前，持续 stderr 刷写、完整非 JSON 行与残缺字节均不得解除 90s 首包超时。"""
        import sys
        from unittest import mock
        from dudu_core.backends import agy, run_group, stream_objects as _orig_so

        base_clock = FakeClock(1000.0)
        seen_non_json = []
        non_json_consumed = threading.Event()
        err_file_ref = [None]
        polled_1050 = threading.Event()

        def noise_clock():
            val = base_clock()
            if val >= 1050.0:
                polled_1050.set()
            return val

        def _wrap_so(raw_text):
            if raw_text in (b"not-json", b"[]"):
                seen_non_json.append(raw_text)
                if b"not-json" in seen_non_json and b"[]" in seen_non_json:
                    non_json_consumed.set()
            return _orig_so(raw_text)

        script = (
            "import sys, time\n"
            "sys.stdout.write('not-json\\n[]\\n{'); sys.stdout.flush()\n"
            "for _ in range(1000):\n"
            "    sys.stderr.write('warn: retrying connect\\n'); sys.stderr.flush()\n"
            "    time.sleep(0.005)\n"
        )
        stop_drv = threading.Event()

        def driver():
            if not non_json_consumed.wait(timeout=3.0) or stop_drv.is_set():
                return
            dl = time.monotonic() + 3.0
            while not stop_drv.is_set() and time.monotonic() < dl:
                ep = err_file_ref[0]
                if ep is not None and ep.is_file() and ep.stat().st_size > 0:
                    break
                time.sleep(0.005)
            base_clock.advance(50.0)
            if not polled_1050.wait(timeout=3.0) or stop_drv.is_set():
                return
            base_clock.advance(41.0)

        out_log = self.root / "noise_stdout.log"
        err_log = self.root / "noise_stderr.log"
        err_file_ref[0] = err_log
        t = threading.Thread(target=driver, daemon=True)
        t.start()
        try:
            with mock.patch("dudu_core.backends.stream_objects", side_effect=_wrap_so):
                out, err, code = run_group(
                    [sys.executable, "-c", script],
                    idle=1200.0,
                    first_byte_idle=90.0,
                    terminal=agy.agy_terminal,
                    frame_activity=agy.agy_tool_activity(clock=noise_clock),
                    clock=noise_clock,
                    stdout_log=out_log,
                    stderr_log=err_log,
                )
        finally:
            stop_drv.set()
            t.join(timeout=1.0)

        self.assertTrue(polled_1050.is_set(), "未确认在 1050.0s 消费非 JSON 输出并继续等待")
        self.assertEqual(code, 124)
        self.assertIn("not-json", out)
        self.assertIn("{", out)
        self.assertIn("warn: retrying connect", err)

    def test_first_frame_switches_back_to_full_run_idle_timeout(self):
        """首帧合法 JSON 到达后自动切换回 1200s 运行超时，长思考（300s > 90s）不被误杀，且 1205s 仍会触发 124。"""
        import sys
        from dudu_core.backends import codex, run_group

        base_clock = FakeClock(1000.0)
        frame_seen = threading.Event()
        polled_at_1300 = threading.Event()

        def tracked_clock():
            val = base_clock()
            if val >= 1300.0 and frame_seen.is_set():
                polled_at_1300.set()
            return val

        orig_obs = codex.codex_tool_activity(clock=tracked_clock)

        def wrap_obs(frame):
            if isinstance(frame, dict) and frame.get("type") == "thread.started":
                frame_seen.set()
            return orig_obs(frame)

        proceed_flag = self.root / "proceed_finish"
        script = (
            "import json, time\n"
            "from pathlib import Path\n"
            "print(json.dumps({'type': 'thread.started', 'thread_id': 'th-1'}), flush=True)\n"
            "dl = time.monotonic() + 10.0\n"
            f"while not Path({str(proceed_flag)!r}).exists() and time.monotonic() < dl:\n"
            "    time.sleep(0.02)\n"
            "print(json.dumps({'type': 'item.completed', 'item': {'id': 'm1', 'type': 'agent_message', 'text': '长思考完成'}}), flush=True)\n"
            "print(json.dumps({'type': 'turn.completed', 'usage': {'input_tokens': 12, 'output_tokens': 6}}), flush=True)\n"
        )
        stop_drv = threading.Event()

        def driver():
            if not frame_seen.wait(timeout=3.0) or stop_drv.is_set():
                return
            base_clock.advance(300.0)
            if not polled_at_1300.wait(timeout=3.0) or stop_drv.is_set():
                return
            proceed_flag.write_text("1", encoding="utf-8")

        t = threading.Thread(target=driver, daemon=True)
        t.start()
        try:
            out, _err, code = run_group(
                [sys.executable, "-c", script],
                idle=1200.0,
                first_byte_idle=90.0,
                terminal=codex.codex_terminal,
                frame_activity=wrap_obs,
                clock=tracked_clock,
            )
        finally:
            stop_drv.set()
            t.join(timeout=1.0)

        self.assertEqual(code, 0)
        self.assertTrue(polled_at_1300.is_set(), "未确认在 1300.0s 轮询过（防假绿）")
        parsed = codex.parse_output(out, "", code)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["text"], "长思考完成")

        # 确认首帧后并非变成无限等待：再静默 1205s 仍会触发 124
        base2 = FakeClock(1000.0)
        frame2 = threading.Event()
        obs2_orig = codex.codex_tool_activity(clock=base2)

        def obs2(frame):
            if isinstance(frame, dict) and frame.get("type") == "thread.started":
                frame2.set()
            return obs2_orig(frame)

        s2 = "import json, time\nprint(json.dumps({'type': 'thread.started', 'thread_id': 'th-2'}), flush=True)\ntime.sleep(30)\n"
        t2 = threading.Thread(target=lambda: (frame2.wait(timeout=3.0) and base2.advance(1205.0)), daemon=True)
        t2.start()
        try:
            _o2, _e2, rc2 = run_group([sys.executable, "-c", s2], idle=1200.0, first_byte_idle=90.0,
                                      terminal=codex.codex_terminal, frame_activity=obs2, clock=base2)
        finally:
            t2.join(timeout=1.0)
        self.assertEqual(rc2, 124)

    def test_first_byte_stall_config_validation_zero_disable_and_min_with_stall(self):
        """配置校验接受 0/90/45.5/86400 并拒绝非法值；0 回落 stall_seconds；stall_seconds 更小时取小值。"""
        import io
        import sys
        from dudu_core import cli
        from dudu_core.backends import agy, run_group
        from dudu_core.config import ConfigError, first_byte_stall_seconds, load_config, validate_config

        def _wait_flag(path, timeout=3.0):
            dl = time.monotonic() + timeout
            while not path.exists() and time.monotonic() < dl:
                time.sleep(0.01)
            return path.exists()

        base_cfg = load_config(self.config_path)
        for good in (0, -0.0, 90, 45.5, 86400):
            c = dict(base_cfg, first_byte_stall_seconds=good)
            validate_config(c)
        for bad in (None, -1, True, False, 86401, float("inf"), float("-inf"), float("nan"), "90", b"90", 10**400):
            c = dict(base_cfg, first_byte_stall_seconds=bad)
            with self.assertRaises(ConfigError, msg=f"should reject {bad!r}"):
                validate_config(c)

        self.assertIsNone(first_byte_stall_seconds({"first_byte_stall_seconds": 0}))
        self.assertIsNone(first_byte_stall_seconds({"first_byte_stall_seconds": -0.0}))
        self.assertEqual(first_byte_stall_seconds({"first_byte_stall_seconds": 45.5}), 45.5)
        self.assertEqual(first_byte_stall_seconds({"first_byte_stall_seconds": 86400}), 86400.0)
        for fb_bad in (None, True, False, -5, 86401, float("inf"), float("-inf"), float("nan"), "90", b"90", 10**400):
            self.assertEqual(first_byte_stall_seconds({"first_byte_stall_seconds": fb_bad}), 90.0, repr(fb_bad))

        # CLI config set 路径
        from dudu_core.loop import Kernel
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=True, enable_board=False):
            buf, err = io.StringIO(), io.StringIO()
            rc = cli.main(["config", "set", "first_byte_stall_seconds", "45.5"], state_base=self.state_dir, stdout=buf, stderr=err)
            self.assertEqual(rc, 0, err.getvalue())
            self.assertEqual(first_byte_stall_seconds(path=self.config_path), 45.5)
            buf, err = io.StringIO(), io.StringIO()
            rc = cli.main(["config", "set", "first_byte_stall_seconds", "0"], state_base=self.state_dir, stdout=buf, stderr=err)
            self.assertEqual(rc, 0, err.getvalue())
            self.assertIsNone(first_byte_stall_seconds(path=self.config_path))

        # 直接传 first_byte_idle=0 与 None 均回落 stall_seconds：95s 不超时、1205s 超时
        for fb_arg in (0, None):
            base0 = FakeClock(1000.0)
            entered0 = threading.Event()
            polled_1095 = threading.Event()
            f0 = self.root / f"zero_started_{fb_arg}"
            done0 = self.root / f"zero_done_{fb_arg}"

            def c0():
                v = base0()
                entered0.set()
                if v >= 1095.0:
                    polled_1095.set()
                return v

            s0 = (
                "import json, time\nfrom pathlib import Path\n"
                f"Path({str(f0)!r}).write_text('1', encoding='utf-8')\n"
                "dl = time.monotonic() + 10.0\n"
                f"while not Path({str(done0)!r}).exists() and time.monotonic() < dl: time.sleep(0.02)\n"
                "print(json.dumps({'event': 'result', 'result': {'status': 'SUCCESS', 'response': 'ok'}}), flush=True)\n"
            )

            def d0():
                if not entered0.wait(timeout=3.0) or not _wait_flag(f0):
                    done0.write_text("1", encoding="utf-8")
                    return
                base0.advance(95.0)
                if not polled_1095.wait(timeout=3.0):
                    done0.write_text("1", encoding="utf-8")
                    return
                done0.write_text("1", encoding="utf-8")

            t0 = threading.Thread(target=d0, daemon=True)
            t0.start()
            try:
                _o, _e, rc0 = run_group([sys.executable, "-c", s0], idle=1200.0, first_byte_idle=fb_arg,
                                        terminal=agy.agy_terminal, frame_activity=agy.agy_tool_activity(clock=c0), clock=c0)
            finally:
                t0.join(timeout=1.0)
            self.assertEqual(rc0, 0)
            self.assertTrue(polled_1095.is_set())

        base0b = FakeClock(1000.0)
        entered0b = threading.Event()
        f0b = self.root / "zero_stall_started"

        def c0b():
            v = base0b()
            entered0b.set()
            return v

        s0b = f"import time\nfrom pathlib import Path\nPath({str(f0b)!r}).write_text('1', encoding='utf-8')\ntime.sleep(30)\n"
        t0b = threading.Thread(target=lambda: (entered0b.wait(timeout=3.0) and _wait_flag(f0b) and base0b.advance(1205.0)), daemon=True)
        t0b.start()
        try:
            _o, _e, rc0b = run_group([sys.executable, "-c", s0b], idle=1200.0, first_byte_idle=0,
                                     terminal=agy.agy_terminal, frame_activity=agy.agy_tool_activity(clock=c0b), clock=c0b)
        finally:
            t0b.join(timeout=1.0)
        self.assertEqual(rc0b, 124)

        # stall_seconds=15 < first_byte_stall_seconds=90 时取 min(15, 90)=15s
        base_m = FakeClock(1000.0)
        entered_m = threading.Event()
        fm = self.root / "min_started"

        def cm():
            v = base_m()
            entered_m.set()
            return v

        sm = f"import time\nfrom pathlib import Path\nPath({str(fm)!r}).write_text('1', encoding='utf-8')\ntime.sleep(30)\n"
        tm = threading.Thread(target=lambda: (entered_m.wait(timeout=3.0) and _wait_flag(fm) and base_m.advance(16.0)), daemon=True)
        tm.start()
        try:
            _o, _e, rcm = run_group([sys.executable, "-c", sm], idle=15.0, first_byte_idle=90.0,
                                    terminal=agy.agy_terminal, frame_activity=agy.agy_tool_activity(clock=cm), clock=cm)
        finally:
            tm.join(timeout=1.0)
        self.assertEqual(rcm, 124)

    def test_takeover_existing_run_respects_first_byte_and_post_first_frame_timeouts(self):
        """崩溃接管双态：0 字节日志按 90s 首包超时回收（并杀掉进程组）；已有首帧日志享有 1200s 运行超时。"""
        import subprocess
        import sys
        from unittest import mock
        from dudu_core.backends import agy, process_info
        from dudu_core.config import load_config
        from dudu_core.paths import runs_root

        roles = RoleStore(self.state_dir, config_override=self.config_path)
        roles.ensure_lead()
        mailbox = Mailbox(self.state_dir)
        runner = Runner(roles, mailbox, state_base=self.state_dir, config_override=self.config_path)

        # 态 A：0 字节日志 -> 91s 触发 stall 且验证进程确实被内核杀掉退出（不靠 finally 掩盖）
        rdir_a = runs_root(self.state_dir) / "run-tk-empty"
        rdir_a.mkdir(parents=True, exist_ok=True)
        out_a, err_a = rdir_a / "stdout.log", rdir_a / "stderr.log"
        out_a.write_text("", encoding="utf-8")
        err_a.write_text("", encoding="utf-8")
        ready_a = self.root / "tk_a_ready"
        script_a = (
            "import time\nfrom pathlib import Path\n"
            f"Path({str(ready_a)!r}).write_text('1', encoding='utf-8')\n"
            "time.sleep(30)\n"
        )
        proc_a = subprocess.Popen([sys.executable, "-c", script_a], start_new_session=True)
        deadline_a = time.monotonic() + 2.0
        while not ready_a.exists() and time.monotonic() < deadline_a:
            time.sleep(0.01)
        self.assertTrue(ready_a.exists(), "proc_a 未在 2s 内完成启动")
        base_a = FakeClock(1000.0)
        entered_a = threading.Event()

        def clock_a():
            val = base_a()
            entered_a.set()
            return val

        runner.clock = clock_a
        info_a = process_info(proc_a.pid) or {}
        meta_a = {"run_id": "run-tk-empty", "backend": "gemini", "model": "gemini-4-neon-medium", "session": "s-a",
                  "pid": proc_a.pid, "pgid": proc_a.pid, "lstart": info_a.get("lstart"), "command": info_a.get("command"),
                  "stdout_log": str(out_a), "stderr_log": str(err_a)}
        ta = threading.Thread(target=lambda: (entered_a.wait(timeout=3.0) and base_a.advance(91.0)), daemon=True)
        ta.start()
        try:
            res_a = runner._takeover_existing_run(meta_a, cfg=load_config(self.config_path))
            proc_a.wait(timeout=2.0)
        finally:
            ta.join(timeout=1.0)
            if proc_a.poll() is None:
                proc_a.kill()
                proc_a.wait(timeout=2.0)
        self.assertFalse(res_a["ok"], res_a)
        self.assertEqual(res_a["error_kind"], "stall")
        self.assertEqual(res_a["returncode"], 124)

        # 态 B：已有首帧日志 -> 严格基于 frame_activity/clock/terminal 事件同步，零固定 sleep
        rdir_b = runs_root(self.state_dir) / "run-tk-framed"
        rdir_b.mkdir(parents=True, exist_ok=True)
        out_b, err_b = rdir_b / "stdout.log", rdir_b / "stderr.log"
        out_b.write_text(json.dumps({"event": "init", "conversation_id": "s-b"}) + "\n", encoding="utf-8")
        err_b.write_text("", encoding="utf-8")
        ready_b, go_b = self.root / "tk_b_ready", self.root / "tk_b_go"
        script_b = (
            "import json, time\nfrom pathlib import Path\n"
            f"Path({str(ready_b)!r}).write_text('1', encoding='utf-8')\n"
            "dl = time.monotonic() + 10.0\n"
            f"while not Path({str(go_b)!r}).exists() and time.monotonic() < dl: time.sleep(0.02)\n"
            "print(json.dumps({'event': 'result', 'result': {'status': 'SUCCESS', 'conversation_id': 's-b', 'response': '接管完成'}}), flush=True)\n"
        )
        with out_b.open("ab") as of, err_b.open("ab") as ef:
            proc_b = subprocess.Popen([sys.executable, "-c", script_b], stdout=of, stderr=ef, start_new_session=True)
        deadline_b = time.monotonic() + 2.0
        while not ready_b.exists() and time.monotonic() < deadline_b:
            time.sleep(0.01)
        self.assertTrue(ready_b.exists(), "proc_b 未在 2s 内完成启动")
        base_b = FakeClock(1000.0)
        init_seen_b = threading.Event()
        polled_1300_b = threading.Event()
        result_seen_b = threading.Event()

        def clock_b():
            val = base_b()
            if val >= 1300.0 and init_seen_b.is_set():
                polled_1300_b.set()
            return val

        orig_act_factory = agy.agy_tool_activity

        def wrap_act_factory(*args, **kw):
            inner = orig_act_factory(*args, **kw)

            def obs(frame):
                if isinstance(frame, dict):
                    if frame.get("event") == "init":
                        init_seen_b.set()
                    elif frame.get("event") == "result":
                        result_seen_b.set()
                res = inner(frame)
                obs.step_count = getattr(inner, "step_count", 0)
                return res

            obs.step_count = 0
            return obs

        runner.clock = clock_b
        info_b = process_info(proc_b.pid) or {}
        meta_b = {"run_id": "run-tk-framed", "backend": "gemini", "model": "gemini-4-neon-medium", "session": "s-b",
                  "pid": proc_b.pid, "pgid": proc_b.pid, "lstart": info_b.get("lstart"), "command": info_b.get("command"),
                  "stdout_log": str(out_b), "stderr_log": str(err_b)}

        def drv_b():
            if not init_seen_b.wait(timeout=3.0):
                cancel_b.set()
                go_b.write_text("1", encoding="utf-8")
                return
            base_b.advance(300.0)
            if not polled_1300_b.wait(timeout=3.0):
                cancel_b.set()
                go_b.write_text("1", encoding="utf-8")
                return
            go_b.write_text("1", encoding="utf-8")
            if not result_seen_b.wait(timeout=3.0):
                cancel_b.set()
                return
            for _ in range(100):
                if done_b.wait(0.02):
                    break
                base_b.advance(2.0)
            if not done_b.is_set():
                cancel_b.set()

        done_b = threading.Event()
        cancel_b = threading.Event()
        tb = threading.Thread(target=drv_b, daemon=True)
        tb.start()
        try:
            with mock.patch.object(agy, "agy_tool_activity", side_effect=wrap_act_factory):
                res_b = runner._takeover_existing_run(meta_b, cfg=load_config(self.config_path), cancel_event=cancel_b)
        finally:
            done_b.set()
            tb.join(timeout=1.0)
            try:
                proc_b.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                proc_b.kill()
                proc_b.wait(timeout=2.0)
        self.assertTrue(polled_1300_b.is_set(), "未确认在 1300.0s 轮询过（防假绿）")
        self.assertTrue(res_b["ok"], res_b)
        self.assertEqual(res_b["text"], "接管完成")

    def test_takeover_zombie_pid_not_misreported_as_stall_124(self):
        """接管非托管进程在僵尸态（含 soft_timeout）与 PID 复用时不得误报 124 或误杀无关进程。"""
        import subprocess
        import sys
        from unittest import mock
        from dudu_core.backends import agy, process_info, wait_existing_process

        rdir = self.root / "tk-zombie"
        rdir.mkdir(parents=True, exist_ok=True)
        out_p, err_p = rdir / "stdout.log", rdir / "stderr.log"
        out_p.write_text("", encoding="utf-8")
        err_p.write_text("", encoding="utf-8")
        ready = self.root / "zk_ready"
        exit_f = self.root / "zk_exit"
        script = (
            "import sys, time\nfrom pathlib import Path\n"
            f"Path({str(ready)!r}).write_text('1', encoding='utf-8')\n"
            f"while not Path({str(exit_f)!r}).exists(): time.sleep(0.01)\n"
            "sys.stderr.write('boom\\n'); sys.stderr.flush()\n"
            "sys.exit(2)\n"
        )
        with out_p.open("ab") as of, err_p.open("ab") as ef:
            proc = subprocess.Popen([sys.executable, "-c", script], stdout=of, stderr=ef, start_new_session=True)
        dl = time.monotonic() + 2.0
        while not ready.exists() and time.monotonic() < dl:
            time.sleep(0.01)
        self.assertTrue(ready.exists())
        info = process_info(proc.pid) or {}
        clock = FakeClock(1000.0)
        entered = threading.Event()

        def tracked_clock():
            val = clock()
            entered.set()
            return val

        def drv():
            entered.wait(timeout=3.0)
            exit_f.write_text("1", encoding="utf-8")
            z_dl = time.monotonic() + 2.0
            while time.monotonic() < z_dl and process_info(proc.pid) is not None:
                time.sleep(0.01)
            clock.advance(91.0)

        t = threading.Thread(target=drv, daemon=True)
        t.start()
        was_zombie = False
        try:
            with mock.patch("dudu_core.backends.kill_pgid") as m_kill:
                _out, err, code, seen = wait_existing_process(
                    proc.pid, pgid=proc.pid, expected_lstart=info.get("lstart"), expected_command=info.get("command"),
                    stdout_log=out_p, stderr_log=err_p, idle=1200.0, first_byte_idle=90.0,
                    terminal=agy.agy_terminal, frame_activity=agy.agy_tool_activity(clock=tracked_clock), clock=tracked_clock,
                )
            was_zombie = process_info(proc.pid) is None
        finally:
            t.join(timeout=1.0)
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)
        self.assertTrue(was_zombie, "未确认子进程进入 Z 僵尸态")
        m_kill.assert_not_called()
        self.assertEqual(code, 1)
        self.assertFalse(seen)
        self.assertIn("boom", err)

        # 僵尸态触发 soft_timeout（soft_timeout=30 < first_byte_idle=90）同样不误杀也不报 -202
        out_s, err_s = rdir / "stdout_soft.log", rdir / "stderr_soft.log"
        out_s.write_text("", encoding="utf-8")
        err_s.write_text("", encoding="utf-8")
        ready_s, exit_s = self.root / "zks_ready", self.root / "zks_exit"
        script_s = (
            "import sys, time\nfrom pathlib import Path\n"
            f"Path({str(ready_s)!r}).write_text('1', encoding='utf-8')\n"
            "dl = time.monotonic() + 10.0\n"
            f"while not Path({str(exit_s)!r}).exists() and time.monotonic() < dl: time.sleep(0.01)\n"
            "sys.exit(2)\n"
        )
        with out_s.open("ab") as of, err_s.open("ab") as ef:
            proc_s = subprocess.Popen([sys.executable, "-c", script_s], stdout=of, stderr=ef, start_new_session=True)
        dl_s = time.monotonic() + 2.0
        while not ready_s.exists() and time.monotonic() < dl_s:
            time.sleep(0.01)
        self.assertTrue(ready_s.exists())
        info_s = process_info(proc_s.pid) or {}
        clock_s = FakeClock(1000.0)
        entered_s = threading.Event()

        def cs():
            val = clock_s()
            entered_s.set()
            return val

        def drvs():
            entered_s.wait(timeout=3.0)
            exit_s.write_text("1", encoding="utf-8")
            z_dl = time.monotonic() + 2.0
            while time.monotonic() < z_dl and process_info(proc_s.pid) is not None:
                time.sleep(0.01)
            clock_s.advance(31.0)

        ts = threading.Thread(target=drvs, daemon=True)
        ts.start()
        was_zombie_s = False
        try:
            with mock.patch("dudu_core.backends.kill_pgid") as m_kill_s:
                _os, _es, code_s, seen_s = wait_existing_process(
                    proc_s.pid, pgid=proc_s.pid, expected_lstart=info_s.get("lstart"), expected_command=info_s.get("command"),
                    stdout_log=out_s, stderr_log=err_s, idle=1200.0, first_byte_idle=90.0, soft_timeout=30.0,
                    terminal=agy.agy_terminal, frame_activity=agy.agy_tool_activity(clock=cs), clock=cs,
                )
            was_zombie_s = process_info(proc_s.pid) is None
        finally:
            ts.join(timeout=1.0)
            try:
                proc_s.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                proc_s.kill()
                proc_s.wait(timeout=2.0)
        self.assertTrue(was_zombie_s)
        m_kill_s.assert_not_called()
        self.assertEqual(code_s, 1)
        self.assertFalse(seen_s)

        # PID 复用场景（expected_command 不匹配）：入口直接判定已退出，不误杀也不报 124
        proc2 = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"], start_new_session=True)
        try:
            with mock.patch("dudu_core.backends.kill_pgid") as m_kill2:
                _o2, _e2, rc2, seen2 = wait_existing_process(
                    proc2.pid, pgid=proc2.pid, expected_lstart=info.get("lstart"), expected_command="other-unrelated-cmd",
                    stdout_log=out_p, stderr_log=err_p, idle=1200.0, first_byte_idle=90.0,
                    terminal=agy.agy_terminal, frame_activity=agy.agy_tool_activity(clock=clock), clock=clock,
                )
        finally:
            proc2.kill()
            proc2.wait(timeout=2.0)
        m_kill2.assert_not_called()
        self.assertEqual(rc2, 1)
        self.assertFalse(seen2)

    def test_non_owned_sigkill_guard_branches(self):
        """直测非托管超时 finally SIGKILL 身份守卫：复用拦截，存活匹配/僵尸/已回收（group_id==pid）补发。"""
        import signal
        from unittest import mock
        from dudu_core.backends import _monitor_logs, _process_state, agy

        out_p, err_p = self.root / "sg.out", self.root / "sg.err"
        out_p.write_text("", encoding="utf-8")
        err_p.write_text("", encoding="utf-8")
        cases = [
            # (label, pid, group_id, second_state, expect_sigkill)
            ("alive_match", 55555, 55555, ("alive", {"lstart": "L1", "command": "cmd1"}), True),
            ("alive_reused", 55555, 55555, ("alive", {"lstart": "L2", "command": "evil"}), False),
            ("zombie_same_pgid", 55555, 55555, ("zombie", None), True),
            ("missing_same_pgid", 55555, 55555, ("missing", None), True),
            ("zombie_diff_pgid", 55555, 66666, ("zombie", None), False),
            ("unknown_ps", 55555, 55555, ("unknown", {}), True),
        ]
        for label, pid, gid, st2, exp_kill in cases:
            clk = FakeClock(1000.0)
            calls = [0]

            def _fake_state(_p, _s2=st2, _c=calls):
                _c[0] += 1
                if _c[0] == 1:
                    return ("alive", {"lstart": "L1", "command": "cmd1"})
                return _s2

            def _adv_clk():
                v = clk()
                if v == 1000.0:
                    clk.advance(91.0)
                return v

            with mock.patch("dudu_core.backends.pid_exists", return_value=True), \
                 mock.patch("dudu_core.backends._process_state", side_effect=_fake_state), \
                 mock.patch("dudu_core.backends.kill_pgid") as m_kill, \
                 mock.patch("dudu_core.backends.time.sleep"):
                _o, _e, code, _seen = _monitor_logs(
                    pid=pid, group_id=gid, proc=None, out_path=out_p, err_path=err_p,
                    idle=1200.0, first_byte_idle=90.0, grace=1.0,
                    terminal=agy.agy_terminal, frame_activity=agy.agy_tool_activity(clock=clk),
                    clock=_adv_clk, stop_event=None, cancel_event=None, process_meta={},
                    expected_lstart="L1", expected_command="cmd1",
                )
            self.assertEqual(code, 124, label)
            sigs = [c.args[1] for c in m_kill.call_args_list]
            self.assertIn(signal.SIGTERM, sigs, label)
            if exp_kill:
                self.assertIn(signal.SIGKILL, sigs, label)
            else:
                self.assertNotIn(signal.SIGKILL, sigs, label)

        # 同时核验真实 _process_state 对无效 PID 返回 missing
        self.assertEqual(_process_state(0), ("missing", None))

    def test_classify_error_content_safety_filters(self):
        """内容安全拦截精准归类为 content_blocked，不误判普通故障或含 bare keyword 的文本。"""
        from dudu_core.backends import classify_error

        for msg in (
            'AGY_ERROR: {"short_error":"FAILED_PRECONDITION (code 400): The response was blocked by content safety filters.","status":"INVALID_ARGUMENT","error_code":400}',
            "Output blocked by content filtering policy for this context",
            '{"error":{"code":"content_policy_violation"}}',
            'finish_reason: content_filter',
            "finish_reason=SAFETY",
            "blockReason: prohibited_content",
            "response was filtered due to the prompt triggering safety policy",
            "请求被内容安全过滤器拦截",
            "触发内容安全策略",
            "内容安全审核未通过",
        ):
            self.assertEqual(classify_error(msg, 3), ("content_blocked", "内容安全过滤拦截"), msg)

        # 常规故障、混合文本与文件/配置报错均不得误判为 content_blocked
        self.assertEqual(classify_error("HTTP 401 unauthorized: content_filter middleware rejected header", 1), ("unavailable", "认证失败"))
        self.assertEqual(classify_error("HTTP 429 rate_limit_exceeded while testing content_filter", 1), ("unavailable", "限流"))
        self.assertEqual(classify_error("HTTP 500 internal server error in 内容安全策略配置校验", 1), ("unavailable", "上游错误"))
        self.assertEqual(classify_error("disk_quota exceeded writing content_filter cache", 1), ("unavailable", "本地或上下文限制"))
        self.assertEqual(classify_error("Error reading file content_filter.py: PermissionError", 1), ("unavailable", "进程异常退出"))
        self.assertEqual(classify_error("finish_reason: safety_timeout", 1), ("unavailable", "进程异常退出"))
        self.assertEqual(classify_error("block_reason: content_filter_disabled", 1), ("unavailable", "进程异常退出"))
        self.assertEqual(classify_error("error_type=content_policy_violation_handler", 1), ("unavailable", "进程异常退出"))
        self.assertEqual(classify_error("unicode: content_policy_violation", 1), ("unavailable", "进程异常退出"))
        self.assertEqual(classify_error("response blocked by safety_check", 1), ("unavailable", "进程异常退出"))
        self.assertEqual(classify_error("上下文已满，请开启新会话", 1), ("unavailable", "本地或上下文限制"))
        self.assertEqual(classify_error("segmentation fault", 139), ("unavailable", "进程异常退出"))
        self.assertEqual(classify_error("context_length exceeded", 1), ("unavailable", "本地或上下文限制"))

    def test_content_blocked_borrows_fallback_for_single_turn_without_switching_role(self):
        """前台/后台/无备用/先切后借场景下 content_blocked 行为完整正确。"""
        from unittest import mock
        from dudu_core.board import list_health_events

        roles = RoleStore(self.state_dir, config_override=self.config_path)
        lead = roles.ensure_lead()
        roles.add_role(
            "策略员", backend="gemini", model="gemini-4-neon-medium", effort="medium",
            duty="策略。", fallback=["codex", "deepseek"],
        )
        roles.update_session(
            "策略员", expected_backend="gemini", expected_generation=0,
            session="gem-old-1", session_rounds=3, context_ratio=0.4,
        )
        mailbox = Mailbox(self.state_dir)
        runner = Runner(roles, mailbox, state_base=self.state_dir, config_override=self.config_path)

        l1 = mailbox.enqueue("策略员", "触发安全误拦的一封信", sender="user")
        claimed1 = mailbox.claim_next("策略员", run_id="run-cb-1")
        calls1 = []

        def _fake_inv1(cb, _prompt, **kw):
            calls1.append((cb, kw.get("session"), kw.get("model"), kw.get("effort")))
            if cb == "gemini":
                return {
                    "ok": False, "text": "", "session": "gem-old-1", "model": "gemini-4-neon-medium",
                    "usage": {}, "error_kind": "content_blocked", "error_reason": "内容安全过滤拦截", "returncode": 3,
                }
            if cb == "codex":
                return {
                    "ok": False, "text": "", "session": None, "model": "gpt-6.2-sol",
                    "usage": {}, "error_kind": "unavailable", "error_reason": "限流", "returncode": 1,
                }
            return {
                "ok": True, "text": "多跳借道回复完成", "session": "dsh-borrowed-1", "model": "deepseek-v4.1-flash-1214",
                "usage": {}, "error_kind": None, "error_reason": None, "returncode": 0,
            }

        with mock.patch.object(runner, "_invoke_backend", side_effect=_fake_inv1):
            out1 = runner.run_letter("策略员", claimed1)

        self.assertTrue(out1["ok"])
        self.assertEqual(out1["text"], "多跳借道回复完成")
        self.assertEqual([c[0] for c in calls1], ["gemini", "codex", "deepseek"])

        r_after1 = roles.get_role("策略员")
        self.assertEqual(r_after1["backend"], "gemini")
        self.assertEqual(r_after1["model"], "gemini-4-neon-medium")
        self.assertEqual(r_after1["effort"], "medium")
        self.assertIsNone(r_after1["session"])
        self.assertEqual(r_after1["session_rounds"], 0)
        self.assertEqual(r_after1["generation"], 1)

        evs = list_health_events(self.state_dir, role="策略员", limit=10)
        self.assertTrue(evs)
        self.assertTrue(all(e["kind"] == "fallback_borrow" and e["level"] == "warning" for e in evs))
        self.assertFalse(any(e["kind"] == "fallback_switch" for e in evs))

        # 下一轮正常信件直接在 gemini-4-neon-medium 上建立新会话运行
        l2 = mailbox.enqueue("策略员", "后续正常信件", sender="user")
        claimed2 = mailbox.claim_next("策略员", run_id="run-cb-2")
        calls2 = []

        def _fake_inv2(cb, _prompt, **kw):
            calls2.append((cb, kw.get("session"), kw.get("model"), kw.get("effort")))
            return {
                "ok": True, "text": "原底座恢复正常", "session": "gem-new-2", "model": "gemini-4-neon-medium",
                "usage": {}, "error_kind": None, "error_reason": None, "returncode": 0,
            }

        with mock.patch.object(runner, "_invoke_backend", side_effect=_fake_inv2):
            out2 = runner.run_letter("策略员", claimed2)

        self.assertTrue(out2["ok"])
        self.assertEqual(calls2, [("gemini", None, "gemini-4-neon-medium", "medium")])
        r_after2 = roles.get_role("策略员")
        self.assertEqual(r_after2["backend"], "gemini")
        self.assertEqual(r_after2["session"], "gem-new-2")
        self.assertEqual(r_after2["session_rounds"], 1)
        self.assertEqual(r_after2["generation"], 1)

        # fallback=[] 无备用底座遇 content_blocked：仍须清掉被污染旧会话并增代
        roles.set_role("策略员", fallback=[])
        mailbox.enqueue("策略员", "无备用遇安全拦截", sender="user")
        claimed3 = mailbox.claim_next("策略员", run_id="run-cb-3")
        with mock.patch.object(runner, "_invoke_backend", return_value={
            "ok": False, "text": "", "session": "gem-new-2", "model": "gemini-4-neon-medium",
            "usage": {}, "error_kind": "content_blocked", "error_reason": "内容安全过滤拦截", "returncode": 3,
        }):
            out3 = runner.run_letter("策略员", claimed3)
        self.assertFalse(out3["ok"])
        r_after3 = roles.get_role("策略员")
        self.assertEqual(r_after3["backend"], "gemini")
        self.assertIsNone(r_after3["session"])
        self.assertEqual(r_after3["generation"], 2)

        # 先 unavailable 切底座（gemini->codex），再在 codex 遇 content_blocked 借用 deepseek -> 保留 codex
        roles.set_role("策略员", fallback=["codex", "deepseek"])
        mailbox.enqueue("策略员", "先切后借", sender="user")
        claimed4 = mailbox.claim_next("策略员", run_id="run-cb-4")

        def _fake_inv4(cb, _prompt, **kw):
            if cb == "gemini":
                return {"ok": False, "text": "", "session": None, "model": "gemini-4-neon-medium", "usage": {}, "error_kind": "unavailable", "error_reason": "限流", "returncode": 1}
            if cb == "codex":
                return {"ok": False, "text": "", "session": "cdx-1", "model": "gpt-6.2-sol", "usage": {}, "error_kind": "content_blocked", "error_reason": "内容安全过滤拦截", "returncode": 3}
            return {"ok": True, "text": "借用成功", "session": "dsh-4", "model": "deepseek-v4.1-flash-1214", "usage": {}, "error_kind": None, "error_reason": None, "returncode": 0}

        with mock.patch.object(runner, "_invoke_backend", side_effect=_fake_inv4):
            out4 = runner.run_letter("策略员", claimed4)
        self.assertTrue(out4["ok"])
        r_after4 = roles.get_role("策略员")
        self.assertEqual(r_after4["backend"], "codex")
        self.assertIsNone(r_after4["session"])

        # 借道态遇 stall 返回新 session，不得多余调 roles.update_session
        mailbox.enqueue("策略员", "借道遇卡住重试", sender="user")
        claimed5 = mailbox.claim_next("策略员", run_id="run-cb-5")
        upd_calls = []
        orig_upd = roles.update_session
        def _spy_upd(*a, **kw):
            upd_calls.append((a, kw))
            return orig_upd(*a, **kw)
        seen_sessions = []
        def _fake_inv5(cb, _prompt, **kw):
            seen_sessions.append((cb, kw.get("session")))
            if len(seen_sessions) == 1:
                return {"ok": False, "text": "", "session": "cdx-2", "model": "gpt-6.2-sol", "usage": {}, "error_kind": "content_blocked", "error_reason": "内容安全过滤拦截", "returncode": 3}
            if len(seen_sessions) == 2:
                return {"ok": False, "text": "", "session": "dsh-cap", "model": "deepseek-v4.1-flash-1214", "usage": {}, "error_kind": "stall", "error_reason": "卡住超时", "returncode": 124}
            return {"ok": True, "text": "完成", "session": "dsh-ok", "model": "deepseek-v4.1-flash-1214", "usage": {}, "error_kind": None, "error_reason": None, "returncode": 0}
        with mock.patch.object(roles, "update_session", side_effect=_spy_upd), \
             mock.patch.object(runner, "_invoke_backend", side_effect=_fake_inv5):
            out5 = runner.run_letter("策略员", claimed5)
        self.assertTrue(out5["ok"])
        self.assertEqual(seen_sessions[2], ("deepseek", "dsh-cap"))
        self.assertIsNone(roles.get_role("策略员")["session"])
        # 仅有 1 次清原底座污染会话的 update_session 调用，借道后 stall 未再调用
        self.assertEqual(len(upd_calls), 1)

        # 主理后台道遇 content_blocked：只清 bg_session 并增 bg_generation，保 foreground session 与共享 backend
        roles.set_role(lead["name"], backend="gemini", fallback=["codex"])
        roles.update_session(lead["name"], lane="fg", expected_backend="gemini", expected_generation=roles.get_lead()["generation"], session="fg-safe-1", session_rounds=2)
        roles.update_session(lead["name"], lane="bg", expected_backend="gemini", expected_generation=roles.get_lead()["bg_generation"], session="bg-bad-1", session_rounds=1)
        bg_gen0 = roles.get_lead()["bg_generation"]
        lt_bg = mailbox.enqueue(lead["name"], "后台安全拦截", sender="system", kind="task_summary", lane="bg")
        with mock.patch.object(runner, "_invoke_backend", side_effect=[
            {"ok": False, "text": "", "session": "bg-bad-1", "model": "gemini-4-neon-medium", "usage": {}, "error_kind": "content_blocked", "error_reason": "内容安全过滤拦截", "returncode": 3},
            {"ok": True, "text": "后台借道完成", "session": "cdx-bg-1", "model": "gpt-6.2-sol", "usage": {}, "error_kind": None, "error_reason": None, "returncode": 0},
        ]):
            out_bg = runner.run_letter(lead["name"], lt_bg, lane="bg")
        self.assertTrue(out_bg["ok"])
        lead_after = roles.get_lead()
        self.assertEqual(lead_after["backend"], "gemini")
        self.assertEqual(lead_after["session"], "fg-safe-1")
        self.assertIsNone(lead_after["bg_session"])
        self.assertEqual(lead_after["bg_generation"], bg_gen0 + 1)


if __name__ == "__main__":
    import unittest
    unittest.main()
