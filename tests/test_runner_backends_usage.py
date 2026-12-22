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


if __name__ == "__main__":
    import unittest
    unittest.main()
