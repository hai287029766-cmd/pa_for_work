"""飞书收发、端到端主循环、快捷指令、dudu 命令与权限隔离、断线轮询恢复及工具脚本测试。

覆盖验收项：1、2、3、7（飞书指令端）、12 及 socket/CLI/工具脚本。
"""
import io
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

from dudu_core.cli import main as cli_main
from dudu_core.loop import Kernel
from dudu_core.paths import ROOT, socket_path
from dudu_core.runner import build_prompt, build_task_prompt
from tools.probe_documents import main as probe_main
from tests.helpers import FakeClock, IsolatedDuduTestCase, wait_until, write_executable


def _msg_text(item):
    data = item.get("data") or {}
    raw = data.get("content") or "{}"
    try:
        parsed = json.loads(raw)
    except ValueError:
        return str(raw)
    if data.get("msg_type") == "post":
        return ((parsed.get("zh_cn") or {}).get("content") or [[{}]])[0][0].get("text", "")
    return parsed.get("text", "")


def _dm_event(msg_id, text, *, sender="ou_owner_test", chat_id="oc_dm_test", ts_ms=1765867800000):
    return {
        "type": "im.message.receive_v1",
        "message_id": msg_id,
        "chat_id": chat_id,
        "chat_type": "p2p",
        "sender_id": sender,
        "message_type": "text",
        "content": json.dumps({"text": text}, ensure_ascii=False),
        "create_time": str(ts_ms),
    }


def _poll_item(msg_id, text, *, sender="ou_owner_test", chat_id="oc_dm_test", ts_ms=1765867800000):
    return {
        "message_id": msg_id,
        "chat_id": chat_id,
        "create_time": str(ts_ms),
        "msg_type": "text",
        "sender": {"sender_type": "user", "id": sender},
        "body": {"content": json.dumps({"text": text}, ensure_ascii=False)},
    }


class TestFeishuLoopCLI(IsolatedDuduTestCase):
    def test_dm_to_lead_and_deduplication(self):
        """验收 1：私聊 → 主理一轮（替身 CLI）→ 回复发出（含清理协议残留与贴 OK 表情）；重复投递只处理一次。"""
        lead_runs = self.root / "lead_runs.jsonl"
        write_executable(
            self.fake_bin / "fake_agy",
            f"""
            import json, sys
            from pathlib import Path
            prompt = next((a[3:] for a in sys.argv[1:] if a.startswith("-p=")), "")
            with Path({json.dumps(str(lead_runs))}).open("a", encoding="utf-8") as f:
                f.write(json.dumps({{"prompt": prompt}}, ensure_ascii=False) + "\\n")
            resp = "收到并处理完毕。<tool_call>internal_noise</tool_call>"
            print(json.dumps({{"event": "result", "result": {{"status": "SUCCESS", "conversation_id": "c-dm-1", "response": resp}}}}, ensure_ascii=False))
            """,
        )

        # 同时塞入非本人消息（应被忽略）与同一条本人消息重复两次
        ev = _dm_event("om_dup_001", "帮我看看今天进度", ts_ms=1765867801000)
        stranger = _dm_event("om_other_001", "路人消息", sender="ou_stranger", ts_ms=1765867801500)
        self.update_lark_store(lambda st: st.update(
            stream_events=[stranger, ev, ev],
            poll_messages=[_poll_item("om_dup_001", "帮我看看今天进度", ts_ms=1765867801000)],
        ))

        with Kernel(self.state_dir, config_override=self.config_path) as kernel:
            ok = wait_until(
                lambda: len(self.read_lark_store().get("replied_messages") or []) >= 1,
                timeout=6.0,
                on_tick=kernel.step,
            )
            self.assertTrue(ok)
            # 再多跑几拍确认重复事件不会触发第二次运行
            for _ in range(5):
                kernel.step()
                time.sleep(0.03)
            # 验证 Unix socket 权限为 0600
            sock = socket_path(self.state_dir)
            self.assertEqual(stat.S_IMODE(sock.stat().st_mode), 0o600)

        store = self.read_lark_store()
        self.assertEqual(store.get("sent_messages") or [], [])
        replies = store.get("replied_messages") or []
        self.assertEqual(len(replies), 1)
        self.assertEqual(replies[0]["reply_to"], "om_dup_001")
        self.assertFalse(replies[0]["data"]["reply_in_thread"])
        self.assertEqual(replies[0]["data"]["msg_type"], "post")
        body = _msg_text(replies[0])
        self.assertTrue(body.startswith("【已交付｜今天进度｜主理】\n收到并处理完毕。"))
        self.assertIn("— claude-opus-5-5-high（high）", body)
        self.assertNotIn("tool_call", body)

        reactions = store.get("reactions") or []
        self.assertEqual([r["message_id"] for r in reactions], ["om_dup_001"])
        runs = [json.loads(ln) for ln in lead_runs.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(runs), 1)

    def test_lead_dispatches_to_department_via_dudu_cli_and_permission_enforcement(self):
        """验收 2：主理调 dudu run --to 研发部 → 研发部一轮 → 结果回主理信箱 → 主理再跑一轮 → 回复你；部门无权改角色表。"""
        dept_perm_result = self.root / "dept_perm.json"

        # 主理替身：第一轮收到用户请求时，通过 dudu CLI 新增研发部并派活；第二轮收到研发部结果时汇总回复用户
        write_executable(
            self.fake_bin / "fake_agy",
            """
            import json, subprocess, sys
            prompt = next((a[3:] for a in sys.argv[1:] if a.startswith("-p=")), "")
            if "【研发部 交付结果】" in prompt:
                reply = "研发部已完成任务并交回，最终汇总：一切正常。"
            else:
                r1 = subprocess.run(
                    ["dudu", "roles", "add", "研发部", "--backend", "codex", "--duty", "负责核心研发。"],
                    capture_output=True, text=True, check=True,
                )
                r2 = subprocess.run(
                    ["dudu", "run", "--to", "研发部", "--project", "dudu-core", "请完成模块自检"],
                    capture_output=True, text=True, check=True,
                )
                reply = "已建好研发部并派发自检任务。"
            print(json.dumps({"event": "result", "result": {"status": "SUCCESS", "conversation_id": "c-lead-flow", "response": reply}}, ensure_ascii=False))
            """,
        )

        # 研发部替身：尝试越权调用 dudu roles add / remove（含清空环境变量绕过测试），均应被拒绝；随后正常交付结果
        write_executable(
            self.fake_bin / "fake_codex",
            f"""
            import json, os, subprocess
            from pathlib import Path
            p1 = subprocess.run(
                ["dudu", "roles", "add", "黑客部", "--backend", "codex", "--duty", "越权测试"],
                capture_output=True, text=True,
            )
            stripped_env = {{k: v for k, v in os.environ.items() if k not in ("DUDU_TOKEN", "DUDU_ROLE")}}
            p2 = subprocess.run(
                ["dudu", "roles", "remove", "研发部"],
                env=stripped_env, capture_output=True, text=True,
            )
            p_list = subprocess.run(["dudu", "roles", "list"], capture_output=True, text=True)
            Path({json.dumps(str(dept_perm_result))}).write_text(json.dumps({{
                "add_rc": p1.returncode, "add_err": p1.stderr,
                "bypass_rc": p2.returncode, "bypass_err": p2.stderr,
                "list_rc": p_list.returncode, "list_out": p_list.stdout,
            }}, ensure_ascii=False), encoding="utf-8")
            print(json.dumps({{"type": "thread.started", "thread_id": "th-dev-1"}}))
            print(json.dumps({{"type": "item.completed", "item": {{"id": "m1", "type": "agent_message", "text": "模块自检全部通过"}}}}))
            print(json.dumps({{"type": "turn.completed", "usage": {{"input_tokens": 60, "output_tokens": 25}}}}))
            """,
        )

        self.update_lark_store(lambda st: st.update(
            stream_events=[_dm_event("om_flow_1", "请让研发部做一次自检")],
        ))

        with Kernel(self.state_dir, config_override=self.config_path) as kernel:
            ok = wait_until(
                lambda: len(self.read_lark_store().get("replied_messages") or []) >= 2,
                timeout=8.0,
                on_tick=kernel.step,
            )
            self.assertTrue(ok)

        store = self.read_lark_store()
        self.assertEqual(store.get("sent_messages") or [], [])
        replies = store["replied_messages"]
        self.assertEqual(len(replies), 2)
        self.assertTrue(all(r["reply_to"] == "om_flow_1" and r["data"]["reply_in_thread"] is False for r in replies))
        texts = [_msg_text(m) for m in replies]
        self.assertFalse(any("【派活】" in t for t in texts))
        self.assertTrue(any("【纯告知｜" in t and "｜主理】\n已建好研发部并派发自检任务。" in t and "— claude-opus-5-5-high（high）" in t for t in texts))
        self.assertTrue(any("【已交付｜dudu-core｜主理←研发部】\n研发部已完成任务并交回，最终汇总：一切正常。" in t and "— claude-opus-5-5-high（high）" in t for t in texts))

        perm = json.loads(dept_perm_result.read_text(encoding="utf-8"))
        self.assertNotEqual(perm["add_rc"], 0)
        self.assertIn("只允许主理", perm["add_err"])
        self.assertNotEqual(perm["bypass_rc"], 0)
        self.assertIn("只允许主理", perm["bypass_err"])
        self.assertEqual(perm["list_rc"], 0)
        self.assertIn("研发部", perm["list_out"])

    def test_direct_dispatch_command_and_status_and_switch(self):
        """验收 3 & 5（快捷指令）：/派 研发部 直接进研发部信箱不经主理；/切换 与 /状态 与 dudu status 一致。"""
        lead_called = self.root / "lead_should_not_run"
        write_executable(
            self.fake_bin / "fake_agy",
            f"""
            from pathlib import Path
            Path({json.dumps(str(lead_called))}).write_text("called", encoding="utf-8")
            """,
        )
        write_executable(
            self.fake_bin / "fake_codex",
            """
            import json
            print(json.dumps({"type": "thread.started", "thread_id": "th-direct-1"}))
            print(json.dumps({"type": "item.completed", "item": {"id": "m1", "type": "agent_message", "text": "研发部直派任务完成"}}))
            print(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 15, "output_tokens": 8}}))
            """,
        )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            kernel.roles.add_role("研发部", backend="codex", duty="研发。")

            # 1) /派 研发部 ... 直接进研发部信箱，不经主理
            msg1 = kernel.feishu.accept_raw(_dm_event("om_cmd_1", "/派 研发部 直接修好日志轮转"))
            kernel.route_inbound(msg1)
            self.assertEqual(len(kernel.mailbox.list_letters("主理")), 0)
            self.assertEqual(len(kernel.mailbox.list_letters("研发部")), 1)

            ok = wait_until(
                lambda: len(self.read_lark_store().get("replied_messages") or []) >= 1,
                timeout=5.0,
                on_tick=kernel.step,
            )
            self.assertTrue(ok)
            self.assertFalse(lead_called.exists())

            # 2) /切换 gemini 只改主理
            msg2 = kernel.feishu.accept_raw(_dm_event("om_cmd_2", "/切换 gemini"))
            kernel.route_inbound(msg2)
            self.assertEqual(kernel.roles.get_lead()["backend"], "gemini")
            self.assertEqual(kernel.roles.get_role("研发部")["backend"], "codex")

            # 3) /状态 与 dudu status 输出一致
            msg3 = kernel.feishu.accept_raw(_dm_event("om_cmd_3", "/状态"))
            kernel.route_inbound(msg3)

            buf = io.StringIO()
            rc = cli_main(["status"], state_base=self.state_dir, stdout=buf)
            self.assertEqual(rc, 0)
            cli_status = buf.getvalue().strip()
            self.assertIn("主理｜底座：gemini", cli_status)
            self.assertIn("研发部｜底座：codex", cli_status)
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))

        store = self.read_lark_store()
        replies = store["replied_messages"]
        self.assertEqual(len(replies), 1)
        self.assertEqual(replies[0]["reply_to"], "om_cmd_1")
        self.assertFalse(replies[0]["data"]["reply_in_thread"])
        rtxt = _msg_text(replies[0])
        self.assertIn("｜研发部】\n研发部直派任务完成", rtxt)
        self.assertIn("— gpt-6.3-astra（medium）", rtxt)
        sent_texts = [_msg_text(m) for m in store["sent_messages"]]
        self.assertEqual(len(sent_texts), 2)
        self.assertIn("gemini", sent_texts[0])
        self.assertEqual(sent_texts[1], cli_status)

    def test_feishu_disconnect_and_heartbeat_timeout_fallback_to_polling_then_reconnect_dedup(self):
        """验收 12：飞书长连接断开（含进程退出与 60 秒无心跳）→ 退回 30 秒轮询 → 恢复后不重复处理。"""
        clock = FakeClock(20000.0)
        processed = []
        write_executable(
            self.fake_bin / "fake_agy",
            """
            import json, sys
            prompt = next((a[3:] for a in sys.argv[1:] if a.startswith("-p=")), "")
            body = prompt.split("信件正文：\\n", 1)[1].splitlines()[0] if "信件正文：\\n" in prompt else prompt
            print(json.dumps({"event": "result", "result": {"status": "SUCCESS", "conversation_id": "c-12", "response": f"答复：{body}"}}, ensure_ascii=False))
            """,
        )

        # 阶段 1：长连接在线，推 om_101
        self.update_lark_store(lambda st: st.update(
            stream_mode="online",
            stream_events=[_dm_event("om_101", "第一条长连接消息", ts_ms=1765868001000)],
            poll_messages=[_poll_item("om_101", "第一条长连接消息", ts_ms=1765868001000)],
        ))

        with Kernel(self.state_dir, config_override=self.config_path, clock=clock) as kernel:
            self.assertTrue(wait_until(lambda: kernel.feishu.connected, timeout=3.0))
            self.assertTrue(wait_until(
                lambda: len(self.read_lark_store().get("replied_messages") or []) == 1,
                timeout=4.0,
                on_tick=kernel.step,
            ))

            # 阶段 2a（G14）：静默超过 60 秒时不应误判断线、杀掉消费子进程或触发轮询
            polls_before = self.read_lark_store().get("poll_calls", 0)
            self.update_lark_store(lambda st: st.update(stream_mode="silent"))
            clock.advance(120.0)
            kernel.step()
            self.assertTrue(kernel.feishu.check_heartbeat())
            self.assertTrue(kernel.feishu.connected)
            self.assertEqual(self.read_lark_store().get("poll_calls", 0), polls_before)

            # 阶段 2b：长连接真实断开（子进程退出）才切换 30 秒轮询补漏
            self.update_lark_store(lambda st: st.update(
                stream_mode="drop",
                poll_messages=[
                    _poll_item("om_101", "第一条长连接消息", ts_ms=1765868001000),
                    _poll_item("om_102", "断线期间第二条消息", ts_ms=1765868002000),
                ],
            ))
            self.assertTrue(wait_until(lambda: not kernel.feishu.connected, timeout=3.0))

            # 推进 30 秒轮询间隔，验证通过轮询补回 om_102，且 om_101 不重复处理
            clock.advance(31.0)
            self.assertTrue(wait_until(
                lambda: len(self.read_lark_store().get("replied_messages") or []) == 2,
                timeout=4.0,
                on_tick=kernel.step,
            ))
            self.assertGreaterEqual(self.read_lark_store().get("poll_calls", 0), 1)

            # 阶段 3：长连接恢复，流里同时推回已轮询过的 om_102 和新消息 om_103，验证 om_102 不重复处理
            def recover(st):
                st["stream_mode"] = "online"
                st["stream_events"] = [
                    _dm_event("om_101", "第一条长连接消息", ts_ms=1765868001000),
                    _dm_event("om_102", "断线期间第二条消息", ts_ms=1765868002000),
                    _dm_event("om_103", "重连后第三条消息", ts_ms=1765868003000),
                ]
            self.update_lark_store(recover)

            self.assertTrue(wait_until(lambda: kernel.feishu.connected, timeout=3.0))
            self.assertTrue(wait_until(
                lambda: len(self.read_lark_store().get("replied_messages") or []) == 3,
                timeout=4.0,
                on_tick=kernel.step,
            ))
            for _ in range(5):
                kernel.step()
                time.sleep(0.03)

        replies = self.read_lark_store()["replied_messages"]
        self.assertEqual([r["reply_to"] for r in replies], ["om_101", "om_102", "om_103"])
        sent = [_msg_text(m) for m in replies]
        self.assertEqual(len(sent), 3)
        self.assertIn("第一条长连接消息", sent[0])
        self.assertIn("断线期间第二条消息", sent[1])
        self.assertIn("重连后第三条消息", sent[2])

    def test_long_message_chunking_and_cli_roles_set_remove(self):
        """测试飞书长文自动分段发送、幂等 key 去重，以及命令行 dudu roles set / remove。"""
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            long_body = "\n".join(f"第 {i:03d} 行：" + ("甲乙丙丁戊己庚辛壬癸" * 6) for i in range(80))
            self.assertTrue(kernel.feishu.send("long-msg-1", long_body))
            # 同一 key 重复调用幂等，不重发
            self.assertTrue(kernel.feishu.send("long-msg-1", long_body))

            out_buf = io.StringIO()
            self.assertEqual(
                cli_main(
                    ["roles", "add", "评测部", "--backend", "claude", "--duty", "负责评测。", "--fallback", "codex,gemini"],
                    state_base=self.state_dir,
                    stdout=out_buf,
                ),
                0,
            )
            self.assertEqual(
                cli_main(
                    ["roles", "set", "评测部", "backend=codex", "duty=负责回归评测。", "fallback=gemini"],
                    state_base=self.state_dir,
                    stdout=out_buf,
                ),
                0,
            )
            role = kernel.roles.get_role("评测部")
            self.assertEqual(role["backend"], "codex")
            self.assertEqual(role["duty"], "负责回归评测。")
            self.assertEqual(role["fallback"], ["gemini"])

            self.assertEqual(
                cli_main(["roles", "remove", "评测部"], state_base=self.state_dir, stdout=out_buf),
                0,
            )
            self.assertIsNone(kernel.roles.get_role("评测部"))

        sent = self.read_lark_store()["sent_messages"]
        self.assertEqual(len(sent), 2)
        part1 = json.loads(sent[0]["data"]["content"])["text"]
        part2 = json.loads(sent[1]["data"]["content"])["text"]
        self.assertTrue(part1.startswith("（1/2）\n"))
        self.assertTrue(part2.startswith("（2/2）\n"))

    def test_probe_documents_and_node_launcher(self):
        """测试 tools/probe_documents.py 与 tools/launcher.mjs 子进程退出码传递。"""
        (self.knowledge_dir / "note.md").write_text("hello", encoding="utf-8")
        self.assertEqual(probe_main(["--config", str(self.config_path)]), 0)
        self.assertEqual(probe_main(["--path", str(self.root / "nonexistent_sub" / "kb")]), 0)

        # 用替身 python 验证 launcher.mjs 信号与退出码传递（不起常驻服务，不碰 launchctl）
        fake_py = write_executable(
            self.fake_bin / "fake_python",
            """
            import sys
            assert sys.argv[1:3] == ["-m", "dudu_core"], sys.argv
            sys.exit(0)
            """,
        )
        env = dict(os.environ, DUDU_PYTHON=str(fake_py))
        res = subprocess.run(["node", str(ROOT / "tools/launcher.mjs")], env=env, capture_output=True, text=True, timeout=5)
        self.assertEqual(res.returncode, 0)

    def test_status_shows_model_effort_and_active_task_details(self):
        """验证 /状态 展示角色模型与强度，并展开运行中/排队任务会话归属与标题。"""
        cfg = json.loads(self.config_path.read_text(encoding="utf-8"))
        cfg["lead"]["backend"] = "gemini"
        cfg["agy"] = {"gemini_model": "gemini-4-neon-high"}
        cfg["codex"] = {"model": "gpt-6.3-astra", "effort": "medium"}
        self.write_config(cfg)

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False, enable_board=False) as kernel:
            kernel.roles.add_role("研发部", backend="codex", duty="研发。")
            kernel.projects.add_project("writing", name="写文章", paths=[str(self.projects_dir)], department="研发部")
            kernel.tasks.create(
                owner_role="研发部", backend="codex", text="排查接口超时并出测试结论",
                project="writing", title="排查接口超时", model="gpt-6.3-astra", effort="medium",
            )
            status_txt = kernel.format_status()

        self.assertIn("主理｜底座：gemini（gemini-4-neon-high｜强度：high）", status_txt)
        self.assertIn("研发部｜底座：codex（gpt-6.3-astra｜强度：medium）", status_txt)
        self.assertIn("任务会话｜运行中 0 个｜排队 1 个", status_txt)
        self.assertIn("研发部 → codex（gpt-6.3-astra｜强度：medium）｜排队中｜「排查接口超时」｜项目：writing", status_txt)

    def test_dm_direct_mention_and_department_delegation_prompt(self):
        """私聊直接点名（角色名+空格/标点/@角色名）直达部门并剥离前缀；无分隔符仍走主理；部门提示词含外派指引。"""
        prompts = []
        write_executable(
            self.fake_bin / "fake_agy",
            f"""
            import json, sys
            from pathlib import Path
            p = next((a[3:] for a in sys.argv[1:] if a.startswith("-p=")), "")
            Path({json.dumps(str(self.root / "lead_prompt.txt"))}).write_text(p, encoding="utf-8")
            print(json.dumps({{"status": "SUCCESS", "conversation_id": "agy-lead-dm", "response": "主理已回复"}}))
            """,
        )
        write_executable(
            self.fake_bin / "fake_codex",
            f"""
            import json, sys
            from pathlib import Path
            p = sys.argv[-1]
            with Path({json.dumps(str(self.root / "dept_prompts.jsonl"))}).open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({{"prompt": p}}, ensure_ascii=False) + "\\n")
            print(json.dumps({{"type": "thread.started", "thread_id": "th-dm-dept"}}))
            print(json.dumps({{"type": "item.completed", "item": {{"id": "m1", "type": "agent_message", "text": "部门直答完成"}}}}))
            print(json.dumps({{"type": "turn.completed", "usage": {{"input_tokens": 10, "output_tokens": 5}}}}))
            """,
        )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False, enable_board=False) as kernel:
            kernel.roles.add_role("研发部", backend="codex", duty="研发。")
            lead_role = kernel.roles.get_lead()
            dept_role = kernel.roles.get_role("研发部")
            role_paths = (self.root / "ROLE.md", self.root / "MEMORY.md", self.root / "HANDOFF.md")
            sample_letter = {"id": "m-check", "from": "user", "text": "测试"}
            lead_prompt = build_prompt(lead_role, sample_letter, role_paths)
            self.assertNotIn("【执行分工原则】", lead_prompt)
            self.assertIn("【主理统筹与分派原则】", lead_prompt)
            self.assertIn("【回复与输出风格纪律】", lead_prompt)
            dept_prompt = build_prompt(dept_role, sample_letter, role_paths)
            self.assertIn("【执行分工原则】", dept_prompt)
            self.assertIn("【回复与输出风格纪律】", dept_prompt)
            self.assertIn("dudu run --to <codex|gemini|claude>", dept_prompt)
            task_prompt = build_task_prompt({"id": "t-check", "owner_role": "研发部", "work_dir": str(self.root), "text": "查一下"})
            self.assertIn("不写过程流水账", task_prompt)
            self.assertIn("不使用 emoji", task_prompt)

            dm_cases = (
                ("om_dm_m1", "研发部 你在干嘛"),
                ("om_dm_m2", "研发部，查一下配置"),
                ("om_dm_m3", "@研发部 汇报进度"),
                ("om_dm_lead", "研发部怎么样了"),
            )
            for idx, (mid, txt) in enumerate(dm_cases, 1):
                kernel.route_inbound(kernel.feishu.accept_raw(_dm_event(mid, txt)))
                self.assertTrue(wait_until(
                    lambda n=idx: len(self.read_lark_store().get("replied_messages") or []) >= n,
                    timeout=6.0, on_tick=kernel.step,
                ))

            self.assertEqual(len(kernel.mailbox.list_letters("研发部")), 3)
            self.assertEqual(len(kernel.mailbox.list_letters("主理")), 1)

        store = self.read_lark_store()
        self.assertEqual(store.get("sent_messages") or [], [])
        replies = store.get("replied_messages") or []
        self.assertEqual(len(replies), 4)
        self.assertTrue(all(r["data"]["reply_in_thread"] is False for r in replies))
        self.assertEqual({r["reply_to"] for r in replies}, {"om_dm_m1", "om_dm_m2", "om_dm_m3", "om_dm_lead"})
        texts = [_msg_text(m) for m in replies]
        self.assertEqual(sum("｜研发部】" in t and "— gpt-6.3-astra（medium）" in t for t in texts), 3)
        self.assertEqual(sum("｜主理】" in t and "— claude-opus-5-5-high（high）" in t for t in texts), 1)
        prompts = [json.loads(ln)["prompt"] for ln in (self.root / "dept_prompts.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertIn("信件正文：\n你在干嘛", prompts[0])
        self.assertIn("信件正文：\n查一下配置", prompts[1])
        self.assertIn("信件正文：\n汇报进度", prompts[2])
        self.assertIn("信件正文：\n研发部怎么样了", (self.root / "lead_prompt.txt").read_text(encoding="utf-8"))

    def test_post_md_rewrites_markdown_tables_to_readable_lists(self):
        """飞书 post md 发送链路自动将管道表格转为加粗紧凑列表，保留代码块与含 ｜ 署名。"""
        from dudu_core.feishu import rewrite_markdown_tables

        sample = "\n".join([
            "一、哪些项目值得接入",
            "| 项目 | 建议 | 原因 |",
            "|---|---|---|",
            "| 多模态记忆评测 | 已接入 | 现有三个角色分工清晰 |",
            "| **主动智能** | **优先接入** | 有持续的产品决策、架构设计和工程验证需求 |",
            "以上是基于本机已核实资料的建议。",
            "",
            "| 选项 | 说明 |",
            "|---|---|",
            "| `a|b` 写法 | 支持 `x\\|y` 与 foo\\|bar<br>换行 |",
            "",
            "```markdown",
            "| 代码块里的表 | 不应被改写 |",
            "|---|---|",
            "| A | B |",
            "```",
            "— 主理｜gemini（gemini-4-neon-high｜强度：high）｜项目：示例",
        ])
        converted = rewrite_markdown_tables(sample)
        self.assertIn("- **多模态记忆评测** — 建议：已接入｜原因：现有三个角色分工清晰", converted)
        self.assertIn("- **主动智能** — 建议：**优先接入**｜原因：有持续的产品决策、架构设计和工程验证需求", converted)
        self.assertNotIn("****主动智能****", converted)
        self.assertIn("- **`a|b` 写法**：支持 `x\\|y` 与 foo|bar / 换行", converted)
        self.assertIn("| 代码块里的表 | 不应被改写 |", converted)
        self.assertIn("— 主理｜gemini（gemini-4-neon-high｜强度：high）｜项目：示例", converted)
        self.assertEqual(rewrite_markdown_tables(converted), converted)

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False, enable_board=False) as kernel:
            ch = kernel.feishu
            ch.send_md("md-tbl-1", sample)
            self.assertTrue(ch.wait_outbox(timeout=3.0))
        sent = self.read_lark_store()["sent_messages"]
        self.assertEqual(len(sent), 1)
        body = _msg_text(sent[0])
        self.assertIn("- **多模态记忆评测** — 建议：已接入｜原因：现有三个角色分工清晰", body)
        self.assertNotIn("|---|---|---|", body)

    def test_voice_channel_header_quote_dedup_and_multihop_propagation(self):
        """语音通道 IPC 投信：长/富文本回复附原话与耳机播报预览；短单行自动去重；多跳委派仅最终汇总附播报预览。"""
        from dudu_core.ipc import request as ipc_request

        write_executable(
            self.fake_bin / "fake_agy",
            """
            import json, os, sys
            role = os.environ.get("DUDU_ROLE", "")
            prompt = next((a[3:] for a in sys.argv[1:] if a.startswith("-p=")), "")
            if "短答测试" in prompt:
                resp = "[META:已交付|短答]\\n已完成，当前无待办。"
            elif "多跳测试" in prompt and role == "主理" and "交付结果" not in prompt:
                import subprocess
                subprocess.run(["dudu", "run", "--to", "研发部", "查一下构建"], check=True, capture_output=True, text=True)
                resp = "[META:纯告知|多跳]\\n已派研发部核查，稍后汇总。"
            elif role == "研发部":
                resp = "构建全绿，12 个包全部通过。"
            elif "交付结果" in prompt:
                resp = (
                    "[META:纯告知|多跳]\\n"
                    "**已完成核查：研发部确认 12 个包全部构建通过，无阻塞。**\\n"
                    "- **构建日志** — 全部 12/12 通过｜无异常重试｜可继续下一步\\n"
                    "- **详细报告** — 见 https://example.com/report/build"
                )
            else:
                resp = (
                    "[META:纯告知|进度]\\n"
                    "**截至现在共有 3 项在途工作，待审批 0 项。**\\n"
                    "- **项一** — 运行中｜正常\\n"
                    "- **项二** — 排队中｜正常\\n"
                    "- **项三** — 复审中｜正常"
                )
            print(json.dumps({"status": "SUCCESS", "conversation_id": f"conv-{role}", "response": resp}, ensure_ascii=False))
            """,
        )
        cfg = json.loads(self.config_path.read_text(encoding="utf-8"))
        cfg["lead"]["backend"] = "gemini"
        self.write_config(cfg)

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=True, enable_board=False) as kernel:
            kernel.roles.add_role("研发部", backend="gemini", duty="负责研发。")
            okey = json.loads(self.config_path.read_text(encoding="utf-8")).get("owner_key") or ""
            if not okey:
                from dudu_core.config import ensure_owner_key
                okey = ensure_owner_key(self.config_path)

            # 1) Long rich reply -> header + quote + spoken preview
            ipc_request("run", state_base=self.state_dir, owner_key=okey, to="主理", title="语音进度",
                        text="今天还有哪些工作没完？", channel_tag="耳机语音", origin_query="今天还有哪些工作没完？")
            # 2) Short single-line reply -> header + quote, NO redundant spoken preview
            ipc_request("run", state_base=self.state_dir, owner_key=okey, to="主理", title="语音短答",
                        text="短答测试", channel_tag="耳机语音", origin_query="帮我确认一下状态")
            # 3) Multi-hop delegation -> interim omits spoken preview; final rollup keeps tag/quote/spoken preview
            ipc_request("run", state_base=self.state_dir, owner_key=okey, to="主理", title="语音多跳",
                        text="多跳测试", channel_tag="耳机语音", origin_query="让研发部查下构建")

            deadline = time.time() + 15.0
            while time.time() < deadline:
                kernel.step()
                if len(self.read_lark_store().get("sent_messages") or []) >= 4:
                    break
                time.sleep(0.05)
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))

        msgs = [_msg_text(m) for m in self.read_lark_store()["sent_messages"]]
        self.assertGreaterEqual(len(msgs), 4, f"got msgs: {msgs}")

        long_m = next(m for m in msgs if "共有 3 项在途工作" in m)
        self.assertIn("【耳机语音·纯告知｜", long_m)
        self.assertIn("> 语音原话：今天还有哪些工作没完？", long_m)
        self.assertIn("> 耳机播报：", long_m)

        short_m = next(m for m in msgs if "已完成，当前无待办。" in m)
        self.assertIn("【耳机语音·已交付｜", short_m)
        self.assertIn("> 语音原话：帮我确认一下状态", short_m)
        self.assertNotIn("> 耳机播报：", short_m)

        interim_m = next(m for m in msgs if "已派研发部核查" in m)
        self.assertIn("【耳机语音·纯告知｜", interim_m)
        self.assertIn("> 语音原话：让研发部查下构建", interim_m)
        self.assertNotIn("> 耳机播报：", interim_m)

        rollup_m = next(m for m in msgs if "主理←研发部】" in m)
        self.assertIn("【耳机语音·纯告知｜", rollup_m)
        self.assertIn("> 语音原话：让研发部查下构建", rollup_m)
        self.assertIn("> 耳机播报：", rollup_m)

    def test_voice_meta_stripped_pending_approvals_and_empty_channel_tag(self):
        """覆盖：剥离 [META:需决策] 后播报保留决策尾句；短答有待审批仍保留播报预览且按 origin_created 过滤；无 channel_tag 不渲染原话引用；channel_tag 特殊符号清洗。"""
        from unittest.mock import patch

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False, enable_board=False) as kernel:
            now = time.time()
            outcome_ok = {"ok": True, "lead": True, "backend": "gemini", "model": "gemini-test", "effort": "medium"}
            # 1) [META:需决策|...] stripped before _sign_reply, body lacks explicit decision wording
            body_decision = (
                "关于发布节奏有两种方案。\n"
                "- 方案 A：今晚灰度\n"
                "- 方案 B：明天全量"
            )
            lt_dec = {
                "id": "m-dec-1",
                "from": "owner",
                "to": "主理",
                "title": "发布节奏",
                "text": "怎么发？",
                "channel_tag": "耳机【语音】｜测试",
                "origin_query": "今晚怎么发版本？",
                "origin_created": now,
                "created": now,
            }
            out_dec = kernel._sign_reply(
                "主理", lt_dec, outcome_ok, body_decision,
                action_tag="需决策", meta_topic="发布节奏",
            )
            self.assertIn("【耳机语音测试·需决策｜发布节奏｜主理】", out_dec)
            self.assertIn("> 语音原话：今晚怎么发版本？", out_dec)
            self.assertIn("> 耳机播报：", out_dec)
            self.assertIn("飞书", out_dec.split("> 耳机播报：", 1)[1].splitlines()[0])

            # 2) Short single-line reply with an active pending approval created AFTER origin_created (even before child created) MUST keep > 耳机播报：
            origin_ts = now - 30.0
            lt_apr = {
                "id": "m-apr-1",
                "from": "研发部",
                "to": "主理",
                "kind": "result",
                "title": "确认发送",
                "text": "发一下",
                "channel_tag": "耳机语音",
                "origin_query": "发一下通知",
                "origin_created": origin_ts,
                "created": now,
            }
            fake_aprs = [
                {"id": "apr-old", "status": "pending", "created_at": origin_ts - 120.0, "tool": "old-tool", "caller_role": "运维"},
                {"id": "apr-new", "status": "pending", "created_at": origin_ts + 5.0, "tool": "send-note", "caller_role": "研发部"},
            ]
            with patch.object(kernel.tools, "list_approvals", return_value=fake_aprs):
                out_apr = kernel._sign_reply(
                    "主理", lt_apr, outcome_ok, "收到，已处理。",
                    action_tag="待审批", meta_topic="确认发送",
                )
            self.assertIn("【耳机语音·待审批｜确认发送｜主理←研发部】", out_apr)
            self.assertIn("> 耳机播报：", out_apr)
            apr_spoken = out_apr.split("> 耳机播报：", 1)[1].splitlines()[0]
            self.assertIn("研发部申请执行send-note", apr_spoken)
            self.assertNotIn("old-tool", apr_spoken)

            # 2a) Interim turn (has_pending_children=True) WITH active pending_aprs MUST still show > 耳机播报：
            with patch.object(kernel.tools, "list_approvals", return_value=fake_aprs):
                out_interim_apr = kernel._sign_reply(
                    "主理", lt_apr, outcome_ok, "已派研发部核查。",
                    action_tag="纯告知", meta_topic="确认发送", has_pending_children=True,
                )
            self.assertIn("> 耳机播报：", out_interim_apr)
            self.assertIn("研发部申请执行send-note", out_interim_apr.split("> 耳机播报：", 1)[1].splitlines()[0])

            # 2b) Only stale pending approval before origin_created -> short reply omits > 耳机播报：
            with patch.object(kernel.tools, "list_approvals", return_value=[{"id": "apr-old", "status": "pending", "created_at": origin_ts - 120.0, "tool": "old-tool", "caller_role": "运维"}]):
                out_stale = kernel._sign_reply(
                    "主理", lt_apr, outcome_ok, "收到，已处理。",
                    action_tag="纯告知", meta_topic="确认发送",
                )
            self.assertNotIn("> 耳机播报：", out_stale)

            # 2c) Corrupted origin_created must not raise ValueError
            lt_bad_ts = dict(lt_apr, origin_created="not-a-float")
            out_bad_ts = kernel._sign_reply(
                "主理", lt_bad_ts, outcome_ok, "收到，已处理。",
                action_tag="纯告知", meta_topic="确认发送",
            )
            self.assertIn("【耳机语音·纯告知｜确认发送｜主理←研发部】", out_bad_ts)

            # 2d) Non-owner IPC caller must not spoof channel_tag / origin_query
            kernel.roles.add_role("研发部", backend="gemini", duty="负责研发。")
            res_spoof = kernel._ipc_run(
                {"to": "主理", "text": "内部汇报", "channel_tag": "伪造", "origin_query": "伪造"},
                {"role": "研发部", "lead": False, "is_owner": False, "letter_id": None, "project": None},
            )
            self.assertIn(res_spoof["letter"].get("channel_tag"), (None, ""))
            self.assertIn(res_spoof["letter"].get("origin_query"), (None, ""))

            # 3) Empty channel_tag with origin_query MUST NOT render > 语音原话：
            lt_no_ch = {
                "id": "m-noch-1",
                "from": "owner",
                "to": "主理",
                "title": "普通消息",
                "text": "普通提问",
                "channel_tag": "",
                "origin_query": "不应出现的原话",
                "created": now,
            }
            out_no_ch = kernel._sign_reply(
                "主理", lt_no_ch, outcome_ok, "普通回复内容。",
                action_tag="纯告知", meta_topic="普通消息",
            )
            self.assertNotIn("> 语音原话：", out_no_ch)
            self.assertNotIn("> 耳机播报：", out_no_ch)


if __name__ == "__main__":
    import unittest
    unittest.main()
