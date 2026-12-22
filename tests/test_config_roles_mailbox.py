"""配置容错、角色表增删改、信箱优先级/并发/串行与内核重启恢复测试。

覆盖验收项：4、7、10、11 及 config 读坏回退。
"""
import json
import threading
import time
import unittest
from pathlib import Path

from dudu_core.config import load_config
from dudu_core.loop import Kernel
from dudu_core.mailbox import Mailbox
from dudu_core.roles import RoleError, RoleStore
from tests.helpers import IsolatedDuduTestCase, wait_until, write_executable


class TestConfigRolesMailbox(IsolatedDuduTestCase):
    def test_config_corrupted_falls_back_to_last_good(self):
        cfg1 = dict(self.default_cfg, max_parallel=7)
        self.write_config(cfg1)
        loaded = load_config()
        self.assertEqual(loaded["max_parallel"], 7)

        # 写坏配置文件，应自动沿用上一份能读的（max_parallel=7），而非退回默认值 12
        self.config_path.write_text("{bad json!!!", encoding="utf-8")
        recovered = load_config()
        self.assertEqual(recovered["max_parallel"], 7)
        self.assertEqual(recovered["owner"]["open_id"], "ou_owner_test")

    def test_role_add_keep_existing_files_and_remove_transfers_unprocessed(self):
        """验收 11：角色新增建三份文件（已存在不覆盖）；删除时未处理的信转主理，三份文件不删。"""
        roles = RoleStore(self.state_dir, config_override=self.config_path)
        mailbox = Mailbox(self.state_dir)
        lead = roles.ensure_lead()

        # 预先为「研发部」放一份已有 MEMORY.md，验证新增时不覆盖既有文件
        dev_files_dir = self.knowledge_dir / "智能体协作" / "子代理" / "研发部"
        dev_files_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        existing_memory = "# 长期记忆\n- 既有部门关键记忆，严禁覆盖\n"
        (dev_files_dir / "MEMORY.md").write_text(existing_memory, encoding="utf-8")

        added = roles.add_role("研发部", backend="codex", duty="负责代码实现与评审。")
        self.assertEqual(added["files"], str(dev_files_dir))
        self.assertTrue((dev_files_dir / "ROLE.md").is_file())
        self.assertTrue((dev_files_dir / "HANDOFF.md").is_file())
        self.assertEqual((dev_files_dir / "MEMORY.md").read_text(encoding="utf-8"), existing_memory)

        # 投两封未处理信和一封已完成信
        l1 = mailbox.enqueue("研发部", "未处理任务一", sender="主理")
        l2 = mailbox.enqueue("研发部", "未处理任务二", sender="user")
        l3 = mailbox.enqueue("研发部", "已完成任务", sender="主理")
        mailbox.complete("研发部", l3["id"], "早已完成")

        # 主理不允许被删除
        with self.assertRaises(RoleError):
            roles.remove_role(lead["name"], mailbox=mailbox)

        victim, transferred = roles.remove_role("研发部", mailbox=mailbox)
        self.assertEqual(victim["name"], "研发部")
        self.assertEqual({item["id"] for item in transferred}, {l1["id"], l2["id"]})
        self.assertIsNone(roles.get_role("研发部"))

        lead_queued = mailbox.list_letters(lead["name"], statuses=("queued",))
        self.assertEqual({item["id"] for item in lead_queued}, {l1["id"], l2["id"]})
        # 三份文件全部保留不删
        self.assertTrue((dev_files_dir / "ROLE.md").is_file())
        self.assertTrue((dev_files_dir / "MEMORY.md").is_file())
        self.assertTrue((dev_files_dir / "HANDOFF.md").is_file())

    def test_switch_decoupling_between_lead_and_departments(self):
        """验收 7：/切换 gemini 只改主理，部门底座和会话不变；部门 set backend= 只改该部门。"""
        roles = RoleStore(self.state_dir, config_override=self.config_path)
        lead = roles.ensure_lead()
        dev = roles.add_role("研发部", backend="codex", duty="负责研发。")

        roles.update_session(lead["name"], expected_backend="claude", expected_generation=0, session="sess-lead-1", session_rounds=3)
        roles.update_session(dev["name"], expected_backend="codex", expected_generation=0, session="sess-dev-1", session_rounds=5)

        roles.switch_lead_backend("gemini")
        lead_after = roles.get_lead()
        dev_after = roles.get_role("研发部")
        self.assertEqual(lead_after["backend"], "gemini")
        self.assertIsNone(lead_after["session"])
        self.assertEqual(lead_after["generation"], 1)
        self.assertEqual(dev_after["backend"], "codex")
        self.assertEqual(dev_after["session"], "sess-dev-1")
        self.assertEqual(dev_after["generation"], 0)

        roles.set_role("研发部", backend="deepseek")
        lead_after2 = roles.get_lead()
        dev_after2 = roles.get_role("研发部")
        self.assertEqual(dev_after2["backend"], "deepseek")
        self.assertIsNone(dev_after2["session"])
        self.assertEqual(dev_after2["generation"], 1)
        self.assertEqual(lead_after2["backend"], "gemini")
        self.assertEqual(lead_after2["generation"], 1)

    def test_user_dm_priority_in_lead_mailbox(self):
        """你的私聊进主理信箱时排最前。"""
        mailbox = Mailbox(self.state_dir)
        internal1 = mailbox.enqueue("主理", "研发部结果汇报", sender="研发部", kind="result")
        time.sleep(0.002)
        notice1 = mailbox.enqueue("主理", "系统切换通知", sender="system", kind="notice")
        time.sleep(0.002)
        user_dm = mailbox.enqueue("主理", "用户的紧急私聊", sender="user", kind="task")

        claimed1 = mailbox.claim_next("主理", run_id="run-1")
        self.assertEqual(claimed1["id"], user_dm["id"])
        # 同一角色正在跑一轮时，claim_next 返回 None
        self.assertIsNone(mailbox.claim_next("主理", run_id="run-2"))
        mailbox.complete("主理", claimed1["id"], "已回复用户")

        claimed2 = mailbox.claim_next("主理", run_id="run-2")
        self.assertEqual(claimed2["id"], internal1["id"])
        mailbox.complete("主理", claimed2["id"], "已阅")

        claimed3 = mailbox.claim_next("主理", run_id="run-3")
        self.assertEqual(claimed3["id"], notice1["id"])

    def test_same_role_serial_different_roles_parallel_and_max_parallel_queueing(self):
        """验收 4：同一角色两封信串行，不同角色并行；超过并发上限排队，不判失败。"""
        cfg = dict(self.default_cfg, max_parallel=2)
        self.write_config(cfg)

        trace_log = self.root / "trace.jsonl"
        write_executable(
            self.fake_bin / "fake_codex",
            f"""
            import json, os, sys, time
            from pathlib import Path
            log = Path({json.dumps(str(trace_log))})
            role = os.environ.get("DUDU_ROLE", "?")
            now_s = time.time()
            with log.open("a", encoding="utf-8") as f:
                f.write(json.dumps({{"ev": "start", "role": role, "t": now_s}}) + "\\n")
            time.sleep(0.18)
            now_e = time.time()
            with log.open("a", encoding="utf-8") as f:
                f.write(json.dumps({{"ev": "end", "role": role, "t": now_e}}) + "\\n")
            print(json.dumps({{"type": "thread.started", "thread_id": f"th-{{role}}"}}))
            print(json.dumps({{"type": "item.completed", "item": {{"id": "m1", "type": "agent_message", "text": f"{{role}}完成"}}}}))
            print(json.dumps({{"type": "turn.completed", "usage": {{"input_tokens": 10, "output_tokens": 5}}}}))
            """,
        )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False) as kernel:
            for rname in ("研发部", "测试部", "审计部"):
                kernel.roles.add_role(rname, backend="codex", duty=f"{rname}职责。")
            # 研发部连投 2 封（测同角色串行），测试部、审计部各投 1 封（总计 3 个角色 > max_parallel=2）
            l_dev1 = kernel.mailbox.enqueue("研发部", "研发任务1", sender="user")
            l_dev2 = kernel.mailbox.enqueue("研发部", "研发任务2", sender="user")
            l_qa1 = kernel.mailbox.enqueue("测试部", "测试任务1", sender="user")
            l_aud1 = kernel.mailbox.enqueue("审计部", "审计任务1", sender="user")

            peak_active = 0

            def tick():
                nonlocal peak_active
                kernel.step()
                peak_active = max(peak_active, kernel.active_count())

            ok = wait_until(
                lambda: all(
                    kernel.mailbox.get_letter(r, lid)["status"] == "done"
                    for r, lid in (("研发部", l_dev1["id"]), ("研发部", l_dev2["id"]), ("测试部", l_qa1["id"]), ("审计部", l_aud1["id"]))
                ),
                timeout=6.0,
                on_tick=tick,
            )
            self.assertTrue(ok)
            self.assertEqual(peak_active, 2)

        events = [json.loads(line) for line in trace_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        dev_starts = [e["t"] for e in events if e["role"] == "研发部" and e["ev"] == "start"]
        dev_ends = [e["t"] for e in events if e["role"] == "研发部" and e["ev"] == "end"]
        self.assertEqual(len(dev_starts), 2)
        # 同一角色（研发部）第二轮开始时间必须不早于第一轮结束时间
        self.assertGreaterEqual(dev_starts[1], dev_ends[0] - 0.005)

        # 不同角色（研发部第一轮与测试部第一轮）应并行重叠
        qa_start = next(e["t"] for e in events if e["role"] == "测试部" and e["ev"] == "start")
        self.assertLess(qa_start, dev_ends[0])

    def test_restart_preserves_state_and_treats_running_as_stalled(self):
        """验收 10：内核重启后信箱和角色表不丢；上次正在跑的那轮按卡住处理。"""
        call_log = self.root / "restart_calls.jsonl"
        write_executable(
            self.fake_bin / "fake_agy",
            f"""
            import json, sys
            from pathlib import Path
            args = sys.argv[1:]
            session = args[args.index("-r") + 1] if "-r" in args else None
            prompt = next((a[3:] for a in args if a.startswith("-p=")), "")
            with Path({json.dumps(str(call_log))}).open("a", encoding="utf-8") as f:
                f.write(json.dumps({{"session": session, "prompt": prompt}}, ensure_ascii=False) + "\\n")
            print(json.dumps({{
                "event": "result",
                "result": {{
                    "status": "SUCCESS",
                    "conversation_id": session or "conv-new",
                    "response": "从中断处恢复完成",
                    "usage": {{"input_tokens": 50, "output_tokens": 20}}
                }}
            }}, ensure_ascii=False))
            """,
        )

        roles1 = RoleStore(self.state_dir, config_override=self.config_path)
        roles1.ensure_lead()
        roles1.add_role("研发部", backend="claude", duty="负责代码。", fallback=["codex"])
        roles1.update_session("研发部", expected_backend="claude", expected_generation=0, session="conv-before-crash", session_rounds=2)

        mb1 = Mailbox(self.state_dir)
        l_running = mb1.enqueue("研发部", "崩溃前正在跑的任务", sender="user")
        l_queued = mb1.enqueue("研发部", "崩溃前排队的任务", sender="user")
        claimed = mb1.claim_next("研发部", run_id="run-crashed-1")
        self.assertEqual(claimed["id"], l_running["id"])
        self.assertEqual(mb1.get_letter("研发部", l_running["id"])["status"], "running")

        # 模拟进程崩溃重启：新建 Kernel 实例扫描恢复
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False) as kernel2:
            self.assertEqual(len(kernel2.recovered_letters), 1)
            self.assertEqual(kernel2.recovered_letters[0]["id"], l_running["id"])
            self.assertEqual(kernel2.roles.get_role("研发部")["session"], "conv-before-crash")

            ok = wait_until(
                lambda: (
                    kernel2.mailbox.get_letter("研发部", l_running["id"])["status"] == "done"
                    and kernel2.mailbox.get_letter("研发部", l_queued["id"])["status"] == "done"
                ),
                timeout=5.0,
                on_tick=kernel2.step,
            )
            self.assertTrue(ok)

        calls = [json.loads(line) for line in call_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(calls), 2)
        # 第一封（崩溃前在跑）按卡住重试：续原会话且带「上一轮卡住被中断，请从中断处继续」
        self.assertEqual(calls[0]["session"], "conv-before-crash")
        self.assertIn("上一轮卡住被中断，请从中断处继续", calls[0]["prompt"])
        # 第二封正常排队执行，不含中断重试前缀
        self.assertNotIn("上一轮卡住被中断", calls[1]["prompt"])


if __name__ == "__main__":
    unittest.main()
