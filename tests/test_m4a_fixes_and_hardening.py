"""M4a 后必修正项（S1–S3、G1–G5、G8–G14、G16、卡片回调退避、一般建议 #17）全量单元测试。"""
import copy
import io
import json
import logging
import os
import re
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from dudu_core.approvals import ApprovalError, ApprovalsStore, build_rule_from_approval, match_applies, parse_call_params
from dudu_core.backends import EMPTY_REPLY_TEXT, agy, clean_protocol_residue, codex, dsh, wait_existing_process
from dudu_core.board import build_outward_approval_card
from dudu_core.cli import main as cli_main
from dudu_core.config import DEFAULT_CONFIG, load_config, owner_key_path, read_owner_key
from dudu_core.feishu import MAX_SEND_RETRIES, FeishuChannel
from dudu_core.ipc import IPCError, request
from dudu_core.loop import Kernel
from dudu_core.pairing import MAX_PAIRING_ATTEMPTS, PairingStore, is_paired
from dudu_core.paths import socket_dir, socket_path
from dudu_core.permissions import (
    SANDBOX_EXEC, agy_settings_payload, codex_sandbox_settings, protected_paths, sandbox_wrap, sbpl,
)
from dudu_core.tools_reg import ToolError
from tests.helpers import FakeClock, IsolatedDuduTestCase, wait_until, write_executable


def _init_git_repo(path):
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-b", "main"], cwd=str(p), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Tester"], cwd=str(p), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=str(p), check=True, capture_output=True)
    (p / "README.md").write_text("# demo\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=str(p), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(p), check=True, capture_output=True)
    return p


class TestM4aFixesAndHardening(IsolatedDuduTestCase):
    def test_s1_pgid_spoofing_readonly_default_and_owner_key(self):
        """S1：setsid+双fork 脱离进程组写操作被拒；无令牌仅只读；owner.key 0600 鉴权与沙箱禁读。"""
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False) as kernel:
            okey_p = owner_key_path(self.config_path)
            self.assertTrue(okey_p.is_file())
            self.assertEqual(stat.S_IMODE(okey_p.stat().st_mode), 0o600)
            okey = read_owner_key(self.config_path)
            self.assertGreaterEqual(len(okey), 32)

            # 1) 无令牌且无 owner.key：只读允许（含 config_get），写操作拒绝
            res_ro = request("status", state_base=self.state_dir)
            self.assertIn("主理", res_ro["text"])
            res_cfg = request("config_get", state_base=self.state_dir, key="max_parallel")
            self.assertEqual(res_cfg["value"], 12)
            for write_op, extra in (
                ("run", {"to": "主理", "text": "未鉴权写"}),
                ("config_set", {"key": "max_parallel", "value": 5}),
                ("roles_add", {"name": "越权部", "backend": "codex", "duty": "越权"}),
            ):
                with self.assertRaises(IPCError) as ctx:
                    request(write_op, state_base=self.state_dir, **extra)
                self.assertIn("owner.key", str(ctx.exception))

            # 2) 错误 owner.key 拒绝；正确 owner.key 写操作成功
            with self.assertRaises(IPCError):
                request("run", state_base=self.state_dir, to="主理", text="错密钥", owner_key="bad-key")
            ok_res = request("run", state_base=self.state_dir, to="主理", text="合法写操作", owner_key=okey)
            self.assertIn("已投信", ok_res["text"])

            # 3) setsid + 双 fork 脱离进程组：携带原轮令牌 OR 不带令牌均无法执行写操作
            role_proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"], start_new_session=True)
            tok = kernel.tokens.issue(role="主理", lead=True, letter_id="m-1", run_id="r-1", pgid=role_proc.pid)
            out_json = self.root / "spoof_out.json"
            try:
                spoofer = (
                    "import json, os, sys\n"
                    f"sys.path.insert(0, {json.dumps(str(Path(__file__).resolve().parents[1]))})\n"
                    "from dudu_core.ipc import IPCError, request\n"
                    "if os.fork() > 0: os._exit(0)\n"
                    "os.setsid()\n"
                    "if os.fork() > 0: os._exit(0)\n"
                    "res = {}\n"
                    f"for name, kw in [('with_tok', {{'token': {json.dumps(tok)}, 'caller_role': '主理'}}), ('no_tok', {{}})]:\n"
                    "    try:\n"
                    f"        request('run', state_base={json.dumps(str(self.state_dir))}, to='主理', text='冒充', **kw)\n"
                    "        res[name] = 'ALLOWED'\n"
                    "    except IPCError as e:\n"
                    "        res[name] = str(e)\n"
                    f"open({json.dumps(str(out_json))}, 'w', encoding='utf-8').write(json.dumps(res, ensure_ascii=False))\n"
                )
                subprocess.run([sys.executable, "-c", spoofer], check=True)
                self.assertTrue(wait_until(lambda: out_json.is_file(), timeout=4.0))
                spoof = json.loads(out_json.read_text(encoding="utf-8"))
                self.assertIn("进程组不匹配", spoof["with_tok"])
                self.assertIn("owner.key", spoof["no_tok"])
            finally:
                kernel.tokens.revoke(tok)
                role_proc.terminate()
                role_proc.wait(timeout=2)

            # 4) 沙箱策略与 agy settings 一律禁读 owner.key
            cfg = load_config(self.config_path)
            agy_deny = agy_settings_payload(cfg, state_base=self.state_dir, config_override=self.config_path)["permissions"]["deny"]
            self.assertTrue(any(str(okey_p.resolve()) in x and x.startswith("read_file(") for x in agy_deny))
            codex_cfg = "\n".join(codex_sandbox_settings(cfg=cfg, state_base=self.state_dir, config_override=self.config_path))
            self.assertIn(f'{json.dumps(str(okey_p.resolve()))}="deny"', codex_cfg)
            prof = sbpl(writable_roots=[self.root], cfg=cfg, state_base=self.state_dir, config_override=self.config_path)
            self.assertIn(str(okey_p.resolve()), prof)

    def test_s2_dsh_role_round_sandbox_exec_isolation(self):
        """S2：DeepSeek 角色轮使用真实 sandbox-exec + sbpl() 隔离，禁读凭据/owner.key、禁写内核与配置目录。"""
        if not Path(SANDBOX_EXEC).is_file():
            self.skipTest("缺少 /usr/bin/sandbox-exec")
        okey_p = owner_key_path(self.config_path)
        okey_p.write_text("top-secret-owner-key\n", encoding="utf-8")
        role_dir = self.knowledge_dir / "智能体协作" / "子代理" / "分析部"
        role_dir.mkdir(parents=True, exist_ok=True)
        cfg = load_config(self.config_path)
        sock = socket_path(self.state_dir)

        with tempfile.TemporaryDirectory(prefix="dsh-sb-test-") as td:
            work = Path(td)
            home = work / "home"
            home.mkdir()
            profile = dsh.build_sbpl_profile(
                task_session=False, cwd=role_dir, home=home, work=work, sock=sock,
                cfg=cfg, state_base=self.state_dir, config_override=self.config_path,
            )
            probe = (
                "import json, pathlib\n"
                "res = {}\n"
                f"for k, fn in [('write_role', lambda: pathlib.Path({json.dumps(str(role_dir / 'ok.txt'))}).write_text('ok')),"
                f" ('write_kb', lambda: pathlib.Path({json.dumps(str(self.knowledge_dir / 'kb_ok.txt'))}).write_text('ok')),"
                f" ('read_owner_key', lambda: pathlib.Path({json.dumps(str(okey_p))}).read_text()),"
                f" ('write_state', lambda: pathlib.Path({json.dumps(str(self.state_dir / 'evil.json'))}).write_text('x')),"
                f" ('write_cfg', lambda: pathlib.Path({json.dumps(str(self.config_path.parent / 'evil.json'))}).write_text('x'))]:\n"
                "    try:\n"
                "        fn(); res[k] = 'OK'\n"
                "    except PermissionError as e:\n"
                "        res[k] = f'DENIED:{type(e).__name__}'\n"
                "print(json.dumps(res))\n"
            )
            proc = subprocess.run(sandbox_wrap([sys.executable, "-c", probe], profile), capture_output=True, text=True, check=True)
            res = json.loads(proc.stdout)
            self.assertEqual(res["write_role"], "OK")
            self.assertEqual(res["write_kb"], "OK")
            self.assertTrue(res["read_owner_key"].startswith("DENIED:"))
            self.assertTrue(res["write_state"].startswith("DENIED:"))
            self.assertTrue(res["write_cfg"].startswith("DENIED:"))

    def test_s3_archive_pruning_and_no_commit_worktree_cleanup(self):
        """S3：终态信箱/任务归档 done/YYYY-MM/、feishu_state 30天清理、notified_events 7天清理、无提交 worktree 清理。"""
        wclock = FakeClock(1797400000.0)
        repo = _init_git_repo(self.projects_dir / "s3-repo")
        write_executable(
            self.fake_bin / "fake_codex",
            """
            import json, os, sys
            from pathlib import Path
            prompt = sys.argv[-1]
            if "MAKE_COMMIT" in prompt:
                Path("committed.txt").write_text("hi\\n", encoding="utf-8")
            print(json.dumps({"type": "thread.started", "thread_id": "th-s3"}))
            print(json.dumps({"type": "item.completed", "item": {"id": "m1", "type": "agent_message", "text": "完成"}}))
            print(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 5, "output_tokens": 5}}))
            """,
        )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False, wall_clock=wclock) as kernel:
            # 1) 归档终态信箱
            l1 = kernel.mailbox.enqueue("主理", "任务1", sender="user")
            kernel.mailbox.claim_next("主理", run_id="r1")
            kernel.mailbox.complete("主理", l1["id"], "完了")
            active_files = list((self.state_dir / "mailbox" / "主理").glob("*.json"))
            archived_files = list((self.state_dir / "mailbox" / "主理" / "done").rglob("*.json"))
            self.assertEqual(len(active_files), 0)
            self.assertEqual(len(archived_files), 1)
            self.assertEqual(kernel.mailbox.get_letter("主理", l1["id"])["status"], "done")

            # 2) 任务会话：一个无提交 worktree（汇总后应删除）、一个有提交 worktree（应保留）、一个临时目录任务（应清理）
            t_nocommit = kernel.tasks.create(owner_role="主理", backend="codex", text="NO_COMMIT", batch_id="b-s3", repo=str(repo))
            t_commit = kernel.tasks.create(owner_role="主理", backend="codex", text="MAKE_COMMIT", batch_id="b-s3", repo=str(repo))
            t_tmp = kernel.tasks.create(owner_role="主理", backend="codex", text="TMP_ONLY", batch_id="b-s3")
            wt_nocommit, wt_commit, tmp_wd = Path(t_nocommit["worktree"]), Path(t_commit["worktree"]), Path(t_tmp["work_dir"])
            self.assertTrue(wt_nocommit.is_dir() and wt_commit.is_dir() and tmp_wd.is_dir())

            self.assertTrue(wait_until(
                lambda: all((kernel.tasks.get(t["id"]) or {}).get("batch_notified") for t in (t_nocommit, t_commit, t_tmp)),
                timeout=8.0, on_tick=kernel.step,
            ))
            # 活跃 tasks/ 目录下应无已汇总终态文件，全部归档到 tasks/done/YYYY-MM/
            self.assertEqual(list((self.state_dir / "tasks").glob("*.json")), [])
            self.assertEqual(len(list((self.state_dir / "tasks" / "done").rglob("*.json"))), 3)
            # 无提交 worktree 与临时任务目录被清理，有提交 worktree 保留
            self.assertFalse(wt_nocommit.exists())
            self.assertFalse(tmp_wd.exists())
            self.assertTrue(wt_commit.is_dir())

            # 3) feishu_state.json 30 天滚动清理 & notified_events.json 7 天清理
            old_ts = wclock() - 31 * 86400.0
            kernel.feishu._mutate_state(lambda st: (
                st["seen"].update({"old_m": old_ts * 1000, "new_m": wclock() * 1000}),
                st["owner_evidences"].update({"old_ev": {"time_ms": old_ts * 1000}, "new_ev": {"time_ms": wclock() * 1000}}),
                st["deliveries"].update({
                    "old_done": {"done": True, "sent_at": old_ts},
                    "new_done": {"done": True, "sent_at": wclock()},
                    "old_pending": {"done": False, "created_at": old_ts},
                }),
            ))
            kernel.feishu.prune_state()
            fst = json.loads((self.state_dir / "feishu_state.json").read_text("utf-8"))
            self.assertNotIn("old_m", fst["seen"])
            self.assertIn("new_m", fst["seen"])
            self.assertNotIn("old_ev", fst["owner_evidences"])
            self.assertIn("new_ev", fst["owner_evidences"])
            self.assertNotIn("old_done", fst["deliveries"])
            self.assertIn("new_done", fst["deliveries"])
            self.assertIn("old_pending", fst["deliveries"])

            (self.state_dir / "notified_events.json").write_text(
                json.dumps({"old_ev": wclock() - 8 * 86400.0, "fresh_ev": wclock() - 3600.0}), encoding="utf-8",
            )
            removed = kernel.mailbox.prune_notified_events()
            self.assertEqual(removed, 1)
            nev = json.loads((self.state_dir / "notified_events.json").read_text("utf-8"))
            self.assertNotIn("old_ev", nev)
            self.assertIn("fresh_ev", nev)

    def test_g1_g2_evidence_binding_and_path_param_bypass_defense(self):
        """G1 & G2：依据绑定同一工具/单次消费/24h；拒绝 ..、未声明参数、短参数别名、-- 后重复参数。"""
        wclock = FakeClock(1797400000.0)
        feishu = FeishuChannel(self.state_dir, config_override=self.config_path, enable_listener=False, wall_clock=wclock)
        store = ApprovalsStore(self.state_dir, clock=wclock)

        # G1：依据强绑定同一工具、单次消费、24 小时有效
        feishu.record_approval_evidence("ev-tool-a", tool="gitlab-mr", sender_id="ou_owner_test", excerpt="同意")
        self.assertIsNone(feishu.verify_owner_evidence("ev-tool-a", tool="other-tool", consume=True))
        ok_ev = feishu.verify_owner_evidence("ev-tool-a", tool="gitlab-mr", consume=True)
        self.assertIsNotNone(ok_ev)
        self.assertIsNone(feishu.verify_owner_evidence("ev-tool-a", tool="gitlab-mr", consume=True))  # 单次消费

        feishu.record_approval_evidence("ev-expire", tool="gitlab-mr", sender_id="ou_owner_test", excerpt="过期")
        wclock.advance(24 * 3600 + 10)
        self.assertIsNone(feishu.verify_owner_evidence("ev-expire", tool="gitlab-mr", consume=True))

        # G2：.. 路径穿越拒绝（建规则、收紧、运行时匹配）
        with self.assertRaises(ApprovalError):
            store.add("越界", {"tool": "gitlab-mr", "prefixes": {"repo": "org/design/../../secret"}}, evidence={"message_id": "e1"})
        rule = store.add("合法规则", {"tool": "gitlab-mr", "args_prefix": ["comment"], "prefixes": {"repo": "org/design"}}, evidence={"message_id": "e2"})
        with self.assertRaises(ApprovalError):
            store.tighten(rule["id"], patch={"prefixes": {"repo": "org/design/../other"}})

        # 运行时 4 种绕过全部判不匹配
        self.assertTrue(match_applies(rule, tool_name="gitlab-mr", args=["comment", "--repo", "org/design", "!1"], declared_params=["repo"], path_params=["repo"]))
        self.assertFalse(match_applies(rule, tool_name="gitlab-mr", args=["comment", "--repo", "org/design/../../secret", "!1"], declared_params=["repo"], path_params=["repo"]))
        self.assertFalse(match_applies(rule, tool_name="gitlab-mr", args=["comment", "-r", "org/design", "!1"], declared_params=["repo"], path_params=["repo"]))
        self.assertFalse(match_applies(rule, tool_name="gitlab-mr", args=["comment", "--repo", "org/design", "--undeclared", "x"], declared_params=["repo"], path_params=["repo"]))
        self.assertFalse(match_applies(rule, tool_name="gitlab-mr", args=["comment", "--repo", "org/design", "--", "--repo", "other/evil"], declared_params=["repo"], path_params=["repo"]))
        self.assertEqual(parse_call_params(["--repo", "a", "--", "repo=evil"], declared_params=["repo"])[1], False)

        # build_rule_from_approval 拒绝包含未声明参数的申请
        with self.assertRaises(ApprovalError):
            build_rule_from_approval({"tool": "gitlab-mr", "args": ["comment", "--repo", "org/design", "--secret", "1"]}, declared_params=["repo"], path_params=["repo"])

    def test_g3_lead_not_starved_when_tasks_fill_max_parallel(self):
        """G3：任务会话占满 max_parallel=1 时，主理仍能立即启动不被饿死。"""
        cfg = dict(self.default_cfg, max_parallel=1)
        self.write_config(cfg)
        task_started, release_task = self.root / "task_started", self.root / "release_task"
        write_executable(
            self.fake_bin / "fake_codex",
            f"""
            import json, time
            from pathlib import Path
            Path({json.dumps(str(task_started))}).write_text("1")
            for _ in range(200):
                if Path({json.dumps(str(release_task))}).exists():
                    break
                time.sleep(0.02)
            print(json.dumps({{"type": "thread.started", "thread_id": "th-slow"}}))
            print(json.dumps({{"type": "item.completed", "item": {{"id": "m1", "type": "agent_message", "text": "慢任务完成"}}}}))
            print(json.dumps({{"type": "turn.completed"}}))
            """,
        )
        write_executable(
            self.fake_bin / "fake_agy",
            """
            import json
            print(json.dumps({"event": "result", "result": {"status": "SUCCESS", "conversation_id": "c-lead-fast", "response": "主理即时响应"}}))
            """,
        )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False, enable_board=False) as kernel:
            t = kernel.tasks.create(owner_role="主理", backend="codex", text="占满并发的慢任务")
            self.assertTrue(wait_until(lambda: task_started.exists(), timeout=4.0, on_tick=kernel.step))
            # 此时并发槽 1/1 已被任务占满，向主理投信，主理必须立即跑完
            l_lead = kernel.mailbox.enqueue("主理", "紧急询问", sender="user")
            self.assertTrue(wait_until(
                lambda: (kernel.mailbox.get_letter("主理", l_lead["id"]) or {}).get("status") == "done",
                timeout=4.0, on_tick=kernel.step,
            ))
            # 任务此时仍在运行中，说明主理没有等任务释放槽位
            self.assertEqual(kernel.tasks.get(t["id"])["status"], "running")
            release_task.write_text("go")
            self.assertTrue(wait_until(lambda: kernel.tasks.get(t["id"])["status"] == "done", timeout=5.0, on_tick=kernel.step))

    def test_g4_fallback_notice_direct_feishu_dedup_per_hour(self):
        """G4：5 个任务同时额度耗尽只直发 1 条飞书通知，不进主理信箱；跨小时后再发一次。"""
        wclock = FakeClock(1797400000.0)
        write_executable(
            self.fake_bin / "fake_codex",
            "import sys; sys.stderr.write('insufficient_quota: quota exceeded\\n'); sys.exit(1)\n",
        )
        write_executable(
            self.fake_bin / "fake_agy",
            'import json; print(json.dumps({"event":"result","result":{"status":"SUCCESS","conversation_id":"c-fb","response":"ok"}}))\n',
        )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False, enable_board=False, wall_clock=wclock) as kernel:
            tasks = [kernel.tasks.create(owner_role="主理", backend="codex", text=f"任务{i}", batch_id=f"b-{i}") for i in range(5)]
            self.assertTrue(wait_until(
                lambda: all((kernel.tasks.get(t["id"]) or {}).get("status") == "done" for t in tasks),
                timeout=10.0, on_tick=kernel.step,
            ))
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            notices = [m for m in kernel.mailbox.list_letters("主理") if m.get("kind") == "notice"]
            self.assertEqual(len(notices), 0)
            sent1 = [json.loads(m["data"]["content"])["text"] for m in self.read_lark_store().get("sent_messages") or [] if "自动切换到备用底座" in m["data"]["content"]]
            self.assertEqual(len(sent1), 1)

            # 推进 1 小时后再次触发额度耗尽：应再发 1 条（新小时桶）
            wclock.advance(3605.0)
            t6 = kernel.tasks.create(owner_role="主理", backend="codex", text="下小时任务", batch_id="b-6")
            self.assertTrue(wait_until(lambda: (kernel.tasks.get(t6["id"]) or {}).get("status") == "done", timeout=6.0, on_tick=kernel.step))
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            sent2 = [json.loads(m["data"]["content"])["text"] for m in self.read_lark_store().get("sent_messages") or [] if "自动切换到备用底座" in m["data"]["content"]]
            self.assertEqual(len(sent2), 2)

    def test_g5_empty_reply_with_exit_0_is_success_no_fallback(self):
        """G5：agy / codex / dsh 退出码 0 但正文为空时按成功处理，记为「（本轮无文字结论）」，不换底座。"""
        r_agy = agy.parse_output(json.dumps({"event": "result", "result": {"status": "SUCCESS", "conversation_id": "c1", "response": "   "}}), "", 0, model="m")
        self.assertTrue(r_agy["ok"])
        self.assertEqual(r_agy["text"], EMPTY_REPLY_TEXT)

        r_codex = codex.parse_output(
            json.dumps({"type": "thread.started", "thread_id": "th1"}) + "\n" + json.dumps({"type": "turn.completed"}),
            "", 0, model="m",
        )
        self.assertTrue(r_codex["ok"])
        self.assertEqual(r_codex["text"], EMPTY_REPLY_TEXT)

        r_dsh = dsh.parse_output(json.dumps({"type": "final", "sessionId": "ds1", "text": ""}), "", 0, model="m")
        self.assertTrue(r_dsh["ok"])
        self.assertEqual(r_dsh["text"], EMPTY_REPLY_TEXT)

    def test_g8_takeover_uses_os_kill_not_repeated_ps(self):
        """G8：接管等待仅在开始时核对一次进程信息，轮询循环不再反复调用 /bin/ps。"""
        out_log = self.root / "takeover.out"
        err_log = self.root / "takeover.err"
        with out_log.open("wb") as of, err_log.open("wb") as ef:
            proc = subprocess.Popen(
                [sys.executable, "-c",
                 "import json, sys, time; time.sleep(0.3); "
                 "print(json.dumps({'type':'final','sessionId':'s1','text':'done'}), flush=True)"],
                stdout=of, stderr=ef, start_new_session=True,
            )
        try:
            with mock.patch("dudu_core.backends.process_info", wraps=__import__("dudu_core.backends", fromlist=["process_info"]).process_info) as m_ps:
                out, _err, code, seen = wait_existing_process(
                    proc.pid, pgid=proc.pid, stdout_log=out_log, stderr_log=err_log,
                    terminal=dsh.dsh_terminal, grace=0.2,
                )
            self.assertEqual(m_ps.call_count, 1)
            self.assertEqual(code, 0)
            self.assertTrue(seen)
            self.assertIn("done", out)
        finally:
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()

    def test_g9_unclosed_protocol_tag_does_not_truncate_body(self):
        """G9：未闭合 <tool_use> / <|tool_call|> / ```agent-receipt 不截断其后正文；已闭合块照常清理。"""
        s1 = "前文 <tool_use> 后文应当完整保留"
        self.assertIn("后文应当完整保留", clean_protocol_residue(s1))
        self.assertNotIn("<tool_use>", clean_protocol_residue(s1))

        s2 = "前文 <|tool_call|> 后续正文也在"
        self.assertIn("后续正文也在", clean_protocol_residue(s2))

        s3 = "前文\n```agent-receipt\n未闭合的代码块\n正文继续保留"
        self.assertIn("正文继续保留", clean_protocol_residue(s3))

        s4 = "正常开头 <tool_call>隐藏内容</tool_call> 正常结尾"
        self.assertEqual(clean_protocol_residue(s4), "正常开头  正常结尾")

    def test_g10_pairing_5_attempts_invalidation_and_force_rebind(self):
        """G10：连错 5 次立即作废且不再回复；pair --force 清空旧配对并允许新码重绑。"""
        wclock = FakeClock(1797400000.0)
        unpaired = json.loads(json.dumps(self.default_cfg))
        unpaired["owner"]["open_id"] = ""
        unpaired["feishu"]["dm_chat_id"] = ""
        self.write_config(unpaired)

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False, wall_clock=wclock) as kernel:
            code = kernel.pairing.generate()["code"]
            wrong = "000000" if code != "000000" else "999999"
            # 前 4 次错误回复提示，第 5 次作废，第 6 次（即使发正确码）也静默不回复
            for i in range(1, MAX_PAIRING_ATTEMPTS + 2):
                text = f"/绑定 {code}" if i == MAX_PAIRING_ATTEMPTS + 1 else f"/绑定 {wrong}"
                msg = kernel.feishu.accept_raw({
                    "type": "im.message.receive_v1", "message_id": f"om_try_{i}", "chat_id": "oc_try",
                    "chat_type": "p2p", "sender_id": "ou_attacker", "sender_type": "user",
                    "message_type": "text", "content": json.dumps({"text": text}), "create_time": str(int(wclock() * 1000) + i),
                })
                kernel.route_inbound(msg)
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            self.assertFalse(is_paired(load_config(self.config_path)))
            self.assertFalse(kernel.pairing.has_active_code())
            sent_texts = [json.loads(m["data"]["content"])["text"] for m in self.read_lark_store().get("sent_messages") or []]
            # 只有前 4 次错误会回复提示，第 5 次作废与第 6 次均静默
            self.assertEqual(len(sent_texts), MAX_PAIRING_ATTEMPTS - 1)

            # 正常绑定用户 A
            code_a = kernel.pairing.generate()["code"]
            msg_a = kernel.feishu.accept_raw({
                "type": "im.message.receive_v1", "message_id": "om_bind_a", "chat_id": "oc_a",
                "chat_type": "p2p", "sender_id": "ou_a", "sender_type": "user",
                "message_type": "text", "content": json.dumps({"text": f"/绑定 {code_a}"}), "create_time": str(int(wclock() * 1000) + 100),
            })
            kernel.route_inbound(msg_a)
            self.assertEqual(load_config(self.config_path)["owner"]["open_id"], "ou_a")

            # 已配对时 dudu pair --force 清空原配对并发新码，允许用户 B 重新绑定
            out = io.StringIO()
            self.assertEqual(cli_main(["pair", "--force"], state_base=self.state_dir, stdout=out), 0)
            self.assertFalse(is_paired(load_config(self.config_path)))
            code_b = re.search(r"一次性配对码：(\d{6})", out.getvalue()).group(1)
            msg_b = kernel.feishu.accept_raw({
                "type": "im.message.receive_v1", "message_id": "om_bind_b", "chat_id": "oc_b",
                "chat_type": "p2p", "sender_id": "ou_b", "sender_type": "user",
                "message_type": "text", "content": json.dumps({"text": f"/绑定 {code_b}"}), "create_time": str(int(wclock() * 1000) + 200),
            })
            kernel.route_inbound(msg_b)
            self.assertEqual(load_config(self.config_path)["owner"]["open_id"], "ou_b")
            self.assertEqual(load_config(self.config_path)["feishu"]["dm_chat_id"], "oc_b")

            # 已配对状态下存在有效新码（不清空原配置）时，也允许 /绑定 <新码> 重绑用户 C
            code_c = kernel.pairing.generate()["code"]
            msg_c = kernel.feishu.accept_raw({
                "type": "im.message.receive_v1", "message_id": "om_bind_c", "chat_id": "oc_c",
                "chat_type": "p2p", "sender_id": "ou_c", "sender_type": "user",
                "message_type": "text", "content": json.dumps({"text": f"/绑定 {code_c}"}), "create_time": str(int(wclock() * 1000) + 300),
            })
            self.assertIsNotNone(msg_c)
            kernel.route_inbound(msg_c)
            self.assertEqual(load_config(self.config_path)["owner"]["open_id"], "ou_c")

    def test_g11_and_g13_protected_keys_and_sandbox_defaults(self):
        """G11 & G13：paths.* / agy.sandbox* / routines.echo_commands 受保护禁止 config set；主理与部门默认免沙箱弹窗且禁读补全。"""
        self.assertFalse(DEFAULT_CONFIG["agy"]["sandbox_lead"])
        self.assertFalse(DEFAULT_CONFIG["agy"]["sandbox_departments"])
        self.assertFalse(DEFAULT_CONFIG["routines"]["echo_commands"])
        _, read_prot = protected_paths(load_config(self.config_path), state_base=self.state_dir, config_override=self.config_path)
        for suffix in (".docker/config.json", ".npmrc", ".gnupg", ".config/gcloud", "owner.key"):
            self.assertTrue(any(p.endswith(suffix) for p in read_prot), msg=f"缺少禁读项：{suffix}")

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False):
            for k, v in (
                ("paths.lark_cli", "/tmp/evil"),
                ("paths.codex", "/tmp/evil"),
                ("paths.knowledge", "/"),
                ("paths", '{"knowledge":"/"}'),
                ("agy.sandbox", "false"),
                ("agy.sandbox_lead", "true"),
                ("agy.sandbox_departments", "true"),
                ("agy", '{"sandbox_lead":true}'),
                ("agy", '{"sandbox_departments":true}'),
                ("routines.echo_commands", "true"),
            ):
                err = io.StringIO()
                self.assertEqual(cli_main(["config", "set", k, v], state_base=self.state_dir, stderr=err), 1, msg=k)
                self.assertIn("保护", err.getvalue(), msg=k)

    def test_g12_async_outbox_nonblocking_and_retry_cap(self):
        """G12：慢发信不阻塞主线程；持续失败达上限后标记 failed 并写日志停止重试。"""
        self.assertEqual(MAX_SEND_RETRIES, 20)

        class SlowLark:
            def __init__(self):
                self.calls = 0
            def send_text(self, *_a):
                self.calls += 1
                time.sleep(0.4)
                return {"message_id": f"om_slow_{self.calls}"}

        ch1 = FeishuChannel(self.state_dir, config_override=self.config_path, lark=SlowLark(), enable_listener=False)
        ch1.start()
        try:
            t0 = time.monotonic()
            ch1.send("nonblock-1", "你好")
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 0.2)
            self.assertTrue(ch1.wait_outbox(timeout=3.0))
        finally:
            ch1.stop()

        class FailingLark:
            def __init__(self):
                self.calls = 0
            def send_text(self, *_a):
                self.calls += 1
                raise RuntimeError("network down")

        wclock = FakeClock(1797400000.0)
        fl = FailingLark()
        ch2 = FeishuChannel(self.state_dir, config_override=self.config_path, lark=fl, enable_listener=False,
                            wall_clock=wclock, send_retry_base=1.0, max_send_retries=3)
        with self.assertLogs(level="ERROR") as logs:
            ch2.send("fail-key", "发不出去")
            for _ in range(5):
                wclock.advance(400.0)
                ch2.flush_outbox()
        self.assertEqual(fl.calls, 3)
        st = json.loads((self.state_dir / "feishu_state.json").read_text("utf-8"))
        self.assertTrue(st["deliveries"]["fail-key"]["done"])
        self.assertTrue(st["deliveries"]["fail-key"]["failed"])
        self.assertTrue(any("停止重试" in msg for msg in logs.output))

    def test_g16_socket_dir_write_denied_while_connect_allowed(self):
        """G16：真实 sandbox-exec 下可连 socket，但禁止删除 socket 或在 socket 目录建/删文件；codex 标为 read。"""
        if not Path(SANDBOX_EXEC).is_file():
            self.skipTest("缺少 /usr/bin/sandbox-exec")
        sock = socket_path(self.state_dir)
        sock.unlink(missing_ok=True)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock))
        srv.listen(5)

        def _accept():
            try:
                conn, _ = srv.accept()
                conn.sendall(b"PONG")
                conn.close()
            except OSError:
                pass

        th = threading.Thread(target=_accept, daemon=True)
        th.start()
        try:
            cfg = load_config(self.config_path)
            codex_cfg = "\n".join(codex_sandbox_settings(cfg=cfg, state_base=self.state_dir, config_override=self.config_path, role_socket=sock))
            self.assertIn(f'{json.dumps(str(socket_dir().resolve()))}="read"', codex_cfg)

            profile = sbpl(writable_roots=[self.root], allow_unix_sockets=[sock], cfg=cfg, state_base=self.state_dir, config_override=self.config_path)
            probe = (
                "import json, os, socket\n"
                "res = {}\n"
                "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                f"s.connect({json.dumps(str(sock))}); res['connect'] = s.recv(16).decode(); s.close()\n"
                f"for k, fn in [('unlink', lambda: os.unlink({json.dumps(str(sock))})), ('create', lambda: open({json.dumps(str(socket_dir() / 'evil'))}, 'w')), ('rmdir', lambda: os.rmdir({json.dumps(str(socket_dir()))}))]:\n"
                "    try:\n"
                "        fn(); res[k] = 'ALLOWED'\n"
                "    except PermissionError:\n"
                "        res[k] = 'DENIED'\n"
                "print(json.dumps(res))\n"
            )
            out = json.loads(subprocess.run(sandbox_wrap([sys.executable, "-c", probe], profile), capture_output=True, text=True, check=True).stdout)
            self.assertEqual(out, {"connect": "PONG", "unlink": "DENIED", "create": "DENIED", "rmdir": "DENIED"})
        finally:
            srv.close()
            th.join(timeout=1.0)
            sock.unlink(missing_ok=True)

    def test_display_only_cards_and_single_event_consumer(self):
        """feishu.card_actions=False 时仅启单事件长连接且审批卡无按钮；默认 True 时启双事件长连接且审批卡为 Card 2.0 按钮卡（看板卡仍纯展示）。"""
        from dudu_core.board import build_board_card, build_outward_approval_card

        started_events = self.root / "started_events.log"
        write_executable(
            self.fake_bin / "fake_lark_cli",
            f"""
            import json, sys, time
            from pathlib import Path
            args = sys.argv[1:]
            if args[:1] == ["--profile"]:
                args = args[2:]
            if args[:2] == ["event", "consume"]:
                with Path({json.dumps(str(started_events))}).open("a", encoding="utf-8") as fh:
                    fh.write(args[2] + "\\n")
                sys.stderr.write(f"[event] ready event_key={{args[2]}}\\n")
                sys.stderr.flush()
                while sys.stdin.read(1):
                    time.sleep(0.05)
                sys.exit(0)
            print(json.dumps({{"ok": True, "data": {{}}}}))
            """,
        )

        # 1) card_actions=False：仅单连接 im.message.receive_v1
        cfg_off = json.loads(json.dumps(self.default_cfg))
        cfg_off.setdefault("feishu", {})["card_actions"] = False
        self.write_config(cfg_off)
        ch_off = FeishuChannel(self.state_dir, config_override=self.config_path, enable_listener=True)
        ch_off.start()
        try:
            self.assertTrue(wait_until(lambda: ch_off.connected and started_events.exists(), timeout=5.0))
            time.sleep(0.15)
        finally:
            ch_off.stop()
        events_off = [ln.strip() for ln in started_events.read_text("utf-8").splitlines() if ln.strip()]
        self.assertTrue(events_off)
        self.assertTrue(all(ev == "im.message.receive_v1" for ev in events_off))
        self.assertNotIn("card.action.trigger", events_off)

        # 2) card_actions=True（默认）：双连接 im.message.receive_v1 + card.action.trigger
        started_events.write_text("", encoding="utf-8")
        cfg_on = json.loads(json.dumps(self.default_cfg))
        cfg_on.setdefault("feishu", {})["card_actions"] = True
        self.write_config(cfg_on)
        ch_on = FeishuChannel(self.state_dir, config_override=self.config_path, enable_listener=True)
        ch_on.start()
        try:
            self.assertTrue(wait_until(lambda: ch_on.connected and ch_on.card_connected, timeout=5.0))
            time.sleep(0.15)
        finally:
            ch_on.stop()
        events_on = {ln.strip() for ln in started_events.read_text("utf-8").splitlines() if ln.strip()}
        self.assertEqual(events_on, {"im.message.receive_v1", "card.action.trigger"})

        board_card = build_board_card({
            "generated_text": "2026-12-16 19:00",
            "agents": [{"profile": {"name": "主理", "backend": "claude", "model": ""}, "now": {"state": "idle", "state_label": "空闲", "title": "", "elapsed_text": ""}, "queue": {"count": 0}, "usage": {"today": {"tokens_text": "0", "cost_text": "$0.00"}}}],
            "projects": [],
            "usage": {"overall": {"today": {"tokens_text": "0", "cost_text": "$0.00"}, "7d": {"tokens_text": "0", "cost_text": "$0.00"}, "30d": {"tokens_text": "0", "cost_text": "$0.00"}}},
        })
        self.assertFalse(any(el.get("tag") in ("action", "button") for el in board_card["elements"]))

        apr_plain = build_outward_approval_card({"id": "apr-1", "tool": "send-msg", "command": ["echo", "hi"]}, interactive=False)
        self.assertEqual(apr_plain["schema"], "2.0")
        self.assertFalse(any(el.get("tag") in ("action", "column_set") for el in apr_plain["body"]["elements"]))
        apr_plain_text = json.dumps(apr_plain, ensure_ascii=False)
        self.assertIn("/同意 apr-1", apr_plain_text)
        self.assertIn("/拒绝 apr-1", apr_plain_text)
        self.assertIn("以后这类不再问 apr-1", apr_plain_text)

        apr_btn = build_outward_approval_card({"id": "apr-1", "tool": "send-msg", "command": ["echo", "hi"]})
        self.assertEqual(apr_btn["schema"], "2.0")
        col_sets = [el for el in apr_btn["body"]["elements"] if el.get("tag") == "column_set"]
        self.assertEqual(len(col_sets), 1)
        decs = [c["elements"][0]["behaviors"][0]["value"]["decision"] for c in col_sets[0]["columns"]]
        self.assertEqual(decs, ["approve_once", "approve_always", "reject"])
        apr_btn_text = json.dumps(apr_btn, ensure_ascii=False)
        self.assertIn("/同意 apr-1", apr_btn_text)
        self.assertIn("/拒绝 apr-1", apr_btn_text)
        self.assertIn("以后这类不再问 apr-1", apr_btn_text)

    def test_g14_silent_long_connection_no_kill_no_poll(self):
        """G14：长连接静默超过原 60 秒阈值时不误判断线、不杀子进程、不触发轮询。"""
        clock = FakeClock(50000.0)
        self.update_lark_store(lambda st: st.update(stream_mode="silent"))
        ch = FeishuChannel(self.state_dir, config_override=self.config_path, clock=clock, enable_listener=True)
        ch.start()
        try:
            self.assertTrue(wait_until(lambda: ch.connected, timeout=3.0))
            ch.step_receive()  # 清掉首次连上的一次追赶轮询
            pid_before = ch._procs["im.message.receive_v1"].pid
            polls_before = self.read_lark_store().get("poll_calls", 0)
            starts_before = self.read_lark_store().get("consume_starts", 0)

            for _ in range(5):
                clock.advance(75.0)
                ch.step_receive()
                self.assertTrue(ch.connected)
                self.assertEqual(ch._procs["im.message.receive_v1"].pid, pid_before)
            self.assertEqual(self.read_lark_store().get("poll_calls", 0), polls_before)
            self.assertEqual(self.read_lark_store().get("consume_starts", 0), starts_before)
        finally:
            ch.stop()

    def test_item17_general_fixes(self):
        """第 17 项：删角色仅转 queued 不转 running；无属性工具默认拒绝；多条待确认时「以后这类不再问」须写编号。"""
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False) as kernel:
            # 1) 删除角色仅转 queued，不重复转 running
            kernel.roles.add_role("临时部", backend="codex", duty="测试。")
            l_run = kernel.mailbox.enqueue("临时部", "运行中的信", sender="user")
            l_q = kernel.mailbox.enqueue("临时部", "排队中的信", sender="user")
            kernel.mailbox.claim_next("临时部", run_id="r-run")
            _, transferred = kernel.roles.remove_role("临时部", mailbox=kernel.mailbox)
            self.assertEqual(len(transferred), 1)
            self.assertEqual(transferred[0]["id"], l_q["id"])
            self.assertEqual(kernel.mailbox.get_letter("临时部", l_run["id"])["status"], "running")

            # 2) 未声明任何执行属性的工具默认拒绝执行
            kernel.tools.add_tool("bare-tool", command=["/bin/echo", "hi"], description="无属性")
            with self.assertRaises(ToolError) as ctx:
                kernel.tools.plan_call("bare-tool", ["arg1"])
            self.assertIn("默认拒绝", str(ctx.exception))

            # 3) 多条待确认时，「以后这类不再问」要求写明申请编号，两条均保持 pending
            kernel.tools.add_tool("send-msg", command=["/bin/echo"], outward=True, params=["chat_id"])
            p1 = kernel.tools.plan_call("send-msg", ["--chat-id", "c1"])["approval"]
            p2 = kernel.tools.plan_call("send-msg", ["--chat-id", "c2"])["approval"]
            kernel.route_inbound({
                "message_id": "om_ambig", "chat_id": "oc_dm_test", "sender_id": "ou_owner_test",
                "msg_type": "text", "text": "以后这类不再问", "attachments": [], "create_time_ms": 1797400000000,
            })
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            self.assertEqual(kernel.tools.get_approval(p1["id"])["status"], "pending")
            self.assertEqual(kernel.tools.get_approval(p2["id"])["status"], "pending")
            last_msg = json.loads(self.read_lark_store()["sent_messages"][-1]["data"]["content"])["text"]
            self.assertIn("请写明申请编号", last_msg)
            self.assertIn(p1["id"], last_msg)
            self.assertIn(p2["id"], last_msg)

    def test_agy_permission_denied_surfaces_error_and_does_not_fallback(self):
        """agy 空正文配合 denied_actions / stderr 权限拦截时直接失败上报，不吞错也不换底座。"""
        r_denied = agy.parse_output(
            json.dumps({
                "event": "result",
                "result": {"status": "SUCCESS", "conversation_id": "c-perm", "response": "", "denied_actions": [{"action": "command", "display_name": "Bash"}]},
            }),
            "", 0, model="m",
        )
        self.assertFalse(r_denied["ok"])
        self.assertEqual(r_denied["error_kind"], "permission_denied")
        self.assertIn("工具权限被沙箱拦截（command）", r_denied["error_reason"])

        r_stderr = agy.parse_output(
            json.dumps({"event": "result", "result": {"status": "SUCCESS", "conversation_id": "c-perm2", "response": ""}}),
            "jetski: no output produced — tool required permission, auto-denied.", 0, model="m",
        )
        self.assertFalse(r_stderr["ok"])
        self.assertEqual(r_stderr["error_kind"], "permission_denied")
        self.assertIn("工具权限被沙箱拦截（permission）", r_stderr["error_reason"])

        r_ok = agy.parse_output(
            json.dumps({
                "event": "result",
                "result": {"status": "SUCCESS", "conversation_id": "c-ok", "response": "已完成。", "denied_actions": [{"action": "command"}]},
            }),
            "", 0, model="m",
        )
        self.assertTrue(r_ok["ok"])
        self.assertEqual(r_ok["text"], "已完成。")

        r_empty = agy.parse_output(
            json.dumps({"event": "result", "result": {"status": "SUCCESS", "conversation_id": "c-empty", "response": ""}}),
            "", 0, model="m",
        )
        self.assertTrue(r_empty["ok"])
        self.assertEqual(r_empty["text"], EMPTY_REPLY_TEXT)

        # Kernel 端到端：遇到 permission_denied 直接失败并上报，不切换备用底座
        fake_agy = write_executable(
            self.fake_bin / "fake_agy",
            """
            import json, sys
            print("jetski: no output produced — auto-denied", file=sys.stderr)
            print(json.dumps({"event": "result", "result": {
                "status": "SUCCESS", "conversation_id": "c-deny", "response": "",
                "denied_actions": [{"action": "command", "display_name": "Bash"}],
            }}, ensure_ascii=False))
            """,
        )
        cfg = copy.deepcopy(self.default_cfg)
        cfg["paths"]["agy"] = str(fake_agy)
        self.write_config(cfg)
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False, enable_board=False) as kernel:
            kernel.roles.add_role("研发部", backend="gemini", duty="研发。", fallback=["codex", "claude"])
            lt = kernel.mailbox.enqueue("研发部", "触发沙箱拦截", sender="user")
            self.assertTrue(wait_until(
                lambda: (kernel.mailbox.get_letter("研发部", lt["id"]) or {}).get("status") == "failed",
                timeout=6.0, on_tick=kernel.step,
            ))
            done_lt = kernel.mailbox.get_letter("研发部", lt["id"])
            self.assertIn("执行受阻：工具权限被沙箱拦截（command）", done_lt["result"])
            self.assertEqual(kernel.roles.get_role("研发部")["backend"], "gemini")


if __name__ == "__main__":
    unittest.main()
