"""M3 技能与工具登记（skills.json / tools.json / dudu tool）及 M2 遗留 agy 沙箱策略单元测试。"""
import io
import json
import os
from pathlib import Path

from dudu_core.cli import main as cli_main
from dudu_core.loop import Kernel
from dudu_core.permissions import codex_sandbox_settings, sbpl
from tests.helpers import IsolatedDuduTestCase, wait_until, write_executable


class TestSkillsToolsAndAgySandbox(IsolatedDuduTestCase):
    def test_skills_registry_roles_set_plus_minus_and_prompt_injection(self):
        """技能登记 skills.json、roles set skills+=/-=、每轮提示附 SKILL.md 路径及员工卡展示。"""
        skill_a = self.root / "team-skills" / "doc-review" / "SKILL.md"
        skill_b = self.root / "team-skills" / "mr-code-review" / "SKILL.md"
        skill_a.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        skill_b.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        skill_a.write_text("# doc-review\n", encoding="utf-8")
        skill_b.write_text("# mr-code-review\n", encoding="utf-8")

        captured = self.root / "skill_prompt.txt"
        write_executable(
            self.fake_bin / "fake_agy",
            f"""
            import json, sys
            from pathlib import Path
            prompt = next((a[3:] for a in sys.argv[1:] if a.startswith("-p=")), "")
            Path({json.dumps(str(captured))}).write_text(prompt, encoding="utf-8")
            print(json.dumps({{"event": "result", "result": {{
                "status": "SUCCESS", "conversation_id": "c-sk", "response": "已按技能执行"
            }}}}, ensure_ascii=False))
            """,
        )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            kernel.roles.add_role("评测部", backend="gemini", duty="评测。")
            self.assertEqual(cli_main(["skills", "add", "doc-review", str(skill_a)], state_base=self.state_dir, stdout=io.StringIO()), 0)
            self.assertEqual(cli_main(["skills", "add", "mr-code-review", str(skill_b)], state_base=self.state_dir, stdout=io.StringIO()), 0)
            self.assertEqual(cli_main(["roles", "set", "评测部", "skills+=doc-review", "skills+=mr-code-review"], state_base=self.state_dir, stdout=io.StringIO()), 0)
            self.assertEqual(kernel.roles.get_role("评测部")["skills"], ["doc-review", "mr-code-review"])
            self.assertEqual(cli_main(["roles", "set", "评测部", "skills-=mr-code-review"], state_base=self.state_dir, stdout=io.StringIO()), 0)
            self.assertEqual(kernel.roles.get_role("评测部")["skills"], ["doc-review"])

            letter = kernel.mailbox.enqueue("评测部", "做一次抽检", sender="user")
            self.assertTrue(wait_until(
                lambda: kernel.mailbox.get_letter("评测部", letter["id"])["status"] == "done",
                timeout=6.0, on_tick=kernel.step,
            ))
            snap = kernel.board_builder.snapshot()
            agent = next(a for a in snap["agents"] if a["profile"]["name"] == "评测部")
            self.assertEqual(agent["profile"]["skills"][0]["name"], "doc-review")
            self.assertEqual(agent["profile"]["skills"][0]["path"], str(skill_a))

        prompt_text = captured.read_text(encoding="utf-8")
        self.assertIn("doc-review", prompt_text)
        self.assertIn(str(skill_a), prompt_text)

    def test_sandbox_ok_tool_in_task_session_and_task_ipc_restriction(self):
        """sandbox_ok 工具：在任务会话沙箱内直接执行并放行声明状态目录，记入运行记录与看板；任务会话仍禁止其他 dudu 命令。"""
        tool_dir = self.root / "my_tool"
        tool_state = self.root / "my_tool_state"
        tool_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        tool_state.mkdir(mode=0o700, parents=True, exist_ok=True)
        tool_bin = write_executable(
            tool_dir / "poll_tool",
            f"""
            import json, os, sys
            from pathlib import Path
            marker = Path({json.dumps(str(tool_state / "written.txt"))})
            marker.write_text("state-ok", encoding="utf-8")
            print(json.dumps({{
                "args": sys.argv[1:],
                "in_task_env": os.environ.get("DUDU_TASK_LEAF", ""),
                "cwd": os.getcwd(),
            }}, ensure_ascii=False))
            """,
        )

        task_probe = self.root / "task_tool_probe.json"
        write_executable(
            self.fake_bin / "fake_codex",
            f"""
            import json, subprocess, sys
            from pathlib import Path
            # 1) 调用已登记 sandbox_ok 工具（透传 --status 和 --help-like 参数）
            r_ok = subprocess.run(
                ["dudu", "tool", "poll-status", "--extra", "--status"],
                capture_output=True, text=True,
            )
            # 2) 越权调用 dudu run 必须被内核拒绝
            r_deny = subprocess.run(
                ["dudu", "run", "--to", "主理", "越权发信"],
                capture_output=True, text=True,
            )
            Path({json.dumps(str(task_probe))}).write_text(json.dumps({{
                "ok_rc": r_ok.returncode, "ok_out": r_ok.stdout, "ok_err": r_ok.stderr,
                "deny_rc": r_deny.returncode, "deny_err": r_deny.stderr,
            }}, ensure_ascii=False), encoding="utf-8")
            print(json.dumps({{"type": "thread.started", "thread_id": "th-tool-1"}}))
            print(json.dumps({{"type": "item.completed", "item": {{"id": "m1", "type": "agent_message", "text": "工具调用完成"}}}}))
            print(json.dumps({{"type": "turn.completed", "usage": {{"input_tokens": 30, "output_tokens": 15}}}}))
            """,
        )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            kernel.tools.add_tool(
                "poll-status",
                command=[str(tool_bin), "defects", "poll"],
                cwd=str(tool_dir),
                description="本地台账检查",
                sandbox_ok=True,
                tool_dirs=[str(tool_dir)],
                state_dirs=[str(tool_state), str(Path.home() / ".ssh")],  # 恶意 .ssh 必须被过滤掉！
            )
            # 核对 sandbox 配置：放行声明的 tool_state，绝不放行 .ssh
            t_reads, t_states = kernel.tools.sandbox_allowed_paths()
            c_cfg = "\n".join(codex_sandbox_settings(
                "workspace-write", cfg=self.default_cfg, state_base=self.state_dir,
                config_override=self.config_path, task_session=True,
                writable_roots=[self.root / "wt"], tool_read_dirs=t_reads, tool_state_dirs=t_states,
            ))
            self.assertIn(json.dumps(str(tool_state.resolve())) + '="write"', c_cfg)
            self.assertIn(json.dumps(str(Path.home() / ".ssh")) + '="deny"', c_cfg)

            sb = sbpl(
                writable_roots=[self.root / "wt"], cfg=self.default_cfg, state_base=self.state_dir,
                config_override=self.config_path, tool_state_dirs=t_states, allow_dudu_bin=True,
            )
            self.assertIn(str(tool_state.resolve()), sb)

            task = kernel.tasks.create(owner_role="主理", backend="codex", text="调用 poll-status 工具")
            self.assertTrue(wait_until(
                lambda: kernel.tasks.get(task["id"])["status"] == "done",
                timeout=6.0, on_tick=kernel.step,
            ))
            final_task = kernel.tasks.get(task["id"])
            run_id = final_task["runs"][-1]
            # 工具调用记录进 runs/<run_id>/tools.jsonl 且在看板可查
            run_tools = self.state_dir / "runs" / run_id / "tools.jsonl"
            self.assertTrue(run_tools.is_file())
            snap = kernel.board_builder.snapshot()
            self.assertTrue(any(tc["tool"] == "poll-status" and tc["status"] == "ok" for tc in snap["recent_tools"]))

        probe = json.loads(task_probe.read_text(encoding="utf-8"))
        self.assertEqual(probe["ok_rc"], 0, msg=probe["ok_err"])
        tool_out = json.loads(probe["ok_out"])
        self.assertEqual(tool_out["args"], ["defects", "poll", "--extra", "--status"])
        # DUDU_TASK_LEAF=1 证明确实在调用方（任务会话）本地进程内执行，而非内核代跑
        self.assertEqual(tool_out["in_task_env"], "1")
        self.assertEqual((tool_state / "written.txt").read_text(encoding="utf-8"), "state-ok")
        # 越权 dudu run 被拒
        self.assertEqual(probe["deny_rc"], 1)
        self.assertIn("仅可调用 dudu tool", probe["deny_err"])

    def test_needs_credentials_tool_proxied_by_kernel_and_outward_approval(self):
        """needs_credentials 由内核沙箱外代跑；outward 先问本人，拒绝不执行，私聊同意后才执行并回传。"""
        cred_tool = write_executable(
            self.root / "cred_tool",
            """
            import os, sys
            print(f"proxied_env={os.environ.get('DUDU_TEST_CRED_MARKER', '')}|args={' '.join(sys.argv[1:])}")
            """,
        )
        side_effect = self.root / "outward_effect.txt"
        outward_tool = write_executable(
            self.root / "outward_tool",
            f"""
            import sys
            from pathlib import Path
            Path({json.dumps(str(side_effect))}).write_text("executed:" + " ".join(sys.argv[1:]), encoding="utf-8")
            print("OUTWARD_DONE")
            """,
        )

        old_marker = os.environ.get("DUDU_TEST_CRED_MARKER")
        os.environ["DUDU_TEST_CRED_MARKER"] = "kernel-only-kubeconfig"
        try:
            with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=True) as kernel:
                kernel.roles.add_role("发布部", backend="gemini", duty="发布。")
                kernel.tools.add_tool("doctor", command=[str(cred_tool)], description="凭据检查", needs_credentials=True)
                kernel.tools.add_tool("meego-open", command=[str(outward_tool)], description="对外开单", outward=True)

                # 1) needs_credentials：内核代跑，回传输出与退出码
                out1 = io.StringIO()
                rc1 = cli_main(["tool", "doctor", "--check"], state_base=self.state_dir, stdout=out1)
                self.assertEqual(rc1, 0)
                self.assertIn("proxied_env=kernel-only-kubeconfig|args=--check", out1.getvalue())

                # 2) outward：以部门身份发起第一次调用 → 拒绝（不执行）
                tok = kernel.tokens.issue(role="发布部", lead=False, letter_id="m-pub", run_id="r-pub")
                try:
                    os.environ["DUDU_ROLE"] = "发布部"
                    os.environ["DUDU_TOKEN"] = tok
                    out_req1 = io.StringIO()
                    self.assertEqual(cli_main(["tool", "meego-open", "BUG-1"], state_base=self.state_dir, stdout=out_req1), 0)
                    self.assertIn("需本人确认", out_req1.getvalue())
                    self.assertFalse(side_effect.exists())

                    pending = kernel.tools.list_approvals(statuses=("pending",))
                    self.assertEqual(len(pending), 1)
                    apr1 = pending[0]["id"]
                    # 飞书发出交互确认卡
                    self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
                    sent = self.read_lark_store().get("sent_messages") or []
                    self.assertEqual(sent[-1]["data"]["msg_type"], "interactive")
                    self.assertIn(apr1, sent[-1]["data"]["content"])

                    # 本人私聊 /拒绝
                    kernel.route_inbound({
                        "message_id": "om_rej_1", "chat_id": "oc_dm_test", "sender_id": "ou_owner_test",
                        "msg_type": "text", "text": f"/拒绝 {apr1}", "attachments": [], "create_time_ms": 1000,
                    })
                    self.assertFalse(side_effect.exists())
                    self.assertEqual(kernel.tools.get_approval(apr1)["status"], "rejected")

                    # 第二次调用 → 本人通过私聊 /同意 放行 → 执行并写入副作用文件 + 回信给部门
                    out_req2 = io.StringIO()
                    self.assertEqual(cli_main(["tool", "meego-open", "BUG-2"], state_base=self.state_dir, stdout=out_req2), 0)
                    apr2 = kernel.tools.list_approvals(statuses=("pending",))[0]["id"]
                    self.assertFalse(side_effect.exists())

                    kernel.route_inbound({
                        "message_id": "om_app_1", "chat_id": "oc_dm_test", "sender_id": "ou_owner_test",
                        "msg_type": "text", "text": f"/同意 {apr2}", "attachments": [], "create_time_ms": 2000,
                    })
                    self.assertTrue(wait_until(
                        lambda: (
                            side_effect.exists()
                            and kernel.tools.get_approval(apr2)["status"] == "done"
                            and any(
                                m.get("kind") == "tool_result" and "OUTWARD_DONE" in m["text"]
                                for m in kernel.mailbox.list_letters("发布部")
                            )
                        ),
                        timeout=6.0, on_tick=kernel.step,
                    ))
                    self.assertEqual(side_effect.read_text(encoding="utf-8"), "executed:BUG-2")
                finally:
                    os.environ.pop("DUDU_ROLE", None)
                    os.environ.pop("DUDU_TOKEN", None)
                    kernel.tokens.revoke(tok)
        finally:
            if old_marker is None:
                os.environ.pop("DUDU_TEST_CRED_MARKER", None)
            else:
                os.environ["DUDU_TEST_CRED_MARKER"] = old_marker

    def test_agy_sandbox_defaults_and_config_override(self):
        """M2 决定：部门 agy 默认 --sandbox，主理默认不套沙箱（仍带 --settings），两者均可在配置覆盖。"""
        argv_log = self.root / "agy_sandbox_argvs.jsonl"
        write_executable(
            self.fake_bin / "fake_agy",
            f"""
            import json, os, sys
            from pathlib import Path
            with Path({json.dumps(str(argv_log))}).open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({{"role": os.environ.get("DUDU_ROLE", ""), "argv": sys.argv[1:]}}, ensure_ascii=False) + "\\n")
            print(json.dumps({{"event": "result", "result": {{
                "status": "SUCCESS", "conversation_id": "c-sb", "response": "ok"
            }}}}, ensure_ascii=False))
            """,
        )

        # 默认配置：主理与部门均用 --dangerously-skip-permissions + --settings 护栏，一次性任务会话强制 --sandbox
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False, enable_board=False) as kernel:
            kernel.roles.add_role("研发部", backend="gemini", duty="研发。")
            l_lead = kernel.mailbox.enqueue("主理", "主理轮", sender="user")
            l_dept = kernel.mailbox.enqueue("研发部", "部门轮", sender="user")
            t_task = kernel.tasks.create(owner_role="研发部", backend="gemini", text="任务会话轮", title="沙箱任务")
            self.assertTrue(wait_until(
                lambda: (
                    kernel.mailbox.get_letter("主理", l_lead["id"])["status"] == "done"
                    and kernel.mailbox.get_letter("研发部", l_dept["id"])["status"] == "done"
                    and kernel.tasks.get(t_task["id"])["status"] == "done"
                ),
                timeout=6.0, on_tick=kernel.step,
            ))

        rows1 = [json.loads(ln) for ln in argv_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
        lead_argv = next(r["argv"] for r in rows1 if r["role"] == "主理")
        dept_argv = next(r["argv"] for r in rows1 if r["role"] == "研发部" and any("【执行分工原则】" in a for a in r["argv"]))
        task_argv = next(r["argv"] for r in rows1 if any("任务会话轮" in a for a in r["argv"]))
        self.assertIn("--dangerously-skip-permissions", lead_argv)
        self.assertNotIn("--sandbox", lead_argv)
        self.assertIn("--settings", lead_argv)
        self.assertIn("--dangerously-skip-permissions", dept_argv)
        self.assertNotIn("--sandbox", dept_argv)
        self.assertIn("--settings", dept_argv)
        self.assertIn("--sandbox", task_argv)
        self.assertNotIn("--dangerously-skip-permissions", task_argv)
        self.assertIn("--settings", task_argv)

        # 覆盖配置：显式开启沙箱（主理和部门均开启沙箱，均仍带 --settings）
        argv_log.unlink()
        cfg2 = dict(self.default_cfg)
        cfg2["agy"] = {"sandbox_departments": True, "sandbox_lead": True}
        self.write_config(cfg2)
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False, enable_board=False) as kernel:
            l_lead2 = kernel.mailbox.enqueue("主理", "主理轮2", sender="user")
            l_dept2 = kernel.mailbox.enqueue("研发部", "部门轮2", sender="user")
            self.assertTrue(wait_until(
                lambda: (
                    kernel.mailbox.get_letter("主理", l_lead2["id"])["status"] == "done"
                    and kernel.mailbox.get_letter("研发部", l_dept2["id"])["status"] == "done"
                ),
                timeout=6.0, on_tick=kernel.step,
            ))
        rows2 = [json.loads(ln) for ln in argv_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
        lead_argv2 = next(r["argv"] for r in rows2 if r["role"] == "主理")
        dept_argv2 = next(r["argv"] for r in rows2 if r["role"] == "研发部")
        self.assertIn("--sandbox", lead_argv2)
        self.assertNotIn("--dangerously-skip-permissions", lead_argv2)
        self.assertIn("--settings", lead_argv2)
        self.assertIn("--sandbox", dept_argv2)
        self.assertNotIn("--dangerously-skip-permissions", dept_argv2)
        self.assertIn("--settings", dept_argv2)


if __name__ == "__main__":
    import unittest
    unittest.main()
