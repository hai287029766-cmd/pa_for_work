"""Wave 4 专项单测：外派一次性任务分档、常驻/任务默认档解耦、NO_EFFORT_MODELS、降级保持档位、提示模板与可观测统计。"""
import io
import json
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from dudu_core import cli
from dudu_core.backends import agy
from dudu_core.board import (
    BoardBuilder, build_board_card, format_backend_spec, format_board_text,
    format_status_text, render_board_html, summarize_task_dispatch,
)
from dudu_core.config import ConfigError, DEFAULT_CONFIG, _deep_merge, load_config, set_config_value, validate_config
from dudu_core.loop import Kernel
from dudu_core.mailbox import Mailbox
from dudu_core.paths import runs_root
from dudu_core.projects import ProjectStore
from dudu_core.roles import RoleStore, ensure_role_files
from dudu_core.runner import Runner, build_prompt, build_task_prompt
from dudu_core.skills import SkillStore
from dudu_core.tasks import TaskError, TaskStore, format_batch_summary, resolve_task_spec
from dudu_core.tools_reg import ToolStore
from tests.helpers import IsolatedDuduTestCase, write_executable


class TestTaskTiers(IsolatedDuduTestCase):
    def _write_fake_codex(self, log_path, *, fail=False):
        if fail:
            body = """
import sys
sys.stderr.write("HTTP 429 rate limit exceeded\\n")
sys.exit(1)
"""
        else:
            body = f"""
import json, sys
from pathlib import Path
Path({json.dumps(str(log_path))}).open("a", encoding="utf-8").write(json.dumps({{"bin": "codex", "args": sys.argv[1:]}}, ensure_ascii=False) + "\\n")
print(json.dumps({{"type": "thread.started", "thread_id": "th-tier-1"}}))
print(json.dumps({{"type": "item.completed", "item": {{"id": "m1", "type": "agent_message", "text": "codex ok"}}}}))
print(json.dumps({{"type": "turn.completed", "usage": {{"input_tokens": 10, "output_tokens": 5}}}}))
"""
        return write_executable(self.fake_bin / "fake_codex", body)

    def _write_fake_agy(self, log_path):
        return write_executable(
            self.fake_bin / "fake_agy",
            f"""
import json, sys
from pathlib import Path
Path({json.dumps(str(log_path))}).open("a", encoding="utf-8").write(json.dumps({{"bin": "agy", "args": sys.argv[1:]}}, ensure_ascii=False) + "\\n")
print(json.dumps({{"event": "result", "result": {{"status": "SUCCESS", "conversation_id": "c-tier-1", "response": "agy ok"}}}}))
""",
        )

    def test_decoupling_resident_roles_and_task_defaults(self):
        """未配任务默认档保持现网行为；启用 tasks.default_tier / tasks.defaults 后仅影响一次性任务，不改变常驻角色。"""
        argv_log = self.root / "decouple.jsonl"
        self._write_fake_codex(argv_log)
        self._write_fake_agy(argv_log)

        set_config_value("codex.model", "gpt-6.3-astra", path=self.config_path)
        set_config_value("codex.effort", "high", path=self.config_path)

        roles = RoleStore(self.state_dir, config_override=self.config_path)
        roles.ensure_lead()
        roles.add_role("研发部", backend="codex", duty="负责常驻研发。")
        roles.add_role("调研部", backend="gemini", duty="负责常驻调研。")
        mailbox = Mailbox(self.state_dir)
        tasks = TaskStore(self.state_dir, config_override=self.config_path)
        runner = Runner(roles, mailbox, tasks=tasks, state_base=self.state_dir, config_override=self.config_path)

        # 1) 未启用 tasks.default_tier / tasks.defaults：向后兼容现网
        t_compat = tasks.create(owner_role="研发部", backend="codex", text="兼容旧默认")
        self.assertEqual(t_compat["tier"], "")
        self.assertEqual(t_compat["effective_tier"], "")
        self.assertEqual(t_compat["model"], "gpt-6.3-astra")
        self.assertEqual(t_compat["effort"], "high")

        # 2) 设置 tasks.default_tier="light"：一次性任务走 light，常驻角色仍走 codex.model/effort=gpt-6.3-astra/high 与 gemini-4-neon-high
        set_config_value("tasks.default_tier", "light", path=self.config_path)
        t_light_cx = tasks.create(owner_role="研发部", backend="codex", text="汇总 CSV")
        t_light_gm = tasks.create(owner_role="调研部", backend="gemini", text="轻量核验")
        self.assertEqual(t_light_cx["tier"], "")
        self.assertEqual(t_light_cx["effective_tier"], "light")
        self.assertEqual((t_light_cx["model"], t_light_cx["effort"]), ("gpt-6.2-sol", "medium"))
        self.assertEqual((t_light_gm["model"], t_light_gm["effort"]), ("gemini-4-carbon-medium", "medium"))

        # 常驻角色完全不受影响
        mailbox.enqueue("研发部", "role cx", sender="user")
        out_rc = runner.run_letter("研发部", mailbox.claim_next("研发部", "r-dec-1"))
        self.assertTrue(out_rc["ok"])
        mailbox.enqueue("调研部", "role gm", sender="user")
        out_rg = runner.run_letter("调研部", mailbox.claim_next("调研部", "r-dec-2"))
        self.assertTrue(out_rg["ok"])
        self.assertTrue(runner.run_task(t_light_cx)["ok"])
        self.assertTrue(runner.run_task(t_light_gm)["ok"])

        calls = [json.loads(ln) for ln in argv_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertIn("gpt-6.3-astra", calls[0]["args"])
        self.assertIn('model_reasoning_effort="high"', calls[0]["args"])
        self.assertIn("gemini-4-neon-high", calls[1]["args"])
        self.assertIn("gpt-6.2-sol", calls[2]["args"])
        self.assertIn('model_reasoning_effort="medium"', calls[2]["args"])
        self.assertIn("gemini-4-carbon-medium", calls[3]["args"])

        # 3) tasks.defaults[backend] 优先于 tasks.default_tier；仅配 effort 时继承 default_tier 的 model
        set_config_value("tasks.defaults", {"codex": {"model": "gpt-6.2-sol", "effort": "low"}}, path=self.config_path)
        t_def = tasks.create(owner_role="研发部", backend="codex", text="走 defaults")
        self.assertEqual((t_def["effective_tier"], t_def["model"], t_def["effort"]), ("", "gpt-6.2-sol", "low"))
        set_config_value("tasks.defaults", {"codex": {"effort": "high"}}, path=self.config_path)
        t_part = tasks.create(owner_role="研发部", backend="codex", text="defaults 仅配 effort")
        self.assertEqual((t_part["effective_tier"], t_part["model"], t_part["effort"]), ("", "gpt-6.2-sol", "high"))
        # 显式 --model 覆盖 default_tier 时不再误标 effective_tier="light"
        set_config_value("tasks.defaults", {}, path=self.config_path)
        t_ovr = tasks.create(owner_role="研发部", backend="codex", model="gpt-6.3-astra", effort="high", text="显式重模型")
        self.assertEqual((t_ovr["effective_tier"], t_ovr["model"], t_ovr["effort"]), ("", "gpt-6.3-astra", "high"))

    def test_four_level_precedence_and_validation(self):
        """校验四级优先级：显式 model/effort > tier > task defaults > 后端兜底默认，以及非法参数拦截。"""
        cfg = _deep_merge(DEFAULT_CONFIG, {
            "codex": {"model": "gpt-6.3-astra", "effort": "high"},
            "tasks": {
                "default_tier": "light",
                "defaults": {"codex": {"model": "gpt-6.2-sol", "effort": "low"}},
            },
        })
        self.assertTrue(validate_config(cfg))

        # 3 档默认映射
        for tier, bk, exp_m, exp_e in (
            ("light", "codex", "gpt-6.2-sol", "medium"),
            ("light", "gemini", "gemini-4-carbon-medium", "medium"),
            ("light", "claude", "claude-sonnet-5-5-medium", "medium"),
            ("light", "deepseek", "deepseek-v4.1-flash-1214", "medium"),
            ("standard", "codex", "gpt-6.2-sol", "high"),
            ("standard", "gemini", "gemini-4-neon-high", "high"),
            ("standard", "claude", "claude-opus-5-5-high", "high"),
            ("standard", "deepseek", "deepseek-v4.1-flash-1214", "high"),
            ("heavy", "codex", "gpt-6.2-sol", "xhigh"),
            ("heavy", "gemini", "gemini-4-neon-high", "high"),
            ("heavy", "claude", "claude-opus-5-5-high", "high"),
            ("heavy", "deepseek", "deepseek-v4.1-flash-1214", "max"),
        ):
            sp = resolve_task_spec(bk, tier=tier, cfg=cfg)
            self.assertEqual((sp["effective_tier"], sp["model"], sp["effort"]), (tier, exp_m, exp_e), msg=(tier, bk))

        # 组合覆盖：tier + 显式 effort / model
        sp_ce = resolve_task_spec("codex", tier="standard", effort="medium", cfg=cfg)
        self.assertEqual((sp_ce["model"], sp_ce["effort"]), ("gpt-6.2-sol", "medium"))
        sp_ge = resolve_task_spec("gemini", tier="standard", effort="medium", cfg=cfg)
        self.assertEqual((sp_ge["model"], sp_ge["effort"]), ("gemini-4-neon-medium", "medium"))
        sp_gf = resolve_task_spec("gemini", tier="light", effort="xhigh", cfg=cfg)
        self.assertEqual((sp_gf["model"], sp_gf["effort"]), ("gemini-4-neon-xhigh", "xhigh"))
        sp_cm = resolve_task_spec("codex", tier="light", model="gpt-6.3-astra", cfg=cfg)
        self.assertEqual((sp_cm["model"], sp_cm["effort"]), ("gpt-6.3-astra", "medium"))
        sp_gm = resolve_task_spec("gemini", tier="light", model="gemini-4-neon-high", cfg=cfg)
        self.assertEqual((sp_gm["model"], sp_gm["effort"]), ("gemini-4-neon-high", "high"))
        # gemini effort=low 映射真实 low 模型；模型后缀冲突时以模型后缀为准
        sp_gl = resolve_task_spec("gemini", effort="low", cfg=DEFAULT_CONFIG)
        self.assertEqual((sp_gl["model"], sp_gl["effort"]), ("gemini-4-carbon-low", "low"))
        cfg_gl_def = _deep_merge(DEFAULT_CONFIG, {"tasks": {"defaults": {"gemini": {"effort": "low"}}}})
        sp_gld = resolve_task_spec("gemini", cfg=cfg_gl_def)
        self.assertEqual((sp_gld["model"], sp_gld["effort"]), ("gemini-4-carbon-low", "low"))
        cfg_suf = _deep_merge(DEFAULT_CONFIG, {"tasks": {"tiers": {"light": {"gemini": {"model": "gemini-4-neon-low"}}}}})
        sp_suf = resolve_task_spec("gemini", tier="light", cfg=cfg_suf)
        self.assertEqual((sp_suf["model"], sp_suf["effort"]), ("gemini-4-neon-low", "low"))
        sp_conf = resolve_task_spec("gemini", model="gemini-4-neon-low", effort="high", cfg=DEFAULT_CONFIG)
        self.assertEqual((sp_conf["model"], sp_conf["effort"]), ("gemini-4-neon-low", "low"))

        # gemini/claude defaults 仅配 effort 时，以及 tiers 仅改 effort 时，均须驱动同族模型后缀切换（不吞 effort）
        cfg_g_eo = _deep_merge(DEFAULT_CONFIG, {"tasks": {"default_tier": "standard", "defaults": {"gemini": {"effort": "low"}}}})
        self.assertEqual((resolve_task_spec("gemini", cfg=cfg_g_eo)["model"], resolve_task_spec("gemini", cfg=cfg_g_eo)["effort"]), ("gemini-4-neon-low", "low"))
        cfg_c_eo = _deep_merge(DEFAULT_CONFIG, {"tasks": {"default_tier": "standard", "defaults": {"claude": {"effort": "low"}}}})
        self.assertEqual((resolve_task_spec("claude", cfg=cfg_c_eo)["model"], resolve_task_spec("claude", cfg=cfg_c_eo)["effort"]), ("claude-opus-5-5-low", "low"))
        cfg_t_eo = _deep_merge(DEFAULT_CONFIG, {"tasks": {"tiers": {"light": {"gemini": {"effort": "low"}}}}})
        self.assertEqual((resolve_task_spec("gemini", tier="light", cfg=cfg_t_eo)["model"], resolve_task_spec("gemini", tier="light", cfg=cfg_t_eo)["effort"]), ("gemini-4-carbon-low", "low"))
        self.assertEqual(agy.adapt_model_effort("gemini", "Gemini-4-Neon-High", "low"), "gemini-4-neon-low")

        # 非法值拦截（含 claude / deepseek effort=xhigh）
        for bad_kw in (
            {"backend": "codex", "tier": "ultra"},
            {"backend": "codex", "effort": "max"},
            {"backend": "claude", "effort": "xhigh"},
            {"backend": "deepseek", "effort": "xhigh"},
            {"backend": "gemini", "effort": "bogus"},
            {"backend": "codex", "model": 123},
        ):
            with self.assertRaises(TaskError, msg=str(bad_kw)):
                resolve_task_spec(**bad_kw, cfg=cfg)

        # deepseek effort=medium 合法校验与 dsh relay/overlay 透传
        self.assertTrue(validate_config(_deep_merge(DEFAULT_CONFIG, {"tasks": {"defaults": {"deepseek": {"effort": "medium"}}}})))
        from dudu_core.backends import dsh as dsh_backend
        relay_yml = dsh_backend._build_relay_yml("https://relay.example/v1", "deepseek-v4.1-flash-1214")
        self.assertIn("reasoningEfforts: {low: low, medium: medium, high: high, max: max}", relay_yml)
        self.assertIn('- id: "deepseek-v4.1-flash-1214"', relay_yml)
        capture_py = (
            "import json, pathlib, sys\n"
            "args = sys.argv[1:]\n"
            "ov = [json.loads(pathlib.Path(args[i+1]).read_text()) for i, a in enumerate(args) if a == '--patch' and args[i+1].endswith('overlay.json')]\n"
            "ry = [pathlib.Path(args[i+1]).read_text() for i, a in enumerate(args) if a == '--patch' and args[i+1].endswith('relay.yml')]\n"
            "print(json.dumps({'type': 'final', 'sessionId': 'ds-med', 'text': json.dumps({'ov': ov, 'ry': ry})}))\n"
        )
        write_executable(self.fake_bin / "fake_dsh_med", capture_py)
        ds_cfg = _deep_merge(DEFAULT_CONFIG, {"paths": {"dsh": str(self.fake_bin / "fake_dsh_med")}, "dsh": {"base_url": "https://relay.example/v1", "model": "deepseek-v4.1-flash-1214"}})
        ds_res = dsh_backend.run("hi", model="deepseek-v4.1-flash-1214", effort="medium", cfg=ds_cfg, cwd=str(self.root), state_base=self.state_dir, config_override=self.config_path)
        self.assertTrue(ds_res["ok"], msg=ds_res)
        ds_payload = json.loads(ds_res["text"])
        self.assertEqual(ds_payload["ov"][0][0]["config"]["reasoningEffort"], "medium")
        self.assertIn("medium: medium", ds_payload["ry"][0])

        for bad_patch in (
            {"tasks": {"default_tier": "ultra"}},
            {"tasks": {"default_tiers": "light"}},
            {"tasks": {"defaults": {"codex": {"effort": "max"}}}},
            {"tasks": {"defaults": {"claude": {"effort": "xhigh"}}}},
            {"tasks": {"defaults": {"deepseek": {"effort": "xhigh"}}}},
            {"tasks": {"defaults": {"unknown": {"model": "x"}}}},
            {"tasks": {"tiers": {"turbo": {"codex": {"model": "x"}}}}},
            {"tasks": {"tiers": {"light": {"codex": {"extra": "1"}}}}},
            {"tasks": {"tiers": {"light": {"codex": {"model": None}}}}},
            {"tasks": {"tiers": {"light": {"codex": {"effort": None}}}}},
        ):
            with self.assertRaises(ConfigError, msg=str(bad_patch)):
                validate_config(_deep_merge(DEFAULT_CONFIG, bad_patch))

    def test_no_effort_models_omit_effort_flag_and_display_cleanly(self):
        """gemini-pro-orchestrator* 即使伴随 --tier heavy / --effort high 也不拼 --effort，元数据与看板均无虚构强度。"""
        argv_log = self.root / "no_eff.jsonl"
        self._write_fake_agy(argv_log)

        for orch_model in ("gemini-pro-orchestrator-neon", "gemini-pro-orchestrator", "google/gemini-pro-orchestrator-neon"):
            self.assertTrue(agy.is_no_effort_model(orch_model))
            argv = agy.build_argv("/bin/agy", "hi", model=orch_model, effort="high", use_sandbox=True)
            self.assertNotIn("--effort", argv)
            sp = resolve_task_spec("gemini", tier="heavy", model=orch_model, effort="high", cfg=load_config(self.config_path))
            self.assertEqual((sp["model"], sp["effort"]), (orch_model, ""))
            self.assertEqual(format_backend_spec("gemini", sp["model"], sp["effort"]), f"gemini（{orch_model}）")
        # 大小写混合带后缀模型同样不重复拼 --effort
        self.assertNotIn("--effort", agy.build_argv("/bin/agy", "hi", model="Gemini-4-Neon-High", effort="high", use_sandbox=True))

        roles = RoleStore(self.state_dir, config_override=self.config_path)
        roles.ensure_lead()
        mailbox = Mailbox(self.state_dir)
        tasks = TaskStore(self.state_dir, config_override=self.config_path)
        runner = Runner(roles, mailbox, tasks=tasks, state_base=self.state_dir, config_override=self.config_path)
        t = tasks.create(owner_role="主理", backend="gemini", tier="heavy", model="gemini-pro-orchestrator-neon", effort="high", text="编排任务")
        self.assertEqual((t["model"], t["effort"]), ("gemini-pro-orchestrator-neon", ""))
        self.assertTrue(runner.run_task(t)["ok"])
        last_args = json.loads(argv_log.read_text(encoding="utf-8").splitlines()[-1])["args"]
        self.assertNotIn("--effort", last_args)
        meta = json.loads((runs_root(self.state_dir) / tasks.get(t["id"])["runs"][-1] / "meta.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["effort"], "")
        from dudu_core.runner import _resolve_actual_effort
        self.assertEqual(_resolve_actual_effort("gemini", "high", {}, model="gemini-pro-orchestrator-neon"), "")
        self.assertEqual(_resolve_actual_effort("gemini", "high", {}, model="gemini-4-neon-low"), "low")

    def test_fallback_switch_preserves_tier_and_drops_incompatible_model_or_effort(self):
        """任务底座故障切换时保留 tier、丢弃旧底座专属 model，并过滤目标底座不支持的 effort=max。"""
        argv_log = self.root / "fallback_tier.jsonl"
        self._write_fake_codex(argv_log, fail=True)
        self._write_fake_agy(argv_log)

        roles = RoleStore(self.state_dir, config_override=self.config_path)
        roles.ensure_lead()
        mailbox = Mailbox(self.state_dir)
        tasks = TaskStore(self.state_dir, config_override=self.config_path)
        runner = Runner(roles, mailbox, tasks=tasks, state_base=self.state_dir, config_override=self.config_path)

        t = tasks.create(owner_role="主理", backend="codex", tier="light", model="gpt-6.3-astra", text="降级保档位")
        tasks.update(t["id"], fallback=["gemini"])
        t = tasks.get(t["id"])
        res = runner.run_task(t)
        self.assertTrue(res["ok"])
        after = tasks.get(t["id"])
        self.assertEqual(after["backend"], "gemini")
        self.assertEqual(after["effective_tier"], "light")
        self.assertEqual((after["model"], after["effort"]), ("gemini-4-carbon-medium", "medium"))
        agy_args = json.loads(argv_log.read_text(encoding="utf-8").splitlines()[-1])["args"]
        self.assertIn("gemini-4-carbon-medium", agy_args)

        # deepseek (effort=max) 切到 codex 时不能因 max 报错
        t_ds = tasks.create(owner_role="主理", backend="deepseek", tier="heavy", effort="max", text="跨底座过滤 max")
        tasks.update(t_ds["id"], fallback=["codex"])
        self._write_fake_codex(argv_log, fail=False)
        write_executable(self.fake_bin / "fake_dsh", "import sys; sys.stderr.write('HTTP 429 rate limit\\n'); sys.exit(1)\n")
        res_ds = runner.run_task(tasks.get(t_ds["id"]))
        self.assertTrue(res_ds["ok"])
        after_ds = tasks.get(t_ds["id"])
        self.assertEqual(after_ds["backend"], "codex")
        self.assertEqual((after_ds["model"], after_ds["effort"]), ("gpt-6.2-sol", "xhigh"))

        # codex (effort=xhigh) 切到 deepseek 时丢弃 xhigh，保住 heavy 档的 max
        t_cx_ds = tasks.create(owner_role="主理", backend="codex", tier="heavy", effort="xhigh", text="heavy 切 deepseek")
        tasks.update(t_cx_ds["id"], fallback=["deepseek"])
        self._write_fake_codex(argv_log, fail=True)
        write_executable(
            self.fake_bin / "fake_dsh",
            'import json; print(json.dumps({"type": "final", "sessionId": "ds-1", "text": "dsh ok"}))\n',
        )
        res_cx_ds = runner.run_task(tasks.get(t_cx_ds["id"]))
        self.assertTrue(res_cx_ds["ok"])
        after_cx_ds = tasks.get(t_cx_ds["id"])
        self.assertEqual(after_cx_ds["backend"], "deepseek")
        self.assertEqual((after_cx_ds["model"], after_cx_ds["effort"]), ("deepseek-v4.1-flash-1214", "max"))

    def test_cli_ipc_and_prompt_hints_consistency(self):
        """CLI dudu run --tier 透传落盘并拒绝向常驻角色传 --tier；runner.py 与 roles.py 提示口径一致。"""
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=True, enable_board=False) as kernel:
            kernel.roles.add_role("研发部", backend="codex", duty="研发职责。")
            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(
                ["run", "--to", "codex", "--tier", "light", "--title", "汇总测试", "汇总 CSV 回执"],
                state_base=self.state_dir, stdout=out, stderr=err,
            )
            self.assertEqual(rc, 0, err.getvalue())
            self.assertIn("档位：light", out.getvalue())
            self.assertIn("gpt-6.2-sol/medium", out.getvalue())
            created = kernel.tasks.list_tasks(statuses=("queued", "running"))[0]
            self.assertEqual((created["tier"], created["effective_tier"], created["model"], created["effort"]), ("light", "light", "gpt-6.2-sol", "medium"))
            self.assertIn("档位：light", format_batch_summary(created["batch_id"], [created]))

            # 向常驻角色传 --tier 必须拒绝
            out2, err2 = io.StringIO(), io.StringIO()
            rc2 = cli.main(["run", "--to", "研发部", "--tier", "light", "转交部门"], state_base=self.state_dir, stdout=out2, stderr=err2)
            self.assertEqual(rc2, 1)
            self.assertIn("--tier 仅用于一次性任务会话", err2.getvalue())

            # runner.py 与 roles.py 注入提示一致性
            role_paths = (self.root / "ROLE.md", self.root / "MEMORY.md", self.root / "HANDOFF.md")
            sample_lt = {"id": "m-1", "from": "user", "text": "测试"}
            lead_p = build_prompt(kernel.roles.get_lead(), sample_lt, role_paths)
            dept_p = build_prompt(kernel.roles.get_role("研发部"), sample_lt, role_paths)
            for txt in (lead_p, dept_p):
                self.assertIn("[--tier light|standard|heavy]", txt)
                self.assertIn("`--tier light`", txt)
                self.assertIn("gpt-6.3-astra", txt)
                self.assertIn("gemini-pro-orchestrator-neon", txt)
            self.assertIn("dudu run --to <codex|gemini|claude>", dept_p)
            self.assertIn("档位：light", build_task_prompt(created))

        with tempfile.TemporaryDirectory() as tmp:
            t_dir = Path(tmp)
            lead_dir = ensure_role_files({"name": "新主理", "lead": True, "backend": "claude", "duty": "统筹。", "files": str(t_dir / "lead")})
            dept_dir = ensure_role_files({"name": "新部门", "lead": False, "backend": "codex", "duty": "开发。", "files": str(t_dir / "dept")})
            for p in (lead_dir / "ROLE.md", dept_dir / "ROLE.md"):
                content = p.read_text(encoding="utf-8")
                self.assertIn("[--tier light|standard|heavy]", content)
                self.assertIn("`--tier light`", content)

    def test_task_dispatch_observability_astra_threshold_and_board_html(self):
        """今日外派分档统计：准确汇总 model × effort 与占比、严格 >20% 告警、兼容旧单回填及前端静态校验。"""
        now = time.time()
        roles = RoleStore(self.state_dir, config_override=self.config_path)
        roles.ensure_lead()
        mailbox = Mailbox(self.state_dir)
        tasks = TaskStore(self.state_dir, config_override=self.config_path, clock=lambda: now)
        projects = ProjectStore(self.state_dir, config_override=self.config_path)
        skills = SkillStore(self.state_dir)
        tools = ToolStore(self.state_dir)
        board = BoardBuilder(
            state_base=self.state_dir, roles=roles, mailbox=mailbox, tasks=tasks,
            projects=projects, skills=skills, tools=tools, config_override=self.config_path, wall_clock=lambda: now,
        )

        # 0 单
        empty_td = summarize_task_dispatch(tasks, load_config(self.config_path), state_base=self.state_dir, now=now)
        self.assertEqual((empty_td["total"], empty_td["astra_warning"]), (0, False))

        # 恰好 1/5 = 20.0%：不触发 >20% 告警
        tasks.create(owner_role="主理", backend="codex", tier="light", text="c1")
        tasks.create(owner_role="主理", backend="codex", tier="standard", text="c2")
        tasks.create(owner_role="主理", backend="gemini", tier="light", text="g1")
        t_orch = tasks.create(owner_role="主理", backend="gemini", tier="heavy", model="gemini-pro-orchestrator-neon", effort="high", text="go")
        tasks.create(owner_role="主理", backend="codex", tier="light", model="gpt-6.3-astra", text="a1")

        # 模拟一条历史旧单（model/effort 为空，从 runs/<id>/meta.json 回填）
        legacy_dir = runs_root(self.state_dir) / "run-legacy-1"
        legacy_dir.mkdir(parents=True, exist_ok=True)
        (legacy_dir / "meta.json").write_text(json.dumps({"model": "gpt-6.2-sol", "effort": "high"}), encoding="utf-8")

        td_eq = summarize_task_dispatch(tasks, load_config(self.config_path), state_base=self.state_dir, now=now)
        self.assertEqual(td_eq["total"], 5)
        self.assertEqual(td_eq["astra_count"], 1)
        self.assertFalse(td_eq["astra_warning"])
        keys_eq = {it["key"]: it for it in td_eq["by_model_effort"]}
        self.assertEqual(keys_eq["gemini-pro-orchestrator-neon"]["count"], 1)
        self.assertEqual(keys_eq["gpt-6.3-astra (medium)"]["pct_text"], "20.0%")

        # 再加 1 单 astra（2/6 = 33.3% > 20%）+ 1 条历史旧单（2/7 = 28.6% > 20%）触发告警
        tasks.create(owner_role="主理", backend="codex", model="gpt-6.3-astra", effort="high", text="a2")
        t_legacy = tasks.create(owner_role="主理", backend="codex", text="legacy")
        tasks.update(t_legacy["id"], model="", effort="", tier="", effective_tier="", runs=["run-legacy-1"])

        snap = board.snapshot()
        td_hi = snap["task_dispatch"]
        self.assertEqual((td_hi["total"], td_hi["astra_count"]), (7, 2))
        self.assertTrue(td_hi["astra_warning"])
        self.assertIn("已超过 20% 阈值", td_hi["astra_warning_text"])
        keys_hi = {it["key"]: it for it in td_hi["by_model_effort"]}
        self.assertEqual(keys_hi["gpt-6.2-sol (high)"]["count"], 2)

        st_txt = format_status_text(roles, mailbox, tasks, now=now, cfg=load_config(self.config_path))
        self.assertIn("已超过 20% 阈值", st_txt)
        self.assertIn("档位：light", st_txt)
        self.assertIn("今日外派分档（7单）", st_txt)
        self.assertIn("gpt-6.3-astra 2/7", format_board_text(snap))
        self.assertIn("已超过 20% 阈值", json.dumps(build_board_card(snap), ensure_ascii=False))
        self.assertIn("gemini（gemini-pro-orchestrator-neon）", st_txt)
        self.assertEqual(t_orch["effort"], "")

        # 模拟损坏的 runs / 非法 tier / 截断 JSON / 冲突后缀，确保 summarize_task_dispatch 绝不崩溃且校准后缀
        bad_dir = runs_root(self.state_dir) / "run-corrupt-1"
        bad_dir.mkdir(parents=True, exist_ok=True)
        (bad_dir / "meta.json").write_text("{broken json", encoding="utf-8")
        class _StubTasks:
            def list_tasks_since(self, _cutoff):
                return [
                    {"id": "t-b1", "backend": "codex", "model": "", "effort": "", "tier": "ultra", "runs": {"bad": 1}, "created": now},
                    {"id": "t-b2", "backend": "codex", "model": "", "effort": "", "tier": "", "runs": 123, "created": now},
                    {"id": "t-b3", "backend": "codex", "model": "", "effort": "", "tier": "", "runs": ["../escape"], "created": now},
                    {"id": "t-b4", "backend": "codex", "model": "", "effort": "", "tier": "", "runs": ["run-corrupt-1"], "created": now},
                    {"id": "t-b5", "backend": "gemini", "model": "gemini-4-neon-medium", "effort": "high", "tier": "", "runs": [], "created": now},
                ]
        td_bad = summarize_task_dispatch(_StubTasks(), load_config(self.config_path), state_base=self.state_dir, now=now)
        self.assertEqual(td_bad["total"], 5)
        bad_keys = {it["key"]: it["count"] for it in td_bad["by_model_effort"]}
        self.assertEqual(bad_keys.get("gemini-4-neon-medium (medium)"), 1)
        self.assertNotIn("gemini-4-neon-medium (high)", bad_keys)

        # 真实 TaskStore 遇活跃目录 / 归档目录损坏 JSON 与损坏 result.json 均跳过不崩溃
        (tasks.root / "t-bad-active.json").write_text("{broken active", encoding="utf-8")
        done_m = tasks.root / "done" / "2026-12"
        done_m.mkdir(parents=True, exist_ok=True)
        (done_m / "t-bad-done.json").write_text("{broken done", encoding="utf-8")
        (bad_dir / "result.json").write_text("{broken result", encoding="utf-8")
        live_rows = tasks.list_tasks_since(now - 3600)
        self.assertTrue(any(r["id"] == t_legacy["id"] for r in live_rows))
        td_live_safe = summarize_task_dispatch(tasks, load_config(self.config_path), state_base=self.state_dir, now=now)
        self.assertEqual(td_live_safe["total"], 7)

        # 看板 HTML：零外链、零 emoji、告警条精准使用 var(--border-default)、JS 语法校验通过
        html_str = render_board_html(snap, token="tok-secret")
        self.assertEqual(re.findall(r"https?://[^\s\"'<>)]+", html_str), [])
        self.assertEqual(re.findall(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]", html_str), [])
        self.assertIn("renderTaskDispatchCard", html_str)
        fn_block = html_str.split("function renderTaskDispatchCard(td)", 1)[1].split("/* ====================", 1)[0]
        self.assertIn("border-bottom:1px solid var(--border-default)", fn_block)
        self.assertNotIn("var(--border)", fn_block)
        if node := shutil.which("node"):
            m = re.search(r"<script>([\s\S]*?)</script>", html_str)
            self.assertIsNotNone(m)
            with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as fh:
                fh.write(m.group(1))
                js_path = fh.name
            try:
                chk = subprocess.run([node, "--check", js_path], capture_output=True, text=True, timeout=10)
                self.assertEqual(chk.returncode, 0, chk.stderr)
            finally:
                Path(js_path).unlink(missing_ok=True)
