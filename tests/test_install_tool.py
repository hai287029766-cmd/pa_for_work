"""M4a 安装与校验工具（tools/install.py）单元测试：全程使用替身，绝不调用真实 launchctl 或触碰 ~/Library/LaunchAgents。"""
import io
import json
import os
import plistlib
import stat
from pathlib import Path
from unittest import mock

from dudu_core.config import DEFAULT_CONFIG, _deep_merge, load_user_config, validate_config
from dudu_core.paths import ROOT
from tools.install import (
    PLIST_NAME,
    check_event_conflict,
    install_service,
    main as install_main,
    render_plist,
    run_check,
    uninstall_service,
)
from tests.helpers import IsolatedDuduTestCase, write_executable


def _make_fake_launchctl(bin_dir, log_path, *, probe_mode="run"):
    """生成替身 launchctl 脚本：记录每次调用；在 bootstrap 一次性探针 plist 时本地模拟执行探针。"""
    script = f"""
    import json, os, plistlib, subprocess, sys
    from pathlib import Path

    LOG = Path({json.dumps(str(log_path))})
    MODE = {json.dumps(probe_mode)}
    args = sys.argv[1:]
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({{"args": args}}, ensure_ascii=False) + "\\n")

    if args[:1] == ["bootstrap"] and len(args) >= 3:
        plist_file = Path(args[2])
        if plist_file.is_file():
            obj = plistlib.loads(plist_file.read_bytes())
            label = str(obj.get("Label") or "")
            if label.startswith("com.dudu.core.probe."):
                if MODE == "fail_bootstrap":
                    sys.stderr.write("fake launchd bootstrap error\\n")
                    sys.exit(5)
                if MODE == "deny_probe":
                    prog = obj["ProgramArguments"]
                    rf = prog[prog.index("--result-file") + 1]
                    Path(rf).write_text(json.dumps({{
                        "ok": False, "message": "无权限读取目录（模拟 TCC 拒绝）"
                    }}, ensure_ascii=False), encoding="utf-8")
                    print(f"bootstrapped {{label}}")
                    sys.exit(0)
                if MODE == "run":
                    env = dict(os.environ)
                    env.update(obj.get("EnvironmentVariables") or {{}})
                    out_p = Path(obj["StandardOutPath"])
                    err_p = Path(obj["StandardErrorPath"])
                    res = subprocess.run(obj["ProgramArguments"], cwd=obj.get("WorkingDirectory"), env=env, capture_output=True, text=True, timeout=10)
                    out_p.write_text(res.stdout or "", encoding="utf-8")
                    err_p.write_text(res.stderr or "", encoding="utf-8")
                    print(f"bootstrapped {{label}} rc={{res.returncode}}")
                    sys.exit(0)
        print("bootstrapped")
        sys.exit(0)

    if args[:1] == ["bootout"]:
        print("booted out")
        sys.exit(0)

    sys.exit(0)
    """
    return write_executable(Path(bin_dir) / "fake_launchctl", script)


class TestInstallTool(IsolatedDuduTestCase):
    def setUp(self):
        super().setUp()
        # 构造全套可执行替身（node/agy/codex/lark-cli），不依赖宿主机真实路径
        self.fake_node = write_executable(
            self.fake_bin / "fake_node",
            """
            import os, subprocess, sys
            from pathlib import Path
            if sys.argv[1:2] == ["--version"]:
                print("v24.15.0")
                sys.exit(0)
            args = sys.argv[1:]
            if len(args) >= 2 and args[1] == "--probe":
                py = os.environ.get("DUDU_PYTHON", "/usr/bin/python3")
                probe_py = Path(args[0]).resolve().parent / "probe_documents.py"
                res = subprocess.run([py, str(probe_py), *args[2:]], env=os.environ)
                sys.exit(res.returncode)
            sys.exit(0)
            """,
        )
        self.fake_agy = write_executable(self.fake_bin / "fake_agy", "import sys; sys.exit(0)")
        self.fake_codex = write_executable(self.fake_bin / "fake_codex", "import sys; sys.exit(0)")
        self.default_cfg["paths"]["node"] = str(self.fake_node)
        self.default_cfg["feishu"]["profile"] = "board"
        self.write_config(self.default_cfg)
        (self.knowledge_dir / "README.md").write_text("# 知识库探针文件\n", encoding="utf-8")

    def test_render_plist_structure_and_validation(self):
        """plist 渲染：主程序为 node、运行 tools/launcher.mjs、KeepAlive=true、日志写进状态目录。"""
        xml_text, parsed = render_plist(
            node_path=str(self.fake_node),
            config_file=self.config_path,
            state_base=self.state_dir,
        )
        self.assertIn("com.dudu.core", xml_text)
        self.assertEqual(parsed["Label"], "com.dudu.core")
        self.assertEqual(parsed["ProgramArguments"], [str(self.fake_node), str(ROOT / "tools/launcher.mjs")])
        self.assertIs(parsed["KeepAlive"], True)
        self.assertIs(parsed["RunAtLoad"], True)
        self.assertEqual(parsed["ProcessType"], "Interactive")
        self.assertTrue(parsed["StandardOutPath"].startswith(str(self.state_dir)))
        self.assertTrue(parsed["StandardErrorPath"].startswith(str(self.state_dir)))
        self.assertEqual(parsed["EnvironmentVariables"]["DUDU_CONFIG"], str(self.config_path))
        self.assertEqual(parsed["EnvironmentVariables"]["DUDU_STATE"], str(self.state_dir))

        # CLI --render 写出到临时文件并用 plistlib 解析通过
        out_plist = self.root / "rendered.plist"
        rc = install_main(["--render", str(out_plist), "--config", str(self.config_path), "--state", str(self.state_dir)], stdout=io.StringIO())
        self.assertEqual(rc, 0)
        self.assertEqual(plistlib.loads(out_plist.read_bytes())["Label"], "com.dudu.core")

    def test_check_all_pass_and_probe_bootout_with_fake_launchctl(self):
        """--check 全通过：校验路径、配置、无事件冲突，且一次性 launchd 探针跑完即 bootout 卸掉。"""
        lctl_log = self.root / "launchctl.jsonl"
        fake_lctl = _make_fake_launchctl(self.fake_bin, lctl_log, probe_mode="run")

        out = io.StringIO()
        rc = install_main(
            [
                "--check",
                "--config", str(self.config_path),
                "--state", str(self.state_dir),
                "--launchctl", str(fake_lctl),
            ],
            stdout=out,
        )
        self.assertEqual(rc, 0, msg=out.getvalue())
        text = out.getvalue()
        self.assertIn("[PASS] node:", text)
        self.assertIn("[PASS] lark_cli:", text)
        self.assertIn("[PASS] agy:", text)
        self.assertIn("[PASS] codex:", text)
        self.assertIn("[PASS] event_conflict:", text)
        self.assertIn("[PASS] documents_probe:", text)
        self.assertIn("bootstrap:", text)
        self.assertIn("bootout[1]:", text)

        calls = [json.loads(ln)["args"] for ln in lctl_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(calls[0][0], "bootstrap")
        self.assertEqual(calls[-1][0], "bootout")
        self.assertIn("com.dudu.core.probe.", calls[-1][1])

    def test_check_blocks_on_event_conflict_and_probe_failure_still_boots_out(self):
        """事件冲突时 --check 报错且 --install 拒绝安装；探针失败时仍必须 bootout 卸掉一次性作业。"""
        # 1) 模拟 board 应用已有其他进程在消费事件
        self.update_lark_store(lambda st: st.update(event_status={
            "apps": [{
                "app_id": "cli_board_conflict",
                "status": "running",
                "running": True,
                "pid": 9999,
                "active_consumers": 1,
                "consumers": [{"pid": 10001, "event_key": "im.message.receive_v1"}],
            }],
        }))
        ev = check_event_conflict(str(self.fake_lark), profile="board")
        self.assertFalse(ev["ok"])
        self.assertTrue(ev["conflict"])
        self.assertIn("cli_board_conflict", ev["detail"])

        lctl_log = self.root / "lctl_conflict.jsonl"
        fake_lctl = _make_fake_launchctl(self.fake_bin, lctl_log, probe_mode="run")
        plist_dir = self.root / "LaunchAgents"
        err_inst = io.StringIO()
        rc_inst = install_main(
            [
                "--install",
                "--config", str(self.config_path),
                "--state", str(self.state_dir),
                "--plist-dir", str(plist_dir),
                "--launchctl", str(fake_lctl),
            ],
            stderr=err_inst,
        )
        self.assertEqual(rc_inst, 1)
        self.assertIn("事件消费冲突", err_inst.getvalue())
        self.assertFalse((plist_dir / PLIST_NAME).exists())

        # 2) 解除冲突，但探针被 TCC 拒绝 → check 失败且仍必须执行 bootout 清理
        self.update_lark_store(lambda st: st.update(event_status={
            "apps": [{"app_id": "cli_board_ok", "status": "not_running", "running": False}],
        }))
        lctl_deny_log = self.root / "lctl_deny.jsonl"
        fake_lctl_deny = _make_fake_launchctl(self.fake_bin, lctl_deny_log, probe_mode="deny_probe")
        rep = run_check(
            config_file=self.config_path,
            state_base=self.state_dir,
            launchctl_bin=str(fake_lctl_deny),
        )
        self.assertFalse(rep["ok"])
        probe_chk = next(c for c in rep["checks"] if c["name"] == "documents_probe")
        self.assertFalse(probe_chk["ok"])
        self.assertIn("无权限", probe_chk["detail"])
        deny_calls = [json.loads(ln)["args"] for ln in lctl_deny_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual([c[0] for c in deny_calls], ["bootstrap", "bootout"])

    def test_install_and_uninstall_with_fake_launchctl_and_temp_plist_dir(self):
        """--install 与 --uninstall：全用替身 launchctl 与临时 plist 目录，验证写入、启动与卸载清理。"""
        lctl_log = self.root / "lctl_install.jsonl"
        fake_lctl = _make_fake_launchctl(self.fake_bin, lctl_log, probe_mode="run")
        plist_dir = self.root / "LaunchAgents"

        res = install_service(
            config_file=self.config_path,
            state_base=self.state_dir,
            plist_dir=plist_dir,
            launchctl_bin=str(fake_lctl),
        )
        self.assertTrue(res["ok"])
        installed = plist_dir / PLIST_NAME
        self.assertTrue(installed.is_file())
        self.assertTrue((self.state_dir / "logs").is_dir())
        parsed = plistlib.loads(installed.read_bytes())
        self.assertEqual(parsed["ProgramArguments"], [str(self.fake_node), str(ROOT / "tools/launcher.mjs")])

        # 卸载：调用 bootout 并移除 plist
        ures = uninstall_service(plist_dir=plist_dir, launchctl_bin=str(fake_lctl))
        self.assertTrue(ures["ok"])
        self.assertTrue(ures["removed"])
        self.assertFalse(installed.exists())

        calls = [json.loads(ln)["args"] for ln in lctl_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
        # 顺序：probe bootstrap -> probe bootout -> prior service bootout -> service bootstrap -> uninstall bootout
        ops = [c[0] for c in calls]
        self.assertEqual(ops, ["bootstrap", "bootout", "bootout", "bootstrap", "bootout"])

    def test_init_config_generates_valid_config_and_refuses_overwrite_without_force(self):
        """--init 生成 0600 合法配置并自动探测单/双底座；未加 --force 拒绝覆盖；同时校验 config.example.json 合法。"""
        # 校验随仓发布的示例配置模板本身可通过 validate_config
        example_raw = load_user_config(ROOT / "docs/examples/config.example.json", strict=True)
        self.assertTrue(validate_config(_deep_merge(DEFAULT_CONFIG, example_raw)))

        new_cfg = self.root / "fresh_cfg" / "config.json"
        new_kb = self.root / "fresh_kb"
        new_proj = self.root / "fresh_projects"
        # 1) 仅 codex 可用时，自动选择 lead.backend = codex，fallback = []
        with mock.patch.dict(os.environ, {"DUDU_AGY": str(self.root / "no_agy"), "DUDU_CODEX": str(self.fake_codex)}):
            out = io.StringIO()
            rc = install_main(
                [
                    "--init",
                    "--config", str(new_cfg),
                    "--profile", "my-dudu",
                    "--knowledge", str(new_kb),
                    "--projects", str(new_proj),
                ],
                stdout=out,
            )
            self.assertEqual(rc, 0, msg=out.getvalue())
            self.assertIn("主理底座：codex", out.getvalue())
            self.assertIn("建议：", out.getvalue())
            self.assertIn("agy", out.getvalue())
            self.assertIn("gemini", out.getvalue())

        self.assertTrue(new_cfg.is_file())
        self.assertEqual(stat.S_IMODE(new_cfg.stat().st_mode), 0o600)
        self.assertTrue(new_kb.is_dir())
        self.assertTrue(new_proj.is_dir())
        parsed = json.loads(new_cfg.read_text(encoding="utf-8"))
        self.assertEqual(parsed["feishu"]["profile"], "my-dudu")
        self.assertEqual(parsed["lead"]["backend"], "codex")
        self.assertEqual(parsed["lead"]["fallback"], [])
        self.assertEqual(parsed["paths"]["projects_registry"], "~/.config/dudu-core/projects")

        # 2) 不加 --force 再次 --init 应拒绝覆盖
        err = io.StringIO()
        rc_dup = install_main(["--init", "--config", str(new_cfg)], stderr=err)
        self.assertEqual(rc_dup, 1)
        self.assertIn("配置文件已存在", err.getvalue())

        # 3) 加 --force 覆盖且切换为仅 agy 可用，自动生成 claude + [gemini]
        with mock.patch.dict(os.environ, {"DUDU_AGY": str(self.fake_agy), "DUDU_CODEX": str(self.root / "no_codex")}):
            out_force = io.StringIO()
            rc_force = install_main(
                ["--init", "--force", "--config", str(new_cfg), "--profile", "dudu2", "--knowledge", str(new_kb)],
                stdout=out_force,
            )
            self.assertEqual(rc_force, 0, msg=out_force.getvalue())
        parsed2 = json.loads(new_cfg.read_text(encoding="utf-8"))
        self.assertEqual(parsed2["feishu"]["profile"], "dudu2")
        self.assertEqual(parsed2["lead"]["backend"], "claude")
        self.assertEqual(parsed2["lead"]["fallback"], ["gemini"])

        # 4) 双底座均可用时，自动生成 claude + [gemini, codex]
        with mock.patch.dict(os.environ, {"DUDU_AGY": str(self.fake_agy), "DUDU_CODEX": str(self.fake_codex)}):
            out_both = io.StringIO()
            rc_both = install_main(
                ["--init", "--force", "--config", str(new_cfg), "--profile", "dudu3", "--knowledge", str(new_kb)],
                stdout=out_both,
            )
            self.assertEqual(rc_both, 0, msg=out_both.getvalue())
        parsed3 = json.loads(new_cfg.read_text(encoding="utf-8"))
        self.assertEqual(parsed3["lead"]["backend"], "claude")
        self.assertEqual(parsed3["lead"]["fallback"], ["gemini", "codex"])

    def test_check_passes_with_single_backend_when_lead_matches(self):
        """单底座机器且 lead.backend 匹配时 --check 通过（未装底座标 [WARN]）；缺失必需底座则失败。"""
        lctl_log = self.root / "lctl_single.jsonl"
        fake_lctl = _make_fake_launchctl(self.fake_bin, lctl_log, probe_mode="run")

        # 1) 主理配 claude，仅 agy 存在（codex 缺失）-> 通过且 codex 标 [WARN]
        self.default_cfg["paths"]["codex"] = str(self.root / "missing_codex")
        self.default_cfg["lead"]["backend"] = "claude"
        self.write_config(self.default_cfg)
        out_ok = io.StringIO()
        rc_ok = install_main(
            ["--check", "--config", str(self.config_path), "--state", str(self.state_dir), "--launchctl", str(fake_lctl)],
            stdout=out_ok,
        )
        self.assertEqual(rc_ok, 0, msg=out_ok.getvalue())
        self.assertIn("[PASS] agy:", out_ok.getvalue())
        self.assertIn("[WARN] codex:", out_ok.getvalue())

        # 2) 主理配 codex，但 codex 缺失 -> 失败且 codex 标 [FAIL]
        self.default_cfg["lead"]["backend"] = "codex"
        self.write_config(self.default_cfg)
        out_fail = io.StringIO()
        rc_fail = install_main(
            ["--check", "--config", str(self.config_path), "--state", str(self.state_dir), "--launchctl", str(fake_lctl)],
            stdout=out_fail,
        )
        self.assertEqual(rc_fail, 1, msg=out_fail.getvalue())
        self.assertIn("[FAIL] codex:", out_fail.getvalue())

    def test_seed_preset_roles_creates_templates_without_overwriting_existing(self):
        """--seed-roles 按推荐分工预置研发部与内容调研并写入完整模板，不覆盖已有角色与自定义 ROLE.md。"""
        from dudu_core.roles import RoleStore

        # 先手工预建一个自定义「研发部」与自定义主理 ROLE.md，确保 --seed-roles 绝不覆盖
        lead_role_md = self.knowledge_dir / "智能体协作" / "子代理" / "主理" / "ROLE.md"
        lead_role_md.parent.mkdir(parents=True, exist_ok=True)
        lead_role_md.write_text("# 自定义主理\n绝不可覆盖\n", encoding="utf-8")

        store = RoleStore(self.state_dir, config_override=self.config_path)
        store.ensure_lead()
        store.add_role("研发部", backend="gemini", duty="自定义研发职责。", fallback=["claude"])
        dev_role_md = Path(store.get_role("研发部")["files"]) / "ROLE.md"
        dev_role_md.write_text("# 自定义研发部\n保留原文\n", encoding="utf-8")

        out = io.StringIO()
        rc = install_main(["--seed-roles", "--config", str(self.config_path), "--state", str(self.state_dir)], stdout=out)
        self.assertEqual(rc, 0, msg=out.getvalue())
        self.assertIn("跳过已存在=研发部", out.getvalue())

        # 已有的主理与研发部设定及 ROLE.md 均保持不变
        self.assertEqual(lead_role_md.read_text(encoding="utf-8"), "# 自定义主理\n绝不可覆盖\n")
        self.assertEqual(dev_role_md.read_text(encoding="utf-8"), "# 自定义研发部\n保留原文\n")
        self.assertEqual(store.get_role("研发部")["backend"], "gemini")

        # 新建的「内容调研」按双底座自动选 gemini，且套用了 ROLE.md 模板
        res_role = store.get_role("内容调研")
        self.assertIsNotNone(res_role)
        self.assertEqual(res_role["backend"], "gemini")
        res_md = (Path(res_role["files"]) / "ROLE.md").read_text(encoding="utf-8")
        self.assertIn("结论先行", res_md)

        # 全新状态下再验证一次性新建 研发部(codex) + 内容调研(gemini) + 主理模板
        st2 = self.root / "seed_state_2"
        kb2 = self.root / "seed_kb_2"
        cfg2 = self.root / "seed_cfg_2.json"
        cfg2_data = json.loads(json.dumps(self.default_cfg))
        cfg2_data["paths"]["knowledge"] = str(kb2)
        cfg2_data["lead"] = {"name": "主理", "backend": "claude", "duty": "总协调。", "fallback": ["gemini", "codex"]}
        cfg2.write_text(json.dumps(cfg2_data), encoding="utf-8")
        out2 = io.StringIO()
        rc2 = install_main(["--seed-roles", "--config", str(cfg2), "--state", str(st2)], stdout=out2)
        self.assertEqual(rc2, 0, msg=out2.getvalue())
        self.assertIn("主理=主理(claude)", out2.getvalue())
        store2 = RoleStore(st2, config_override=cfg2)
        self.assertEqual(store2.get_role("研发部")["backend"], "codex")
        self.assertEqual(store2.get_role("内容调研")["backend"], "gemini")
        self.assertIn("高信噪比规范", (Path(store2.get_lead()["files"]) / "ROLE.md").read_text(encoding="utf-8"))
        self.assertIn("跨底座独立只读审查", (Path(store2.get_role("研发部")["files"]) / "ROLE.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    import unittest
    unittest.main()
