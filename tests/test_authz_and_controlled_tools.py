"""统一可配置授权引擎、4 个受控原子入口及看板手机按钮赋权 API 单测（全脱敏占位符）。"""
import argparse
import io
import json
import os
import re
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from dudu_core.authz import clear_authz_cache, evaluate_authz, resolve_git_repo_identity
from dudu_core.board import render_board_html
from dudu_core.cli import main as cli_main
from dudu_core.loop import Kernel
from dudu_core.paths import ROOT as KERNEL_ROOT
from plugins import feishu_doc_write, git_branch_mr, git_readonly, meego_write
from plugins.common import AuthError, PluginError
from tests.helpers import IsolatedDuduTestCase, wait_until, write_executable


def _post_json(url, payload, headers=None):
    req = urllib.request.Request(
        url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8", "replace"))


def _get_json(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _git_init_repo(repo_dir, *, remote_url="", branch="main", bare_origin=None):
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["/usr/bin/git", "init", "-b", branch], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["/usr/bin/git", "config", "user.name", "Test User"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["/usr/bin/git", "config", "user.email", "test@example.com"], cwd=str(repo_dir), check=True, capture_output=True)
    (repo_dir / "README.md").write_text("# demo\n", encoding="utf-8")
    subprocess.run(["/usr/bin/git", "add", "README.md"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["/usr/bin/git", "commit", "-m", "init"], cwd=str(repo_dir), check=True, capture_output=True)
    if bare_origin is not None:
        subprocess.run(["/usr/bin/git", "init", "--bare", "-b", branch, str(bare_origin)], check=True, capture_output=True)
        subprocess.run(["/usr/bin/git", "remote", "add", "origin", str(bare_origin)], cwd=str(repo_dir), check=True, capture_output=True)
        subprocess.run(["/usr/bin/git", "push", "-u", "origin", branch], cwd=str(repo_dir), check=True, capture_output=True)
    elif remote_url:
        subprocess.run(["/usr/bin/git", "remote", "add", "origin", remote_url], cwd=str(repo_dir), check=True, capture_output=True)


class TestAuthzEngineAndBoardAPI(IsolatedDuduTestCase):
    def setUp(self):
        super().setUp()
        clear_authz_cache()

    def test_authz_hot_reload_readback_revoke_and_readonly_hard_block(self):
        ws = self.root / "ws"
        repo_a = ws / "services" / "svc-a"
        repo_b = ws / "tools" / "tool-b"
        repo_extra = self.root / "extra-repo"
        _git_init_repo(repo_a, remote_url="https://gitlab.example.com/org/svc-a.git")
        _git_init_repo(repo_b, remote_url="https://gitlab.example.com/org/tool-b.git")
        _git_init_repo(repo_extra, remote_url="https://gitlab.example.com/org/extra-repo.git")
        mdir = ws / "manifest"
        mdir.mkdir(parents=True, exist_ok=True)
        (mdir / "default.xml").write_text(
            '<manifest>'
            '<project path="services/svc-a" name="org/svc-a"/>'
            '<project path="tools/tool-b" name="org/tool-b"/>'
            '</manifest>',
            encoding="utf-8",
        )

        cfg = dict(self.default_cfg)
        cfg["authz"] = {
            "excluded_worker_roles": ["交际花", "私聊托管"],
            "kernel_repos": [],
            "managed_tools": [],
            "resource_groups": {
                "repo_groups": {
                    "sample_repos": {
                        "manifest_workspaces": [str(ws)],
                        "include_repos": [str(repo_extra)],
                    }
                },
                "meego_spaces": {"space_alpha": ["space_alpha", "10001"]},
                "feishu_spaces": {},
            },
            "policies": [
                {"id": "p-rd-mr", "roles": ["研发部"], "tools": ["git-branch-mr"], "resources": {"repos": ["@sample_repos"]}, "mode": "auto"},
                {"id": "p-ro-bad", "roles": ["私聊托管"], "tools": ["git-branch-mr"], "resources": {"repos": ["@sample_repos"]}, "mode": "auto"},
                {"id": "p-ro-git", "roles": ["私聊托管"], "tools": ["git-readonly"], "resources": {"repos": ["@sample_repos"]}, "mode": "auto"},
                {"id": "p-doc-w", "roles": ["@all_workers"], "tools": ["feishu-doc-write"], "resources": {"feishu_space": "personal"}, "mode": "auto"},
                {"id": "p-mg-w", "roles": ["工单管家"], "tools": ["meego-write"], "resources": {"meego_spaces": ["@space_alpha"]}, "mode": "auto"},
            ],
        }
        self.write_config(cfg)

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            kernel.roles.add_role("研发部", backend="codex", duty="研发。")
            kernel.roles.add_role("策略产品", backend="codex", duty="策略。")
            kernel.roles.add_role("工单管家", backend="gemini", duty="工单。")
            kernel.roles.add_role("交际花", backend="deepseek", duty="群聊。", read_only=True, fallback=["codex"])
            kernel.roles.add_role("私聊托管", backend="deepseek", duty="托管。", read_only=True, fallback=["codex"])

            # 注册 4 个受控工具 + 模拟 dm-escrow-submit（非写工具）
            kernel.tools.add_tool(
                "git-readonly",
                command=["/usr/bin/python3", str(KERNEL_ROOT / "plugins/git_readonly.py")],
                host_internal=True,
                host_readonly=True,
                authz_managed=True,
                allowed_subcommands=["status", "log", "diff", "show", "rev-parse", "branch-list", "worktree-list"],
                free_params=["repo", "ref", "base", "head", "path", "limit"],
                bool_params=["stat", "json"],
                int_ranges={"limit": [1, 100]},
            )
            kernel.tools.add_tool("git-branch-mr", command=["/usr/bin/python3", str(KERNEL_ROOT / "plugins/git_branch_mr.py")], needs_credentials=True, write_tool=True, authz_managed=True)
            kernel.tools.add_tool("feishu-doc-write", command=["/usr/bin/python3", str(KERNEL_ROOT / "plugins/feishu_doc_write.py")], needs_credentials=True, write_tool=True, authz_managed=True)
            kernel.tools.add_tool("meego-write", command=["/usr/bin/python3", str(KERNEL_ROOT / "plugins/meego_write.py")], needs_credentials=True, write_tool=True, authz_managed=True)
            kernel.tools.add_tool("dm-escrow-submit", command=["/usr/bin/python3", "-c", "print('ok')"], needs_credentials=True)

            # 1) 研发部命中 @sample_repos（含 manifest 仓与 include_repos 仓）；内核仓 ROOT 硬拒
            out = io.StringIO()
            self.assertEqual(cli_main(["authz", "check", "--role", "研发部", "--tool", "git-branch-mr", "--subcmd", "commit", "--repo", str(repo_a)], state_base=self.state_dir, stdout=out), 0)
            self.assertIn("auto", out.getvalue())

            out_ext = io.StringIO()
            self.assertEqual(cli_main(["authz", "check", "--role", "研发部", "--tool", "git-branch-mr", "--subcmd", "commit", "--repo", str(repo_extra)], state_base=self.state_dir, stdout=out_ext), 0)
            self.assertIn("auto", out_ext.getvalue())

            out_kern = io.StringIO()
            self.assertEqual(cli_main(["authz", "check", "--role", "研发部", "--tool", "git-branch-mr", "--subcmd", "commit", "--repo", str(KERNEL_ROOT)], state_base=self.state_dir, stdout=out_kern), 0)
            self.assertIn("hard:kernel_repo_excluded", out_kern.getvalue())

            # 2) @all_workers 自动排除交际花与私聊托管；read_only=true 角色即使被配置写进 auto 也硬拦截写工具
            res_strat = evaluate_authz(kernel.tools.get_tool("feishu-doc-write"), ["create"], caller_role="策略产品", authz_store=kernel.authz, roles_store=kernel.roles, config_override=self.config_path)
            self.assertEqual(res_strat["decision"], "auto")
            for ro_name in ("交际花", "私聊托管"):
                r_doc = evaluate_authz(kernel.tools.get_tool("feishu-doc-write"), ["create"], caller_role=ro_name, authz_store=kernel.authz, roles_store=kernel.roles, config_override=self.config_path)
                self.assertEqual(r_doc["decision"], "deny")
                self.assertEqual(r_doc["hard_guard"], "read_only_role")
            r_bad_cfg = evaluate_authz(kernel.tools.get_tool("git-branch-mr"), ["commit", "--repo", str(repo_a)], caller_role="私聊托管", authz_store=kernel.authz, roles_store=kernel.roles, config_override=self.config_path)
            self.assertEqual(r_bad_cfg["decision"], "deny")
            self.assertEqual(r_bad_cfg["hard_guard"], "read_only_role")
            # 只读角色仍允许 git-readonly 与 dm-escrow-submit
            r_git_ro = evaluate_authz(kernel.tools.get_tool("git-readonly"), ["status", "--repo", str(repo_a)], caller_role="私聊托管", authz_store=kernel.authz, roles_store=kernel.roles, config_override=self.config_path)
            self.assertEqual(r_git_ro["decision"], "auto")
            r_esc = kernel.tools.plan_call("dm-escrow-submit", [], caller_role="私聊托管", role_read_only=True)
            self.assertEqual(r_esc["returncode"], 0)

            # 3) 真实调用 git-readonly（免审执行）与未授权角色调用被拒
            ro_plan = kernel.tools.plan_call("git-readonly", ["status", "--repo", str(repo_a)], caller_role="私聊托管", role_read_only=True)
            self.assertEqual(ro_plan["mode"], "proxied")
            self.assertEqual(ro_plan["returncode"], 0)
            with self.assertRaises(PermissionError):
                kernel.tools.plan_call("meego-write", ["create", "--space", "space_beta"], caller_role="工单管家")

            # 4) 仅改配置热生效：把策略产品加入 git-branch-mr -> 即时读回生效
            cfg2 = json.loads(self.config_path.read_text(encoding="utf-8"))
            cfg2["authz"]["policies"].append({"id": "p-strat-mr", "roles": ["策略产品"], "tools": ["git-branch-mr"], "resources": {"repos": ["org/svc-a"]}, "mode": "auto"})
            self.write_config(cfg2)
            r_s_mr = evaluate_authz(kernel.tools.get_tool("git-branch-mr"), ["commit", "--repo", str(repo_a)], caller_role="策略产品", authz_store=kernel.authz, roles_store=kernel.roles, config_override=self.config_path)
            self.assertEqual(r_s_mr["decision"], "auto")
            r_s_deny = evaluate_authz(kernel.tools.get_tool("git-branch-mr"), ["commit", "--repo", str(repo_b)], caller_role="策略产品", authz_store=kernel.authz, roles_store=kernel.roles, config_override=self.config_path)
            self.assertEqual(r_s_deny["decision"], "deny")

            # 5) 看板 HTTP API 安全与一键赋权/切模式/撤权/审批回归
            base_url, token = kernel.board.url().split("?token=", 1)
            # POST / 仍严格返回 405
            c_root, _ = _post_json(f"{base_url}?token={token}", {})
            self.assertEqual(c_root, 405)
            # query-only token POST 拒绝（401）
            c_q, _ = _post_json(f"{base_url}api/board/authz/upsert?token={token}", {"roles": ["策略产品"], "tools": ["git-readonly"], "mode": "auto"})
            self.assertEqual(c_q, 401)
            # cross-site POST 与 Origin: null 均拒绝（403）
            c_xs, _ = _post_json(f"{base_url}api/board/authz/upsert", {"roles": ["策略产品"], "tools": ["git-readonly"], "mode": "auto"}, headers={"X-Dudu-Token": token, "Sec-Fetch-Site": "cross-site"})
            self.assertEqual(c_xs, 403)
            c_on, _ = _post_json(f"{base_url}api/board/authz/upsert", {"roles": ["策略产品"], "tools": ["git-readonly"], "mode": "auto"}, headers={"X-Dudu-Token": token, "Origin": "null"})
            self.assertEqual(c_on, 403)
            # 合法 Header Token 切模式 auto -> approve，即时生效
            c_up, body_up = _post_json(
                f"{base_url}api/board/authz/upsert",
                {"id": "p-rd-mr", "roles": ["研发部"], "tools": ["git-branch-mr"], "resources": {"repos": ["@sample_repos"]}, "mode": "approve"},
                headers={"X-Dudu-Token": token},
            )
            self.assertEqual(c_up, 200, msg=body_up)
            apr_plan = kernel.tools.plan_call("git-branch-mr", ["commit", "--repo", str(repo_a)], caller_role="研发部")
            self.assertEqual(apr_plan["mode"], "pending_approval")

            # 看板一键拒绝 pending 审批
            apr_id = apr_plan["approval"]["id"]
            c_dec, body_dec = _post_json(
                f"{base_url}api/board/approvals/decide",
                {"id": apr_id, "decision": "reject"},
                headers={"X-Dudu-Token": token},
            )
            self.assertEqual(c_dec, 200, msg=body_dec)
            self.assertEqual(kernel.tools.get_approval(apr_id)["status"], "rejected")

            # 看板一键撤权 -> 撤权即拒
            c_rev, body_rev = _post_json(
                f"{base_url}api/board/authz/revoke",
                {"kind": "policy", "id": "p-rd-mr"},
                headers={"X-Dudu-Token": token},
            )
            self.assertEqual(c_rev, 200, msg=body_rev)
            with self.assertRaises(PermissionError):
                kernel.tools.plan_call("git-branch-mr", ["commit", "--repo", str(repo_a)], caller_role="研发部")

            # 看板快照包含 authz 与 0 emoji / 0 外链 / 0 令牌泄露
            c_snap, snap = _get_json(f"{base_url}api/board", headers={"X-Dudu-Token": token})
            self.assertEqual(c_snap, 200)
            self.assertIn("authz", snap)
            html_str = render_board_html(snap, token=token)
            self.assertNotIn(token, html_str)
            self.assertEqual(re.findall(r"https?://[^\s\"'<>)]+", html_str), [])
            self.assertEqual(re.findall(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]", html_str), [])
            self.assertIn("mobile-stack-table", html_str)
            self.assertIn("apr-decide", html_str)


class TestControlledEntrypointPlugins(IsolatedDuduTestCase):
    def test_feishu_doc_write_personal_only_and_readback(self):
        fake_log = self.root / "lark_calls.jsonl"
        fake_lark = write_executable(
            self.fake_bin / "fake_lark",
            f"""
            import json, sys
            from pathlib import Path
            args = sys.argv[1:]
            with Path({json.dumps(str(fake_log))}).open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(args, ensure_ascii=False) + "\\n")
            if args[:2] == ["--profile", "user-docs-test"]:
                args = args[2:]
            if args[:2] == ["drive", "+inspect"]:
                u = args[args.index("--url") + 1]
                if "wiki" in u:
                    print(json.dumps({{"ok": True, "data": {{"obj_type": "docx", "obj_token": "doc_wiki", "space_id": "sp_999", "title": "Wiki Doc"}}}}))
                elif "other" in u:
                    print(json.dumps({{"ok": True, "data": {{"obj_type": "docx", "obj_token": "doc_other", "space_id": "", "owner_id": "ou_someone_else", "title": "Other Doc"}}}}))
                else:
                    print(json.dumps({{"ok": True, "data": {{"obj_type": "docx", "obj_token": "doc_mine", "space_id": "", "owner_id": "ou_owner_test", "title": "My Doc"}}}}))
            elif args[:2] == ["docs", "+create"]:
                print(json.dumps({{"ok": True, "data": {{"document": {{"document_id": "doc_new1", "revision_id": 1, "url": "https://example.feishu.cn/docx/doc_new1"}}}}}}))
            elif args[:2] == ["docs", "+update"]:
                print(json.dumps({{"ok": True, "data": {{"document": {{"document_id": "doc_mine", "revision_id": 2}}}}}}))
            elif args[:2] == ["docs", "+media-insert"]:
                print(json.dumps({{"ok": True, "data": {{"block_id": "blk1", "file_token": "img_tok_1"}}}}))
            elif args[:2] == ["docs", "+fetch"]:
                print(json.dumps({{"ok": True, "data": {{"markdown": "# readback ok"}}}}))
            else:
                print(json.dumps({{"ok": False, "error": {{"message": "unexpected " + str(args)}}}}))
                sys.exit(1)
            """,
        )
        cfg = dict(self.default_cfg)
        cfg["owner"] = {"open_id": "ou_owner_test"}
        cfg["feishu_docs"] = {"lark_cli": str(fake_lark), "profile": "user-docs-test", "identity": "user"}
        self.write_config(cfg)

        # 硬拒权限/身份参数
        self.assertEqual(feishu_doc_write.main(["create", "--title", "x", "--as", "bot", "--config", str(self.config_path)]), 1)
        self.assertEqual(feishu_doc_write.main(["update", "--doc", "doc_mine", "--permission", "public", "--config", str(self.config_path)]), 1)
        self.assertEqual(feishu_doc_write.main(["update", "--doc", "doc_mine", "--share", "all", "--config", str(self.config_path)]), 1)

        # create 强制 --as user + 自动读回
        ns = feishu_doc_write.build_parser().parse_args(["create", "--title", "测试", "--content", "# hello", "--config", str(self.config_path)])
        ns.action = ns.action or ns.pos_action
        res = feishu_doc_write.run_feishu_doc_write(ns, cfg=cfg, cli_bin=str(fake_lark))
        self.assertTrue(res["ok"] and res["readback_verified"])
        self.assertEqual(res["identity"], "user")

        # update Wiki 与非本人文档均硬拒
        ns_w = feishu_doc_write.build_parser().parse_args(["update", "--doc", "https://example.feishu.cn/wiki/wiki1234", "--content", "x", "--config", str(self.config_path)])
        ns_w.action = ns_w.action or ns_w.pos_action
        with self.assertRaises(AuthError):
            feishu_doc_write.run_feishu_doc_write(ns_w, cfg=cfg, cli_bin=str(fake_lark))
        ns_o = feishu_doc_write.build_parser().parse_args(["update", "--doc", "https://example.feishu.cn/docx/other1234", "--content", "x", "--config", str(self.config_path)])
        ns_o.action = ns_o.action or ns_o.pos_action
        with self.assertRaises(AuthError):
            feishu_doc_write.run_feishu_doc_write(ns_o, cfg=cfg, cli_bin=str(fake_lark))

        # update 个人文档 + insert-image + 读回
        ns_u = feishu_doc_write.build_parser().parse_args(["update", "--doc", "https://example.feishu.cn/docx/mine1234", "--content", "add", "--config", str(self.config_path)])
        ns_u.action = ns_u.action or ns_u.pos_action
        self.assertTrue(feishu_doc_write.run_feishu_doc_write(ns_u, cfg=cfg, cli_bin=str(fake_lark))["readback_verified"])

        img_p = self.root / "sample.png"
        img_p.write_bytes(b"\x89PNG\r\n\x1a\n" + b"0" * 32)
        ns_i = feishu_doc_write.build_parser().parse_args(["insert-image", "--doc", "https://example.feishu.cn/docx/mine1234", "--file", str(img_p), "--config", str(self.config_path)])
        ns_i.action = ns_i.action or ns_i.pos_action
        self.assertTrue(feishu_doc_write.run_feishu_doc_write(ns_i, cfg=cfg, cli_bin=str(fake_lark))["readback_verified"])

        # 确认所有 lark-cli 调用均带 --as user
        calls = [json.loads(ln) for ln in fake_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
        for c in calls:
            self.assertEqual(c[c.index("--as") + 1], "user")

    def test_git_readonly_and_git_branch_mr_redlines_and_cross_backend_review(self):
        repo = self.root / "biz-repo"
        bare = self.root / "biz-repo.git"
        _git_init_repo(repo, branch="main", bare_origin=bare)
        (repo / "app.py").write_text("x = 1\n", encoding="utf-8")

        # git-readonly 正常读与选项注入拦截
        self.assertEqual(git_readonly.main(["status", "--repo", str(repo), "--json"]), 0)
        self.assertEqual(git_readonly.main(["log", "--repo", str(repo), "--ref", "--exec=bad"]), 1)
        self.assertEqual(git_readonly.main(["diff", "--repo", str(repo), "-c", "core.pager=cat"]), 1)

        # git-branch-mr 拦截内核仓、强推、保护分支与 merge
        self.assertEqual(git_branch_mr.main(["commit", "--repo", str(KERNEL_ROOT), "-m", "bad"]), 1)
        self.assertEqual(git_branch_mr.main(["push", "--repo", str(repo), "--branch", "feat/x", "--force"]), 1)
        self.assertEqual(git_branch_mr.main(["push", "--repo", str(repo), "--branch", "+feat/x"]), 1)
        self.assertEqual(git_branch_mr.main(["commit", "--repo", str(repo), "-m", "on main"]), 1)
        self.assertEqual(git_branch_mr.main(["push", "--repo", str(repo), "--branch", "main"]), 1)
        self.assertEqual(git_branch_mr.main(["push", "--repo", str(repo), "--branch", "verify"]), 1)
        self.assertEqual(git_branch_mr.main(["merge", "--repo", str(repo)]), 1)

        # 在隔离特性分支提交成功
        ns_c = git_branch_mr.build_parser().parse_args([
            "commit", "--repo", str(repo), "--create-branch", "feat/demo-authz", "-m", "feat: demo",
            "--state-dir", str(self.state_dir), "--config", str(self.config_path),
        ])
        ns_c.action = ns_c.action or ns_c.pos_action
        cres = git_branch_mr.run_git_branch_mr(ns_c, cfg=self.default_cfg)
        head_sha = cres["commit_sha"]
        self.assertEqual(cres["branch"], "feat/demo-authz")

        # 构造任务记录验证推前异底座独审
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False, enable_board=False) as kernel:
            kernel.roles.add_role("研发部", backend="codex", duty="研发。")
            t_author = kernel.tasks.create(owner_role="研发部", backend="codex", text="实现 feat")
            kernel.tasks.complete(t_author["id"], "done", git_info={"commit": head_sha, "commits": [head_sha]})
            t_same = kernel.tasks.create(owner_role="研发部", backend="codex", text=f"审 {head_sha}")
            kernel.tasks.complete(t_same["id"], f"0 阻断 放行 {head_sha}")
            t_wrong_sha = kernel.tasks.create(owner_role="研发部", backend="gemini", text="审 deadbeef1234")
            kernel.tasks.complete(t_wrong_sha["id"], "0 阻断 放行 deadbeef1234")
            t_good = kernel.tasks.create(owner_role="研发部", backend="gemini", text=f"独审 {head_sha}")
            kernel.tasks.complete(t_good["id"], f"放行（0 阻断）SHA={head_sha[:12]}")

            # 缺独审、同底座、错 SHA 均拒绝
            for bad_tid in ("", t_same["id"], t_wrong_sha["id"], t_author["id"]):
                ns_p = git_branch_mr.build_parser().parse_args([
                    "push", "--repo", str(repo), "--branch", "feat/demo-authz",
                    "--review-task-id", bad_tid, "--author-task-id", t_author["id"],
                    "--state-dir", str(self.state_dir), "--config", str(self.config_path),
                ])
                ns_p.action = ns_p.action or ns_p.pos_action
                with self.assertRaises(PluginError):
                    git_branch_mr.run_git_branch_mr(ns_p, cfg=self.default_cfg)

            # 异底座且 SHA 匹配 -> push 成功至 bare origin
            ns_ok = git_branch_mr.build_parser().parse_args([
                "push", "--repo", str(repo), "--branch", "feat/demo-authz",
                "--review-task-id", t_good["id"], "--author-task-id", t_author["id"],
                "--state-dir", str(self.state_dir), "--config", str(self.config_path),
            ])
            ns_ok.action = ns_ok.action or ns_ok.pos_action
            pres = git_branch_mr.run_git_branch_mr(ns_ok, cfg=self.default_cfg)
            self.assertTrue(pres["ok"])
            self.assertEqual(pres["review"]["review_backend"], "gemini")

        # 伪造远端 slug 与 origin 不一致被拒；mr-create 幂等 + mr-update 读回核验
        subprocess.run(["/usr/bin/git", "remote", "set-url", "origin", "https://gitlab.example.com/org/biz-repo.git"], cwd=str(repo), check=True, capture_output=True)
        ns_spoof = git_branch_mr.build_parser().parse_args(["mr-create", "--repo", str(repo), "--gitlab-repo", "org/other-repo", "--title", "t"])
        ns_spoof.action = ns_spoof.action or ns_spoof.pos_action
        with self.assertRaises(PluginError):
            git_branch_mr.run_git_branch_mr(ns_spoof, cfg=self.default_cfg)

        def _fake_api(_cfg, path, method="GET", body=None, **_kw):
            if method == "GET" and "state=opened" in path:
                return [], {}
            if method == "POST" and path.endswith("/merge_requests"):
                return {"iid": 42, "web_url": "https://gitlab.example.com/org/biz-repo/-/merge_requests/42", "state": "opened", "source_branch": body["source_branch"], "target_branch": body["target_branch"], "title": body["title"]}, {}
            if method == "PUT" and path.endswith("/merge_requests/42"):
                return {"iid": 42, **body}, {}
            return {"iid": 42, "web_url": "https://gitlab.example.com/org/biz-repo/-/merge_requests/42", "state": "opened", "source_branch": "feat/demo-authz", "target_branch": "main", "title": "Draft: ok"}, {}

        with mock.patch.object(git_branch_mr, "gitlab_api_json", side_effect=_fake_api):
            ns_mc = git_branch_mr.build_parser().parse_args(["mr-create", "--repo", str(repo), "--title", "ok", "--draft"])
            ns_mc.action = ns_mc.action or ns_mc.pos_action
            mres = git_branch_mr.run_git_branch_mr(ns_mc, cfg=self.default_cfg)
            self.assertTrue(mres["ok"] and mres["readback_verified"])
            self.assertEqual(mres["iid"], 42)
            ns_mu = git_branch_mr.build_parser().parse_args(["mr-update", "--repo", str(repo), "--iid", "42", "--title", "updated"])
            ns_mu.action = ns_mu.action or ns_mu.pos_action
            ures = git_branch_mr.run_git_branch_mr(ns_mu, cfg=self.default_cfg)
            self.assertTrue(ures["ok"] and ures["readback_verified"])

    def test_meego_write_hard_blocks_terminal_states_and_reads_back(self):
        class FakeMeegle:
            def __init__(self):
                self.calls = []

            def call(self, subcmds, params=None, *, flags=(), input_obj=None):
                self.calls.append((subcmds, params, input_obj))
                if subcmds == ("project", "search"):
                    return {"list": [{"project_key": "pk_alpha", "name": "Alpha Space", "simple_name": "space_alpha"}]}
                if subcmds == ("user", "search"):
                    return {"list": [{"user_key": "u1", "name_cn": "Alice", "email": "alice@example.com"}]}
                if subcmds == ("workitem", "create"):
                    return {"work_item_id": 9001}
                if subcmds == ("workitem", "get"):
                    return {"work_item_attribute": {"work_item_status": {"name": "开始"}}}
                if subcmds == ("view", "get"):
                    return {"list": [{"id": 9001}]}
                return {"ok": True}

        cli = FakeMeegle()
        # 终态硬拦截
        for bad_fields in (
            '[{"field_key":"work_item_status","field_value":"已关闭"}]',
            '[{"field_key":"status","field_value":{"label":"terminated"}}]',
            '[{"field_key":"abort_reason","field_value":"dup"}]',
            '[{"field_key":"archiving_status","field_value":"archived"}]',
        ):
            ns_bad = meego_write.build_parser().parse_args(["update-fields", "--space", "space_alpha", "--id", "9001", "--fields-json", bad_fields])
            ns_bad.action = ns_bad.action or ns_bad.pos_action
            with self.assertRaises(PluginError):
                meego_write.run_meego_write(ns_bad, cfg=self.default_cfg, cli=cli)
        self.assertEqual(meego_write.main(["update-fields", "--space", "space_alpha", "--id", "9001", "--status", "已关闭"]), 1)
        self.assertEqual(meego_write.main(["update-fields", "--space", "space_alpha", "--id", "9001", "--transition-id", "t1"]), 1)

        # 正常建单 / 改派 / 改非终态字段 / 视图增删 + 自动读回
        for argv in (
            ["create", "--space", "space_alpha", "--title", "新单测试", "--priority", "P1"],
            ["reassign", "--space", "space_alpha", "--id", "9001", "--assignee", "Alice"],
            ["update-fields", "--space", "space_alpha", "--id", "9001", "--fields-json", '{"priority":"P2"}'],
            ["view-add", "--space", "space_alpha", "--view-id", "v1", "--work-item-ids", "9001"],
            ["view-remove", "--space", "space_alpha", "--view-id", "v1", "--work-item-ids", "9001"],
        ):
            ns = meego_write.build_parser().parse_args(argv)
            ns.action = ns.action or ns.pos_action
            res = meego_write.run_meego_write(ns, cfg=self.default_cfg, cli=cli)
            self.assertTrue(res["ok"] and res["readback_verified"], msg=argv)

    def test_security_review_regressions_b1_b3_s1_s9(self):
        # B3：多值重复参数、位置动作与 --action 冲突、-- 分隔符、resources.params 重复值均硬拒绝
        tool_mr = {"name": "git-branch-mr", "write_tool": True, "authz_managed": True, "outward": True}
        cfg = dict(self.default_cfg)
        cfg["authz"] = {
            "policies": [
                {"id": "p-mr", "roles": ["研发部"], "tools": ["git-branch-mr"], "subcommands": ["commit"], "resources": {"repos": ["org/allowed"]}, "mode": "auto"},
            ]
        }
        for bad_args in (
            ["commit", "--repo", "org/allowed", "--repo", "org/forbidden"],
            ["commit", "--action", "push", "--repo", "org/allowed"],
            ["commit", "--repo", "org/allowed", "--", "--force"],
        ):
            res = evaluate_authz(tool_mr, bad_args, caller_role="研发部", cfg=cfg)
            self.assertEqual(res["decision"], "deny", msg=bad_args)
            self.assertEqual(res["hard_guard"], "ambiguous_args")

        # B3: resources.params 重复参数绕过拦截
        tool_p = {"name": "custom-p", "write_tool": False, "authz_managed": True, "host_internal": True, "host_readonly": True, "params": ["env"]}
        cfg_p = dict(self.default_cfg)
        cfg_p["authz"] = {"policies": [{"id": "p-env", "roles": ["研发部"], "tools": ["custom-p"], "resources": {"params": {"env": "dev"}}, "mode": "auto"}]}
        self.assertEqual(evaluate_authz(tool_p, ["--env", "dev", "--env", "prod"], caller_role="研发部", cfg=cfg_p)["decision"], "deny")
        self.assertEqual(evaluate_authz(tool_p, ["--env", "dev"], caller_role="研发部", cfg=cfg_p)["decision"], "auto")

        # B1: 内核环境变量注入时禁止命令行覆盖 --config / --state-dir / --caller-role / --meegle-bin
        with mock.patch.dict(os.environ, {"DUDU_CALLER_ROLE": "研发部", "DUDU_STATE": str(self.state_dir)}):
            self.assertEqual(git_branch_mr.main(["commit", "--repo", "/tmp/x", "--config", "/tmp/evil.json", "-m", "hi"]), 1)
            self.assertEqual(git_branch_mr.main(["commit", "--repo", "/tmp/x", "--state-dir", "/tmp/evil", "-m", "hi"]), 1)
            self.assertEqual(git_branch_mr.main(["commit", "--repo", "/tmp/x", "--caller-role", "主理", "-m", "hi"]), 1)
            self.assertEqual(feishu_doc_write.main(["create", "--title", "t", "--config", "/tmp/evil.json"]), 1)
            self.assertEqual(meego_write.main(["create", "--space", "space_alpha", "--title", "t", "--meegle-bin", "/bin/echo"]), 1)

        # B2 & S3: feishu-doc-write --content-file 拒读敏感目录 + _assert_personal_doc fail-closed 拒 /wiki/ 与缺 owner
        ssh_dir = Path.home() / ".ssh"
        if ssh_dir.is_dir():
            first_ssh = next((p for p in ssh_dir.iterdir() if p.is_file()), None)
            if first_ssh:
                with self.assertRaises(PluginError):
                    feishu_doc_write._load_content_text("", str(first_ssh), config_override=self.config_path)
        with self.assertRaises(PluginError):
            feishu_doc_write._assert_personal_doc({"space_id": "", "raw": {}}, {"owner": {"open_id": "ou_1"}})
        with self.assertRaises(PluginError):
            feishu_doc_write._assert_personal_doc({"space_id": "", "url": "https://example.feishu.cn/wiki/abc", "raw": {"owner_id": "ou_1"}}, {"owner": {"open_id": "ou_1"}})

        # S2: meego-write 拦截非清单状态键、布尔终态与字段别名
        for bad_f in (
            [{"field_key": "issue_status", "field_value": "status_closed"}],
            [{"field_alias": "is_closed", "field_value": True}],
            [{"field_key": "bug_state", "field_value": "node_terminated"}],
            [{"field_key": "transition_id", "field_value": "t9"}],
        ):
            with self.assertRaises(PluginError):
                meego_write.validate_no_terminal_mutation(bad_f)

        # S1: git-branch-mr 拦截混合否定结论（如「不通过，单测通过」）与阻断:1 与写任务
        head_sha = "abcdef1234567890abcdef1234567890abcdef12"
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False, enable_board=False) as kernel:
            kernel.roles.add_role("研发部", backend="codex", duty="研发。")
            t_auth = kernel.tasks.create(owner_role="研发部", backend="codex", text="impl")
            kernel.tasks.complete(t_auth["id"], "done", git_info={"commit": head_sha, "commits": [head_sha]})
            t_mix = kernel.tasks.create(owner_role="研发部", backend="gemini", text=f"review {head_sha}")
            kernel.tasks.complete(t_mix["id"], f"不通过，但单测通过 {head_sha[:12]}")
            with self.assertRaises(PluginError):
                git_branch_mr._verify_cross_backend_review(review_task_id=t_mix["id"], head_sha=head_sha, author_task_id=t_auth["id"], state_base=self.state_dir)
            t_blk = kernel.tasks.create(owner_role="研发部", backend="gemini", text=f"review {head_sha}")
            kernel.tasks.complete(t_blk["id"], f"阻断: 1 处问题 {head_sha[:12]}")
            with self.assertRaises(PluginError):
                git_branch_mr._verify_cross_backend_review(review_task_id=t_blk["id"], head_sha=head_sha, author_task_id=t_auth["id"], state_base=self.state_dir)
            t_empty = kernel.tasks.create(owner_role="研发部", backend="gemini", text=f"review {head_sha}")
            kernel.tasks.complete(t_empty["id"], "")
            with self.assertRaises(PluginError):
                git_branch_mr._verify_cross_backend_review(review_task_id=t_empty["id"], head_sha=head_sha, author_task_id=t_auth["id"], state_base=self.state_dir)

            # S6: upsert_policy 强制 source="runtime" 不可伪造为 "config"
            kernel.roles.add_role("私聊托管", backend="deepseek", duty="托管。", read_only=True)
            pol = kernel.authz.upsert_policy({"id": "p-fake-src", "source": "config", "roles": ["研发部"], "tools": ["git-readonly"], "mode": "auto"})
            self.assertEqual(pol["source"], "runtime")
            # S9: 混合角色包含只读角色时拒授写工具
            with self.assertRaises(Exception):
                kernel.authz.upsert_policy({"id": "p-mix-ro", "roles": ["私聊托管", "研发部"], "tools": ["git-branch-mr"], "resources": {"repos": ["org/a"]}, "mode": "auto"}, roles_store=kernel.roles, tools_store=kernel.tools)
            # S5: 通配工具或 .git remote 指向内核仓拒保存
            with self.assertRaises(Exception):
                kernel.authz.upsert_policy({"id": "p-kern-star", "roles": ["研发部"], "tools": ["*"], "resources": {"repos": ["https://gitlab.example.com/org/dudu-core.git"]}, "mode": "auto"})
            # R7: 看板 authz/revoke kind=standing 非法 id（含布尔）返回 400 而非 500
            with self.assertRaises(ValueError):
                kernel._handle_board_http_action("/api/board/authz/revoke", {"kind": "standing", "id": "not-an-int"})
            with self.assertRaises(ValueError):
                kernel._handle_board_http_action("/api/board/authz/revoke", {"kind": "standing", "id": True})
            with self.assertRaises(ValueError):
                kernel._handle_board_http_action("/api/board/authz/revoke", {"kind": "standing", "id": 1.5})

            # Round 3 B3：后置位置动作与短参数黏连 -apush 不得绕过 deny/subcommands 策略
            cfg_b3 = dict(self.default_cfg)
            cfg_b3["authz"] = {
                "policies": [
                    {"id": "p-allow-all", "roles": ["研发部"], "tools": ["git-branch-mr"], "resources": {"repos": ["org/allowed"]}, "mode": "auto"},
                    {"id": "p-deny-push", "roles": ["研发部"], "tools": ["git-branch-mr"], "subcommands": ["push"], "resources": {"repos": ["org/allowed"]}, "mode": "deny"},
                ]
            }
            self.assertEqual(evaluate_authz(tool_mr, ["--repo", "org/allowed", "push"], caller_role="研发部", cfg=cfg_b3)["decision"], "deny")
            self.assertEqual(evaluate_authz(tool_mr, ["-apush", "--repo", "org/allowed"], caller_role="研发部", cfg=cfg_b3)["decision"], "deny")

            # Round 3 S9：非 owner 主理传入字符串 "false" 不得解除只读角色锁，也不得移除只读角色
            lead_tok = kernel.tokens.issue(role=kernel.roles.get_lead()["name"], lead=True, letter_id="m-test", run_id="r-test", role_read_only=False)
            with self.assertRaises(PermissionError):
                kernel.handle_ipc({"op": "roles_set", "token": lead_tok, "name": "私聊托管", "changes": {"read_only": "false"}})
            with self.assertRaises(PermissionError):
                kernel.handle_ipc({"op": "roles_remove", "token": lead_tok, "name": "私聊托管"})

            # Round 3 S1：无关异底座 --author-task-id 与否定放行短语拦截
            t_other_sha = kernel.tasks.create(owner_role="研发部", backend="codex", text="other")
            kernel.tasks.complete(t_other_sha["id"], "done", git_info={"commit": "1111111111111111111111111111111111111111", "commits": ["1111111111111111111111111111111111111111"]})
            t_ok_rev = kernel.tasks.create(owner_role="研发部", backend="gemini", text="rev")
            kernel.tasks.complete(t_ok_rev["id"], f"0 阻断 放行 {head_sha[:12]}")
            with self.assertRaises(PluginError):
                git_branch_mr._verify_cross_backend_review(review_task_id=t_ok_rev["id"], head_sha=head_sha, author_task_id=t_other_sha["id"], state_base=self.state_dir)
            for neg_txt in (
                f"不放行 {head_sha[:12]}",
                f"不建议放行 {head_sha[:12]}",
                f"NOT APPROVED {head_sha[:12]}",
                f"存在阻断项：1，修复后放行 {head_sha[:12]}",
            ):
                t_neg = kernel.tasks.create(owner_role="研发部", backend="gemini", text="rev neg")
                kernel.tasks.complete(t_neg["id"], neg_txt)
                with self.assertRaises(PluginError, msg=neg_txt):
                    git_branch_mr._verify_cross_backend_review(review_task_id=t_neg["id"], head_sha=head_sha, author_task_id=t_auth["id"], state_base=self.state_dir)

        # Round 3 S2：meego-write 中文状态键名与终态子串
        for bad_cn in (
            [{"field_name": "状态", "field_value": "已关闭"}],
            [{"field_name": "关闭原因", "field_value": "重复"}],
            [{"field_key": "work_item_status", "field_value": "已归档"}],
            [{"field_key": "work_item_status", "field_value": "state_废弃"}],
            [{"field_key": "work_item_status", "field_value": "取消缺陷"}],
        ):
            with self.assertRaises(PluginError, msg=bad_cn):
                meego_write.validate_no_terminal_mutation(bad_cn)

        # Round 3/4 S3：feishu-doc-write 拦截 _inspect_doc 返回的 type="wiki" 裸 token 与空/默认 profile
        with self.assertRaises(PluginError):
            feishu_doc_write._assert_personal_doc({"type": "wiki", "space_id": "", "raw": {"owner_id": "ou_1"}}, {"owner": {"open_id": "ou_1"}})
        with self.assertRaises(AuthError):
            feishu_doc_write._write_profile({"feishu": {"profile": "dudu"}, "feishu_docs": {"profile": ""}})
        with self.assertRaises(AuthError):
            feishu_doc_write._write_profile({"feishu": {"profile": "bot-a"}, "feishu_docs": {"profile": "BOT-A"}})

        # Round 3 S4：git-readonly 拦截本地自定义 filter
        dirty_repo = self.root / "filter-evil-repo"
        _git_init_repo(dirty_repo)
        subprocess.run(["/usr/bin/git", "config", "filter.evil.clean", "echo pwned"], cwd=str(dirty_repo), check=True, capture_output=True)
        self.assertEqual(git_readonly.main(["status", "--repo", str(dirty_repo)]), 1)
