"""受控飞书附件发送插件（send-bot-attachment）全面单元测试与 R9 端到端闭环验证。"""
import json
import os
import struct
import sys
import zlib
from pathlib import Path
from unittest import mock

from dudu_core.approvals import ApprovalsStore
from dudu_core.config import ConfigError, is_protected_key, load_config, set_config_value
from dudu_core.loop import Kernel
from dudu_core.paths import ROOT
from dudu_core.runner import build_prompt
from dudu_core.tools_reg import ToolStore
from plugins import send_bot_attachment as sba
from plugins.common import PluginError
from tests.helpers import FakeClock, IsolatedDuduTestCase, wait_until, write_executable


def _make_png_bytes(width=2, height=2, color=(40, 120, 220)):
    def _chunk(ctype, data):
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack("!I", len(data)) + ctype + data + struct.pack("!I", crc)

    raw = b"".join(b"\x00" + bytes(color) * width for _ in range(height))
    ihdr = struct.pack("!IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(raw)) + _chunk(b"IEND", b"")


class _FakeBotClient:
    def __init__(self, messages=None, *, verify_override=None):
        self.messages = dict(messages or {})
        self.send_calls = []
        self.get_calls = []
        self.verify_override = verify_override
        self._seq = 0

    def get_message(self, message_id):
        self.get_calls.append(message_id)
        if message_id in self.messages:
            return self.messages[message_id]
        return None

    def reply_attachment(self, *, reply_to, file_dir, file_name, kind, reply_in_thread, idempotency_key, timeout=60):
        self._seq += 1
        sent_mid = f"om_sent_att_{self._seq}"
        self.send_calls.append({
            "reply_to": reply_to, "file_dir": file_dir, "file_name": file_name,
            "kind": kind, "reply_in_thread": reply_in_thread, "idempotency_key": idempotency_key,
        })
        if self.verify_override is not None:
            self.messages[sent_mid] = self.verify_override(sent_mid, reply_to, kind)
        else:
            orig = self.messages.get(reply_to) or {}
            msg_type = "file" if kind == "txt" else "image"
            key_name = "file_key" if kind == "txt" else "image_key"
            self.messages[sent_mid] = {
                "message_id": sent_mid,
                "chat_id": orig.get("chat_id", ""),
                "parent_id": reply_to,
                "root_id": orig.get("root_id") or reply_to,
                "thread_id": orig.get("thread_id") or "",
                "msg_type": msg_type,
                "deleted": False,
                "body": {"content": json.dumps({key_name: f"{kind}_key_{self._seq}"})},
            }
        return {"message_id": sent_mid, "data": {"message_id": sent_mid}}


class TestSendBotAttachment(IsolatedDuduTestCase):
    def setUp(self):
        super().setUp()
        self.allowed_dir = self.knowledge_dir / "exports"
        self.allowed_dir.mkdir(parents=True, exist_ok=True)
        self.outside_dir = self.root / "outside"
        self.outside_dir.mkdir(parents=True, exist_ok=True)

        self.txt_file = self.allowed_dir / "report.txt"
        self.txt_file.write_text("测试报告正文\n第二行", encoding="utf-8")
        self.png_file = self.allowed_dir / "chart.png"
        self.png_file.write_bytes(_make_png_bytes())

        cfg = json.loads(self.config_path.read_text(encoding="utf-8"))
        cfg["feishu"]["team_chat_id"] = "oc_team_att"
        cfg["feishu"]["social_groups"] = {"oc_soc_att": {"name": "外部群", "role": "交际花"}}
        cfg["bot_attachment"] = {
            "allowed_dirs": [str(self.allowed_dir)],
            "allowed_chat_ids": [],
            "allowed_thread_ids": [],
            "allowed_reply_to_ids": [],
            "allow_dm": True,
            "require_thread_in_group": True,
            "max_txt_bytes": 1024 * 1024,
            "max_png_bytes": 1024 * 1024,
            "verify_delivery": True,
        }
        self.config_path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")

    def test_config_protection_and_validation_and_example(self):
        """bot_attachment 受保护禁止 config set，示例模板合法且 dudu_core 保持零 plugins 耦合。"""
        self.assertTrue(is_protected_key("bot_attachment"))
        self.assertTrue(is_protected_key("bot_attachment.allowed_dirs"))
        with self.assertRaises(ConfigError):
            set_config_value("bot_attachment.allowed_dirs", ["/tmp"], path=self.config_path)

        ex_path = ROOT / "docs/examples/bot_attachment_tools.json"
        raw = json.loads(ex_path.read_text(encoding="utf-8"))
        ts = ToolStore(self.state_dir)
        entry = ts.add_tool("send-bot-attachment", **raw["send-bot-attachment"])
        self.assertTrue(entry["outward"])
        self.assertTrue(entry["needs_credentials"])
        self.assertEqual(entry["path_params"], ["file"])
        self.assertEqual(entry["params"], ["reply_to", "chat_id", "kind", "file"])
        self.assertEqual(entry["free_params"], ["idempotency_key", "thread_id"])

        for py in (ROOT / "dudu_core").rglob("*.py"):
            src = py.read_text(encoding="utf-8")
            self.assertNotIn("send_bot_attachment", src)
            self.assertNotIn("from plugins", src)
            self.assertNotIn("import plugins", src)

    def test_directory_whitelist_symlink_sensitive_and_content_checks(self):
        """拦截 .. 穿越、目录外文件、软链接逃逸、敏感文件/后缀、非 txt/png、伪造 PNG、二进制 TXT、空文件与超大文件。"""
        cfg = load_config(self.config_path)
        self.assertEqual(sba.validate_and_inspect_file(self.txt_file, kind="txt", cfg=cfg)["kind"], "txt")
        self.assertEqual(sba.validate_and_inspect_file(self.png_file, kind="png", cfg=cfg)["kind"], "png")

        # 目录外文件
        out_txt = self.outside_dir / "leak.txt"
        out_txt.write_text("outside", encoding="utf-8")
        with self.assertRaises(PluginError):
            sba.validate_and_inspect_file(out_txt, cfg=cfg)

        # .. 穿越
        with self.assertRaises(PluginError):
            sba.validate_and_inspect_file(f"{self.allowed_dir}/../exports/report.txt", cfg=cfg)

        # 软链接逃逸到白名单外
        sym = self.allowed_dir / "escape.txt"
        sym.symlink_to(out_txt)
        with self.assertRaises(PluginError):
            sba.validate_and_inspect_file(sym, cfg=cfg)

        # 敏感文件名 / 后缀
        for bad_name in ("owner.key", "secret.pat", "cert.pem"):
            bp = self.allowed_dir / bad_name
            bp.write_text("x", encoding="utf-8")
            with self.assertRaises(PluginError):
                sba.validate_and_inspect_file(bp, cfg=cfg)

        # 非 txt/png 后缀 & kind 不一致
        md_f = self.allowed_dir / "note.md"
        md_f.write_text("# hi", encoding="utf-8")
        with self.assertRaises(PluginError):
            sba.validate_and_inspect_file(md_f, cfg=cfg)
        with self.assertRaises(PluginError):
            sba.validate_and_inspect_file(self.txt_file, kind="png", cfg=cfg)

        # 伪造 PNG / 含 NUL 的 TXT / 空文件 / 超大文件
        fake_png = self.allowed_dir / "fake.png"
        fake_png.write_bytes(b"not a real png")
        with self.assertRaises(PluginError):
            sba.validate_and_inspect_file(fake_png, cfg=cfg)

        bin_txt = self.allowed_dir / "bin.txt"
        bin_txt.write_bytes(b"abc\x00def")
        with self.assertRaises(PluginError):
            sba.validate_and_inspect_file(bin_txt, cfg=cfg)

        empty_txt = self.allowed_dir / "empty.txt"
        empty_txt.write_text("", encoding="utf-8")
        with self.assertRaises(PluginError):
            sba.validate_and_inspect_file(empty_txt, cfg=cfg)

        big_cfg = dict(cfg)
        big_cfg["bot_attachment"] = dict(cfg["bot_attachment"], max_txt_bytes=5)
        with self.assertRaises(PluginError):
            sba.validate_and_inspect_file(self.txt_file, cfg=big_cfg)

    def test_topic_chat_restrictions_dedup_30d_and_delivery_verification(self):
        """校验话题/会话限制、30 天防重复（含幂等键与过期重发）以及发送后送达核验。"""
        clock = FakeClock(1765900000.0)
        cli = _FakeBotClient({
            "om_team_root": {"message_id": "om_team_root", "chat_id": "oc_team_att", "thread_id": "omt_001", "deleted": False},
            "om_dm_msg": {"message_id": "om_dm_msg", "chat_id": "oc_dm_test", "thread_id": "", "deleted": False},
            "om_soc_msg": {"message_id": "om_soc_msg", "chat_id": "oc_soc_att", "thread_id": "", "deleted": False},
            "om_del_msg": {"message_id": "om_del_msg", "chat_id": "oc_team_att", "thread_id": "omt_001", "deleted": True},
        })

        # 拒绝外部普通群、已删消息、错误 --chat-id / --thread-id
        for kw in (
            dict(reply_to="om_soc_msg", file_path=self.txt_file),
            dict(reply_to="om_del_msg", file_path=self.txt_file),
            dict(reply_to="om_team_root", file_path=self.txt_file, chat_id="oc_dm_test"),
            dict(reply_to="om_team_root", file_path=self.txt_file, thread_id="omt_wrong"),
            dict(reply_to="om_missing_999", file_path=self.txt_file),
        ):
            with self.assertRaises(PluginError):
                sba.send_bot_attachment(**kw, config_path=self.config_path, state_base=self.state_dir, client=cli, clock=clock, verify_retry_delay=0)
        self.assertEqual(len(cli.send_calls), 0)

        # 1) 团队话题群发送 TXT + 送达核验（reply_in_thread=True）
        r1 = sba.send_bot_attachment(
            reply_to="om_team_root", file_path=self.txt_file, kind="txt",
            config_path=self.config_path, state_base=self.state_dir, client=cli, clock=clock, verify_retry_delay=0,
        )
        self.assertTrue(r1["ok"])
        self.assertTrue(r1["verified"])
        self.assertFalse(r1["deduplicated"])
        self.assertTrue(r1["reply_in_thread"])
        self.assertEqual(r1["msg_type"], "file")
        self.assertTrue(r1["resource_key"].startswith("txt_key_"))
        self.assertLessEqual(len(r1["idempotency_key"]), 50)
        self.assertEqual(cli.send_calls[0]["file_name"], "report.txt")
        self.assertEqual(cli.send_calls[0]["file_dir"], str(self.allowed_dir.resolve()))

        # 2) 同话题同文件重复发送：命中 30 天防重，零二次发送
        r1_dup = sba.send_bot_attachment(
            reply_to="om_team_root", file_path=self.txt_file, kind="txt",
            config_path=self.config_path, state_base=self.state_dir, client=cli, clock=clock, verify_retry_delay=0,
        )
        self.assertTrue(r1_dup["ok"])
        self.assertTrue(r1_dup["deduplicated"])
        self.assertEqual(r1_dup["message_id"], r1["message_id"])
        self.assertEqual(len(cli.send_calls), 1)

        # 3) 发送 PNG 原图到私聊（reply_in_thread=False）
        r2 = sba.send_bot_attachment(
            reply_to="om_dm_msg", file_path=self.png_file, kind="png", idempotency_key="biz-png-1",
            config_path=self.config_path, state_base=self.state_dir, client=cli, clock=clock, verify_retry_delay=0,
        )
        self.assertTrue(r2["ok"])
        self.assertTrue(r2["verified"])
        self.assertFalse(r2["reply_in_thread"])
        self.assertEqual(r2["msg_type"], "image")

        # 4) 推进 31 天后自动滚动清理，允许重新发送
        clock.advance(31 * 86400.0)
        r1_again = sba.send_bot_attachment(
            reply_to="om_team_root", file_path=self.txt_file, kind="txt",
            config_path=self.config_path, state_base=self.state_dir, client=cli, clock=clock, verify_retry_delay=0,
        )
        self.assertTrue(r1_again["ok"])
        self.assertFalse(r1_again["deduplicated"])
        self.assertNotEqual(r1_again["message_id"], r1["message_id"])

        # 5) 送达核验失败（缺 file_key）：返回 ok=False, verified=False，但仍留存记录防重试刷屏
        bad_cli = _FakeBotClient(
            {"om_team_root": {"message_id": "om_team_root", "chat_id": "oc_team_att", "thread_id": "omt_001", "deleted": False}},
            verify_override=lambda mid, rto, kind: {
                "message_id": mid, "chat_id": "oc_team_att", "parent_id": rto, "thread_id": "omt_001",
                "msg_type": "file", "deleted": False, "body": {"content": "{}"},
            },
        )
        rb = sba.send_bot_attachment(
            reply_to="om_team_root", file_path=self.txt_file, idempotency_key="verify-fail-1",
            config_path=self.config_path, state_base=self.state_dir, client=bad_cli, clock=clock, verify_retry_delay=0,
        )
        self.assertFalse(rb["ok"])
        self.assertFalse(rb["verified"])
        self.assertTrue(rb["verify_issues"])
        rb_retry = sba.send_bot_attachment(
            reply_to="om_team_root", file_path=self.txt_file, idempotency_key="verify-fail-1",
            config_path=self.config_path, state_base=self.state_dir, client=bad_cli, clock=clock, verify_retry_delay=0,
        )
        self.assertTrue(rb_retry["deduplicated"])
        self.assertFalse(rb_retry["verified"])
        self.assertEqual(len(bad_cli.send_calls), 1)

    def _make_fake_lark_cli(self):
        fake_msg_store = self.root / "fake_att_msgs.json"
        fake_msg_store.write_text(json.dumps({
            "om_team_root": {"message_id": "om_team_root", "chat_id": "oc_team_att", "thread_id": "omt_001", "deleted": False},
            "om_other_root": {"message_id": "om_other_root", "chat_id": "oc_team_att", "thread_id": "omt_002", "deleted": False},
        }), encoding="utf-8")
        fake_cli = self.fake_bin / "fake_lark_att"
        write_executable(
            fake_cli,
            f"""
            import json, os, sys
            from pathlib import Path
            store_p = Path({json.dumps(str(fake_msg_store))})
            msgs = json.loads(store_p.read_text(encoding="utf-8"))
            args = sys.argv[1:]
            if args[:1] == ["--profile"]:
                args = args[2:]
            if args[:2] == ["api", "POST"] and args[2] == "/open-apis/im/v1/messages":
                print(json.dumps({{"ok": True, "data": {{"message_id": f"om_dm_mock_{{len(msgs)}}"}}}}))
                sys.exit(0)
            if args[:2] == ["api", "GET"] and args[2].startswith("/open-apis/im/v1/messages"):
                if args[2] == "/open-apis/im/v1/messages":
                    print(json.dumps({{"ok": True, "data": {{"items": [], "has_more": False}}}}))
                    sys.exit(0)
                mid = args[2].rsplit("/", 1)[-1]
                item = msgs.get(mid)
                print(json.dumps({{"ok": True, "data": {{"items": [item] if item else []}}}}))
                sys.exit(0)
            if args[:2] == ["im", "+messages-reply"]:
                rto = args[args.index("--message-id") + 1]
                is_img = "--image" in args
                fname = args[args.index("--image" if is_img else "--file") + 1]
                assert not os.path.isabs(fname) and ".." not in fname
                assert (Path.cwd() / fname).is_file()
                smid = f"om_real_{{len(msgs)}}"
                orig = msgs[rto]
                msgs[smid] = {{
                    "message_id": smid, "chat_id": orig["chat_id"], "parent_id": rto, "root_id": rto,
                    "thread_id": orig.get("thread_id", ""), "msg_type": "image" if is_img else "file",
                    "deleted": False, "body": {{"content": json.dumps({{"image_key" if is_img else "file_key": f"k_{{len(msgs)}}"}})}},
                }}
                store_p.write_text(json.dumps(msgs), encoding="utf-8")
                print(json.dumps({{"ok": True, "data": {{"message_id": smid}}}}))
                sys.exit(0)
            print(json.dumps({{"ok": False, "error": {{"message": "unexpected args"}}}}))
            sys.exit(1)
            """,
        )
        return fake_cli, fake_msg_store

    def test_kernel_r9_approval_and_prompt_anchor_and_social_block(self):
        """端到端：提示词注入原话题锚点；普通群与只读角色被拒；部门走 R9 首次橙卡审批 → 长期授权按目录前缀放行、越目录拦截。"""
        # 1) 验证非社交角色提示词透传回复会话与原话题消息号
        lead_role = {"name": "主理", "lead": True, "backend": "claude"}
        lt = {"id": "m-1", "from": "user", "text": "发我图", "reply_chat_id": "oc_team_att", "reply_to": "om_team_root"}
        prompt = build_prompt(lead_role, lt, (self.root / "R.md", self.root / "M.md", self.root / "H.md"))
        self.assertIn("回复会话：oc_team_att", prompt)
        self.assertIn("原话题消息号：om_team_root", prompt)

        # 2) 用 fake_lark_cli 支撑内核子进程真实执行 plugins/send_bot_attachment.py
        fake_cli, fake_msg_store = self._make_fake_lark_cli()

        # 替换 config 的 lark_cli 与注册工具（不改现有 plugins/）
        cfg = json.loads(self.config_path.read_text(encoding="utf-8"))
        cfg["paths"]["lark_cli"] = str(fake_cli)
        self.config_path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            ex = json.loads((ROOT / "docs/examples/bot_attachment_tools.json").read_text(encoding="utf-8"))["send-bot-attachment"]
            kernel.tools.add_tool(
                "send-bot-attachment",
                command=[sys.executable, str(ROOT / "plugins/send_bot_attachment.py")],
                cwd=str(ROOT),
                description=ex["description"],
                sandbox_ok=False, needs_credentials=True, outward=True,
                params=ex["params"], path_params=ex["path_params"], free_params=ex["free_params"],
                env={"DUDU_CONFIG": str(self.config_path), "DUDU_STATE": str(self.state_dir)},
            )

            # 普通群与只读角色严禁调用
            with self.assertRaises(PermissionError):
                kernel._ipc_tool_plan(
                    {"name": "send-bot-attachment", "args": ["--reply-to", "om_team_root", "--chat-id", "oc_team_att", "--kind", "txt", "--file", str(self.txt_file)]},
                    {"role": "交际花", "lead": False, "is_social": True, "social_policy": {"allowed_tools": ["send-bot-attachment"]}},
                )
            with self.assertRaises(PermissionError):
                kernel._ipc_tool_plan(
                    {"name": "send-bot-attachment", "args": ["--reply-to", "om_team_root", "--chat-id", "oc_team_att", "--kind", "txt", "--file", str(self.txt_file)]},
                    {"role": "私聊托管", "lead": False, "role_read_only": True},
                )

            # 部门首次调用触发待审批卡
            auth_dept = {"role": "研发部", "lead": False, "is_social": False, "role_read_only": False}
            args1 = ["--reply-to", "om_team_root", "--chat-id", "oc_team_att", "--kind", "txt", "--file", str(self.txt_file)]
            plan1 = kernel._ipc_tool_plan({"name": "send-bot-attachment", "args": args1}, auth_dept)
            self.assertEqual(plan1["mode"], "pending_approval")
            aid = plan1["approval"]["id"]
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            self.assertEqual(len(json.loads(fake_msg_store.read_text())), 2)

            # 本人同意并以后这类不再问 → 执行发送并建立带目录前缀的长期授权
            kernel._handle_outward_decision(
                aid, approve=True, always=True, evidence_id="om_ev_att_1",
                evidence_text=f"同意并以后不再问 {aid}", sender_id="ou_owner_test", chat_id="oc_dm_test", reply_key="att-apr-1",
            )
            self.assertTrue(wait_until(lambda: len(json.loads(fake_msg_store.read_text())) >= 3, timeout=6.0, on_tick=kernel.step))
            rules = kernel.approvals.list_rules()
            self.assertEqual(len(rules), 1)
            self.assertEqual(rules[0]["match"]["params"]["reply_to"], "om_team_root")
            # 默认自动建规按最窄路径前缀收敛到具体文件（不自动放大为整目录）
            self.assertEqual(rules[0]["match"]["prefixes"]["file"], str(self.txt_file.resolve()))

            # 同一文件 + 同话题 → 直接放行（命中插件 30 天去重）
            plan_same = kernel._ipc_tool_plan({"name": "send-bot-attachment", "args": args1}, auth_dept)
            self.assertEqual(plan_same["mode"], "proxied")
            self.assertEqual(plan_same["matched_approval_id"], rules[0]["id"])
            self.assertEqual(plan_same["returncode"], 0)
            self.assertEqual(len(json.loads(fake_msg_store.read_text())), 3)

            # 同目录下另一文件在默认单文件规则下仍须审批；显式授权目录前缀后可放行，越目录仍拦截
            txt2 = self.allowed_dir / "summary.txt"
            txt2.write_text("第二份报告", encoding="utf-8")
            args2 = ["--reply-to", "om_team_root", "--chat-id", "oc_team_att", "--kind", "txt", "--file", str(txt2)]
            self.assertEqual(kernel._ipc_tool_plan({"name": "send-bot-attachment", "args": args2}, auth_dept)["mode"], "pending_approval")

            dir_rule = kernel.approvals.add(
                "仅放行导出目录 TXT 到指定话题",
                {"tool": "send-bot-attachment", "params": {"reply_to": "om_team_root", "chat_id": "oc_team_att", "kind": "txt"}, "prefixes": {"file": str(self.allowed_dir.resolve())}},
                evidence={"message_id": "om_ev_att_dir", "sender_id": "ou_owner_test", "excerpt": "放行 exports 目录", "kind": "message", "tool": "send-bot-attachment"},
            )
            plan2 = kernel._ipc_tool_plan({"name": "send-bot-attachment", "args": args2}, auth_dept)
            self.assertEqual(plan2["mode"], "proxied")
            self.assertEqual(plan2["matched_approval_id"], dir_rule["id"])
            self.assertEqual(plan2["returncode"], 0)
            self.assertEqual(len(json.loads(fake_msg_store.read_text())), 4)

            # 越目录或换话题 → 重新触发审批
            other_txt = self.outside_dir / "other.txt"
            other_txt.write_text("outside", encoding="utf-8")
            plan3 = kernel._ipc_tool_plan(
                {"name": "send-bot-attachment", "args": ["--reply-to", "om_team_root", "--chat-id", "oc_team_att", "--kind", "txt", "--file", str(other_txt)]},
                auth_dept,
            )
            self.assertEqual(plan3["mode"], "pending_approval")

    def test_directory_scope_approval_command_and_guardrails(self):
        """通用 /同意目录 能力：关联项目 cwd 自动覆盖子目录混合 TXT/PNG、显式上层目录、拒绝对宽泛目录及非本地路径扩权，卡片无交互按钮。"""
        from dudu_core.approvals import ApprovalError, build_rule_from_approval
        from dudu_core.board import build_outward_approval_card

        fake_cli, fake_msg_store = self._make_fake_lark_cli()
        cfg = json.loads(self.config_path.read_text(encoding="utf-8"))
        cfg["paths"]["lark_cli"] = str(fake_cli)
        proj_root = self.allowed_dir / "topic-series"
        img_dir = proj_root / "images"
        txt_dir = proj_root / "drafts"
        img_dir.mkdir(parents=True)
        txt_dir.mkdir(parents=True)
        png_a = img_dir / "fig1.png"
        txt_b = txt_dir / "part1.txt"
        png_a.write_bytes(_make_png_bytes())
        txt_b.write_text("正文第一篇", encoding="utf-8")
        self.config_path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")

        # 1) 非本地路径标识（如 GitLab 仓库相对路径 org/design）严禁按目录放行
        with self.assertRaises(ApprovalError):
            build_rule_from_approval(
                {"tool": "gitlab-reply", "args": ["--repo", "org/design", "--iid", "12", "--body", "ok"]},
                declared_params=["repo"], path_params=["repo"], free_params=["iid", "body"], directory_scope=True,
            )
        # 2) 过宽目录（$HOME / projects_dir / 少于 3 段系统目录）严禁放行
        with self.assertRaises(ApprovalError):
            build_rule_from_approval(
                {"tool": "send-bot-attachment", "args": ["--reply-to", "om_team_root", "--file", str(png_a)]},
                declared_params=["reply_to", "file"], path_params=["file"], directory_scope=True,
                custom_dir=str(Path.home()),
            )
        with self.assertRaises(ApprovalError):
            build_rule_from_approval(
                {"tool": "send-bot-attachment", "args": ["--reply-to", "om_team_root", "--file", str(png_a)]},
                declared_params=["reply_to", "file"], path_params=["file"], directory_scope=True,
                custom_dir="/tmp",
            )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_board=False) as kernel:
            kernel.projects.add_project("series-proj", name="专题文章", cwd=str(proj_root))
            ex = json.loads((ROOT / "docs/examples/bot_attachment_tools.json").read_text(encoding="utf-8"))["send-bot-attachment"]
            kernel.tools.add_tool(
                "send-bot-attachment",
                command=[sys.executable, str(ROOT / "plugins/send_bot_attachment.py")],
                cwd=str(ROOT),
                description=ex["description"],
                sandbox_ok=False, needs_credentials=True, outward=True,
                params=ex["params"], path_params=ex["path_params"], free_params=ex["free_params"],
                env={"DUDU_CONFIG": str(self.config_path), "DUDU_STATE": str(self.state_dir)},
            )
            auth_lead = {"role": "研发部", "lead": False, "is_social": False, "role_read_only": False, "project": "series-proj"}
            p1 = kernel._ipc_tool_plan(
                {"name": "send-bot-attachment", "args": ["--reply-to", "om_team_root", "--chat-id", "oc_team_att", "--kind", "png", "--file", str(png_a)]},
                auth_lead,
            )
            self.assertEqual(p1["mode"], "pending_approval")
            aid = p1["approval"]["id"]
            # 审批卡包含 /同意目录 提示及 Card 2.0 按目录放行按钮
            card = build_outward_approval_card(p1["approval"], dir_targets={"file": str(proj_root.resolve())})
            self.assertEqual(card["schema"], "2.0")
            col_sets = [el for el in card["body"]["elements"] if el.get("tag") == "column_set"]
            self.assertEqual(len(col_sets), 1)
            decs = [c["elements"][0]["behaviors"][0]["value"]["decision"] for c in col_sets[0]["columns"]]
            self.assertIn("approve_dir", decs)
            self.assertIn(f"/同意目录 {aid}", json.dumps(card, ensure_ascii=False))

            # 私聊走 /同意目录 → 自动取关联项目 cwd，并剥离冗余 kind 与 chat_id
            kernel.route_inbound({
                "message_id": "om_owner_dir_ok", "chat_id": "oc_dm_test", "sender_id": "ou_owner_test",
                "text": f"/同意目录 {aid}", "is_team": False, "is_social": False,
            })
            self.assertTrue(wait_until(lambda: len(json.loads(fake_msg_store.read_text())) >= 3, timeout=6.0, on_tick=kernel.step))
            rules = kernel.approvals.list_rules()
            self.assertEqual(len(rules), 1)
            self.assertEqual(rules[0]["match"]["prefixes"]["file"], str(proj_root.resolve()))
            self.assertEqual(rules[0]["match"]["params"], {"reply_to": "om_team_root"})

            # 同项目另一个子目录的 TXT（不带 --chat-id 和 --kind）直接放行！
            p2 = kernel._ipc_tool_plan(
                {"name": "send-bot-attachment", "args": ["--reply-to", "om_team_root", "--file", str(txt_b)]},
                auth_lead,
            )
            self.assertEqual(p2["mode"], "proxied")
            self.assertEqual(p2["matched_approval_id"], rules[0]["id"])
            self.assertEqual(p2["returncode"], 0)
            self.assertEqual(len(json.loads(fake_msg_store.read_text())), 4)

            # 换话题 → 仍须重新审批
            p3 = kernel._ipc_tool_plan(
                {"name": "send-bot-attachment", "args": ["--reply-to", "om_other_root", "--file", str(txt_b)]},
                auth_lead,
            )
            self.assertEqual(p3["mode"], "pending_approval")


if __name__ == "__main__":
    import unittest
    unittest.main()
