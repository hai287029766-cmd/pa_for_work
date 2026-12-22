import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

from dudu_core import media
from dudu_core.config import DEFAULT_CONFIG, _deep_merge
from dudu_core.loop import Kernel
from dudu_core.paths import BEIJING, atomic_json
from dudu_core.runner import build_prompt
from plugins import dm_escrow


class _FakeLarkForMedia:
    def __init__(self, *, quoted_item=None, chat_items=()):
        self._quoted_item = quoted_item
        self._chat_items = list(chat_items or ())

    def get_message(self, message_id):
        if self._quoted_item and self._quoted_item.get("message_id") == message_id:
            return self._quoted_item
        return None

    def list_chat_messages_enriched(self, chat_id, *, page_size=20):
        return list(self._chat_items)

    def resolve_chat_name(self, chat_id):
        return "调试群"

    def get_bot_open_id(self):
        return "ou_bot_1"

    def get_bot_app_id(self):
        return "cli_bot_1"

    def get_user_name(self, open_id):
        return "Owner" if open_id == "ou_owner_1" else ""

    def format_chat_members_for_prompt(self, chat_id):
        return ""

    def react_ok(self, mid):
        return True


class TestMediaOcrAndImageRouting(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.state_dir = self.root / "state"
        self.cfg_path = self.root / "config.json"
        self.kb_dir = self.root / "kb"
        self.kb_dir.mkdir(parents=True, exist_ok=True)
        self.cfg = _deep_merge(dict(DEFAULT_CONFIG), {
            "owner": {"open_id": "ou_owner_1"},
            "feishu": {
                "profile": "test-bot",
                "dm_chat_id": "oc_dm_owner",
                "team_chat_id": "oc_team_1",
                "bot_open_id": "ou_bot_1",
                "social_groups": {
                    "oc_soc_1": {
                        "name": "调试群",
                        "role": "交际花",
                        "read_only": True,
                        "fast_reply": False,
                        "read_paths": [str(self.kb_dir)],
                        "allowed_tools": [],
                    }
                },
            },
            "paths": {"knowledge": str(self.kb_dir), "projects": str(self.root / "projects")},
        })
        atomic_json(self.cfg_path, self.cfg)

    def tearDown(self):
        self.tmp.cleanup()

    def test_extract_image_keys_json_post_and_tag(self):
        self.assertEqual(media.extract_image_keys('{"image_key": "img_v3_abc_1"}'), ["img_v3_abc_1"])
        post_raw = json.dumps({
            "zh_cn": {
                "title": "标题",
                "content": [
                    [{"tag": "text", "text": "看图"}],
                    [{"tag": "img", "image_key": "img_v3_post_1"}, {"tag": "img", "image_key": "img_v3_post_1"}],
                ],
            }
        }, ensure_ascii=False)
        self.assertEqual(media.extract_image_keys(post_raw), ["img_v3_post_1"])
        self.assertEqual(
            media.extract_image_keys("前面文字 [Image: img_v3_tag_9] 后面文字"),
            ["img_v3_tag_9"],
        )

    def test_download_feishu_image_uses_cwd_relative_output_and_cache(self):
        dl_calls = []

        def fake_runner(cmd, **kwargs):
            dl_calls.append((list(cmd), kwargs.get("cwd")))
            out_stem = cmd[cmd.index("--output") + 1]
            self.assertNotIn("/", out_stem)
            saved = Path(kwargs["cwd"]) / f"{out_stem}.png"
            saved.write_bytes(b"\x89PNG\r\n\x1a\nfake")
            return mock.Mock(returncode=0, stdout=json.dumps({"ok": True, "data": {"saved_path": str(saved)}}), stderr="")

        with mock.patch.object(media, "_resolve_lark_binary", return_value="/usr/local/bin/lark-cli"):
            p1 = media.download_feishu_image(
                "om_msg_1", "img_v3_key_1", cfg=self.cfg, state_base=self.state_dir,
                profile="test-bot", identity="bot", runner=fake_runner,
            )
            p2 = media.download_feishu_image(
                "om_msg_1", "img_v3_key_1", cfg=self.cfg, state_base=self.state_dir,
                profile="test-bot", identity="bot", runner=fake_runner,
            )
        self.assertTrue(p1 and Path(p1).is_file())
        self.assertEqual(p1, p2)
        self.assertEqual(len(dl_calls), 1)
        self.assertEqual(Path(dl_calls[0][1]), media.media_dir(self.state_dir))

    def test_format_enriched_images_block_states(self):
        rich = media.enrich_image_attachments(
            [
                {"type": "image", "key": "img_1", "name": "截图A", "source_message_id": "om_1"},
                {"type": "image", "key": "img_2", "name": "表情B", "source_message_id": "om_2"},
                {"type": "image", "key": "img_3", "name": "坏图C", "source_message_id": "om_3"},
            ],
            cfg=self.cfg,
            state_base=self.state_dir,
            download_fn=lambda mid, k: str(self.root / f"{k}.png") if k != "img_3" else "",
            ocr_fn=lambda p: (
                {"ok": True, "width": 800, "height": 400, "text": "错误：replace_expires=True"}
                if p.endswith("img_1.png")
                else {"ok": True, "width": 120, "height": 120, "text": ""}
            ),
        )
        txt_no_path = media.format_enriched_images_block(rich, include_local_path=False)
        self.assertIn("错误：replace_expires=True", txt_no_path)
        self.assertIn("未提取到显著文字", txt_no_path)
        self.assertIn("下载未成功", txt_no_path)
        self.assertNotIn("img_1.png", txt_no_path)

        txt_with_path = media.format_enriched_images_block(rich, include_local_path=True)
        self.assertIn("原图路径：", txt_with_path)
        self.assertIn("img_1.png", txt_with_path)

    def test_social_quoted_and_recent_image_and_private_local_path(self):
        fake_img = self.root / "cached_quote.png"
        fake_img.write_bytes(b"\x89PNG\r\n\x1a\n")
        fake_lark = _FakeLarkForMedia(
            quoted_item={
                "message_id": "om_q_img",
                "sender": {"id": "ou_peer_1", "name": "同事甲", "sender_type": "user"},
                "msg_type": "image",
                "content": "[Image: img_v3_quoted_01]",
            },
            chat_items=[{
                "message_id": "om_recent_img",
                "create_time": "1797607600000",
                "sender": {"id": "ou_peer_2", "name": "同事乙", "sender_type": "user"},
                "msg_type": "image",
                "content": json.dumps({"image_key": "img_v3_recent_02"}),
            }],
        )
        with Kernel(self.state_dir, config_override=self.cfg_path, enable_feishu_listener=False, enable_board=False) as kernel:
            kernel.roles.add_role("交际花", backend="deepseek", duty="群聊", read_only=True)
            kernel.feishu.lark = fake_lark

            with mock.patch("dudu_core.media.download_feishu_image", return_value=str(fake_img)), \
                 mock.patch("dudu_core.media.ocr_image_file", return_value={"ok": True, "width": 1000, "height": 500, "text": "核心报错：共享 NER 过期时间被缩短为 30 秒"}):
                # 1) 普通群引用带图消息
                kernel.route_inbound({
                    "message_id": "om_in_1",
                    "chat_id": "oc_soc_1",
                    "sender_id": "ou_owner_1",
                    "text": "@Dudu 帮我解释下这个坑",
                    "parent_id": "om_q_img",
                    "is_social": True,
                    "social_trigger": "bot",
                    "social_config": self.cfg["feishu"]["social_groups"]["oc_soc_1"],
                    "mentions": [{"id": {"open_id": "ou_bot_1"}, "name": "Dudu", "key": "@_user_1"}],
                })
                # 2) 普通群未引用但提到“看下上面截图”自动回溯近期图片
                kernel.route_inbound({
                    "message_id": "om_in_2",
                    "chat_id": "oc_soc_1",
                    "sender_id": "ou_owner_1",
                    "text": "@Dudu 看下上面那张截图啥意思",
                    "is_social": True,
                    "social_trigger": "bot",
                    "social_config": self.cfg["feishu"]["social_groups"]["oc_soc_1"],
                    "mentions": [{"id": {"open_id": "ou_bot_1"}, "name": "Dudu", "key": "@_user_1"}],
                })
                # 3) 主人私聊带图消息：既给 OCR 文本也保留 local_path，且 Runner 加入 media_dir
                kernel.route_inbound({
                    "message_id": "om_dm_1",
                    "chat_id": "oc_dm_owner",
                    "sender_id": "ou_owner_1",
                    "text": "帮我看下这张截图",
                    "attachments": [{"type": "image", "key": "img_v3_dm_03", "name": "image"}],
                    "is_team": False,
                    "is_social": False,
                })

            _, social_letters = kernel.mailbox.role_snapshot("交际花")
            self.assertEqual(len(social_letters), 2)
            for sl in social_letters:
                self.assertIn("共享 NER 过期时间被缩短为 30 秒", sl["text"])
                self.assertNotIn("cached_quote.png", sl["text"])

            _, lead_letters = kernel.mailbox.role_snapshot("主理")
            self.assertEqual(len(lead_letters), 1)
            self.assertEqual(lead_letters[0]["attachments"][0]["local_path"], str(fake_img))
            lead_prompt = build_prompt(kernel.roles.get_lead(), lead_letters[0], kernel.roles.role_files(kernel.roles.get_lead()))
            self.assertIn("cached_quote.png", lead_prompt)
            self.assertIn("共享 NER 过期时间被缩短为 30 秒", lead_prompt)

            with mock.patch.object(kernel.runner, "_invoke_backend", return_value={"ok": True, "text": "已看完", "session": None, "usage": {}}) as minv:
                kernel.runner.run_letter("主理", lead_letters[0])
                add_dirs = [str(p) for p in minv.call_args.kwargs["add_dirs"]]
                self.assertIn(str(media.media_dir(self.state_dir)), add_dirs)

    def test_dm_escrow_ocr_image_triggers_triage_instead_of_blind_defer(self):
        cfg_dm = _deep_merge(dict(self.cfg), {
            "dm_escrow": {
                "enabled": True, "role": "私聊托管", "style_mode": "A",
                "reply_cooldown_seconds": 0, "max_auto_replies_per_chat": 0,
                "contacts": {"oc_peer_1": {"name": "同事A", "open_id": "ou_peer_1", "tier": "L3_AUTO", "role_hint": "研发"}},
            }
        })

        class _ImgGw:
            def __init__(self):
                self.sent_as_owner = []
                self.owner_dms = []
                self.search_msgs = []
                self._recent = []

            def add_msg(self, mid, text, ct):
                m = {
                    "message_id": mid,
                    "chat_id": "oc_peer_1",
                    "sender": {"id": "ou_peer_1", "name": "同事A", "sender_type": "user"},
                    "msg_type": "image",
                    "content": text,
                    "create_time": ct,
                    "deleted": False,
                }
                self.search_msgs.append(m)
                self._recent.insert(0, m)

            def owner_open_ids(self): return {"ou_owner_1"}
            def list_p2p_chats(self, *, page_size=50): return {"oc_peer_1": {"chat_id": "oc_peer_1", "name": "同事A", "p2p_target_id": "ou_peer_1", "external": False}}
            def search_p2p_messages(self, *, start_iso="", page_size=40): return list(self.search_msgs)
            def recent_messages(self, cid, *, limit=25): return list(self._recent)[:limit]
            def ocr_message_images(self, messages, *, state_base=None, max_images=2): return "线上报错：502 Bad Gateway"
            def send_as_owner(self, cid, text, *, idempotency_key, verify_signature=""):
                self.sent_as_owner.append(text)
                return "om_sent_1"
            def notify_owner(self, text, *, idempotency_key):
                self.owner_dms.append(text)
                return "om_dm_1"

        gw = _ImgGw()
        start_ts = datetime(2026, 12, 18, 22, 0, 0, tzinfo=BEIJING).timestamp()
        dm_escrow.start_escrow(cfg=cfg_dm, gateway=gw, minutes=30, reason="开会", now_ts=start_ts, state_base=self.state_dir, manage_routine=False)
        gw.add_msg("om_dm_img_1", "[Image: img_v3_dm_escrow_1]", "2026-12-18 22:01")
        seen_questions = []

        def fake_triage(**kw):
            seen_questions.append(kw["question"])
            return {"action": "ack_and_think", "text": "收到截图，我去帮你查下 502 日志。"}

        tick = dm_escrow.tick_escrow(cfg=cfg_dm, gateway=gw, triage_fn=fake_triage, now_ts=start_ts + 70, state_base=self.state_dir, manage_routine=False)
        self.assertEqual(len(tick["wakes"]), 1)
        self.assertIn("线上报错：502 Bad Gateway", seen_questions[0])

    @unittest.skipUnless(sys.platform == "darwin", "macOS Vision OCR smoke test")
    def test_real_macos_vision_ocr_binary_compiles_and_runs(self):
        bin_path = media.ensure_vision_ocr_binary(self.state_dir)
        self.assertTrue(bin_path and Path(bin_path).is_file())
        # 用 macOS 原生 CoreGraphics 画一张包含英文/数字文本的最小 PNG，实测真实 OCR 二进制
        png_path = self.root / "real_smoke.png"
        swift_gen = (
            "import AppKit\n"
            f"let url = URL(fileURLWithPath: {json.dumps(str(png_path))})\n"
            "let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: 360, pixelsHigh: 100, bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!\n"
            "NSGraphicsContext.saveGraphicsState()\n"
            "NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)\n"
            "NSColor.white.setFill(); NSRect(x: 0, y: 0, width: 360, height: 100).fill()\n"
            "let attrs: [NSAttributedString.Key: Any] = [.font: NSFont.systemFont(ofSize: 28), .foregroundColor: NSColor.black]\n"
            "(\"ERR_NER_TTL_30\" as NSString).draw(at: NSPoint(x: 20, y: 34), withAttributes: attrs)\n"
            "NSGraphicsContext.restoreGraphicsState()\n"
            "try rep.representation(using: .png, properties: [:])!.write(to: url)\n"
        )
        gen_p = subprocess.run(["/usr/bin/swift", "-e", swift_gen], capture_output=True, text=True, timeout=30)
        self.assertEqual(gen_p.returncode, 0, gen_p.stderr)
        res = media.ocr_image_file(str(png_path), state_base=self.state_dir)
        self.assertTrue(res["ok"], res)
        self.assertIn("ERR_NER_TTL_30", res["text"])


if __name__ == "__main__":
    unittest.main()
