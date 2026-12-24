"""私聊防轰炸与消息规整专项测试：顶部三段标签/升档、防双投递、[NO_REPLY] 内部消化、直呼自审中间静默与配置开关。"""
import json
import time
from pathlib import Path

from dudu_core.config import load_config
from dudu_core.loop import Kernel
from tests.helpers import IsolatedDuduTestCase, wait_until, write_executable


def _reply_text(item):
    data = item.get("data") or {}
    raw = data.get("content") or "{}"
    parsed = json.loads(raw)
    if data.get("msg_type") == "post":
        return ((parsed.get("zh_cn") or {}).get("content") or [[{}]])[0][0].get("text", "")
    return parsed.get("text", "")


def _dm_event(msg_id, text, *, sender="ou_owner_test", chat_id="oc_dm_test", ts_ms=1765895000000):
    return {
        "type": "im.message.receive_v1",
        "message_id": msg_id,
        "chat_id": chat_id,
        "chat_type": "p2p",
        "sender_id": sender,
        "sender_type": "user",
        "message_type": "text",
        "content": json.dumps({"text": text}, ensure_ascii=False),
        "create_time": str(ts_ms),
    }


class TestMessageTriageAndDedup(IsolatedDuduTestCase):
    def test_meta_tag_stripping_decision_upgrade_and_short_topic_fallback(self):
        """[META:...] 与前缀杂音干净剥离；含待拍板块自动强制升档为【需决策】；无项目卡自动提取短事项并保留极简模型尾巴。"""
        write_executable(
            self.fake_bin / "fake_agy",
            """
            import json, sys
            prompt = next((a[3:] for a in sys.argv[1:] if a.startswith("-p=")), "")
            if "工作树瘦身" in prompt:
                resp = (
                    "Now update HANDOFF.\\n"
                    "[META:纯告知|工作树瘦身]\\n"
                    "**只清第一批可释放约 12 GiB。**\\n\\n"
                    "**需要你定的事**\\n"
                    "1. 是否放行第一批删除？\\n"
                    "   - A（推荐）：放行删除\\n"
                    "   - B：暂缓"
                )
            else:
                resp = "**已核实当前仅有 1 个在途任务。**"
            print(json.dumps({"event": "result", "result": {"status": "SUCCESS", "conversation_id": "c-meta-1", "response": resp}}, ensure_ascii=False))
            """,
        )

        self.update_lark_store(lambda st: st.update(
            stream_events=[
                _dm_event("om_meta_1", "请帮我看看工作树瘦身怎么定", ts_ms=1765895001000),
            ],
        ))

        with Kernel(self.state_dir, config_override=self.config_path) as kernel:
            self.assertTrue(wait_until(
                lambda: len(self.read_lark_store().get("replied_messages") or []) >= 1,
                timeout=6.0, on_tick=kernel.step,
            ))
            kernel.route_inbound(kernel.feishu.accept_raw(_dm_event("om_meta_2", "帮我看一下当前队列状态", ts_ms=1765895002000)))
            self.assertTrue(wait_until(
                lambda: len(self.read_lark_store().get("replied_messages") or []) >= 2,
                timeout=6.0, on_tick=kernel.step,
            ))

        store = self.read_lark_store()
        self.assertEqual(store.get("sent_messages") or [], [])
        replies = {r["reply_to"]: _reply_text(r) for r in store["replied_messages"]}
        self.assertTrue(all(r["data"]["reply_in_thread"] is False for r in store["replied_messages"]))

        t1 = replies["om_meta_1"]
        self.assertTrue(t1.startswith("【需决策｜工作树瘦身｜主理】\nNow update HANDOFF.\n**只清第一批可释放约 12 GiB。**"))
        self.assertNotIn("[META:", t1)
        self.assertIn("— claude-opus-5-5-high（high）", t1)

        t2 = replies["om_meta_2"]
        self.assertTrue(t2.startswith("【已交付｜当前队列状态｜主理】\n**已核实当前仅有 1 个在途任务。**"))
        self.assertIn("— claude-opus-5-5-high（high）", t2)

    def test_prevent_double_delivery_and_internal_no_reply_digest(self):
        """子角色显式调 dudu run --to 主理 交卷后退出不再二次自动投递；主理支持 [NO_REPLY] 消化内部报备，且用户直发不可被吞。"""
        lead_calls = self.root / "lead_calls.jsonl"
        write_executable(
            self.fake_bin / "fake_agy",
            f"""
            import json, subprocess, sys
            from pathlib import Path
            prompt = next((a[3:] for a in sys.argv[1:] if a.startswith("-p=")), "")
            with Path({json.dumps(str(lead_calls))}).open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({{"prompt": prompt}}, ensure_ascii=False) + "\\n")
            if "显式交卷报告" in prompt:
                resp = "[META:已交付|架构提案]\\n**架构提案已按要求交卷，无需再调。**"
            elif "内部纯进度报备" in prompt:
                resp = "[NO_REPLY]"
            elif "误回静默测试" in prompt:
                resp = "[NO_REPLY]"
            else:
                subprocess.run(["dudu", "run", "--to", "研发部", "查一下通知接口"], check=True, capture_output=True, text=True)
                resp = "[META:纯告知|架构提案]\\n**已派研发部核查通知接口，出结果马上报。**"
            print(json.dumps({{"event": "result", "result": {{"status": "SUCCESS", "conversation_id": "c-dedup-1", "response": resp}}}}, ensure_ascii=False))
            """,
        )
        write_executable(
            self.fake_bin / "fake_codex",
            """
            import json, subprocess
            subprocess.run(["dudu", "run", "--to", "主理", "显式交卷报告：接口已核实可用。"], check=True, capture_output=True, text=True)
            print(json.dumps({"type": "thread.started", "thread_id": "th-dd-1"}))
            print(json.dumps({"type": "item.completed", "item": {"id": "m1", "type": "agent_message", "text": "接口已核实可用。"}}))
            print(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 10, "output_tokens": 5}}))
            """,
        )

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            kernel.roles.add_role("研发部", backend="codex", duty="核查研发接口。")
            kernel.route_inbound(kernel.feishu.accept_raw(_dm_event("om_dd_1", "请查通知接口是否可用")))
            self.assertTrue(wait_until(
                lambda: len(self.read_lark_store().get("replied_messages") or []) >= 2,
                timeout=8.0, on_tick=kernel.step,
            ))
            for _ in range(8):
                kernel.step()
                time.sleep(0.03)

            # 1) 内部纯进度报备：主理回 [NO_REPLY]，零飞书外发
            before_cnt = len(self.read_lark_store().get("replied_messages") or []) + len(self.read_lark_store().get("sent_messages") or [])
            kernel.mailbox.enqueue("主理", "内部纯进度报备：当前完成 50%", sender="研发部")
            self.assertTrue(wait_until(
                lambda: len(kernel.mailbox.list_letters("主理", statuses=("done",))) >= 3,
                timeout=5.0, on_tick=kernel.step,
            ))
            after_cnt = len(self.read_lark_store().get("replied_messages") or []) + len(self.read_lark_store().get("sent_messages") or [])
            self.assertEqual(after_cnt, before_cnt)

            # 2) 用户直发时即使模型误输出 [NO_REPLY]，也必须兜底回复
            kernel.route_inbound(kernel.feishu.accept_raw(_dm_event("om_dd_user", "误回静默测试")))
            self.assertTrue(wait_until(
                lambda: len(self.read_lark_store().get("replied_messages") or []) >= 3,
                timeout=5.0, on_tick=kernel.step,
            ))

        calls = [json.loads(ln)["prompt"] for ln in lead_calls.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(sum("显式交卷报告" in p for p in calls), 1)
        self.assertEqual(sum("交付结果" in p for p in calls), 0)

        replies = self.read_lark_store()["replied_messages"]
        self.assertEqual(len(replies), 3)
        self.assertEqual(replies[2]["reply_to"], "om_dd_user")
        self.assertIn("已收到并处理完毕。", _reply_text(replies[2]))

    def test_direct_department_multi_round_self_review_silence_and_notify_dispatch_toggle(self):
        """直呼部门多轮内部任务自审时中间轮自动静默，仅首轮接单与终稿发私聊；开启 feishu.notify_dispatch=True 后可恢复派活通知。"""
        write_executable(
            self.fake_bin / "fake_agy",
            """
            import json, subprocess, sys
            prompt = next((a[3:] for a in sys.argv[1:] if a.startswith("-p=")), "")
            if "【任务会话全部结束汇总】" not in prompt:
                subprocess.run(["dudu", "run", "--to", "codex", "第1轮：起草并自检"], check=True, capture_output=True, text=True)
                reply = "[META:纯告知|架构提案]\\n**已接单，正在派子会话起草并在后台完成复核。**"
            elif "第1轮" in prompt and "第2轮" not in prompt:
                subprocess.run(["dudu", "run", "--to", "codex", "第2轮：最终复核"], check=True, capture_output=True, text=True)
                reply = "[META:纯告知|架构提案]\\n中间复核中"
            else:
                reply = "[META:已交付|架构提案]\\n**终稿复核通过，可直接推进。**"
            print(json.dumps({"event": "result", "result": {"status": "SUCCESS", "conversation_id": "c-dept-loop", "response": reply}}, ensure_ascii=False))
            """,
        )
        write_executable(
            self.fake_bin / "fake_codex",
            """
            import json, sys
            prompt = sys.argv[-1]
            tag = "第2轮完成" if "第2轮" in prompt else "第1轮完成"
            print(json.dumps({"type": "thread.started", "thread_id": "th-sub-1"}))
            print(json.dumps({"type": "item.completed", "item": {"id": "1", "type": "agent_message", "text": tag}}))
            print(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 12, "output_tokens": 6}}))
            """,
        )

        # 1) 默认 notify_dispatch=False：直呼内容运营连跑 2 轮子任务，仅首轮 + 终稿 2 条私聊回复，中间轮静默、无【派活】弹窗
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            kernel.roles.add_role("内容运营", backend="gemini", duty="起草并复核文案。")
            kernel.route_inbound(kernel.feishu.accept_raw(_dm_event("om_selfrev_1", "内容运营，起草并复核通知文案")))
            self.assertTrue(wait_until(
                lambda: (
                    len([t for t in kernel.tasks.list_tasks() if t["status"] == "done"]) == 2
                    and len(self.read_lark_store().get("replied_messages") or []) >= 2
                ),
                timeout=8.0, on_tick=kernel.step,
            ))
            for _ in range(5):
                kernel.step()
                time.sleep(0.03)

        store = self.read_lark_store()
        self.assertEqual(store.get("sent_messages") or [], [])
        replies = store["replied_messages"]
        self.assertEqual(len(replies), 2)
        self.assertTrue(all(r["reply_to"] == "om_selfrev_1" and r["data"]["reply_in_thread"] is False for r in replies))
        texts = [_reply_text(r) for r in replies]
        self.assertFalse(any("【派活】" in t or "中间复核中" in t for t in texts))
        self.assertTrue(texts[0].startswith("【纯告知｜架构提案｜内容运营】\n**已接单"))
        self.assertTrue(texts[1].startswith("【已交付｜架构提案｜内容运营】\n**终稿复核通过"))

        # 2) 显式开启 feishu.notify_dispatch=True 后，应照常发出【派活】系统消息
        cfg = json.loads(self.config_path.read_text(encoding="utf-8"))
        cfg.setdefault("feishu", {})["notify_dispatch"] = True
        self.config_path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
        self.assertTrue(load_config(self.config_path)["feishu"]["notify_dispatch"])

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False) as kernel:
            kernel.route_inbound(kernel.feishu.accept_raw(_dm_event("om_selfrev_2", "内容运营，再跑一次带派活提示")))
            self.assertTrue(wait_until(
                lambda: any("【派活】" in _reply_text(r) for r in (self.read_lark_store().get("replied_messages") or [])),
                timeout=6.0, on_tick=kernel.step,
            ))


if __name__ == "__main__":
    import unittest
    unittest.main()
