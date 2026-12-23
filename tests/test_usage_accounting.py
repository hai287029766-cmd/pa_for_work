"""Token 用量记账与看板统计回归测试。

覆盖：
1. 同 session 连续多轮续聊增量（codex / gemini / claude）、换代交接轮（handoff）与新会话清零；deepseek 不做跨轮差分。
2. 服务重启（重建 Runner）后延续同 session 不重复记账；升级冷启动（旧 jsonl -> 新 delta）不重复记账。
3. 单字段异常回落（cur < prev）、归零（cur == 0 < prev）与未上报（UNREPORTED）不产负值且不丢水位。
4. Codex input_tokens >= cached_input_tokens 净新输入归一化、context_ratio 不双算缓存、以及计费按净新输入与缓存分别计算。
5. 历史无 usage_scope 旧行（跨零点、穿插 t- 任务、read_only 无状态角色、handoff）与新 delta 行混合时 summarize_usage 准确且不改动原 jsonl。
"""
import datetime as dt
import hashlib
import json
import time

from dudu_core.backends import codex as codex_backend, extract_usage
from dudu_core.board import summarize_usage
from dudu_core.config import load_config
from dudu_core.mailbox import Mailbox
from dudu_core.paths import BEIJING, append_jsonl, atomic_json, roles_path, runs_root, usage_root
from dudu_core.roles import RoleStore
from dudu_core.runner import Runner
from dudu_core.tasks import TaskStore
from dudu_core.usage import (
    UNREPORTED,
    USAGE_SCOPE_DELTA,
    list_usage,
    record_usage,
    session_watermarks_path,
    usage_file_for_time,
)
from tests.helpers import IsolatedDuduTestCase, write_executable


class TestUsageAccounting(IsolatedDuduTestCase):
    def test_codex_net_input_normalization_context_ratio_and_pricing(self):
        """Codex raw input_tokens 已包含 cached_input_tokens，解析层须归一为净新输入且 context_ratio 与计费不双算缓存。"""
        # 1) extract_usage & codex.parse_output
        norm = extract_usage(
            {
                "input_tokens": 1_000_000,
                "cached_input_tokens": 950_000,
                "output_tokens": 10_000,
                "reasoning_output_tokens": 2_000,
                "context_window": 2_000_000,
            },
            input_includes_cache=True,
        )
        self.assertEqual(norm["input_tokens"], 50_000)
        self.assertEqual(norm["cache_tokens"], 950_000)
        self.assertEqual(norm["output_tokens"], 10_000)
        self.assertEqual(norm["thinking_tokens"], 2_000)
        # context_ratio 分子 = (50k + 950k) = 1M，不是 1.95M
        self.assertAlmostEqual(norm["context_ratio"], 0.5, places=6)

        # input < cache 边界不产负数；默认 input_includes_cache=False 不扣减；缺字段返回 None
        clamped = extract_usage({"input_tokens": 100, "cached_input_tokens": 500}, input_includes_cache=True)
        self.assertEqual(clamped["input_tokens"], 0)
        self.assertEqual(clamped["cache_tokens"], 500)
        non_codex = extract_usage({"input_tokens": 500, "cache_read_tokens": 2_000, "context_window": 10_000})
        self.assertEqual(non_codex["input_tokens"], 500)
        self.assertAlmostEqual(non_codex["context_ratio"], 0.25, places=6)
        no_cache = extract_usage({"input_tokens": 500, "context_window": 1_000}, input_includes_cache=True)
        self.assertEqual((no_cache["input_tokens"], no_cache["cache_tokens"], no_cache["context_ratio"]), (500, None, 0.5))
        no_inp = extract_usage({"cached_input_tokens": 500, "context_window": 1_000}, input_includes_cache=True)
        self.assertEqual((no_inp["input_tokens"], no_inp["context_ratio"]), (None, None))

        stdout = "\n".join([
            json.dumps({"type": "thread.started", "thread_id": "cx-s1"}),
            json.dumps({"type": "item.completed", "item": {"id": "m1", "type": "agent_message", "text": "ok"}}),
            json.dumps({
                "type": "turn.completed",
                "usage": {
                    "input_tokens": 1_200_000,
                    "cached_input_tokens": 1_000_000,
                    "output_tokens": 50_000,
                    "reasoning_output_tokens": 5_000,
                    "context_window": 2_400_000,
                },
            }),
        ])
        parsed = codex_backend.parse_output(stdout, "", 0, model="gpt-6.2-sol")
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["usage"]["input_tokens"], 200_000)
        self.assertEqual(parsed["usage"]["cache_tokens"], 1_000_000)
        self.assertAlmostEqual(parsed["usage"]["context_ratio"], 0.5, places=6)

        # 2) record_usage + summarize_usage 计费按净新输入(0.2M * $2) + 缓存(1.0M * $0.5) + 输出(0.05M * $10) + 思考(0.005M * $4)
        cfg = dict(self.default_cfg)
        cfg["pricing"] = {
            "currency": "USD",
            "models": {"gpt-6.2-sol": {"input": 2.0, "cache": 0.5, "output": 10.0, "thinking": 4.0}},
        }
        self.write_config(cfg)
        now = time.time()
        row = record_usage(
            self.state_dir, run_id="r-cx-1", letter_id="m-cx-1", role="研发部",
            backend="codex", model="gpt-6.2-sol", raw_usage=parsed["usage"],
            session_id="cx-s1", timestamp=now,
        )
        self.assertEqual(row["usage_scope"], USAGE_SCOPE_DELTA)
        self.assertEqual(row["session_id"], "cx-s1")
        self.assertEqual(row["input_tokens"], 200_000)

        summ = summarize_usage(self.state_dir, load_config(self.config_path), now=now)
        ov = summ["overall"]["today"]
        self.assertEqual(ov["input_tokens"], 200_000)
        self.assertEqual(ov["cache_tokens"], 1_000_000)
        self.assertEqual(ov["total_tokens"], 1_255_000)
        self.assertAlmostEqual(ov["input_cost"], 0.40, places=6)
        self.assertAlmostEqual(ov["cache_cost"], 0.50, places=6)
        self.assertAlmostEqual(ov["output_cost"], 0.50, places=6)
        self.assertAlmostEqual(ov["thinking_cost"], 0.02, places=6)
        self.assertAlmostEqual(ov["cost_amount"], 1.42, places=6)

    def test_persistent_session_deltas_handoff_rotation_and_deepseek_non_cumulative(self):
        """codex 与 agy(gemini/claude) 同 session 多轮与换代交接轮落盘 delta，换代后新会话从 0 起算；deepseek 不做跨轮差分。"""
        seq_file = self.root / "seq.json"
        seq_file.write_text("0", encoding="utf-8")
        write_executable(
            self.fake_bin / "fake_codex",
            f"""
            import json
            from pathlib import Path
            sf = Path({json.dumps(str(seq_file))})
            n = int(sf.read_text()) + 1
            sf.write_text(str(n))
            # turn 1: 100k raw (90k cache -> 10k net), out 1000
            # turn 2: 260k raw (240k cache -> 20k net), out 1600 -> delta: 10k net, 150k cache, 600 out
            # turn 3 (handoff): 310k raw (280k cache -> 30k net), out 2000 -> delta: 10k net, 40k cache, 400 out
            # turn 4 (fresh gen2): 80k raw (60k cache -> 20k net), out 500 -> fresh: 20k net, 60k cache, 500 out
            data = {{
                1: ("cx-gen1", "轮1", {{"input_tokens": 100_000, "cached_input_tokens": 90_000, "output_tokens": 1_000, "reasoning_output_tokens": 100}}),
                2: ("cx-gen1", "轮2", {{"input_tokens": 260_000, "cached_input_tokens": 240_000, "output_tokens": 1_600, "reasoning_output_tokens": 150}}),
                3: ("cx-gen1", "交接完毕", {{"input_tokens": 310_000, "cached_input_tokens": 280_000, "output_tokens": 2_000, "reasoning_output_tokens": 200}}),
                4: ("cx-gen2", "新代首轮", {{"input_tokens": 80_000, "cached_input_tokens": 60_000, "output_tokens": 500, "reasoning_output_tokens": 40}}),
            }}[n]
            print(json.dumps({{"type": "thread.started", "thread_id": data[0]}}))
            print(json.dumps({{"type": "item.completed", "item": {{"id": "m", "type": "agent_message", "text": data[1]}}}}))
            print(json.dumps({{"type": "turn.completed", "usage": data[2]}}))
            """,
        )

        # agy: gemini 2 轮续聊
        gseq = self.root / "gseq.json"
        gseq.write_text("0", encoding="utf-8")
        write_executable(
            self.fake_bin / "fake_agy",
            f"""
            import json
            from pathlib import Path
            sf = Path({json.dumps(str(gseq))})
            n = int(sf.read_text()) + 1
            sf.write_text(str(n))
            data = {{
                1: ("gem-s1", {{"input_tokens": 5_000, "cache_read_tokens": 20_000, "output_tokens": 500, "thinking_tokens": 100}}),
                2: ("gem-s1", {{"input_tokens": 8_000, "cache_read_tokens": 55_000, "output_tokens": 900, "thinking_tokens": 180}}),
                3: ("cla-s1", {{"input_tokens": 4_000, "cache_read_tokens": 10_000, "output_tokens": 300, "thinking_tokens": 0}}),
                4: ("cla-s1", {{"input_tokens": 6_500, "cache_read_tokens": 28_000, "output_tokens": 700, "thinking_tokens": 0}}),
            }}[n]
            print(json.dumps({{"event": "result", "result": {{"status": "SUCCESS", "conversation_id": data[0], "response": "ok", "usage": data[1]}}}}))
            """,
        )

        # deepseek (dsh): 同 session 2 轮返回当轮净值，第 2 轮虽数值更大也不得做差分
        # （不写沙箱外文件，直接按 prompt 内容区分第 1/2 轮）
        write_executable(
            self.fake_bin / "fake_dsh",
            """
            import json, sys
            prompt = sys.stdin.read()
            u = {"inputTokens": 3_000, "cacheReadTokens": 15_000, "outputTokens": 300} if "ROUND_TWO_MARKER" in prompt else {"inputTokens": 2_000, "cacheReadTokens": 10_000, "outputTokens": 200}
            print(json.dumps({"type": "session", "sessionId": "ds-same"}))
            print(json.dumps({"type": "status", "phase": "step_end", "usage": u}))
            print(json.dumps({"type": "final", "sessionId": "ds-same", "text": "ok"}))
            """,
        )

        roles = RoleStore(self.state_dir, config_override=self.config_path)
        roles.ensure_lead()
        roles.add_role("研发部", backend="codex", duty="研发。")
        roles.add_role("策略部", backend="gemini", duty="策略。")
        roles.add_role("审核部", backend="claude", duty="审核。")
        roles.add_role("社群部", backend="deepseek", duty="社群。")
        mailbox = Mailbox(self.state_dir)
        runner = Runner(roles, mailbox, state_base=self.state_dir, config_override=self.config_path)

        # codex turn 1 & turn 2
        mailbox.enqueue("研发部", "一", sender="user")
        self.assertTrue(runner.run_letter("研发部", mailbox.claim_next("研发部", "c1"))["ok"])
        mailbox.enqueue("研发部", "二", sender="user")
        self.assertTrue(runner.run_letter("研发部", mailbox.claim_next("研发部", "c2"))["ok"])
        # 触发换代（handoff + fresh gen2）
        roles.update_session("研发部", expected_backend="codex", expected_generation=0, session="cx-gen1", session_rounds=20, context_ratio=0.8)
        mailbox.enqueue("研发部", "三", sender="user")
        self.assertTrue(runner.run_letter("研发部", mailbox.claim_next("研发部", "c3"))["ok"])

        # gemini 2 turns & claude 2 turns
        for rname, tag in (("策略部", "g"), ("审核部", "a")):
            mailbox.enqueue(rname, "r1", sender="user")
            self.assertTrue(runner.run_letter(rname, mailbox.claim_next(rname, f"{tag}1"))["ok"])
            mailbox.enqueue(rname, "r2", sender="user")
            self.assertTrue(runner.run_letter(rname, mailbox.claim_next(rname, f"{tag}2"))["ok"])

        # deepseek 2 turns (same sessionId)
        mailbox.enqueue("社群部", "ROUND_ONE_MARKER", sender="user")
        self.assertTrue(runner.run_letter("社群部", mailbox.claim_next("社群部", "d1"))["ok"])
        mailbox.enqueue("社群部", "ROUND_TWO_MARKER", sender="user")
        self.assertTrue(runner.run_letter("社群部", mailbox.claim_next("社群部", "d2"))["ok"])

        rows = list_usage(self.state_dir)
        cx_rows = [r for r in rows if r["role"] == "研发部"]
        self.assertEqual(len(cx_rows), 4)
        self.assertEqual((cx_rows[0]["input_tokens"], cx_rows[0]["cache_tokens"], cx_rows[0]["output_tokens"], cx_rows[0]["thinking_tokens"]), (10_000, 90_000, 1_000, 100))
        self.assertEqual((cx_rows[1]["input_tokens"], cx_rows[1]["cache_tokens"], cx_rows[1]["output_tokens"], cx_rows[1]["thinking_tokens"]), (10_000, 150_000, 600, 50))
        self.assertEqual(cx_rows[2]["status"], "handoff")
        self.assertEqual((cx_rows[2]["input_tokens"], cx_rows[2]["cache_tokens"], cx_rows[2]["output_tokens"], cx_rows[2]["thinking_tokens"]), (10_000, 40_000, 400, 50))
        self.assertEqual(cx_rows[3]["session_id"], "cx-gen2")
        self.assertEqual((cx_rows[3]["input_tokens"], cx_rows[3]["cache_tokens"], cx_rows[3]["output_tokens"], cx_rows[3]["thinking_tokens"]), (20_000, 60_000, 500, 40))

        gem_rows = [r for r in rows if r["role"] == "策略部"]
        self.assertEqual((gem_rows[0]["input_tokens"], gem_rows[0]["cache_tokens"], gem_rows[0]["output_tokens"], gem_rows[0]["thinking_tokens"]), (5_000, 20_000, 500, 100))
        self.assertEqual((gem_rows[1]["input_tokens"], gem_rows[1]["cache_tokens"], gem_rows[1]["output_tokens"], gem_rows[1]["thinking_tokens"]), (3_000, 35_000, 400, 80))

        cla_rows = [r for r in rows if r["role"] == "审核部"]
        self.assertEqual((cla_rows[0]["input_tokens"], cla_rows[0]["cache_tokens"], cla_rows[0]["output_tokens"]), (4_000, 10_000, 300))
        self.assertEqual((cla_rows[1]["input_tokens"], cla_rows[1]["cache_tokens"], cla_rows[1]["output_tokens"]), (2_500, 18_000, 400))

        ds_rows = [r for r in rows if r["role"] == "社群部"]
        self.assertEqual((ds_rows[0]["input_tokens"], ds_rows[0]["cache_tokens"], ds_rows[0]["output_tokens"]), (2_000, 10_000, 200))
        self.assertEqual((ds_rows[1]["input_tokens"], ds_rows[1]["cache_tokens"], ds_rows[1]["output_tokens"]), (3_000, 15_000, 300))

    def test_restart_persistence_and_legacy_cold_start_seed(self):
        """主服务重启（重建 Runner）后延续同 session 不重记；旧版升级冷启动凭旧 jsonl + run session 种子不重记。"""
        # 1) 重建 Runner 延续同 session
        write_executable(
            self.fake_bin / "fake_codex",
            """
            import json, sys
            resumed = "resume" in sys.argv
            u = {"input_tokens": 200_000, "cached_input_tokens": 180_000, "output_tokens": 1_000} if not resumed else {"input_tokens": 350_000, "cached_input_tokens": 325_000, "output_tokens": 1_400}
            print(json.dumps({"type": "thread.started", "thread_id": "cx-persist-1"}))
            print(json.dumps({"type": "item.completed", "item": {"id": "m", "type": "agent_message", "text": "ok"}}))
            print(json.dumps({"type": "turn.completed", "usage": u}))
            """,
        )
        roles = RoleStore(self.state_dir, config_override=self.config_path)
        roles.ensure_lead()
        roles.add_role("研发部", backend="codex", duty="研发。")
        mailbox = Mailbox(self.state_dir)
        runner1 = Runner(roles, mailbox, state_base=self.state_dir, config_override=self.config_path)
        mailbox.enqueue("研发部", "before restart", sender="user")
        self.assertTrue(runner1.run_letter("研发部", mailbox.claim_next("研发部", "rp1"))["ok"])
        self.assertTrue(session_watermarks_path(self.state_dir).is_file())

        # 模拟重启：全新 Runner 实例
        runner2 = Runner(roles, mailbox, state_base=self.state_dir, config_override=self.config_path)
        mailbox.enqueue("研发部", "after restart", sender="user")
        self.assertTrue(runner2.run_letter("研发部", mailbox.claim_next("研发部", "rp2"))["ok"])
        rp_rows = [r for r in list_usage(self.state_dir) if r["role"] == "研发部"]
        self.assertEqual((rp_rows[1]["input_tokens"], rp_rows[1]["cache_tokens"], rp_rows[1]["output_tokens"]), (5_000, 145_000, 400))

        # 2) 旧版升级冷启动：没有 watermark 文件，但上一条旧格式 jsonl + runs/<rid>/result.json 匹配同一 session
        now = time.time()
        legacy_rid = "run-legacy-seed-1"
        legacy_rdir = runs_root(self.state_dir) / legacy_rid
        legacy_rdir.mkdir(parents=True, exist_ok=True)
        atomic_json(legacy_rdir / "result.json", {"ok": True, "session": "cx-legacy-99"})
        append_jsonl(
            usage_file_for_time(self.state_dir, now - 120),
            {
                "time": now - 120, "run_id": legacy_rid, "letter_id": "m-old-1",
                "role": "调度员", "project": None, "backend": "codex", "model": "gpt-6.2-sol",
                "status": "ok", "usage_status": "已上报",
                # 旧格式 Codex raw input 含 cache -> 净新入 50k，缓存 450k
                "input_tokens": 500_000, "cache_tokens": 450_000, "output_tokens": 3_000, "thinking_tokens": 200,
            },
        )
        new_row = record_usage(
            self.state_dir, run_id="run-new-after-upg", letter_id="m-new-1", role="调度员",
            backend="codex", model="gpt-6.2-sol",
            raw_usage={"input_tokens": 58_000, "cache_tokens": 530_000, "output_tokens": 3_500, "thinking_tokens": 260},
            session_id="cx-legacy-99", is_task=False, is_resumed=True, timestamp=now,
        )
        self.assertEqual((new_row["input_tokens"], new_row["cache_tokens"], new_row["output_tokens"], new_row["thinking_tokens"]), (8_000, 80_000, 500, 60))

        # 若上一条旧记录对应的 session 不同，不得错误扣减
        diff_rid = "run-legacy-diff-1"
        diff_rdir = runs_root(self.state_dir) / diff_rid
        diff_rdir.mkdir(parents=True, exist_ok=True)
        atomic_json(diff_rdir / "result.json", {"ok": True, "session": "gem-other"})
        append_jsonl(
            usage_file_for_time(self.state_dir, now - 60),
            {
                "time": now - 60, "run_id": diff_rid, "letter_id": "m-old-g",
                "role": "策略官", "project": None, "backend": "gemini", "model": "gemini-4-neon-high",
                "status": "ok", "usage_status": "已上报",
                "input_tokens": 10_000, "cache_tokens": 50_000, "output_tokens": 1_000, "thinking_tokens": 100,
            },
        )
        fresh_row = record_usage(
            self.state_dir, run_id="run-new-g", letter_id="m-new-g", role="策略官",
            backend="gemini", model="gemini-4-neon-high",
            raw_usage={"input_tokens": 12_000, "cache_tokens": 60_000, "output_tokens": 1_200, "thinking_tokens": 120},
            session_id="gem-different", is_task=False, is_resumed=True, timestamp=now,
        )
        self.assertEqual((fresh_row["input_tokens"], fresh_row["cache_tokens"], fresh_row["output_tokens"]), (12_000, 60_000, 1_200))

        # 3) 阻塞场景回归：升级前最后一条旧行未上报 + 升级后首轮续聊也未上报，第 2 轮成功上报仍须命中升级前最后已上报旧行（不双算）
        rep_rid = "run-legacy-ok-before-unrep"
        rep_dir = runs_root(self.state_dir) / rep_rid
        rep_dir.mkdir(parents=True, exist_ok=True)
        atomic_json(rep_dir / "meta.json", {"session": "gem-gap-1"})
        append_jsonl(
            usage_file_for_time(self.state_dir, now - 300),
            {
                "time": now - 300, "run_id": rep_rid, "letter_id": "m-gap-0",
                "role": "评审官", "project": None, "backend": "gemini", "model": "gemini-4-neon-high",
                "status": "ok", "usage_status": "已上报",
                "input_tokens": 50_000, "cache_tokens": 400_000, "output_tokens": 3_000, "thinking_tokens": 500,
            },
        )
        append_jsonl(
            usage_file_for_time(self.state_dir, now - 200),
            {
                "time": now - 200, "run_id": "run-legacy-unrep", "letter_id": "m-gap-1",
                "role": "评审官", "project": None, "backend": "gemini", "model": "gemini-4-neon-high",
                "status": "unavailable", "usage_status": UNREPORTED,
                "input_tokens": UNREPORTED, "cache_tokens": UNREPORTED, "output_tokens": UNREPORTED, "thinking_tokens": UNREPORTED,
            },
        )
        # 升级后第 1 轮未上报（写下 usage_scope="delta" 空行，不写 watermark）
        gap_u = record_usage(
            self.state_dir, run_id="run-new-unrep", letter_id="m-gap-2", role="评审官",
            backend="gemini", model="gemini-4-neon-high", status="stall", raw_usage=None,
            session_id="gem-gap-1", is_task=False, is_resumed=True, timestamp=now - 100,
        )
        self.assertEqual(gap_u["usage_scope"], USAGE_SCOPE_DELTA)
        self.assertEqual(gap_u["usage_status"], UNREPORTED)
        # 升级后第 2 轮成功上报累计 58k / 450k / 3.4k / 600 -> 仅应记 delta 8k / 50k / 400 / 100
        gap_ok = record_usage(
            self.state_dir, run_id="run-new-ok", letter_id="m-gap-3", role="评审官",
            backend="gemini", model="gemini-4-neon-high", status="ok",
            raw_usage={"input_tokens": 58_000, "cache_tokens": 450_000, "output_tokens": 3_400, "thinking_tokens": 600},
            session_id="gem-gap-1", is_task=False, is_resumed=True, timestamp=now,
        )
        self.assertEqual((gap_ok["input_tokens"], gap_ok["cache_tokens"], gap_ok["output_tokens"], gap_ok["thinking_tokens"]), (8_000, 50_000, 400, 100))

        # 4) 水位清理 >500 条时：保留 roles.json 活跃静默超 30 天的会话，容忍非法 updated_at，淘汰过期任务水位
        atomic_json(roles_path(self.state_dir), [
            {"name": "主理", "lead": True, "backend": "codex", "session": "cx-active-silent", "read_only": False},
        ])
        wm_seed = {
            "codex:cx-active-silent": {"input_tokens": 100, "updated_at": now - 60 * 86400},
            "codex:bad-ts": {"input_tokens": 50, "updated_at": "corrupt"},
        }
        for i in range(510):
            wm_seed[f"codex:stale-task-{i}"] = {"input_tokens": 10, "updated_at": now - 40 * 86400}
        atomic_json(session_watermarks_path(self.state_dir), wm_seed)
        record_usage(
            self.state_dir, run_id="run-prune-1", letter_id="m-p1", role="主理",
            backend="codex", raw_usage={"input_tokens": 120}, session_id="cx-active-silent",
            is_resumed=True, timestamp=now,
        )
        wm_after = json.loads(session_watermarks_path(self.state_dir).read_text(encoding="utf-8"))
        self.assertIn("codex:cx-active-silent", wm_after)
        self.assertEqual(wm_after["codex:cx-active-silent"]["input_tokens"], 120)
        self.assertNotIn("codex:bad-ts", wm_after)
        self.assertLess(len(wm_after), 10)

    def test_anomaly_drop_zero_and_unreported_preserve_non_negative_delta(self):
        """单字段异常回落、归零、以及未上报轮次均不产负增量，且保留已有字段水位。"""
        now = time.time()
        r1 = record_usage(
            self.state_dir, run_id="a1", letter_id="m1", role="主理", backend="gemini",
            raw_usage={"input_tokens": 1000, "cache_tokens": 5000, "output_tokens": 200, "thinking_tokens": 50},
            session_id="gem-anom", is_resumed=False, timestamp=now,
        )
        self.assertEqual((r1["input_tokens"], r1["cache_tokens"], r1["output_tokens"], r1["thinking_tokens"]), (1000, 5000, 200, 50))

        # 第 2 轮完全未上报 -> 记未上报且不清除水位
        r2 = record_usage(
            self.state_dir, run_id="a2", letter_id="m2", role="主理", backend="gemini",
            raw_usage=None, session_id="gem-anom", is_resumed=True, timestamp=now + 1,
        )
        self.assertEqual(r2["usage_status"], UNREPORTED)
        self.assertEqual(r2["input_tokens"], UNREPORTED)

        # 第 3 轮：input 正常增长，cache 异常回落，output 归零，thinking 缺省
        r3 = record_usage(
            self.state_dir, run_id="a3", letter_id="m3", role="主理", backend="gemini",
            raw_usage={"input_tokens": 1400, "cache_tokens": 1200, "output_tokens": 0},
            session_id="gem-anom", is_resumed=True, timestamp=now + 2,
        )
        self.assertEqual(r3["input_tokens"], 400)
        self.assertEqual(r3["cache_tokens"], 1200)
        self.assertEqual(r3["output_tokens"], 0)
        self.assertEqual(r3["thinking_tokens"], UNREPORTED)

        # 第 4 轮：thinking 恢复上报仍沿用第 1 轮水位 50
        r4 = record_usage(
            self.state_dir, run_id="a4", letter_id="m4", role="主理", backend="gemini",
            raw_usage={"input_tokens": 1600, "cache_tokens": 1500, "output_tokens": 30, "thinking_tokens": 80},
            session_id="gem-anom", is_resumed=True, timestamp=now + 3,
        )
        self.assertEqual((r4["input_tokens"], r4["cache_tokens"], r4["output_tokens"], r4["thinking_tokens"]), (200, 300, 30, 30))

        # 一次性任务会话：即使同 session_id 且 is_resumed=False，第 2 次也不误吞前次值
        rt1 = record_usage(
            self.state_dir, run_id="t1r1", letter_id="t-1", role="研发部", backend="codex",
            raw_usage={"input_tokens": 500, "cache_tokens": 2000, "output_tokens": 100},
            session_id="cx-task-1", is_task=True, is_resumed=False, timestamp=now + 4,
        )
        rt2 = record_usage(
            self.state_dir, run_id="t1r2", letter_id="t-1", role="研发部", backend="codex",
            raw_usage={"input_tokens": 600, "cache_tokens": 2500, "output_tokens": 120},
            session_id="cx-task-1", is_task=True, is_resumed=False, timestamp=now + 5,
        )
        self.assertEqual(rt1["is_task"], True)
        self.assertEqual((rt1["input_tokens"], rt1["cache_tokens"], rt1["output_tokens"]), (500, 2000, 100))
        self.assertEqual((rt2["input_tokens"], rt2["cache_tokens"], rt2["output_tokens"]), (600, 2500, 120))

    def test_mixed_legacy_and_delta_rows_summarize_accurately_without_mutating_jsonl(self):
        """无 usage_scope 旧行（跨零点、穿插 t- 任务、read_only 角色、handoff）与新 delta 行混合聚合准确且原 jsonl 零修改。"""
        now_dt = dt.datetime(2026, 12, 23, 12, 0, 0, tzinfo=BEIJING)
        now = now_dt.timestamp()
        yday_ts = (now_dt - dt.timedelta(hours=13)).timestamp()  # 12-22 23:00

        # 登记 read_only 无状态角色「私聊托管」
        atomic_json(roles_path(self.state_dir), [
            {"name": "主理", "lead": True, "backend": "gemini", "read_only": False},
            {"name": "研发部", "lead": False, "backend": "codex", "read_only": False},
            {"name": "私聊托管", "lead": False, "backend": "codex", "read_only": True},
        ])

        uf = usage_file_for_time(self.state_dir, now)
        # 旧行 1（昨日 23:00）：研发部 codex 第 1 轮 raw 100k (90k cache -> 10k net), out 1000
        append_jsonl(uf, {
            "time": yday_ts, "run_id": "lr1", "letter_id": "m-y1", "role": "研发部", "project": "p1",
            "backend": "codex", "model": "gpt-6.2-sol", "status": "ok", "usage_status": "已上报",
            "input_tokens": 100_000, "cache_tokens": 90_000, "output_tokens": 1_000, "thinking_tokens": 0,
        })
        # 旧行 2（今日）：穿插一条一次性任务 t-1，不应打断研发部常驻会话水位
        append_jsonl(uf, {
            "time": now - 500, "run_id": "lr-t1", "letter_id": "t-1", "role": "研发部", "project": "p1",
            "backend": "codex", "model": "gpt-6.2-sol", "status": "ok", "usage_status": "已上报",
            "input_tokens": 50_000, "cache_tokens": 40_000, "output_tokens": 500, "thinking_tokens": 0,
        })  # 净新入 10k, 缓 40k, 出 500 -> 50,500
        # 旧行 3（今日）：研发部 codex 第 2 轮（续昨夜）raw 160k (140k cache -> 20k net), out 1500
        # 应仅记增量：净新入 10k, 缓 50k, 出 500 -> 60,500
        append_jsonl(uf, {
            "time": now - 400, "run_id": "lr2", "letter_id": "m-t1", "role": "研发部", "project": "p1",
            "backend": "codex", "model": "gpt-6.2-sol", "status": "ok", "usage_status": "已上报",
            "input_tokens": 160_000, "cache_tokens": 140_000, "output_tokens": 1_500, "thinking_tokens": 0,
        })
        # 旧行 4（今日）：handoff 轮 raw 180k (155k cache -> 25k net), out 1800 -> delta: 5k, 15k, 300 -> 20,300
        append_jsonl(uf, {
            "time": now - 300, "run_id": "lr3", "letter_id": "m-t2", "role": "研发部", "project": "p1",
            "backend": "codex", "model": "gpt-6.2-sol", "status": "handoff", "usage_status": "已上报",
            "input_tokens": 180_000, "cache_tokens": 155_000, "output_tokens": 1_800, "thinking_tokens": 0,
        })
        # 旧行 5 & 6（今日）：私聊托管（read_only 无状态）即使数值单调递增也不应互相扣减
        append_jsonl(uf, {
            "time": now - 250, "run_id": "ro1", "letter_id": "m-ro1", "role": "私聊托管", "project": None,
            "backend": "codex", "model": "gpt-6.2-sol", "status": "ok", "usage_status": "已上报",
            "input_tokens": 30_000, "cache_tokens": 20_000, "output_tokens": 200, "thinking_tokens": 0,
        })  # 净新入 10k, 缓 20k, 出 200 -> 30,200
        append_jsonl(uf, {
            "time": now - 200, "run_id": "ro2", "letter_id": "m-ro2", "role": "私聊托管", "project": None,
            "backend": "codex", "model": "gpt-6.2-sol", "status": "ok", "usage_status": "已上报",
            "input_tokens": 45_000, "cache_tokens": 30_000, "output_tokens": 400, "thinking_tokens": 0,
        })  # 净新入 15k, 缓 30k, 出 400 -> 45,400

        # 旧行（今日）：codex -> gemini -> codex 切换后切回，不得误扣切换前 codex 水位
        append_jsonl(uf, {
            "time": now - 150, "run_id": "sw-g", "letter_id": "m-sw-g", "role": "研发部", "project": "p1",
            "backend": "gemini", "model": "gemini-4-neon-high", "status": "ok", "usage_status": "已上报",
            "input_tokens": 1_000, "cache_tokens": 5_000, "output_tokens": 100, "thinking_tokens": 0,
        })  # 6,100
        # 研发部之前在 lr3 已 handoff，所以再起一轮 codex 100k/80k/500，切 gemini，再回 codex 120k/90k/600 -> 两轮都全量计入
        append_jsonl(uf, {
            "time": now - 140, "run_id": "sw-c1", "letter_id": "m-sw-c1", "role": "研发部", "project": "p1",
            "backend": "codex", "model": "gpt-6.2-sol", "status": "ok", "usage_status": "已上报",
            "input_tokens": 100_000, "cache_tokens": 80_000, "output_tokens": 500, "thinking_tokens": 0,
        })  # 100,500
        append_jsonl(uf, {
            "time": now - 130, "run_id": "sw-g2", "letter_id": "m-sw-g2", "role": "研发部", "project": "p1",
            "backend": "gemini", "model": "gemini-4-neon-high", "status": "ok", "usage_status": "已上报",
            "input_tokens": 1_000, "cache_tokens": 4_000, "output_tokens": 100, "thinking_tokens": 0,
        })  # 5,100
        append_jsonl(uf, {
            "time": now - 120, "run_id": "sw-c2", "letter_id": "m-sw-c2", "role": "研发部", "project": "p1",
            "backend": "codex", "model": "gpt-6.2-sol", "status": "ok", "usage_status": "已上报",
            "input_tokens": 120_000, "cache_tokens": 90_000, "output_tokens": 600, "thinking_tokens": 0,
        })  # 120,600

        # 新行（今日）：usage_scope="delta"，直接累加，不与旧行二次差分
        append_jsonl(uf, {
            "time": now - 100, "run_id": "nr1", "letter_id": "m-n1", "role": "研发部", "project": "p1",
            "backend": "codex", "model": "gpt-6.2-sol", "status": "ok", "usage_status": "已上报",
            "usage_scope": USAGE_SCOPE_DELTA, "session_id": "cx-gen2", "is_task": False,
            "input_tokens": 7_000, "cache_tokens": 20_000, "output_tokens": 300, "thinking_tokens": 50,
        })  # 27,350

        sha_before = hashlib.sha256(uf.read_bytes()).hexdigest()
        summ = summarize_usage(self.state_dir, load_config(self.config_path), now=now)
        sha_after = hashlib.sha256(uf.read_bytes()).hexdigest()
        self.assertEqual(sha_before, sha_after)

        dev_today = summ["by_role"]["研发部"]["today"]
        self.assertEqual(dev_today["input_tokens"], 10_000 + 10_000 + 5_000 + 1_000 + 20_000 + 1_000 + 30_000 + 7_000)
        self.assertEqual(dev_today["cache_tokens"], 40_000 + 50_000 + 15_000 + 5_000 + 80_000 + 4_000 + 90_000 + 20_000)
        self.assertEqual(dev_today["output_tokens"], 500 + 500 + 300 + 100 + 500 + 100 + 600 + 300)
        self.assertEqual(dev_today["thinking_tokens"], 50)
        self.assertEqual(dev_today["total_tokens"], 50_500 + 60_500 + 20_300 + 6_100 + 100_500 + 5_100 + 120_600 + 27_350)

        ro_today = summ["by_role"]["私聊托管"]["today"]
        self.assertEqual(ro_today["total_tokens"], 30_200 + 45_400)

        dev_7d = summ["by_role"]["研发部"]["7d"]
        self.assertEqual(dev_7d["total_tokens"], 101_000 + dev_today["total_tokens"])


if __name__ == "__main__":
    import unittest
    unittest.main()
