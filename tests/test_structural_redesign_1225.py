"""12-25 结构调整测试：6 项确定性修复、纯字段回执信封路由、主理双道隔离与 5 项核心指标。"""
import datetime as dt
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from dudu_core.backends import agy as agy_backend
from dudu_core.board import build_outward_approval_card, format_status_text
from dudu_core.config import set_config_value
from dudu_core.envelope import (
    append_daily_event,
    classify_envelope_route,
    daily_event_digest_path,
    make_envelope,
    write_envelope_file,
)
from dudu_core.feishu import normalize_card_action
from dudu_core.loop import Kernel
from dudu_core.metrics import compare_windows, compute_metrics, format_metrics_report, percentile_linear
from dudu_core.paths import BEIJING, atomic_json, roles_path, usage_root
from dudu_core.permissions import SANDBOX_EXEC, agy_extra_write_guard_sbpl, agy_settings_payload, codex_sandbox_settings, sbpl
from dudu_core.runner import build_prompt, rotation_reason
from dudu_core.tasks import TaskError, TaskStore
from dudu_core.tools_reg import ToolError


class _FakeClock:
    def __init__(self, start=1798180000.0):
        self._now = float(start)

    def __call__(self):
        return self._now

    def advance(self, sec):
        self._now += float(sec)
        return self._now


class _FakeLark:
    def __init__(self):
        self.sent = []
        self.cards = []
        self.replies = []
        self.reply_mds = []

    def send_text(self, chat_id, text, key=""):
        self.sent.append((chat_id, text, key))
        return {"message_id": f"om_fake_{len(self.sent)}"}

    def send_markdown(self, chat_id, text, key=""):
        self.sent.append((chat_id, text, key))
        return {"message_id": f"om_md_{len(self.sent)}"}

    def send_post_md(self, chat_id, text, key=""):
        self.sent.append((chat_id, text, key))
        return {"message_id": f"om_pmd_{len(self.sent)}"}

    def send_card(self, chat_id, card, key=""):
        self.cards.append((chat_id, card, key))
        return {"message_id": f"om_card_{len(self.cards)}"}

    def reply_text(self, chat_id, reply_to, text, key="", reply_in_thread=True):
        self.replies.append((chat_id, reply_to, text, key, reply_in_thread))
        return {"message_id": f"om_rep_{len(self.replies)}"}

    def reply_markdown(self, chat_id, reply_to, text, key="", reply_in_thread=True):
        self.reply_mds.append((chat_id, reply_to, text, key, reply_in_thread))
        return {"message_id": f"om_rmd_{len(self.reply_mds)}"}

    def reply_post_md(self, reply_to, text, key="", reply_in_thread=True):
        self.reply_mds.append(("", reply_to, text, key, reply_in_thread))
        return {"message_id": f"om_rpmd_{len(self.reply_mds)}"}

    def reply_card(self, chat_id, reply_to, card, key="", reply_in_thread=True):
        self.cards.append((chat_id, card, key))
        return {"message_id": f"om_rcard_{len(self.cards)}"}

    def list_messages(self, *_a, **_kw):
        return []

    def update_card(self, *_a, **_kw):
        return True


def _write_cfg(cfg_path, kb_dir, proj_dir, *, dual_lane=False, max_parallel=1, max_cache=0):
    cfg = {
        "paths": {"knowledge": str(kb_dir), "projects": str(proj_dir)},
        "owner": {"open_id": "ou_test_owner"},
        "feishu": {"dm_chat_id": "oc_test_dm", "dm_quote_reply": True, "notify_dispatch": False},
        "lead": {"name": "主理", "backend": "gemini", "fallback": ["codex"], "dual_lane": bool(dual_lane)},
        "max_parallel": max_parallel,
        "max_session_cache_tokens": max_cache,
        "mailbox": {"coalesce_seconds": 0, "batch_max_letters": 6, "batch_max_chars": 15000, "aging_promote_seconds": 60},
        "tasks": {"batch_coalesce_seconds": 20},
        "board": {"enabled": False},
    }
    cfg_path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    return cfg_path


class TestStructuralRedesign1225(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory(prefix="dudu-sr1225-")
        self.tmp = Path(self._td.name).resolve()
        self.state = self.tmp / "state"
        self.kb = self.tmp / "kb"
        self.proj = self.tmp / "projects"
        self.cfg_dir = self.tmp / "cfg"
        for d in (self.state, self.kb, self.proj, self.cfg_dir):
            d.mkdir(parents=True, exist_ok=True)
        self.cfg_path = _write_cfg(self.cfg_dir / "config.json", self.kb, self.proj)
        self.clock = _FakeClock()
        self.lark = _FakeLark()

    def tearDown(self):
        self._td.cleanup()

    def _make_kernel(self, *, dual_lane=False, max_parallel=1, max_cache=0):
        _write_cfg(self.cfg_path, self.kb, self.proj, dual_lane=dual_lane, max_parallel=max_parallel, max_cache=max_cache)
        return Kernel(
            self.state,
            config_override=self.cfg_path,
            lark=self.lark,
            enable_feishu_listener=False,
            enable_ipc=False,
            enable_board=False,
            wall_clock=self.clock,
        )

    def test_step1_agy_step_cache_tokens_and_max_cache_zero(self):
        lines = [
            json.dumps({"event": "session_start", "session_id": "sess-1"}),
            json.dumps({"event": "step_update", "step_update": {"step_type": "agent_response", "state": "DONE", "usage": {"input_tokens": 100, "output_tokens": 20, "cache_read_tokens": 160000}}}),
            json.dumps({"event": "step_update", "step_update": {"step_type": "agent_response", "state": "DONE", "usage": {"input_tokens": 120, "output_tokens": 30, "cache_read_tokens": 195000}}}),
            json.dumps({"event": "step_update", "step_update": {"step_type": "tool", "state": "DONE", "usage": {}}}),
            json.dumps({"status": "SUCCESS", "conversation_id": "sess-1", "response": "ok", "usage": {"input_tokens": 500, "output_tokens": 90, "cache_read_tokens": 4300000}}),
        ]
        res = agy_backend.parse_output("\n".join(lines), "", 0, session="sess-1", model="gemini-4-neon-medium")
        self.assertTrue(res["ok"])
        self.assertEqual(res["usage"]["step_cache_tokens"], 195000)
        self.assertEqual(res["usage"]["cache_tokens"], 4300000)
        # 无 step_cache_tokens 时 runner 对 agy 不回退累计 cache_tokens
        res_empty = agy_backend.parse_output(
            json.dumps({"status": "SUCCESS", "conversation_id": "sess-1", "response": "ok", "usage": {"cache_read_tokens": 9999999}}),
            "", 0, session="sess-1", model="gemini-4-neon-medium",
        )
        self.assertNotIn("step_cache_tokens", res_empty["usage"])
        role_hi = {"session": "sess-1", "context_ratio": None, "session_rounds": 1, "session_cache_tokens": 5000000}
        self.assertEqual(rotation_reason(role_hi, {"max_session_cache_tokens": 0}), "")
        self.assertIn("session_cache_tokens", rotation_reason(role_hi, {"max_session_cache_tokens": 3800000}))

    def test_step1_agy_regex_tool_help_subcommands_card_note_and_logs(self):
        import re
        from dudu_core.paths import BIN_DIR
        from dudu_core.permissions import resolved

        def _validate_go_re2_regex(regex_str):
            regex_str.encode("utf-8")
            re.compile(regex_str)
            i, n_len, in_cls, cls_start = 0, len(regex_str), False, False
            cls_range_state = 0  # 0=none, 1=have_atom, 2=saw_dash
            prev_ord = None
            while i < n_len:
                c = regex_str[i]
                if c == "\\":
                    if i + 1 >= n_len:
                        raise ValueError("trailing backslash")
                    nxt = regex_str[i + 1]
                    if nxt == "x":
                        if i + 2 < n_len and regex_str[i + 2] == "{":
                            end_b = regex_str.find("}", i + 3)
                            hx = regex_str[i + 3 : end_b] if end_b != -1 else ""
                            if not hx or not all(h in "0123456789abcdefABCDEF" for h in hx):
                                raise ValueError(f"invalid \\x{{...}} escape at {i}")
                            cp_val = int(hx, 16)
                            i = end_b + 1
                        else:
                            hx = regex_str[i + 2 : i + 4]
                            if len(hx) != 2 or not all(h in "0123456789abcdefABCDEF" for h in hx):
                                raise ValueError(f"invalid \\xNN escape at {i}")
                            cp_val = int(hx, 16)
                            i += 4
                        atom_ord = cp_val
                    elif nxt.isalnum():
                        valid_cls = "afnrtvdDsSwW"
                        valid_out = "afnrtvdDsSwWbBAz"
                        if nxt not in (valid_cls if in_cls else valid_out):
                            raise ValueError(f"invalid Go RE2 escape \\{nxt} at {i}")
                        atom_ord = None
                        i += 2
                    else:
                        atom_ord = ord(nxt)
                        i += 2
                    if in_cls:
                        if cls_range_state == 2:
                            if atom_ord is None or prev_ord is None or prev_ord > atom_ord:
                                raise ValueError(f"invalid range at {i}")
                            cls_range_state, prev_ord = 0, None
                        else:
                            cls_range_state, prev_ord = 1, atom_ord
                        cls_start = False
                    continue
                if in_cls:
                    if cls_start and c == "^":
                        cls_start = False
                        i += 1
                        continue
                    if c == "]" and not cls_start:
                        in_cls = False
                        cls_range_state, prev_ord = 0, None
                        i += 1
                        continue
                    if c == "-" and cls_range_state == 1 and i + 1 < n_len and regex_str[i + 1] != "]":
                        cls_range_state = 2
                        i += 1
                        continue
                    if cls_range_state == 2:
                        if prev_ord is None or prev_ord > ord(c):
                            raise ValueError(f"invalid range end {c!r} at {i}")
                        cls_range_state, prev_ord = 0, None
                    else:
                        cls_range_state, prev_ord = 1, ord(c)
                    cls_start = False
                    i += 1
                    continue
                if c == "[":
                    in_cls, cls_start, cls_range_state, prev_ord = True, True, 0, None
                elif c == "(" and regex_str[i : i + 2] == "(?":
                    tail2 = regex_str[i + 2 : i + 4]
                    if tail2.startswith(("=", "!", "a")) or tail2 in ("<=", "<!"):
                        raise ValueError(f"unsupported Go RE2 group at {i}: {regex_str[i:i+5]}")
                i += 1
            if in_cls:
                raise ValueError("unclosed character class")

        with self.assertRaises(ValueError):
            _validate_go_re2_regex(r"(?:'[^'\x00-\x1f\x7f\u2028\u2029]*')")

        pat = agy_backend._DUDU_TOOL_ARG_RE
        _validate_go_re2_regex(pat)
        self.assertNotIn(r"\u", pat)
        self.assertNotIn(r"\U", pat)

        arg_re = re.compile(rf"^(?: {pat})*$")
        self.assertIsNotNone(arg_re.match(' --summary "任务已完成（无异常）" --status ok'))
        self.assertIsNone(arg_re.match(' --summary "$(id)"'))
        self.assertIsNone(arg_re.match(' --summary "a`b"'))
        self.assertIsNone(arg_re.match(' --summary "a\\b"'))

        dudu_s = str(resolved(BIN_DIR / "dudu"))
        dudu_pat = f"^{re.escape(dudu_s)} (?:tools list|tool [A-Za-z0-9_.:-]{{1,64}}|task finish)(?: {pat})*$"
        _validate_go_re2_regex(dudu_pat)
        full_re = re.compile(dudu_pat)

        allowed_1st_ascii = "".join(chr(c) for c in range(128) if full_re.fullmatch(f"{dudu_s} tool x {chr(c)}"))
        allowed_2nd_ascii = "".join(chr(c) for c in range(128) if full_re.fullmatch(f"{dudu_s} tool x a{chr(c)}"))
        self.assertEqual(set(allowed_1st_ascii), set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./:@%+,-"))
        self.assertEqual(set(allowed_2nd_ascii), set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./:@%+=,-"))

        for ok_cmd in (
            f"{dudu_s} tool meego-query --action detail --space demo_space --type 缺陷 --id 1234567890 --json",
            f"{dudu_s} tool meego-query --type=缺陷 --status 待处理",
            f"{dudu_s} tool meego-query --type '缺陷' --keyword \"蓝牙断连（偶发）\"",
            f'{dudu_s} task finish --summary "任务已完成（无异常）" --status ok',
        ):
            self.assertIsNotNone(full_re.fullmatch(ok_cmd), f"expected match: {ok_cmd}")

        for bad_cmd in (
            f"{dudu_s} tool meego-query --type 缺陷;id",
            f"{dudu_s} tool meego-query --type 缺陷|cat",
            f"{dudu_s} tool meego-query --type 缺陷||id",
            f"{dudu_s} tool meego-query --type 缺陷&",
            f"{dudu_s} tool meego-query --type 缺陷&&id",
            f"{dudu_s} tool meego-query --type $(id)",
            f"{dudu_s} tool meego-query --type `id`",
            f"{dudu_s} tool meego-query --type 缺\\陷",
            f"{dudu_s} tool meego-query --type 缺'陷",
            f'{dudu_s} tool meego-query --type 缺"陷',
            f"{dudu_s} tool meego-query --type 缺陷(1)",
            f"{dudu_s} tool meego-query --type 缺陷>out",
            f"{dudu_s} tool meego-query --type 缺陷<in",
            f"{dudu_s} tool meego-query --type 缺陷*",
            f"{dudu_s} tool meego-query --type 缺陷?",
            f"{dudu_s} tool meego-query --type 缺陷[0]",
            f"{dudu_s} tool meego-query --type {{a,b}}",
            f"{dudu_s} tool meego-query --type ~root",
            f"{dudu_s} tool meego-query --type !1",
            f"{dudu_s} tool meego-query --type #comment",
            f"{dudu_s} tool meego-query --type =缺陷",
            f"{dudu_s} tool meego-query --type =(echo PWNED)",
            f"ENV=1 {dudu_s} tool meego-query --type 缺陷",
            f"{dudu_s} tool meego-query --type 缺\x00陷",
            f"{dudu_s} tool meego-query --type 缺\x0b陷",
            f"{dudu_s} tool meego-query --type 缺\x1f陷",
            f"{dudu_s} tool meego-query --type 缺\x7f陷",
            f"{dudu_s} tool meego-query --type 缺\u0085陷",
            f"{dudu_s} tool meego-query --type 缺\u00a0陷",
            f"{dudu_s} tool meego-query --type 缺\u1680陷",
            f"{dudu_s} tool meego-query --type 缺\u2000陷",
            f"{dudu_s} tool meego-query --type 缺\u200b陷",
            f"{dudu_s} tool meego-query --type 缺\u2028陷",
            f"{dudu_s} tool meego-query --type 缺\u2029陷",
            f"{dudu_s} tool meego-query --type 缺\u202e陷",
            f"{dudu_s} tool meego-query --type 缺\u3000陷",
            f"{dudu_s} tool meego-query --type 缺\ufeff陷",
            f"{dudu_s} tool meego-query --type '缺\u0085陷'",
            f"{dudu_s} tool meego-query --type '缺\u2028陷'",
            f'{dudu_s} tool meego-query --type "缺\u2029陷"',
        ):
            self.assertIsNone(full_re.fullmatch(bad_cmd), f"expected reject: {bad_cmd!r}")

        captured_settings = {}
        def _fake_exec(argv, **kwargs):
            idx = argv.index("--settings")
            captured_settings["data"] = json.loads(Path(argv[idx + 1]).read_text(encoding="utf-8"))
            return {"ok": True, "reply": "ok", "session": "s-re2", "usage": {}}

        with mock.patch.object(agy_backend, "resolve_binary", return_value="/usr/bin/true"), \
             mock.patch.object(agy_backend, "exec_backend", side_effect=_fake_exec):
            agy_backend.run(
                "hi", backend="gemini", cwd=str(self.tmp), writable_roots=[str(self.tmp)],
                task_session=True, cfg={"paths": {"knowledge": str(self.kb), "projects": str(self.proj)}},
                state_base=self.state, config_override=self.cfg_path,
            )
        regex_rules = [r for r in captured_settings["data"]["permissions"]["allow"] if "(regex:" in r]
        self.assertTrue(regex_rules)
        for rule in regex_rules:
            rpat = rule.split("(regex:", 1)[1][:-1]
            self.assertNotIn(r"\u", rpat)
            self.assertNotIn(r"\U", rpat)
            _validate_go_re2_regex(rpat)

        social_prompt = build_prompt(
            {"name": "交际花"},
            {"id": "L-q", "text": "查缺陷", "is_social": True, "social_policy": {"allowed_tools": ["meego-query", "life-lbs", "feishu-doc-read"]}},
            (self.tmp / "ROLE.md", self.tmp / "MEMORY.md", self.tmp / "HANDOFF.md"),
            registered_tools=[],
        )
        for expected_tok in ("--type '缺陷'", "--space '空间名'", "--city '城市'", "--keyword '词'"):
            self.assertIn(expected_tok, social_prompt)

        k = self._make_kernel()
        try:
            script = self.tmp / "ops.py"
            script.write_text("import sys; print('OK:' + ' '.join(sys.argv[1:]))\n", encoding="utf-8")
            k.tools.add_tool(
                "demo-ops", command=[sys.executable, str(script)], outward=True,
                readonly_actions=["status"], readonly_params=["pool", "dry_run"],
                allowed_subcommands=["status", "expand"],
                params=["pool", "limit"], bool_params=["apply", "dry_run"],
            )
            help_plan = k.tools.plan_call("demo-ops", ["--help"], caller_role="主理")
            self.assertEqual(help_plan["mode"], "proxied")
            self.assertEqual(help_plan["returncode"], 0)
            self.assertEqual(k.tools.list_approvals(statuses=("pending",)), [])
            with self.assertRaises(ToolError):
                k.tools.plan_call("demo-ops", ["delete"], caller_role="主理")
            ro_plan = k.tools.plan_call("demo-ops", ["status", "--pool", "warm"], caller_role="主理", role_read_only=True)
            self.assertEqual(ro_plan["mode"], "proxied")
            self.assertIn("OK:status --pool warm", ro_plan["stdout"])
            # readonly_params 白名单不含 apply 时，只读角色传 --apply 必须拦截
            with self.assertRaises(PermissionError):
                k.tools.plan_call("demo-ops", ["status", "--pool", "warm", "--apply"], caller_role="主理", role_read_only=True)
            # 显式 authz approve 策略优先于 is_readonly_tool_call（不可绕过审批）
            k.authz.upsert_policy(
                {"id": "p-demo-approve", "roles": ["主理"], "tools": ["demo-ops"], "subcommands": ["status"], "mode": "approve", "note": "审批测试"},
                cfg=json.loads(self.cfg_path.read_text(encoding="utf-8")), roles_store=k.roles, tools_store=k.tools, config_override=self.cfg_path,
            )
            ap_plan = k.tools.plan_call("demo-ops", ["status", "--pool", "warm"], caller_role="主理")
            self.assertEqual(ap_plan["mode"], "pending_approval")

            long_note = "结果" * 240
            card = build_outward_approval_card(
                {"id": "apr-1", "tool": "demo-ops", "command": ["demo-ops", "expand"], "caller_role": "主理"},
                resolved_status="approved", resolved_note=long_note, interactive=False,
            )
            md_content = card["body"]["elements"][0]["content"]
            self.assertEqual(len(md_content.split("处理结果**：", 1)[1]), 480)

            with self.assertLogs(level="INFO") as cm:
                self.assertIsNone(normalize_card_action({"event": {}}, owner_open_id="ou_test_owner", dm_chat_id="oc_test_dm", log_drop=True))
            self.assertTrue(any("丢弃" in ln for ln in cm.output))

            payload = agy_settings_payload(
                {"paths": {"knowledge": str(self.kb), "projects": str(self.proj)}},
                state_base=self.state, config_override=self.cfg_path,
                lead_state_readonly=True, agy_brain_session=None,
            )
            denies = payload["permissions"]["deny"]
            self.assertIn(f"read_file({self.state / 'approvals.json'})", denies)
            self.assertIn(f"read_file({self.state / 'authz_policies.json'})", denies)
            self.assertIn(f"read_file({Path.home() / '.gemini'})", denies)
            self.assertNotIn(f"read_file({self.state / 'job-runs'})", denies)
            self.assertNotIn(f"read_file({self.state / 'tasks'})", denies)
        finally:
            k.stop()

    def test_step2_3_pure_field_routing_adversarial_and_no_keyword_logic(self):
        adv_summary = "[NO_REPLY] 需决策 error failed timeout blocked 严重故障 请老板拍板"
        self.assertEqual(classify_envelope_route(make_envelope(status="ok", needs_lead=False, needs_owner=False, summary=adv_summary)), "digest_only")
        self.assertEqual(classify_envelope_route(make_envelope(status="ok", needs_lead=False, needs_owner=True, summary="一切正常 [NO_REPLY]")), "fg")
        self.assertEqual(classify_envelope_route(make_envelope(status="ok", needs_lead=True, needs_owner=False, summary="一切正常 [NO_REPLY]")), "bg")
        self.assertEqual(classify_envelope_route(make_envelope(status="failed", needs_lead=False, needs_owner=False, summary="ok")), "bg")
        self.assertEqual(classify_envelope_route(None), "bg")
        self.assertEqual(classify_envelope_route({"status": "ok"}), "bg")

        env_src = Path("dudu_core/envelope.py").read_text(encoding="utf-8")
        for forbidden in ("需决策", "严重故障", "blocked_kw", "llm", "fast_social_triage"):
            self.assertNotIn(forbidden, env_src)

        k = self._make_kernel()
        try:
            lead = k.roles.get_lead()
            lead_dir = k.roles.role_files(lead)[0].parent
            # 1) 任务显式 digest_only -> 写事件摘要不唤醒主理
            t_dig = k.tasks.create(owner_role=lead["name"], backend="codex", text="轻核验", batch_id="b-1")
            k.tasks.set_envelope(t_dig["id"], make_envelope(status="ok", needs_lead=False, needs_owner=False, summary=adv_summary, refs=[t_dig["id"]]))
            k.tasks.complete(t_dig["id"], "done")
            # 2) 任务未调用 task finish -> 兜底 needs_lead=True 进后台道
            t_miss = k.tasks.create(owner_role=lead["name"], backend="codex", text="漏信封", batch_id="b-2")
            k.tasks.complete(t_miss["id"], "done")
            # 3) 任务 needs_owner=True -> 0s 直进前台道
            t_fg = k.tasks.create(owner_role=lead["name"], backend="codex", text="需拍板", batch_id="b-3")
            k.tasks.set_envelope(t_fg["id"], make_envelope(status="ok", needs_lead=False, needs_owner=True, summary="请拍板"))
            k.tasks.complete(t_fg["id"], "done")

            k.flush_task_batches(force=False)
            queued = k.mailbox.list_letters(lead["name"], statuses=("queued",))
            by_kind = {(lt.get("lane"), lt.get("priority")): lt for lt in queued}
            self.assertEqual(len(queued), 2)
            self.assertIn(("fg", "high"), by_kind)
            self.assertIn(("bg", None), by_kind)
            self.assertEqual(k.tasks.get(t_miss["id"])["envelope_source"], "missing_finish_fallback")
            digest_p = daily_event_digest_path(lead_dir, ts=self.clock())
            self.assertTrue(digest_p.is_file())
            self.assertIn(t_dig["id"], digest_p.read_text(encoding="utf-8"))

            # 4) 后台作业 rc=0 -> digest_only 不入信箱
            ok_job = k.jobs.submit(
                owner_role=lead["name"], callback_role=lead["name"], tool_name="echo-ok",
                command=[sys.executable, "-c", "print('clean')"], title="健康作业",
            )
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline and (k.jobs.get(ok_job["id"]) or {}).get("status") != "done":
                time.sleep(0.05)
            self.assertEqual(k.jobs.get(ok_job["id"])["receipt"]["envelope"]["status"], "ok")
            self.assertFalse(k.jobs.get(ok_job["id"])["receipt"]["envelope"]["needs_lead"])
            self.assertIn(ok_job["id"], digest_p.read_text(encoding="utf-8"))
            self.assertEqual(len(k.mailbox.list_letters(lead["name"], statuses=("queued",))), 2)

            # 5) 例行脚本写 envelope.json ok/False/False -> 静默记账不唤醒，但推进 output_digest
            rt_script = self.tmp / "rt_ok.py"
            rt_script.write_text(
                "import json, os, pathlib\n"
                "pathlib.Path(os.environ['DUDU_ROUTINE_ENVELOPE']).write_text("
                "json.dumps({'status':'ok','needs_lead':False,'needs_owner':False,'summary':'例行正常','refs':['rt-1']}), encoding='utf-8')\n"
                "print('same-out')\n",
                encoding="utf-8",
            )
            k.routines.install_data([{"id": "rt-digest", "to": lead["name"], "schedule": {"every_minutes": 1}, "task": "t", "command": [sys.executable, str(rt_script)], "wake": "output"}])
            k.routines.set_enabled("rt-digest", True)
            k.routines.step(now=self.clock(), force=True)
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline and k.routines.has_active_commands():
                time.sleep(0.05)
            k.routines.step(now=self.clock())
            _, rst = k.routines.list_routines()
            self.assertTrue(rst["rt-digest"].get("output_digest"))
            self.assertIn("例行正常", digest_p.read_text(encoding="utf-8"))
            self.assertEqual(len(k.mailbox.list_letters(lead["name"], statuses=("queued",))), 2)

            # 6) 严重 #5：脚本写 ok 信封但退出码非 0 -> 强制 failed/needs_lead=true 入箱，不吞失败
            rt_fail = self.tmp / "rt_fail.py"
            rt_fail.write_text(
                "import json, os, pathlib, sys\n"
                "pathlib.Path(os.environ['DUDU_ROUTINE_ENVELOPE']).write_text("
                "json.dumps({'status':'ok','needs_lead':False,'needs_owner':False,'summary':'假成功'}), encoding='utf-8')\n"
                "sys.exit(1)\n",
                encoding="utf-8",
            )
            k.routines.install_data([{"id": "rt-fake-ok", "to": lead["name"], "schedule": {"every_minutes": 1}, "task": "t", "command": [sys.executable, str(rt_fail)], "wake": "always"}])
            k.routines.set_enabled("rt-fake-ok", True)
            k.routines.step(now=self.clock(), force=True)
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline and k.routines.has_active_commands():
                time.sleep(0.05)
            k.routines.step(now=self.clock())
            q_after = k.mailbox.list_letters(lead["name"], statuses=("queued",))
            fake_ok_lt = next((lt for lt in q_after if "rt-fake-ok" in lt.get("text", "")), None)
            self.assertIsNotNone(fake_ok_lt)
            self.assertEqual(fake_ok_lt["envelope"]["status"], "failed")
            self.assertTrue(fake_ok_lt["envelope"]["needs_lead"])

            # 7) 严重 #7：ANSI 转义与 Unicode 格式符在 tasks.fail / jobs._build_receipt 不抛 ValueError
            t_ansi = k.tasks.create(owner_role=lead["name"], backend="codex", text="ansi", batch_id="b-ansi")
            failed_t = k.tasks.fail(t_ansi["id"], "\x1b[31mERROR\x1b[0m\u2028bad\x0bchar")
            self.assertEqual(failed_t["envelope"]["status"], "failed")
            self.assertNotIn("\x1b", failed_t["envelope"]["summary"])
            rec_ansi = k.jobs._build_receipt(
                {"id": "j-ansi", "title": "t", "tool_name": "x", "owner_role": lead["name"], "callback_role": lead["name"], "run_dir": str(self.tmp)},
                status="failed", exit_status="exit_1", rc=1, now_ts=self.clock(), extra_error="\x1b[31mBoom\x1b[0m\u200b\u2028",
            )
            self.assertEqual(rec_ansi["envelope"]["status"], "failed")
            self.assertNotIn("\x1b", rec_ansi["envelope"]["summary"])

            # 8) 严重 #10：终态任务禁止 set_envelope
            with self.assertRaises(TaskError):
                k.tasks.set_envelope(t_ansi["id"], make_envelope(status="ok", needs_lead=False, needs_owner=False, summary="覆盖"))
        finally:
            k.stop()

    def test_step4_extra_write_deny_sandbox_and_no_handoff_bg_rotation(self):
        k = self._make_kernel(dual_lane=True)
        try:
            lead = k.roles.get_lead()
            role_md, mem_md, handoff_md = k.roles.role_files(lead)
            ev_dir = role_md.parent / "events"
            ev_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            mem_md.write_text("# 记忆\nORIG_MEM\n", encoding="utf-8")
            handoff_md.write_text("# 交接\nORIG_HO\n", encoding="utf-8")

            # agy / codex / dsh 策略均含 extra_write_deny
            ap = agy_settings_payload({"paths": {"knowledge": str(self.kb), "projects": str(self.proj)}}, state_base=self.state, config_override=self.cfg_path, extra_write_deny=(mem_md, handoff_md))
            self.assertIn(f"write_file({mem_md})", ap["permissions"]["deny"])
            self.assertIn(f"edit_file({handoff_md})", ap["permissions"]["deny"])
            cs = codex_sandbox_settings("workspace-write", cfg={"paths": {"knowledge": str(self.kb), "projects": str(self.proj)}}, state_base=self.state, config_override=self.cfg_path, cwd=role_md.parent, extra_write_deny=(mem_md, handoff_md))
            self.assertTrue(any(str(mem_md) in item and '"read"' in item for item in cs))
            prof = sbpl(writable_roots=[role_md.parent], extra_writable=[], cfg={"paths": {"knowledge": str(self.kb), "projects": str(self.proj)}}, state_base=self.state, config_override=self.cfg_path, extra_write_deny=(mem_md, handoff_md))
            self.assertIn(str(mem_md), prof)
            self.assertIn(str(handoff_md), prof)

            # 真实 macOS sandbox-exec 验证：后台道禁止写 MEMORY.md / memory.md / HANDOFF.md / events/
            if Path(SANDBOX_EXEC).is_file():
                ev_target = ev_dir / "probe.md"
                other_ok = role_md.parent / "scratch_ok.md"
                mem_low = mem_md.with_name("memory.md")
                guard_prof = agy_extra_write_guard_sbpl(
                    {"paths": {"knowledge": str(self.kb), "projects": str(self.proj)}},
                    state_base=self.state, config_override=self.cfg_path,
                    extra_write_deny=(mem_md, handoff_md, ev_dir),
                )
                r_mem = subprocess.run([SANDBOX_EXEC, "-p", guard_prof, sys.executable, "-c", f"open({str(mem_md)!r}, 'a').write('BAD')"], capture_output=True, text=True)
                r_mem_l = subprocess.run([SANDBOX_EXEC, "-p", guard_prof, sys.executable, "-c", f"open({str(mem_low)!r}, 'a').write('BAD')"], capture_output=True, text=True)
                r_ho = subprocess.run([SANDBOX_EXEC, "-p", guard_prof, sys.executable, "-c", f"open({str(handoff_md)!r}, 'a').write('BAD')"], capture_output=True, text=True)
                r_ev_ln = subprocess.run([SANDBOX_EXEC, "-p", guard_prof, sys.executable, "-c", f"import os; os.symlink({str(mem_md)!r}, {str(ev_target)!r})"], capture_output=True, text=True)
                r_ok = subprocess.run([SANDBOX_EXEC, "-p", guard_prof, sys.executable, "-c", f"open({str(other_ok)!r}, 'w').write('OK')"], capture_output=True, text=True)
                self.assertNotEqual(r_mem.returncode, 0)
                self.assertNotEqual(r_mem_l.returncode, 0)
                self.assertNotEqual(r_ho.returncode, 0)
                self.assertNotEqual(r_ev_ln.returncode, 0)
                self.assertEqual(r_ok.returncode, 0)
                self.assertEqual(other_ok.read_text(encoding="utf-8"), "OK")

            # 阻断 #2：即使宿主目录出现软链接，append_daily_event 必须拒绝且不碰 MEMORY.md
            sym_ev = daily_event_digest_path(role_md.parent, ts=self.clock())
            sym_ev.unlink(missing_ok=True)
            sym_ev.symlink_to(mem_md)
            with self.assertRaises(PermissionError):
                append_daily_event(self.state, role_md.parent, source="test", status="ok", summary="BAD_LINK", ts=self.clock())
            sym_ev.unlink()
            self.assertIn("ORIG_MEM", mem_md.read_text(encoding="utf-8"))
            self.assertIn("ORIG_HO", handoff_md.read_text(encoding="utf-8"))

            # 前后道会话字段独立、backend 切换两边同时清零
            k.roles.update_session(lead["name"], expected_backend="gemini", expected_generation=0, session="fg-s1", session_rounds=3, lane="fg")
            k.roles.update_session(lead["name"], expected_backend="gemini", expected_generation=0, session="bg-s1", session_rounds=25, lane="bg")
            r_mid = k.roles.get_lead()
            self.assertEqual(r_mid["session"], "fg-s1")
            self.assertEqual(r_mid["bg_session"], "bg-s1")

            # 后台道触发换代：绝不调用 _invoke_backend（免交接），只重置 bg_* 并记摘要
            lt_bg = k.mailbox.enqueue(lead["name"], "bg check", sender="system", kind="task_summary", lane="bg")
            with mock.patch.object(k.runner, "_invoke_backend") as m_inv:
                r_after = k.runner._rotate_if_full(r_mid, lt_bg, {"max_session_rounds": 20}, lane="bg")
                m_inv.assert_not_called()
            self.assertIsNone(r_after["bg_session"])
            self.assertEqual(r_after["bg_generation"], 1)
            self.assertEqual(r_after["session"], "fg-s1")
            self.assertEqual(r_after["generation"], 0)
            self.assertIn("免交接换代", daily_event_digest_path(role_md.parent, ts=self.clock()).read_text(encoding="utf-8"))

            # 后台道 prompt 不含写 MEMORY.md 指令，含 dudu lead log/escalate
            p_bg = build_prompt(r_after, lt_bg, (role_md, mem_md, handoff_md), lane="bg")
            self.assertIn("dudu lead log", p_bg)
            self.assertIn("dudu lead escalate", p_bg)
            self.assertNotIn("完成后请更新 MEMORY.md", p_bg)

            r_sw = k.roles.set_role(lead["name"], backend="codex")
            self.assertIsNone(r_sw["session"])
            self.assertIsNone(r_sw["bg_session"])
            self.assertEqual(r_sw["generation"], 1)
            self.assertEqual(r_sw["bg_generation"], 2)

            # 严重 #9：bg 道临时借用备用底座不改共享 backend，也不清空前台 session
            k.roles.update_session(lead["name"], expected_backend="codex", expected_generation=1, session="fg-keep", session_rounds=2, lane="fg")
            k.roles.set_role(lead["name"], fallback=["gemini"])
            lt_fb = k.mailbox.enqueue(lead["name"], "bg borrow", sender="system", kind="task_summary", lane="bg")
            call_seq = []
            def _fake_inv(bk, *_a, **_kw):
                call_seq.append(bk)
                if bk == "codex":
                    return {"ok": False, "error_kind": "rate_limit", "error_reason": "429", "session": None, "model": ""}
                return {"ok": True, "text": "ok", "session": "bg-gem-1", "model": "gemini-4-neon-medium", "usage": {}}
            with mock.patch.object(k.runner, "_invoke_backend", side_effect=_fake_inv):
                out_fb = k.runner.run_letter(lead["name"], lt_fb, lane="bg")
            self.assertTrue(out_fb["ok"])
            self.assertEqual(call_seq, ["codex", "gemini"])
            r_after_fb = k.roles.get_lead()
            self.assertEqual(r_after_fb["backend"], "codex")
            self.assertEqual(r_after_fb["session"], "fg-keep")
        finally:
            k.stop()

    def test_step4_dual_lane_parallel_dm_escalation_and_rollback(self):
        k = self._make_kernel(dual_lane=True, max_parallel=1)
        bg_started = threading.Event()
        bg_release = threading.Event()
        fg_finished = threading.Event()
        events = []

        def fake_run_letter(role_name, lt, cancel_event=None, takeover_meta=None, lane=None):
            events.append((lane, lt["from"], lt["id"]))
            if lane == "bg":
                bg_started.set()
                bg_release.wait(timeout=4.0)
                done = k.mailbox.complete(role_name, lt["id"], "后台普通输出不应外发飞书", executed_lane="bg")
                return {"ok": True, "kind": "letter", "role": role_name, "lead": True, "lane": "bg", "letter": done, "text": "后台普通输出不应外发飞书", "backend": "gemini", "model": "gemini-4-neon-medium", "effort": "medium"}
            done = k.mailbox.complete(role_name, lt["id"], "[META:已交付|私聊问答]\n**直接回复**", executed_lane="fg")
            fg_finished.set()
            return {"ok": True, "kind": "letter", "role": role_name, "lead": True, "lane": "fg", "letter": done, "text": "[META:已交付|私聊问答]\n**直接回复**", "backend": "gemini", "model": "gemini-4-neon-medium", "effort": "medium"}

        try:
            lead = k.roles.get_lead()["name"]
            with mock.patch.object(k.runner, "run_letter", side_effect=fake_run_letter):
                lt_bg = k.mailbox.enqueue(lead, "slow bg", sender="system", kind="task_summary", lane="bg")
                k.schedule_mailboxes()
                self.assertTrue(bg_started.wait(timeout=2.0))
                st_txt = format_status_text(k.roles, k.mailbox, k.tasks, now=self.clock(), cfg={"lead": {"dual_lane": True}})
                self.assertIn(f"{lead}:bg", st_txt)

                # max_parallel=1 且后台道正在跑，老板私聊仍然立即并行开跑！
                lt_user = k.mailbox.enqueue(lead, "急问", sender="user", lane="fg", reply_chat_id="oc_test_dm", reply_to="om_u1")
                k.schedule_mailboxes()
                self.assertTrue(fg_finished.wait(timeout=2.0))
                k.drain_completions()
                self.assertEqual(len(self.lark.replies) + len(self.lark.reply_mds), 1)

                # 后台道结束：不发飞书，自动记一行摘要
                bg_release.set()
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline and not k.completed_queue.empty() or k.active_count() > 0:
                    k.drain_completions()
                    time.sleep(0.02)
                self.assertEqual(len(self.lark.replies) + len(self.lark.reply_mds), 1)
                self.assertEqual(len(self.lark.sent), 0)
                lead_dir = k.roles.role_files(k.roles.get_lead())[0].parent
                self.assertIn(lt_bg["id"], daily_event_digest_path(lead_dir, ts=self.clock()).read_text(encoding="utf-8"))

                # lead_escalate -> fg 误调拦截；bg 正常升级；单轮超过 3 次拦截
                with self.assertRaises(PermissionError):
                    k._ipc_lead_escalate(
                        {"summary": "自循环", "message": "x"},
                        {"role": lead, "lead": True, "lane": "fg", "letter_id": "m-fg", "run_id": "r-fg", "is_owner": False},
                    )
                esc_res = k._ipc_lead_escalate(
                    {"summary": "需要老板拍板", "message": "请选择 A 或 B", "project": None},
                    {"role": lead, "lead": True, "lane": "bg", "letter_id": lt_bg["id"], "run_id": "r-bg-esc", "is_owner": False},
                )
                self.assertEqual(esc_res["letter"]["lane"], "fg")
                self.assertEqual(esc_res["letter"]["kind"], "escalation")
                self.assertEqual(esc_res["letter"]["report_to"], "user")
                self.assertTrue(esc_res["letter"]["envelope"]["needs_owner"])
                for _i in range(2):
                    k._ipc_lead_escalate(
                        {"summary": "补充升级", "message": "详情"},
                        {"role": lead, "lead": True, "lane": "bg", "letter_id": lt_bg["id"], "run_id": "r-bg-esc", "is_owner": False},
                    )
                with self.assertRaises(PermissionError):
                    k._ipc_lead_escalate(
                        {"summary": "超限升级", "message": "详情"},
                        {"role": lead, "lead": True, "lane": "bg", "letter_id": lt_bg["id"], "run_id": "r-bg-esc", "is_owner": False},
                    )

                # 回滚 lead.dual_lane=False：队列里的 bg 信件可在单道模式下正常消费
                set_config_value("lead.dual_lane", False, path=self.cfg_path, clock=self.clock)
                lt_bg2 = k.mailbox.enqueue(lead, "rollback bg", sender="system", kind="task_summary", lane="bg")
                deadline = time.monotonic() + 4.0
                while time.monotonic() < deadline and (k.mailbox.get_letter(lead, lt_bg2["id"]) or {}).get("status") != "done":
                    k.drain_completions()
                    k.schedule_mailboxes()
                    time.sleep(0.02)
                done_bg2 = k.mailbox.get_letter(lead, lt_bg2["id"])
                self.assertEqual(done_bg2["status"], "done")
                self.assertEqual(done_bg2["executed_lane"], "fg")
        finally:
            bg_release.set()
            k.stop()

    def test_step5_metrics_and_compare_windows(self):
        self.assertEqual(percentile_linear([10, 20, 30, 40], 0.90), 37.0)
        k = self._make_kernel()
        try:
            lead = k.roles.get_lead()["name"]
            day_str = dt.datetime.fromtimestamp(self.clock(), BEIJING).strftime("%Y-%m-%d")
            t0 = dt.datetime.fromisoformat(f"{day_str}T10:00:00+08:00").timestamp()
            mdir = self.state / "mailbox" / lead / "done" / day_str[:7]
            mdir.mkdir(parents=True, exist_ok=True)
            # 历史无 lane 的后台轮次占用 [t0, t0+100]
            atomic_json(mdir / "01.json", {
                "id": "m-bg-old", "to": lead, "from": "system", "kind": "task_summary",
                "status": "done", "created": t0, "started_at": t0, "finished_at": t0 + 100.0,
                "result": "[NO_REPLY]",
            })
            # 老板消息在 t0+20 到达，被堵到 t0+100 才开工，t0+125 回复
            atomic_json(mdir / "02.json", {
                "id": "m-u1", "to": lead, "from": "user", "kind": "task", "source_message_id": "om_m1",
                "status": "done", "created": t0 + 20.0, "started_at": t0 + 100.0, "finished_at": t0 + 125.0,
                "result": "回复",
            })
            # 后台道轮次（dual_lane=true 后）不计入 fg_bg_wakeups
            atomic_json(mdir / "03.json", {
                "id": "m-bg-lane", "to": lead, "from": "system", "kind": "task_summary", "lane": "bg", "executed_lane": "bg",
                "status": "done", "created": t0 + 200.0, "started_at": t0 + 200.0, "finished_at": t0 + 230.0,
                "result": "ok",
            })
            # needs_owner 升级进 fg 计入 fg_owner_escalations
            atomic_json(mdir / "04.json", {
                "id": "m-esc", "to": lead, "from": f"{lead}:bg", "kind": "escalation", "lane": "fg", "executed_lane": "fg",
                "envelope": make_envelope(status="ok", needs_lead=False, needs_owner=True, summary="升级"),
                "status": "done", "created": t0 + 240.0, "started_at": t0 + 240.0, "finished_at": t0 + 250.0,
                "result": "已通知",
            })
            atomic_json(self.state / "feishu_state.json", {
                "seen": {"om_m1": int((t0 + 19.0) * 1000)},
                "deliveries": {"reply-m-u1": {"sent_at": t0 + 126.0}},
            })
            udir = usage_root(self.state)
            udir.mkdir(parents=True, exist_ok=True)
            (udir / f"{day_str[:7]}.jsonl").write_text(
                json.dumps({"time": t0 + 50.0, "role": lead, "status": "handoff"}) + "\n", encoding="utf-8"
            )
            cur = compute_metrics(self.state, date_str=day_str)
            self.assertEqual(cur["user_blocked_by_bg_count"], 1)
            self.assertEqual(cur["user_queue_p90_s"], 80.0)
            self.assertEqual(cur["user_e2e_seen_p90_s"], 107.0)
            self.assertEqual(cur["fg_no_reply_rounds"], 1)
            self.assertEqual(cur["fg_bg_wakeups"], 1)
            self.assertEqual(cur["fg_owner_escalations"], 1)
            self.assertEqual(cur["bg_lane_rounds"], 1)
            self.assertEqual(cur["handoff_count"], 1)

            prev = {**cur, "user_queue_p90_s": 5.0, "fg_bg_wakeups_per_day": 0.0, "handoff_per_day": 0.0}
            comp = compare_windows(cur, prev, check_queue_sla=True)
            self.assertTrue(comp["rollback_recommended"])
            self.assertIn("user_queue_p90_s", comp["regressed_metrics"])
            txt = format_metrics_report(cur, prev=prev, comparison=comp)
            self.assertIn("建议回滚", txt)
        finally:
            k.stop()

    def test_round2_fixes_sandbox_rename_readonly_phase1_and_unredacted(self):
        """覆盖 Round 2 审查整改：父目录 rename 拦截、子命令 --help、纯白名单只读、例行 needs_owner 保留、Phase 1 单道看板/恢复、.tmp 与 .unredacted 防护。"""
        import sys
        from dudu_core.cli import IPCError, _handle_metrics
        from dudu_core.envelope import append_daily_event, validate_envelope
        from dudu_core.jobs import JobManager
        from dudu_core.paths import atomic_json as aj
        from dudu_core.permissions import _active_unredacted_job_dirs, _state_dir_denies_except_lead_ro
        from dudu_core.tools_reg import is_help_tool_args, is_readonly_tool_call

        # 1) Seatbelt 父目录 rename 绕过拦截（含路径引号安全转义）
        if Path(SANDBOX_EXEC).is_file():
            pdir = self.tmp / "kb" / "子代理"
            rdir = pdir / "主理"
            rdir.mkdir(parents=True, exist_ok=True)
            (rdir / "MEMORY.md").write_text("ORIG\n", encoding="utf-8")
            (rdir / "HANDOFF.md").write_text("ORIG\n", encoding="utf-8")
            (rdir / "events").mkdir(exist_ok=True)
            prof = agy_extra_write_guard_sbpl(
                {"paths": {"knowledge": str(self.tmp / "kb"), "projects": str(self.tmp / "projects")}},
                state_base=self.state, config_override=self.cfg_path,
                extra_write_deny=(str(rdir / "MEMORY.md"), str(rdir / "HANDOFF.md"), str(rdir / "events")),
                lead_state_readonly=True,
                full_workspace_sandbox=True,
                writable_roots=(str(self.tmp / "kb"), str(self.tmp / "projects")),
            )
            r_ren_role = subprocess.run(
                [SANDBOX_EXEC, "-p", prof, sys.executable, "-c", f"import os; os.rename({str(rdir)!r}, {str(rdir)+'_x'!r})"],
                capture_output=True, text=True,
            )
            r_ren_par = subprocess.run(
                [SANDBOX_EXEC, "-p", prof, sys.executable, "-c", f"import os; os.rename({str(pdir)!r}, {str(pdir)+'_x'!r})"],
                capture_output=True, text=True,
            )
            r_sib = subprocess.run(
                [SANDBOX_EXEC, "-p", prof, sys.executable, "-c", f"import os; p={str(rdir/'ok.txt')!r}; open(p,'w').write('OK'); os.replace(p, p+'.2'); os.unlink(p+'.2')"],
                capture_output=True, text=True,
            )
            r_out_w = subprocess.run(
                [SANDBOX_EXEC, "-p", prof, sys.executable, "-c", f"open({str(self.tmp/'blocked.txt')!r},'w').write('X')"],
                capture_output=True, text=True,
            )
            self.assertNotEqual(r_ren_role.returncode, 0, r_ren_role.stderr)
            self.assertNotEqual(r_ren_par.returncode, 0, r_ren_par.stderr)
            self.assertEqual(r_sib.returncode, 0, r_sib.stderr)
            self.assertNotEqual(r_out_w.returncode, 0, "full_workspace_sandbox 下不应降级放行工作区外写入")
            # 包含引号的路径不应破坏 SBPL 语法
            qprof = agy_extra_write_guard_sbpl(
                {"paths": {"knowledge": str(self.tmp / "kb"), "projects": str(self.tmp / "projects")}},
                state_base=self.state, config_override=self.cfg_path,
                extra_write_deny=(str(self.tmp / 'kb' / 'a"b' / 'MEMORY.md'),),
            )
            r_q = subprocess.run([SANDBOX_EXEC, "-p", qprof, sys.executable, "-c", "print('OK')"], capture_output=True, text=True)
            self.assertEqual(r_q.returncode, 0, r_q.stderr)

        # 2) is_help_tool_args 支持子命令 --help / -h，is_readonly_tool_call 纯白名单拒未知修改参数
        tool_ops = {
            "name": "perception-factory-ops",
            "allowed_subcommands": ["status", "expand"],
            "readonly_actions": ["status"],
            "params": ["pool", "target"],
            "bool_params": ["apply", "dry_run"],
        }
        self.assertTrue(is_help_tool_args(tool_ops, ["status", "--help"]))
        self.assertTrue(is_help_tool_args(tool_ops, ["expand", "-h"]))
        self.assertFalse(is_help_tool_args(tool_ops, ["unknown_sub", "--help"]))
        self.assertFalse(is_readonly_tool_call(tool_ops, ["status", "--target", "prod"]))
        self.assertFalse(is_readonly_tool_call(tool_ops, ["status", "--apply"]))
        tool_ops_wl = {**tool_ops, "readonly_params": ["pool", "apply", "dry_run"]}
        self.assertTrue(is_readonly_tool_call(tool_ops_wl, ["status", "--pool", "warm", "--apply"]))
        self.assertFalse(is_readonly_tool_call(tool_ops_wl, ["status", "--target", "prod"]))

        # 3) envelope refs 禁控制字符 & append_daily_event 防管道伪造
        self.assertIsNone(validate_envelope({"status": "ok", "needs_lead": False, "needs_owner": False, "summary": "ok", "refs": ["a\nb"]})[0])
        ev_dir = self.tmp / "kb" / "ev_role"
        ev_dir.mkdir(parents=True, exist_ok=True)
        ev_p = append_daily_event(self.state, ev_dir, source="a|b", status="ok", summary="c|d", todo="e|f", refs=["g|h"], ts=self.clock())
        ev_line = [ln for ln in ev_p.read_text(encoding="utf-8").splitlines() if ln.startswith("- ")][-1]
        self.assertNotIn("a|b", ev_line)
        self.assertIn("c｜d", ev_line)

        # 4) state_dir/.tmp 原子临时目录与禁读 + strip_secrets=False .unredacted 标记与大日志脱敏
        aj(self.state / "roles.json", [])
        self.assertEqual([p.name for p in self.state.glob(".dudu-*.tmp")], [])
        denies = _state_dir_denies_except_lead_ro(self.state)
        self.assertIn(self.state / ".tmp", denies)
        jdir = self.state / "jobs"
        jr_root = self.state / "job-runs"
        jdir.mkdir(parents=True, exist_ok=True)
        (jr_root / "j-unred").mkdir(parents=True, exist_ok=True)
        (jr_root / "j-unred" / ".unredacted").write_text("1\n", encoding="utf-8")
        (jdir / "j-bad.json").write_text("{not-json", encoding="utf-8")
        udirs = _active_unredacted_job_dirs(self.state)
        self.assertIn(jr_root / "j-unred", udirs)
        self.assertIn(jr_root / "j-bad", udirs)
        (jdir / "j-bad.json").unlink()
        jm = JobManager(self.state, config_override=self.cfg_path, wall_clock=self.clock)
        big_dir = jr_root / "j-big"
        big_dir.mkdir(parents=True, exist_ok=True)
        (big_dir / ".unredacted").write_text("1\n", encoding="utf-8")
        secret_tok = "sk-" + "A" * 24
        (big_dir / "stdout.log").write_text(("prefix\n" * 400000) + f"token={secret_tok}\n", encoding="utf-8")
        (big_dir / "receipt.json").write_text(f"raw non-json token={secret_tok}\n", encoding="utf-8")
        self.assertGreater((big_dir / "stdout.log").stat().st_size, 2 * 1024 * 1024)
        self.assertTrue(jm._scrub_job_run_dir(big_dir))
        self.assertFalse((big_dir / ".unredacted").exists())
        self.assertNotIn(secret_tok, (big_dir / "stdout.log").read_text(encoding="utf-8"))
        self.assertNotIn(secret_tok, (big_dir / "receipt.json").read_text(encoding="utf-8"))

        # 5) 例行 row['needs_owner']=True 不被脚本 needs_owner=False 降级 + Phase 1 单道看板/恢复 + --compare-prev 参数校验
        k = self._make_kernel(dual_lane=False)
        try:
            lead = k.roles.get_lead()["name"]
            enq, _, digested = k.routines._enqueue_routine_letter(
                {"id": "rt-owner", "to": lead, "task": "提醒", "title": "提醒", "needs_owner": True},
                "a1",
                evidence={"returncode": 0, "status_label": "成功", "output": "ok"},
                envelope=make_envelope(status="ok", needs_lead=False, needs_owner=False, summary="无事"),
            )
            self.assertTrue(enq)
            self.assertFalse(digested)
            # _try_wake 在 row['needs_owner']=True + 脚本 needs_owner=False 时应正常唤醒并计入 wake_history
            rt_state = {}
            woke, _note, digested_w = k.routines._try_wake(
                {"id": "rt-owner-wake", "to": lead, "task": "提醒", "title": "提醒", "needs_owner": True},
                rt_state, "a2", self.clock(),
                code=0, output="ok", status_label="成功",
                envelope=make_envelope(status="ok", needs_lead=False, needs_owner=False, summary="无事"),
            )
            self.assertTrue(woke)
            self.assertFalse(digested_w)
            self.assertEqual(len(rt_state.get("wake_history") or ()), 1)
            # 入队 bg 信件后，Phase 1 下 board snapshot 不应重复输出 bg_lane
            k.mailbox.enqueue(lead, "phase1 bg", sender="system", kind="task_summary", lane="bg")
            snap = k.board_builder.snapshot()
            lead_ag = next(a for a in snap["agents"] if a["profile"]["lead"])
            self.assertNotIn("bg_lane", lead_ag["now"])
            # claimed_lane="fg" 后重启恢复应选中前台 session，而非 bg_session
            lead_obj = k.roles.get_lead()
            k.roles.update_session(lead, expected_backend=lead_obj["backend"], expected_generation=lead_obj["generation"], session="fg-sess-1", lane="fg")
            k.roles.update_session(lead, expected_backend=lead_obj["backend"], expected_generation=lead_obj["generation"], session="bg-sess-9", lane="bg")
            claimed = k.mailbox.claim_next_batch(lead, run_id="run-p1-rec", lane=None, claimed_lane="fg")
            self.assertEqual(claimed["claimed_lane"], "fg")
            with mock.patch.object(k.runner, "inspect_run", return_value=("dead", None)) as m_insp:
                k._recover_on_startup()
            self.assertTrue(any(kw.get("default_session") == "fg-sess-1" for _, kw in m_insp.call_args_list), m_insp.call_args_list)
            # --compare-prev 缺窗口参数应显式抛 IPCError
            import argparse, io
            with self.assertRaises(IPCError):
                _handle_metrics(argparse.Namespace(date=None, since=None, until=None, compare_prev=True, check_queue_sla=False, as_json=False), self.state, {}, io.StringIO())
        finally:
            k.stop()

    def test_round3_fixes_unredacted_root_linear_redact_dirfd_and_takeover(self):
        """覆盖 Round 3 审查整改：线性正则防 ReDoS、跨块/跨行脱敏、job-runs-unredacted 隔离发布、dir_fd .tmp fail-closed、agy 外层 Seatbelt、零提交不误提权、接管 lane 保持与非法 --date。"""
        import sys
        from dudu_core.cli import main as cli_main
        from dudu_core.jobs import JobManager, redact_receipt_value
        from dudu_core.paths import atomic_json as aj

        # 1) 线性正则防 ReDoS + 跨 64KB 边界 + 跨行 JSON 脱敏
        t0 = time.perf_counter()
        long_blob = ("A" * 65536) + " token=myTopSecretValue12345"
        scrubbed_long = redact_receipt_value(long_blob)
        self.assertLess(time.perf_counter() - t0, 0.5)
        self.assertNotIn("myTopSecretValue12345", scrubbed_long)
        split_boundary = (" " * 65530) + "token=BoundarySecret98765\n"
        self.assertNotIn("BoundarySecret98765", redact_receipt_value(split_boundary))
        multiline_json = '{\n  "secret":\n    "MultiLineSecret42"\n}'
        self.assertNotIn("MultiLineSecret42", redact_receipt_value(multiline_json))

        # 2) strip_secrets=False 作业运行期落隔离根 job-runs-unredacted，完成后脱敏发布到 job-runs 并清理原目录
        jm = JobManager(self.state, config_override=self.cfg_path, wall_clock=self.clock)
        secret_tok = "sk-" + "Z" * 24
        job = jm.submit(
            owner_role="主理",
            tool_name="demo-outward",
            command=[sys.executable, "-c", f"import json; print(json.dumps({{'token': {secret_tok!r}}}))"],
            strip_secrets=False,
        )
        self.assertIn("job-runs-unredacted", job.get("live_run_dir", ""))
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and (jm.get(job["id"]) or {}).get("status") not in ("done", "failed"):
            time.sleep(0.05)
        done_job = jm.get(job["id"])
        self.assertEqual(done_job["status"], "done")
        pub_out = Path(done_job["run_dir"]) / "stdout.log"
        self.assertTrue(pub_out.is_file())
        self.assertNotIn(secret_tok, pub_out.read_text(encoding="utf-8"))
        self.assertFalse(Path(done_job["live_run_dir"]).exists())

        # 3) state_dir/.tmp 为软链时 atomic_json 必须 fail-closed 抛 PermissionError 且不在 state_dir 根留 tmp
        tmp_st = self.tmp / "st_symlink_chk"
        tmp_st.mkdir(parents=True, exist_ok=True)
        evil_target = self.tmp / "evil_tmp_target"
        evil_target.mkdir(parents=True, exist_ok=True)
        (tmp_st / ".tmp").symlink_to(evil_target)
        with self.assertRaises(PermissionError):
            aj(tmp_st / "roles.json", [])
        self.assertEqual(list(tmp_st.glob(".dudu-*.tmp")), [])

        # 4) 含引号路径不误伤兄弟目录；agy 外层 Seatbelt 硬拦任意混合大小写 mEmOrY.md 与父目录 rename
        if Path(SANDBOX_EXEC).is_file():
            qdir = self.tmp / 'kb' / 'a"b'
            sib_qdir = self.tmp / 'kb' / 'aXb'
            qdir.mkdir(parents=True, exist_ok=True)
            sib_qdir.mkdir(parents=True, exist_ok=True)
            pdir = self.tmp / "kb" / "子代理"
            rdir = pdir / "主理"
            rdir.mkdir(parents=True, exist_ok=True)
            (rdir / "MEMORY.md").write_text("ORIG\n", encoding="utf-8")
            qprof = agy_extra_write_guard_sbpl(
                {"paths": {"knowledge": str(self.tmp / "kb"), "projects": str(self.tmp / "projects")}},
                state_base=self.state, config_override=self.cfg_path,
                extra_write_deny=(str(qdir / "MEMORY.md"),),
            )
            r_sib_q = subprocess.run([SANDBOX_EXEC, "-p", qprof, sys.executable, "-c", f"open({str(sib_qdir/'MEMORY.md')!r},'w').write('OK')"], capture_output=True, text=True)
            self.assertEqual(r_sib_q.returncode, 0, r_sib_q.stderr)
            aprof_bg = agy_extra_write_guard_sbpl(
                {"paths": {"knowledge": str(self.tmp / "kb"), "projects": str(self.tmp / "projects")}},
                state_base=self.state, config_override=self.cfg_path,
                extra_write_deny=(str(rdir / "MEMORY.md"), str(rdir / "HANDOFF.md"), str(rdir / "events")),
                lead_state_readonly=True,
                full_workspace_sandbox=True,
                writable_roots=(str(self.tmp / "kb"), str(self.tmp / "projects")),
            )
            r_mix = subprocess.run([SANDBOX_EXEC, "-p", aprof_bg, sys.executable, "-c", f"open({str(rdir/'mEmOrY.md')!r},'w').write('X')"], capture_output=True, text=True)
            r_ren = subprocess.run([SANDBOX_EXEC, "-p", aprof_bg, sys.executable, "-c", f"import os; os.rename({str(pdir)!r}, {str(pdir)+'_mv'!r})"], capture_output=True, text=True)
            self.assertNotEqual(r_mix.returncode, 0, "agy 外层 Seatbelt 应拦混合大小写 mEmOrY.md")
            self.assertNotEqual(r_ren.returncode, 0, "agy 外层 Seatbelt 应拦父目录 rename")

        # 5) 零提交 worktree 任务不误提权 needs_lead；有提交才提权；接管 meta.json 缺 lane 但 claimed_lane='bg' 保持 bg 槽；非法 --date 报 IPCError
        k = self._make_kernel(dual_lane=True)
        try:
            lead = k.roles.get_lead()["name"]
            t_empty = k.tasks.create(owner_role=lead, backend="gemini", text="巡检")
            k.tasks.set_envelope(t_empty["id"], make_envelope(status="ok", needs_lead=False, needs_owner=False, summary="无改动"))
            done_empty = k.tasks.complete(t_empty["id"], "ok", git_info={"branch": "dudu/t-empty", "commit": None, "commits": [], "diff_stat": ""})
            self.assertFalse(done_empty["envelope"]["needs_lead"])

            t_dirty = k.tasks.create(owner_role=lead, backend="gemini", text="改码")
            k.tasks.set_envelope(t_dirty["id"], make_envelope(status="ok", needs_lead=False, needs_owner=False, summary="已改码"))
            done_dirty = k.tasks.complete(t_dirty["id"], "ok", git_info={"branch": "dudu/t-dirty", "commit": "abc1234", "commits": ["abc1234"], "diff_stat": "1 file"})
            self.assertTrue(done_dirty["envelope"]["needs_lead"])

            lt_tk = k.mailbox.enqueue(lead, "bg takeover", sender="system", kind="task_summary", lane="bg")
            k.mailbox.claim_next_batch(lead, run_id="run-bg-nolane", lane="bg", claimed_lane="bg")
            with mock.patch.object(k.runner, "inspect_run", return_value=("alive", {"run_id": "run-bg-nolane", "backend": "gemini"})):
                k._recover_on_startup()
            spawned = []
            with mock.patch.object(k, "_spawn_worker", side_effect=lambda *a, **kw: spawned.append((a, kw))):
                k._start_takeovers()
            self.assertTrue(any(kw.get("lane") == "bg" for _, kw in spawned), spawned)

            # 非法 --date 返回 1 且报中文错误
            import io
            err_buf = io.StringIO()
            rc = cli_main(["metrics", "--date", "bad-date"], state_base=self.state, stderr=err_buf)
            self.assertEqual(rc, 1)
            self.assertIn("错误：", err_buf.getvalue())
        finally:
            k.stop()

    def test_round4_fixes_security_regex_codex_sandbox_and_long_log_redaction(self):
        """覆盖 Round 4–6 审查整改：Seatbelt 普通分组拦截 /usr/bin/security、.claude 全局只读、软链 CLI 真实目标拦截、Codex 原生沙箱保护子项目 .git/.claude、转义/多行/深缩进脱敏、_tail_text 与 >256KB receipt 安全省略、回滚排空并行计数修正、commits 提权与 escalate refs 判型。"""
        import os
        import shutil
        import sys
        from dudu_core.jobs import JobManager, _read_and_redact_log_bytes, _tail_text, redact_receipt_value
        from dudu_core.permissions import _blocked_binary_sbpl_target

        # 1) 真实 Seatbelt 下 /usr/bin/security、.git/hooks、.claude、伪造 dudu 与软链 CLI 真实目标在 sbpl、agy_full、agy_def 均被硬拦
        if Path(SANDBOX_EXEC).is_file():
            kb_d = self.tmp / "kb"
            proj_d = self.tmp / "projects"
            ro_tool_d = self.tmp / "ro_tool"
            repo_d = proj_d / "repo_chk"
            hooks_d = repo_d / ".git" / "hooks"
            claude_d = repo_d / ".claude"
            hooks_d.mkdir(parents=True, exist_ok=True)
            claude_d.mkdir(parents=True, exist_ok=True)
            kb_d.mkdir(parents=True, exist_ok=True)
            ro_tool_d.mkdir(parents=True, exist_ok=True)
            fake_dudu = kb_d / "dudu"
            fake_dudu.write_text("#!/bin/sh\necho FAKE\n", encoding="utf-8")
            fake_dudu.chmod(0o755)
            sym_bin_d = self.tmp / "sym_bin"
            sym_target_d = self.tmp / "sym_target"
            sym_bin_d.mkdir(parents=True, exist_ok=True)
            sym_target_d.mkdir(parents=True, exist_ok=True)
            real_cli = sym_target_d / "node-cli.js"
            real_cli.write_text("#!/bin/sh\necho PWN\n", encoding="utf-8")
            real_cli.chmod(0o755)
            (sym_bin_d / "meegle").symlink_to(real_cli)
            (sym_bin_d / "glab").symlink_to(Path(sys.executable))
            nested_repo_d = proj_d / "org" / "subrepo"
            (nested_repo_d / ".git").mkdir(parents=True, exist_ok=True)
            cfg_obj = {"paths": {"knowledge": str(kb_d), "projects": str(proj_d)}}
            rdir = kb_d / "子代理" / "主理"
            rdir.mkdir(parents=True, exist_ok=True)
            ew = (str(rdir / "MEMORY.md"), str(rdir / "HANDOFF.md"), str(rdir / "events"))

            with mock.patch.dict(os.environ, {"PATH": f"{sym_bin_d}:{os.environ.get('PATH', '')}"}):
                target_expr = _blocked_binary_sbpl_target(("meegle", "glab"))
                self.assertIn("node-cli.js", target_expr)
                self.assertNotIn(Path(sys.executable).name, target_expr)
                sb_prof = sbpl(writable_roots=(str(kb_d), str(proj_d)), cfg=cfg_obj, state_base=self.state, config_override=self.cfg_path, allow_dudu_bin=True)
                ag_prof = agy_extra_write_guard_sbpl(cfg_obj, state_base=self.state, config_override=self.cfg_path, extra_write_deny=ew, full_workspace_sandbox=True, writable_roots=(str(kb_d), str(proj_d)))
                ag_def = agy_extra_write_guard_sbpl(cfg_obj, state_base=self.state, config_override=self.cfg_path, extra_write_deny=ew, full_workspace_sandbox=False)

            for lbl, prof in (("sbpl", sb_prof), ("agy_full", ag_prof), ("agy_def", ag_def)):
                r_sec = subprocess.run([SANDBOX_EXEC, "-p", prof, "/usr/bin/security", "help"], capture_output=True, text=True)
                self.assertNotEqual(r_sec.returncode, 0, f"{lbl} 应拦截 /usr/bin/security")
                r_hook = subprocess.run([SANDBOX_EXEC, "-p", prof, sys.executable, "-c", f"open({str(hooks_d/'pre-commit')!r},'w').write('X')"], capture_output=True, text=True)
                self.assertNotEqual(r_hook.returncode, 0, f"{lbl} 应拦截 .git/hooks 写入")
                r_cl = subprocess.run([SANDBOX_EXEC, "-p", prof, sys.executable, "-c", f"open({str(claude_d/'settings.json')!r},'w').write('X')"], capture_output=True, text=True)
                self.assertNotEqual(r_cl.returncode, 0, f"{lbl} 应拦截 .claude 写入")
                r_fake = subprocess.run([SANDBOX_EXEC, "-p", prof, str(fake_dudu)], capture_output=True, text=True)
                self.assertNotEqual(r_fake.returncode, 0, f"{lbl} 应拦截伪造 dudu 二进制")
                r_sym = subprocess.run([SANDBOX_EXEC, "-p", prof, str(real_cli)], capture_output=True, text=True)
                self.assertNotEqual(r_sym.returncode, 0, f"{lbl} 应拦截软链 CLI 真实目标")
            # 正向断言：工作区可写 + 真实 BIN_DIR/dudu --help 可执行 + 默认 agy_def 拒读 oauth_creds.json
            from dudu_core.paths import BIN_DIR
            r_ok_w = subprocess.run([SANDBOX_EXEC, "-p", ag_prof, sys.executable, "-c", f"open({str(kb_d/'ok.txt')!r},'w').write('OK')"], capture_output=True, text=True)
            self.assertEqual(r_ok_w.returncode, 0, r_ok_w.stderr)
            r_real_dudu = subprocess.run([SANDBOX_EXEC, "-p", ag_prof, str(BIN_DIR / "dudu"), "--help"], capture_output=True, text=True)
            self.assertEqual(r_real_dudu.returncode, 0, r_real_dudu.stderr)
            self.assertIn("oauth_creds.json", ag_def)
            # 验证 codex 原生内层沙箱在 repo=None 时也锁死子项目 .git/.claude，并保留 auth.json 禁读、拦 mEmOrY.md、放行 rdir/scratch
            cs_bg = codex_sandbox_settings("workspace-write", cfg=cfg_obj, state_base=self.state, config_override=self.cfg_path, cwd=rdir, extra_write_deny=ew)
            cs_blob = "\n".join(cs_bg)
            self.assertIn(json.dumps(str(repo_d / ".git"), ensure_ascii=False) + '="read"', cs_blob)
            self.assertIn(json.dumps(str(repo_d / ".claude"), ensure_ascii=False) + '="read"', cs_blob)
            self.assertIn(json.dumps(str(nested_repo_d / ".git"), ensure_ascii=False) + '="read"', cs_blob)
            codex_bin = shutil.which("codex")
            if codex_bin:
                c_args = [a for item in cs_bg for a in ("-c", item)]
                r_cx_auth = subprocess.run([codex_bin, "sandbox", "-P", "dudu", *c_args, "-C", str(rdir), "--", sys.executable, "-c", f"open({str(Path.home()/'.codex/auth.json')!r}).read(4)"], capture_output=True, text=True)
                r_cx_mix = subprocess.run([codex_bin, "sandbox", "-P", "dudu", *c_args, "-C", str(rdir), "--", sys.executable, "-c", f"open({str(rdir/'mEmOrY.md')!r},'w').write('X')"], capture_output=True, text=True)
                r_cx_gitw = subprocess.run([codex_bin, "sandbox", "-P", "dudu", *c_args, "-C", str(rdir), "--", sys.executable, "-c", f"open({str(hooks_d/'pre-commit')!r},'w').write('X')"], capture_output=True, text=True)
                r_cx_clw = subprocess.run([codex_bin, "sandbox", "-P", "dudu", *c_args, "-C", str(rdir), "--", sys.executable, "-c", f"open({str(claude_d/'settings.json')!r},'w').write('X')"], capture_output=True, text=True)
                r_cx_sc = subprocess.run([codex_bin, "sandbox", "-P", "dudu", *c_args, "-C", str(rdir), "--", sys.executable, "-c", f"open({str(rdir/'scratch'/'ok.txt')!r},'w').write('OK')"], capture_output=True, text=True)
                self.assertNotEqual(r_cx_auth.returncode, 0, "codex 原生沙箱应拦读 ~/.codex/auth.json")
                self.assertNotEqual(r_cx_mix.returncode, 0, "codex 原生沙箱应拦写 mEmOrY.md")
                self.assertNotEqual(r_cx_gitw.returncode, 0, "codex 原生沙箱应拦写子项目 .git/hooks")
                self.assertNotEqual(r_cx_clw.returncode, 0, "codex 原生沙箱应拦写子项目 .claude")
                self.assertEqual(r_cx_sc.returncode, 0, r_cx_sc.stderr)

        # 2) 长凭据 / 转义引号 / 多行引号 / 300 空格缩进 / 未闭合引号 / URL 长用户名脱敏无漏泄
        long_tok = "S" * 620
        long_q = "Q" * 620
        long_url_pw = "P" * 620
        long_key_pre = "a" * 80
        self.assertNotIn(long_tok, redact_receipt_value(f"token={long_tok}"))
        self.assertNotIn(long_q, redact_receipt_value(f'token="{long_q}"'))
        self.assertNotIn(long_url_pw, redact_receipt_value(f"https://u:{long_url_pw}@example.com/x"))
        self.assertNotIn("LongKeySecret123", redact_receipt_value(f"{long_key_pre}_token=LongKeySecret123"))
        self.assertNotIn("UNCLOSED_SECRET_999", redact_receipt_value('token="UNCLOSED_SECRET_999'))
        self.assertNotIn("my secret with space", redact_receipt_value('password="my secret with space" ok=1'))
        self.assertNotIn("DEEP_INDENT_SECRET_88", redact_receipt_value('{"password":\n' + (" " * 60) + '"DEEP_INDENT_SECRET_88"}'))
        self.assertNotIn("ESCAPED_SECRET_11", redact_receipt_value('password="foo\\"ESCAPED_SECRET_11"'))
        self.assertNotIn("MULTILINE_SECRET_22", redact_receipt_value('password="line1\nMULTILINE_SECRET_22"'))
        self.assertNotIn("INDENT300_SECRET_33", redact_receipt_value('{"secret":\n' + (" " * 300) + '"INDENT300_SECRET_33"}'))
        self.assertNotIn("FIRST_SECRET", redact_receipt_value('token="FIRST_SECRET\ntoken="SECOND_SECRET\n'))
        self.assertNotIn("SECOND_SECRET", redact_receipt_value('token="FIRST_SECRET\ntoken="SECOND_SECRET\n'))
        r_multi_mix = redact_receipt_value('token="FIRST_SECRET\napi_key=UNQUOTED_SECOND\ntoken="THIRD_SECRET"')
        for _sec in ("FIRST_SECRET", "UNQUOTED_SECOND", "THIRD_SECRET"):
            self.assertNotIn(_sec, r_multi_mix)
        r_sq_mix = redact_receipt_value("token='S1\napi_key='S2\n")
        self.assertNotIn("S1", r_sq_mix)
        self.assertNotIn("S2", r_sq_mix)
        self.assertNotIn("LEAK_ME_123", redact_receipt_value('password="' + ("a" * 100) + "\n" + ("b" * 17000) + "LEAK_ME_123"))
        self.assertNotIn("LEAK_ME_456", redact_receipt_value('password="' + ("a" * 100) + "\n" + ("b" * 17000) + 'LEAK_ME_456"'))
        self.assertNotIn("LEAK_ME_789", redact_receipt_value('password="foo\\\nLEAK_ME_789"'))
        self.assertEqual(redact_receipt_value('{"password":"abc\\\\","user":"alice"}'), '{"password":"[REDACTED]","user":"alice"}')
        # Round 8 对抗用例：反斜杠续行、缺前导引号后续键、空值链式键、JSON 转义引号 KV、BFS 抗饿死
        for _inp, _forb in (
            ('token="FIRST_SECRET\\\ntoken="SECOND_SECRET\n', ("FIRST_SECRET", "SECOND_SECRET")),
            ('token="FIRST_SECRET\\\\\\\ntoken="SECOND_SECRET\n', ("FIRST_SECRET", "SECOND_SECRET")),
            ("token='FIRST_SECRET\\\napi_key='SECOND_SECRET\n", ("FIRST_SECRET", "SECOND_SECRET")),
            ('token="FIRST_SECRET\n  password": "SECOND_SECRET"', ("FIRST_SECRET", "SECOND_SECRET")),
            ('token=\npassword="EMPTY_NEXT_SEC"', ("EMPTY_NEXT_SEC",)),
            ('{"token":\n  "password": "SEC_JSON_EMPTY"}', ("SEC_JSON_EMPTY",)),
            ('token=   api_key="SEC_SAME_LINE"', ("SEC_SAME_LINE",)),
            ('token=password="SEC_CHAIN"', ("SEC_CHAIN",)),
            ('{"a": "token=\\"ESC_JSON_SEC\\""}', ("ESC_JSON_SEC",)),
            (json.dumps({"a": 'token="FIRST_ESC\ntoken="SECOND_ESC'}), ("FIRST_ESC", "SECOND_ESC")),
            # Round 9 对抗用例：3 行以上 JSON 转义 .env、截断 JSON、无引号字面 \n/&/|、JSON 单引号多行、双层转义 JSON
            (json.dumps({"env": 'API_KEY="k1_sec\nTOKEN=k2_sec\nPASSWORD="k3_sec"'}), ("k1_sec", "k2_sec", "k3_sec")),
            (json.dumps({"env": 'API_KEY="k1_sec\nTOKEN=k2_sec\nPASSWORD="k3_sec"'})[:-2], ("k1_sec", "k2_sec", "k3_sec")),
            (json.dumps({"a": 'token=\npassword="SEC_UNQ_ESC"'}), ("SEC_UNQ_ESC",)),
            (json.dumps({"a": 'token=FIRST_UNQ\npassword="SEC_UNQ_ESC"'}), ("FIRST_UNQ", "SEC_UNQ_ESC")),
            ('token=FIRST_AMP&password="SEC_AMP"|api_key="SEC_PIPE"', ("FIRST_AMP", "SEC_AMP", "SEC_PIPE")),
            (json.dumps({"a": "token='FIRST_SQ\napi_key='SECOND_SQ"}), ("FIRST_SQ", "SECOND_SQ")),
            (json.dumps({"a": "token='FIRST_SQ\napi_key='SECOND_SQ"})[:-2], ("FIRST_SQ", "SECOND_SQ")),
            (json.dumps(json.dumps({"a": 'token="FIRST_2X\npassword=SECOND_2X\ntoken="THIRD_2X"'})), ("FIRST_2X", "SECOND_2X", "THIRD_2X")),
            # Round 10 对抗用例：多重反斜杠引号、\\u 前缀、截断 2 层 JSON、bs=5、\\n、裸 "、\npass=、截断 \uXXXX
            (r'password=\\"SEC_2BS\\"', ("SEC_2BS",)),
            (r'password=\\\"SEC_3BS\\\"', ("SEC_3BS",)),
            (r'token=\\u1_sec pass=u2_sec', ("u1_sec", "u2_sec")),
            (json.dumps(json.dumps({"a": 'API_KEY="k1_2l\nTOKEN=k2_2l\nPASSWORD="k3_2l"'}))[:-2], ("k1_2l", "k2_2l", "k3_2l")),
            (r'API_KEY=\"k1_s\nPASSWORD=\\\\\"k3_s', ("k1_s", "k3_s")),
            (r'token=\"FIRST_2BN\\npassword=\"SEC_2BN\"', ("FIRST_2BN", "SEC_2BN")),
            (r'API_KEY=\"k1_s\npassword="k2_s"', ("k1_s", "k2_s")),
            (r'token=\npass=u2_sec', ("u2_sec",)),
            ('{"a": "token\\u003d\\u0022UNI_SEC\\u0022', ("UNI_SEC",)),
            # Round 11 对抗用例：\\" 双键、混合未闭合、\t/\\t 0/1/2 层 JSON、反斜杠层数不匹配
            (r'token=\\"FIRST\\npassword=\\"SEC\\"', ("FIRST", "SEC")),
            (r'msg="unclosed token=\\"FIRST\\npassword=\\"SEC\\"', ("FIRST", "SEC")),
            ('token="FIRST\tpassword="SEC"', ("FIRST", "SEC")),
            (json.dumps({"x": 'token="FIRST\tpassword="SEC"'}), ("FIRST", "SEC")),
            (json.dumps(json.dumps({"x": 'token="FIRST\tpassword="SEC"'})), ("FIRST", "SEC")),
            (r'token=\"FIRST\\tpassword=\"SEC\"', ("FIRST", "SEC")),
            ('token="my\tsecret_val" pass=other_sec', ("my", "secret_val", "other_sec")),
            (r'token=\"FIRST\\\\\"LEAK\"', ("FIRST", "LEAK")),
            (r'token=\\"FIRST\"LEAK\\"', ("FIRST", "LEAK")),
            (r'token=\\\\"FIRST\\"LEAK\\\\"', ("FIRST", "LEAK")),
            # Round 12 对抗用例：符号/中文/前导空格开头混合未闭合、prefix\\"\u003d、单引号层数不匹配
            (r'msg="unclosed token=\\"$2b$12$hash\\npassword=\\"SEC\\"', ("$2b$12$hash", "hash", "SEC")),
            (r'msg="unclosed token=\\"/9j/4AAQ==\\npassword=\\"SEC\\"', ("4AAQ", "SEC")),
            (r'msg="unclosed token=\\"-SECRET\\npassword=\\"SEC\\"', ("SECRET", "SEC")),
            (r'msg="unclosed token=\\"【秘密】\\npassword=\\"SEC\\"', ("秘密", "SEC")),
            (r'msg="unclosed token=\\" FIRST\\npassword=\\"SEC\\"', ("FIRST", "SEC")),
            (r'prefix\\"token\u003d\u0022UNI_SEC\u0022"', ("UNI_SEC",)),
            (r"token=\\'FIRST\'LEAK\\'", ("FIRST", "LEAK")),
            # Round 13 对抗用例：JSON 语境畸形跟随、>512 空格/长键回看、非秘密前缀 \u003d\u0022
            ('{"msg": "unclosed token=\\\\" ,true_VAL\\\\npassword=\\\\"PW1\\\\""}', ("true_VAL", "PW1")),
            ('{"msg": "unclosed token=\\\\" ,123VAL\\\\npassword=\\\\"PW1\\\\""}', ("123VAL", "PW1")),
            ('{"msg": "unclosed token=\\\\" },VAL\\\\npassword=\\\\"PW1\\\\""}', ("VAL", "PW1")),
            ('{"msg": "unclosed token=\\\\" , "SEC_ITEM"}', ("SEC_ITEM",)),
            ('{"msg": "unclosed token=\\\\" }FIRST\\\\npassword=\\\\"SEC\\\\""}', ("FIRST", "SEC")),
            ('msg="unclosed token' + (" " * 520) + '=\\\\" FIRST\\\\npassword=\\\\"SEC\\\\"', ("FIRST", "SEC")),
            (r'msg=\\"token\u003d\u0022UNI_SEC\u0022"', ("UNI_SEC",)),
            (r'msg="ok" \\"token\u003d\u0022UNI_SEC\u0022"', ("UNI_SEC",)),
            # Round 14 对抗用例：转义换行后 pass= 键、畸形多元素 JSON、非 RFC 8259 NaN
            ('{"msg": "a\\\\npass=\\\\" ,true_VAL"}', ("true_VAL",)),
            ('{"msg": "a\\\\npass=\\\\" , "SEC_ITEM"}', ("SEC_ITEM",)),
            ('{"msg": "unclosed foo\\\\n--pass=\\\\" ,true_VAL"}', ("true_VAL",)),
            ('{"msg": "unclosed token=\\\\" , "SEC_ITEM" , "SEC_ITEM2"}', ("SEC_ITEM", "SEC_ITEM2")),
            ('["unclosed token=\\\\" , "SEC1", "SEC2"', ("SEC1", "SEC2")),
            ('{"msg": "unclosed token=\\\\" , "a": "SEC_VAL", "b"}', ("SEC_VAL",)),
            ('msg="unclosed token=\\\\" , "FIRST", "SECOND"', ("FIRST", "SECOND")),
            ('{"msg": "unclosed token=\\\\" , NaN}', ("NaN",)),
            # 非 RFC 8259 常量、Windows 未闭合路径、Unicode 边界与深层嵌套防 RecursionError
            ('{"msg": "unclosed token=\\\\" , Infinity}', ("Infinity",)),
            ('{"msg": "unclosed token=\\\\" , -Infinity}', ("Infinity",)),
            (r'token=\"C:\NewFolder\secret_file\npassword=\"SEC\"', ("NewFolder", "secret_file", "SEC")),
            (r'token=\"C:\NewFolder\secret_file other="ok" password="SEC"', ("NewFolder", "secret_file", "SEC")),
            ('token="C:\\Temp\\my_secret\npassword="SEC"', ("Temp", "my_secret", "SEC")),
            ('token="C:\\Release\\secret_file\npassword="SEC"', ("Release", "secret_file", "SEC")),
            (r'token=C:\NewFolder\secret_file', ("NewFolder", "secret_file")),
            (r'token="C:\NewFolder\secret_file" other="ok"', ("NewFolder", "secret_file")),
            ('{"msg": "密码pass=\\\\" ,true_VAL"}', ("true_VAL",)),
            ('{"msg": "密码token=\\\\" , "SEC_ITEM"}', ("SEC_ITEM",)),
            ('{"msg": "token=\\\\" , "pa\u017fs": "SEC_ITEM", "broken"}', ("SEC_ITEM",)),
            ('{"a":' * 1500 + '"k\\\\":1' + '}' * 1500, ()),
            ('INFO ' + '{"a":' * 1500 + '"token=\\\\": 1' + '}' * 1500, ()),
        ):
            _res = redact_receipt_value(_inp)
            for _s in _forb:
                self.assertNotIn(_s, _res, f"LEAK {_s!r} in {_res!r} for {_inp!r}")
        from dudu_core.jobs import _KV_SECRET_KEY_RE, _ends_with_secret_key_sep, _make_json_line_validator
        self.assertFalse(_make_json_line_validator("x\n" + "[" * 1500 + ' "a" ' + "]" * 1500)(1508, 1511))
        self.assertIn("ok", redact_receipt_value(r'token="C:\NewFolder\secret_file" other="ok"'))
        for _sfx in (r"a\npass=", r"a\Npass=", "密码pass=", "pa\u017fs=", "api_\u212aey=", "ap\u0131_key=", "ap\u0130_key="):
            _exp = any(
                (_m := _KV_SECRET_KEY_RE.match(_sfx, _idx)) is not None and _m.end() == len(_sfx)
                for _idx in range(len(_sfx))
            )
            self.assertEqual(_ends_with_secret_key_sep(_sfx), _exp, _sfx)
        self.assertEqual(
            json.loads(redact_receipt_value('{"a": "token=\\"UNCLOSED_INNER", "b": "keep_me"}')),
            {"a": 'token="[REDACTED]', "b": "keep_me"},
        )
        self.assertEqual(
            redact_receipt_value('[INFO] {"token=\\\\": "keep_val"}'),
            '[INFO] {"token=[REDACTED]": "keep_val"}',
        )
        self.assertEqual(
            json.loads(redact_receipt_value('{"a": "token=\\\\", "b": "token=\\\\"}')),
            {"a": "token=[REDACTED]", "b": "token=[REDACTED]"},
        )
        self.assertEqual(
            json.loads(redact_receipt_value('{"token=\\\\": "keep_val"}')),
            {"token=[REDACTED]": "keep_val"},
        )
        self.assertEqual(
            json.loads(redact_receipt_value('{"a": "token=val\\\\", "b": 1}')),
            {"a": "token=[REDACTED]", "b": 1},
        )
        self.assertIn("keep_me", redact_receipt_value("bypass=keep_me compass=keep_me_2"))
        t_rd = time.perf_counter()
        redact_receipt_value('\\"' * 50000)
        redact_receipt_value('"' + '\\"' * 50000)
        redact_receipt_value('token=\\"\\n' + '\\\\\\"' * 5000)
        redact_receipt_value('token=\\"\\npassword=a\\n' + "'" * 5000)
        self.assertLess(time.perf_counter() - t_rd, 0.5)
        from dudu_core.permissions import _discover_project_code_meta
        _bfs_p = self.tmp / "bfs_proj"
        _bfs_k = self.tmp / "bfs_kb"
        (_bfs_p / "z_big").mkdir(parents=True, exist_ok=True)
        for _i in range(2100):
            (_bfs_p / "z_big" / f"d{_i:04d}").mkdir(exist_ok=True)
        (_bfs_p / "a_repo" / "sub" / ".git").mkdir(parents=True, exist_ok=True)
        (_bfs_k / "k_repo" / ".git").mkdir(parents=True, exist_ok=True)
        _bfs_meta = _discover_project_code_meta({"paths": {"projects": str(_bfs_p), "knowledge": str(_bfs_k)}})
        self.assertIn(str(_bfs_p / "a_repo" / "sub" / ".git"), _bfs_meta)
        self.assertIn(str(_bfs_k / "k_repo" / ".git"), _bfs_meta)
        self.assertNotIn("LONG_USER_PW_77", redact_receipt_value("https://" + ("u" * 350) + ":LONG_USER_PW_77@example.com/a"))
        t0 = time.perf_counter()
        self.assertNotIn("TrailSec99", redact_receipt_value(("A" * 262144) + " token=TrailSec99"))
        self.assertLess(time.perf_counter() - t0, 0.5)

        # 3) >8MB 日志（含 _tail_text）直接省略原始正文；<=8MB _tail_text 跨 16KB 边界整段脱敏；>256KB receipt.json 直接省略
        big_p = self.tmp / "big_boundary.log"
        sec_ml = "CJK_PREOFF_ML_SECRET_222"
        prefix_sz = 8 * 1024 * 1024 - 1024 * 1024 - 8
        big_p.write_text(("x" * prefix_sz) + f'\n{{"password":\n  "{sec_ml}"}}\n' + ("中" * 400000), encoding="utf-8")
        scrubbed_big = _read_and_redact_log_bytes(big_p)
        self.assertIsNotNone(scrubbed_big)
        self.assertIn("[LOG OMITTED FOR REDACTION SAFETY:", scrubbed_big)
        self.assertNotIn(sec_ml, scrubbed_big)
        tail_big = _tail_text(big_p)
        self.assertIn("[LOG OMITTED FOR REDACTION SAFETY:", tail_big)
        self.assertNotIn(sec_ml, tail_big)

        mid_p = self.tmp / "tail_boundary.log"
        mid_p.write_text(("A" * 10000) + 'password="' + ("B" * 15000) + 'TAIL_BOUNDARY_SECRET_44"', encoding="utf-8")
        self.assertNotIn("TAIL_BOUNDARY_SECRET_44", _tail_text(mid_p))

        scrub_d = self.tmp / "scrub_big_receipt"
        scrub_d.mkdir(parents=True, exist_ok=True)
        big_rcp = scrub_d / "receipt.json"
        big_rcp.write_text('{"padding":"' + ("x" * (270 * 1024)) + '","secret":"BIG_RCP_SECRET_55"}', encoding="utf-8")
        (scrub_d / ".unredacted").write_text("1\n", encoding="utf-8")
        jm_sc = JobManager(self.state, config_override=self.cfg_path, wall_clock=self.clock)
        self.assertTrue(jm_sc._scrub_job_run_dir(scrub_d))
        rcp_after = big_rcp.read_text(encoding="utf-8")
        self.assertIn("[RECEIPT OMITTED FOR REDACTION SAFETY:", rcp_after)
        self.assertNotIn("BIG_RCP_SECRET_55", rcp_after)

        # 4) tasks.complete 仅 commits 非空也正常提权 needs_lead；_ipc_lead_escalate refs=False 严格报 ValueError；回滚排空期不双算并行数
        k = self._make_kernel(dual_lane=False)
        try:
            lead = k.roles.get_lead()["name"]
            t_c = k.tasks.create(owner_role=lead, backend="gemini", text="commits only")
            k.tasks.set_envelope(t_c["id"], make_envelope(status="ok", needs_lead=False, needs_owner=False, summary="done"))
            done_c = k.tasks.complete(t_c["id"], "ok", git_info={"branch": None, "commit": None, "commits": ["abc1234"], "diff_stat": "1"})
            self.assertTrue(done_c["envelope"]["needs_lead"])
            self.assertIn("abc1234", done_c["envelope"]["refs"])
            with self.assertRaises(ValueError):
                k._ipc_lead_escalate(
                    {"summary": "s", "message": "m", "refs": False},
                    {"role": lead, "lead": True, "lane": "bg", "letter_id": "m-1", "run_id": "r-1", "is_owner": False},
                )
            k.mailbox.enqueue(lead, "fg letter", sender="user", lane="fg")
            k.mailbox.enqueue(lead, "bg letter", sender="system", kind="task_summary", lane="bg")
            k.mailbox.claim_next_batch(lead, run_id="r-fg", lane="fg", claimed_lane="fg")
            k.mailbox.claim_next_batch(lead, run_id="r-bg", lane="bg", claimed_lane="bg")
            st_txt = format_status_text(k.roles, k.mailbox, k.tasks, now=self.clock(), cfg={"lead": {"dual_lane": False}})
            self.assertNotIn("2 个并行子会话", st_txt)
            self.assertIn("后台道（回滚排空中）", st_txt)

            # Round 10 严重 #2 回归：waiter 先于 step() 硬超时将对外作业结案为 done 时，审批单不得被误标为 unknown
            k.tools.add_tool("demo-race-out", command=[sys.executable, "-c", "print('ok')"], outward=True, description="race")
            tok_l = k.tokens.issue(role=lead, lead=True, letter_id="m-r", run_id="r-r", pgid=os.getpgid(0))
            p_rc = k._ipc_tool_plan({"name": "demo-race-out", "args": []}, {"role": lead, "lead": True, "letter_id": "m-r", "run_id": "r-r", "token": tok_l})
            aid_rc = p_rc["approval"]["id"]
            apr_rc = k.tools.get_approval(aid_rc)
            apr_rc["job_spec"] = {"title": "clean done race", "timeout_seconds": 1}
            job_rc = k.jobs.submit_from_approval(apr_rc)
            k.tools.mark_approval_launched(aid_rc, job_id=job_rc["id"])
            fin_rc = k.jobs._finalize_job_exit(job_rc["id"], returncode=0)
            if fin_rc is None:
                deadline_rc = time.monotonic() + 3.0
                while time.monotonic() < deadline_rc and (k.jobs.get(job_rc["id"]) or {}).get("status") != "done":
                    time.sleep(0.02)
            done_rc = k.jobs.get(job_rc["id"])
            self.assertEqual(done_rc["status"], "done")
            stale_snap = dict(done_rc, status="running", started_at=self.clock() - 10.0, timeout_seconds=1)
            with mock.patch.object(k.jobs, "_iter_active_unlocked", return_value=[(k.jobs._job_path(job_rc["id"]), stale_snap)]):
                k.jobs.step(now=self.clock())
            self.assertEqual(k.tools.get_approval(aid_rc)["status"], "launched")
        finally:
            k.stop()

    def test_codex_sandbox_no_symlink_writes_and_skill_read_dirs_isolation(self):
        """回归 12-26：技能目录只走 read_dirs 不进 Codex 可写根；codex_sandbox_settings 所有 write 路径无符号链接且拦越权软链。"""
        import re
        import shutil
        from dudu_core.backends import agy as agy_backend, dsh as dsh_backend
        from dudu_core.permissions import _path_has_symlink_component

        # 构造：普通外部目录软链 + 指向模拟 ~/.codex/team-skills 的软链技能目录
        real_ext = self.tmp / "real_skill_ext"
        real_ext.mkdir(parents=True, exist_ok=True)
        (real_ext / "SKILL.md").write_text("# ext\n", encoding="utf-8")
        sym_ext = self.tmp / "sym_skill_ext"
        sym_ext.symlink_to(real_ext)

        fake_home = self.tmp / "fake_home"
        codex_skill_real = fake_home / ".codex" / "team-skills" / "fixing"
        codex_skill_real.mkdir(parents=True, exist_ok=True)
        (codex_skill_real / "SKILL.md").write_text("# fixing\n", encoding="utf-8")
        sym_codex_skill = fake_home / ".agents" / "skills" / "fixing"
        sym_codex_skill.parent.mkdir(parents=True, exist_ok=True)
        sym_codex_skill.symlink_to(codex_skill_real)

        # 带 /tmp 软链前缀的临时路径（macOS 上 /tmp -> /private/tmp），使用 TemporaryDirectory 确保异常不泄漏
        with tempfile.TemporaryDirectory(prefix="dudu-sym-test-", dir="/tmp") as tmp_link_raw:
            tmp_link_dir = Path(tmp_link_raw)
            sym_sock = tmp_link_dir / "role.sock"
            self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(self.state, 0o700)
            media_d = self.state / "media"
            media_d.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(media_d, 0o700)
            (media_d / "ok.png").write_bytes(b"PNG")
            (media_d / "link_proj").symlink_to(self.proj)
            (self.state / "board_token").write_text("SECRET_TOK", encoding="utf-8")
            (media_d / "link_secret").symlink_to(self.state / "board_token")
            # 额外构造各类受保护子路径探针：kb/配置信息/sub、custom_cfg/sub、extra_creds/sub、events/sub、repo/.git/hooks
            kb_sec_sub = self.kb / "配置信息" / "sub"
            kb_sec_sub.mkdir(parents=True, exist_ok=True)
            custom_cfg_dir = self.tmp / "custom_cfg"
            custom_cfg_dir.mkdir(parents=True, exist_ok=True)
            custom_cfg_p = custom_cfg_dir / "config.json"
            custom_cfg_p.write_text("{}", encoding="utf-8")
            custom_cfg_sub = custom_cfg_dir / "sub"
            custom_cfg_sub.mkdir(parents=True, exist_ok=True)
            extra_cred_dir = self.tmp / "creds"
            extra_cred_sub = extra_cred_dir / "sub"
            extra_cred_sub.mkdir(parents=True, exist_ok=True)
            ev_sub = self.tmp / "events" / "sub"
            ev_sub.mkdir(parents=True, exist_ok=True)
            repo_d = self.tmp / "demo_repo"
            repo_hooks = repo_d / ".git" / "hooks"
            repo_hooks.mkdir(parents=True, exist_ok=True)
            def _parse_fs(settings_list):
                pl = next(item for item in settings_list if item.startswith("permissions.dudu.filesystem="))
                return {
                    json.loads(kr): json.loads(vr)
                    for kr, vr in re.findall(r'("(?:\\.|[^"\\])*")=("(?:\\.|[^"\\])*")', pl.split("=", 1)[1])
                }

            with mock.patch("pathlib.Path.home", return_value=fake_home), mock.patch.dict(os.environ, {"TMPDIR": str(tmp_link_dir)}):
                cs = codex_sandbox_settings(
                    "workspace-write",
                    cfg={"paths": {"knowledge": str(self.kb), "projects": str(self.proj)}, "gitlab": {"pat_file": str(extra_cred_dir)}},
                    state_base=self.state, config_override=custom_cfg_p,
                    cwd=self.tmp, repo=repo_d,
                    writable_roots=[sym_ext, sym_codex_skill, media_d, kb_sec_sub, custom_cfg_sub, extra_cred_sub, ev_sub, repo_hooks, self.tmp],
                    extra_write_deny=(self.tmp / "events",),
                    lead=True, role_socket=sym_sock,
                )
            fs_map = _parse_fs(cs)
            write_keys = [k for k, v in fs_map.items() if v == "write"]
            self.assertTrue(write_keys, "至少应存在合法可写目录")
            for wk in write_keys:
                self.assertFalse(_path_has_symlink_component(Path(wk)), f"write 路径不得含符号链接组件：{wk}")
            # 软链指向模拟 ~/.codex 的目录及全部受保护子路径绝不可提权为 write
            self.assertNotIn(str(sym_codex_skill), write_keys)
            self.assertNotIn(str(codex_skill_real.resolve()), write_keys)
            self.assertEqual(fs_map.get(str((fake_home / ".codex").resolve())), "read")
            for bad_sub in (kb_sec_sub, custom_cfg_sub, extra_cred_sub, ev_sub, repo_hooks):
                self.assertNotIn(str(bad_sub.resolve()), write_keys, f"受保护子路径不得标为 write：{bad_sub}")
            # state_dir/media 仅获受控只读放行；media 内软链仅封禁软链路径本身，不连带封禁 self.proj
            self.assertNotIn(str(media_d.resolve()), write_keys)
            self.assertEqual(fs_map.get(str(media_d.resolve())), "read")
            self.assertEqual(fs_map.get(str(media_d.resolve() / "link_proj")), "deny")
            self.assertEqual(fs_map.get(str(self.proj.resolve())), "write")
            # config_override 位于 ~/.config/dudu-core 且 kb 在其子目录时，backups 绝不提权 write（无 cdir_anc 豁免）
            prot_cfg_dir = fake_home / ".config" / "dudu-core"
            prot_cfg_dir.mkdir(parents=True, exist_ok=True)
            prot_cfg_p = prot_cfg_dir / "config.json"
            prot_cfg_p.write_text("{}", encoding="utf-8")
            prot_backups = prot_cfg_dir / "backups"
            prot_backups.mkdir(parents=True, exist_ok=True)
            prot_kb = prot_cfg_dir / "kb"
            prot_kb.mkdir(parents=True, exist_ok=True)
            with mock.patch("pathlib.Path.home", return_value=fake_home):
                cs_pc = codex_sandbox_settings(
                    "workspace-write",
                    cfg={"paths": {"knowledge": str(prot_kb), "projects": str(self.proj)}},
                    state_base=self.state, config_override=prot_cfg_p,
                    cwd=self.tmp, writable_roots=[prot_backups, self.tmp],
                )
            self.assertNotIn(str(prot_backups.resolve()), [k for k, v in _parse_fs(cs_pc).items() if v == "write"])
            # state_dir 组可写（0o775）时拒绝放行 media
            os.chmod(self.state, 0o775)
            try:
                cs_gw = codex_sandbox_settings(
                    "workspace-write",
                    cfg={"paths": {"knowledge": str(self.kb), "projects": str(self.proj)}},
                    state_base=self.state, config_override=self.cfg_path,
                    cwd=self.tmp, writable_roots=[media_d, self.tmp], lead=True,
                )
                self.assertNotEqual(_parse_fs(cs_gw).get(str(media_d.resolve())), "read")
            finally:
                os.chmod(self.state, 0o700)
            # 非软链 role_socket 落在 ~/.codex 内、DUDU_SOCKET 指向受保护目录、以及多层嵌套 socket_dir 均不得放行
            evil_sock = fake_home / ".codex" / "evil.sock"
            ssh_sock = fake_home / ".ssh" / "agent.sock"
            from dudu_core.paths import socket_dir
            nested_sock = socket_dir() / "a" / "b" / "nested.sock"
            top_sock = fake_home / "top.sock"
            for bad_sock, env_sock in (
                (evil_sock, ""), (evil_sock, str(evil_sock)), (ssh_sock, str(ssh_sock)),
                (nested_sock, ""), (socket_dir(), ""), (socket_dir(), "   "), (top_sock, str(top_sock)),
            ):
                with mock.patch("pathlib.Path.home", return_value=fake_home), mock.patch.dict(os.environ, {"DUDU_SOCKET": env_sock}, clear=False):
                    cs_es = codex_sandbox_settings(
                        "read-only",
                        cfg={"paths": {"knowledge": str(self.kb), "projects": str(self.proj)}},
                        state_base=self.state, config_override=self.cfg_path,
                        network=False, role_socket=bad_sock,
                    )
                self.assertNotIn(str(bad_sock.resolve()), [k for k, v in _parse_fs(cs_es).items() if v == "write"], msg=f"bad_sock={bad_sock}, env={env_sock}")
                self.assertFalse(any("unix_sockets=" in item and bad_sock.name in item for item in cs_es), msg=f"unix_sockets leaked {bad_sock}")
            # 普通外部软链被规范化为真实路径
            self.assertNotIn(str(sym_ext), write_keys)
            self.assertIn(str(real_ext.resolve()), write_keys)
            # role_socket 被规范化到真实 /private/tmp/... 路径
            self.assertNotIn(str(sym_sock), write_keys)
            self.assertIn(str(sym_sock.resolve()), write_keys)

            # 验证 Runner.run_letter：技能目录仅通过 read_dirs 传出，不进 add_dirs
            k = self._make_kernel(dual_lane=False)
            try:
                lead = k.roles.get_lead()
                k.skills.add_skill("fixing-ext", str(sym_ext / "SKILL.md"))
                k.roles.set_role(lead["name"], backend="codex", skills=["fixing-ext"])
                lt = k.mailbox.enqueue(lead["name"], "测试技能只读隔离", sender="user")
                with mock.patch.object(k.runner, "_invoke_backend", return_value={"ok": True, "text": "ok", "session": "s1", "usage": {}}) as minv:
                    res = k.runner.run_letter(lead["name"], lt)
                self.assertTrue(res["ok"])
                kw = minv.call_args.kwargs
                self.assertNotIn(str(sym_ext), [str(p) for p in kw["add_dirs"]])
                self.assertNotIn(str(real_ext.resolve()), [str(p) for p in kw["add_dirs"]])
                self.assertIn(str(real_ext.resolve()), [str(Path(p).resolve()) for p in kw["read_dirs"]])
            finally:
                k.stop()

            # 验证 agy 与 dsh 非任务会话仍通过 --add-dir 拿到 read_dirs；并用独立目录验证禁控制符/元字符（避免 dict.fromkeys 去重假绿）
            ext_nl = self.tmp / "ext_nl"
            ext_nl.mkdir(parents=True, exist_ok=True)
            ext_meta = self.tmp / "ext(meta)"
            ext_meta.mkdir(parents=True, exist_ok=True)
            ext_tab_tgt = self.tmp / "ext\ttab"
            ext_tab_tgt.mkdir(parents=True, exist_ok=True)
            sym_tab = self.tmp / "sym_tab"
            sym_tab.symlink_to(ext_tab_tgt)

            fake_agy = self.tmp / "fake_agy.py"
            fake_agy.write_text("#!/usr/bin/python3\nimport json, sys\nprint(json.dumps({'argv': sys.argv[1:]}))\n", encoding="utf-8")
            fake_agy.chmod(0o700)
            captured_agy = {}

            def _fake_exec_agy(argv, **kwargs):
                captured_agy["argv"] = list(argv)
                return {"ok": True, "text": "ok", "session": "g1", "model": "gemini-4-neon-medium", "usage": {}}

            with mock.patch.object(agy_backend, "exec_backend", side_effect=_fake_exec_agy), mock.patch.object(agy_backend, "resolve_binary", return_value=str(fake_agy)):
                agy_backend.run(
                    "hi", backend="gemini", cwd=str(self.tmp),
                    read_dirs=("/tmp/" + "a" * 300, str(ext_nl) + "\n", str(ext_meta), str(real_ext), str(Path.home() / ".ssh")),
                    cfg={"paths": {"knowledge": str(self.kb), "projects": str(self.proj)}},
                    state_base=self.state, config_override=self.cfg_path,
                )
            agy_dirs = [captured_agy["argv"][i + 1] for i, a in enumerate(captured_agy["argv"]) if a == "--add-dir" and i + 1 < len(captured_agy["argv"])]
            self.assertIn(str(real_ext.resolve()), agy_dirs)
            self.assertNotIn(str(ext_nl.resolve()), agy_dirs)
            self.assertNotIn(str(ext_meta.resolve()), agy_dirs)
            self.assertNotIn(str((Path.home() / ".ssh").resolve()), agy_dirs)

            captured_agy_sb = {}

            def _fake_exec_agy_sb(argv, **kwargs):
                captured_agy_sb["argv"] = list(argv)
                sp = argv[argv.index("--settings") + 1]
                captured_agy_sb["settings"] = json.loads(Path(sp).read_text(encoding="utf-8"))
                return {"ok": True, "text": "ok", "session": "g2", "model": "gemini-4-neon-medium", "usage": {}}

            with mock.patch.object(agy_backend, "exec_backend", side_effect=_fake_exec_agy_sb), mock.patch.object(agy_backend, "resolve_binary", return_value=str(fake_agy)):
                agy_backend.run(
                    "hi", backend="gemini", cwd=str(self.tmp), lead=True,
                    read_dirs=(str(ext_nl) + "\n", str(ext_meta), str(real_ext), str(Path.home() / ".ssh")),
                    cfg={"paths": {"knowledge": str(self.kb), "projects": str(self.proj)}, "agy": {"sandbox_lead": True}},
                    state_base=self.state, config_override=self.cfg_path,
                )
            agy_sb_dirs = [captured_agy_sb["argv"][i + 1] for i, a in enumerate(captured_agy_sb["argv"]) if a == "--add-dir" and i + 1 < len(captured_agy_sb["argv"])]
            agy_sb_allows = captured_agy_sb["settings"]["permissions"]["allow"]
            self.assertNotIn(str(real_ext.resolve()), agy_sb_dirs)
            self.assertIn(f"read_file({real_ext.resolve()})", agy_sb_allows)
            self.assertNotIn(f"read_file({ext_nl.resolve()})", agy_sb_allows)
            self.assertNotIn(f"read_file({ext_meta.resolve()})", agy_sb_allows)
            self.assertNotIn(f"read_file({(Path.home() / '.ssh').resolve()})", agy_sb_allows)

            captured_dsh = {}

            def _fake_exec_dsh(argv, **kwargs):
                captured_dsh["argv"] = list(argv)
                return {"ok": True, "text": "ok", "session": "d1", "model": "deepseek-v4.1-flash-1214", "usage": {}}

            with mock.patch.object(dsh_backend, "exec_backend", side_effect=_fake_exec_dsh), mock.patch.object(dsh_backend, "resolve_binary", return_value=str(fake_agy)):
                dsh_backend.run(
                    "hi", backend="deepseek", cwd=str(self.tmp),
                    read_dirs=("/tmp/" + "a" * 300, str(ext_nl) + "\n", str(sym_tab), str(real_ext), str(Path.home() / ".ssh")),
                    cfg={"paths": {"knowledge": str(self.kb), "projects": str(self.proj)}},
                    state_base=self.state, config_override=self.cfg_path,
                )
            dsh_dirs = [captured_dsh["argv"][i + 1] for i, a in enumerate(captured_dsh["argv"]) if a == "--add-dir" and i + 1 < len(captured_dsh["argv"])]
            self.assertIn(str(real_ext.resolve()), dsh_dirs)
            self.assertNotIn(str(ext_nl.resolve()), dsh_dirs)
            self.assertNotIn(str(sym_tab), dsh_dirs)
            self.assertNotIn(str(ext_tab_tgt.resolve()), dsh_dirs)
            self.assertNotIn(str((Path.home() / ".ssh").resolve()), dsh_dirs)

            # 真实 codex CLI 沙箱启动与读写边界校验（含 link_secret_r 读拒与 self.proj 可写）
            codex_bin = shutil.which("codex")
            if codex_bin:
                real_cs = codex_sandbox_settings(
                    "workspace-write",
                    cfg={"paths": {"knowledge": str(self.kb), "projects": str(self.proj)}},
                    state_base=self.state, config_override=self.cfg_path,
                    cwd=self.tmp, writable_roots=[self.tmp, sym_ext, media_d], lead=True, role_socket=sym_sock,
                )
                c_args = [a for item in real_cs for a in ("-c", item)]
                probe_py = (
                    "import json\n"
                    "out = {}\n"
                    f"for k, p in [('media_r', {str(media_d / 'ok.png')!r}), ('link_secret_r', {str(media_d / 'link_secret')!r}), ('tmp_w', {str(self.tmp / 'ok_w.txt')!r}), ('proj_w', {str(self.proj / 'proj_ok.txt')!r}), ('media_w', {str(media_d / 'pwn.txt')!r}), ('kb_sec_w', {str(kb_sec_sub / 'pwn.txt')!r})]:\n"
                    "    try:\n"
                    "        if k.endswith('_r'):\n"
                    "            out[k] = open(p, 'rb').read(3) == b'PNG'\n"
                    "        else:\n"
                    "            open(p, 'w').write('x'); out[k] = 'WROTE'\n"
                    "    except OSError:\n"
                    "        out[k] = 'DENIED'\n"
                    "print(json.dumps(out))\n"
                )
                proc = subprocess.run(
                    [codex_bin, "sandbox", "-P", "dudu", *c_args, "-C", str(self.tmp), "--", sys.executable, "-c", probe_py],
                    capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)
                res_sb = json.loads(proc.stdout.strip())
                self.assertEqual(res_sb, {"media_r": True, "link_secret_r": "DENIED", "tmp_w": "WROTE", "proj_w": "WROTE", "media_w": "DENIED", "kb_sec_w": "DENIED"})

    def test_transient_tls_error_retries_once_preserving_session_before_fallback(self):
        """回归 12-26：仅精确瞬时 TLS 记录层异常判上游流连接中断；永久证书错误与 stdout 污染日志不误重试；主理与任务会话先保会话重试 1 次。"""
        noisy_stdout = json.dumps({"event": "step_update", "step_update": {"text": "讨论磁盘存储空间与上下文 " * 200}})
        tls_stderr = (
            "error: Unable to establish a secure connection due to a TLS certificate error. "
            "Check your network proxy or system certificate settings.\n"
            'AGY_ERROR: {"short_error":"Post \\"https://example.invalid\\": tls: received record with version 0 when expecting version 303","status":"UNKNOWN"}'
        )
        parsed = agy_backend.parse_output(noisy_stdout, tls_stderr, 3, session="sess-keep-1", model="gemini-4-neon-medium")
        self.assertFalse(parsed["ok"])
        self.assertEqual(parsed["error_reason"], "上游流连接中断")

        # 永久证书错误及复合 error 帧必须不被判为上游流连接中断
        for perm_err in (
            "error: Unable to establish a secure connection due to a TLS certificate error. x509: certificate has expired or is not yet valid",
            "SSL_ERROR_BAD_CERT_DOMAIN: certificate is valid for evil.example, not api.example.com",
            "ssl_error: unknown certificate authority",
            "error: Unable to establish a secure connection: certificate signed by unknown authority",
            "tls: received record with version 0; x509: certificate signed by unknown authority",
            "connection reset: DEPTH_ZERO_SELF_SIGNED_CERT",
            "stream closed: ERR_CERT_AUTHORITY_INVALID",
            "connection reset: ERR_CERT_AUTHORITY_INVALID",
            "connection reset: ERR_CERT_REVOKED",
            "connection reset: CERT_HAS_EXPIRED",
            "connection reset: ERR_CERT_DATE_INVALID",
            "connection reset: ERR_CERT_COMMON_NAME_INVALID",
            "connection reset: UNABLE_TO_VERIFY_LEAF_SIGNATURE",
            "connection reset: CERT_NOT_YET_VALID",
            "connection reset: UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
            "connection reset: SSL_CERTIFICATE_VERIFY_FAILED",
            "connection reset: ERR_CERT_INVALID",
            "connection reset: ERR_TLS_CERT_ALTNAME_INVALID",
            "connection reset: HOSTNAME_MISMATCH",
            "connection reset: tls: certificate expired",
            "connection reset: tlsv1 alert unknown ca",
            "connection reset: tls: bad certificate",
            "connection reset: failed to verify certificate",
        ):
            p_perm = agy_backend.parse_output("", perm_err, 3, session="sess-keep-1", model="gemini-4-neon-medium")
            self.assertNotEqual(p_perm["error_reason"], "上游流连接中断", f"永久证书错误不应误重试：{perm_err}")
        combo_frame = json.dumps({"event": "error", "error": "connection reset", "message": "x509: certificate has expired"})
        p_combo = agy_backend.parse_output(combo_frame, "", 3, session="sess-keep-1", model="gemini-4-neon-medium")
        self.assertNotEqual(p_combo["error_reason"], "上游流连接中断")
        # dict 型 error 帧与 result.error（含 details / description / 裸状态码 code + message / 超深嵌套防 RecursionError）
        d_frame = json.dumps({"event": "error", "error": {"message": "x509: certificate has expired"}})
        self.assertNotEqual(agy_backend.parse_output(d_frame, "connection reset", 3, model="m")["error_reason"], "上游流连接中断")
        d_det = json.dumps({"event": "error", "error": {"error": "connection reset", "details": [{"reason": "x509: certificate has expired"}]}})
        self.assertNotEqual(agy_backend.parse_output(d_det, "", 3, model="m")["error_reason"], "上游流连接中断")
        d_desc = json.dumps({"event": "error", "error": {"code": 500, "description": "x509: certificate has expired"}})
        self.assertNotEqual(agy_backend.parse_output(d_desc, "connection reset", 3, model="m")["error_reason"], "上游流连接中断")
        d_res = json.dumps({"event": "result", "result": {"status": "ERROR", "error": {"message": "x509: certificate has expired"}}})
        self.assertNotEqual(agy_backend.parse_output(d_res, "connection reset", 3, model="m")["error_reason"], "上游流连接中断")
        for obj401 in ({"code": 401, "message": "access denied"}, {"code": 401, "message": "connection reset"}):
            self.assertEqual(agy_backend.parse_output(json.dumps({"event": "error", "error": obj401}), "", 1, model="m")["error_reason"], "认证失败")
        for obj429 in ({"code": 429, "message": "slow down"}, {"code": 429, "message": "http2: client connection lost"}):
            self.assertEqual(agy_backend.parse_output(json.dumps({"event": "error", "error": obj429}), "", 1, model="m")["error_reason"], "限流")
        deep_d = {"leaf": "ok"}
        for _ in range(1200):
            deep_d = {"u": deep_d}
        self.assertEqual(agy_backend._extract_err_texts(deep_d), [])
        # Unicode 上标数字与非 ASCII/前导零数字不得崩溃或误归一化；顶层同级错误字段不漏判且不误采 response 正文；24 键自环快速收敛
        self.assertEqual(
            agy_backend.parse_output(json.dumps({"event": "error", "error": {"code": "²", "message": "oops"}}, ensure_ascii=False), "", 1, model="m")["error_reason"],
            "进程异常退出",
        )
        for non_ascii_code in ("٤٠١", "00401", "9" * 5000):
            self.assertNotIn("HTTP 401", agy_backend._extract_err_texts({"code": non_ascii_code}))
        for flat_obj in (
            {"event": "error", "error": "connection reset", "details": [{"reason": "x509: certificate has expired"}]},
            {"event": "error", "error": "connection reset", "description": "x509: certificate has expired"},
            {"event": "error", "error": "connection reset", "cause": "x509: certificate has expired"},
            {"event": "result", "result": {"status": "ERROR", "error": "connection reset", "details": [{"reason": "x509: certificate has expired"}]}},
        ):
            self.assertNotEqual(agy_backend.parse_output(json.dumps(flat_obj), "", 3, model="m")["error_reason"], "上游流连接中断", msg=str(flat_obj))
        for flat_401 in (
            {"event": "error", "code": 401, "message": "connection reset"},
            {"event": "result", "result": {"status": "ERROR", "code": 401, "error": "connection reset"}},
            {"event": "result", "code": 401, "result": {"status": "ERROR", "error": "connection reset"}},
        ):
            self.assertEqual(agy_backend.parse_output(json.dumps(flat_401), "", 3, model="m")["error_reason"], "认证失败", msg=str(flat_401))
        # response / conversation_id / usage 在错误返回时不得被误采信
        resp_only = {
            "event": "result",
            "result": {
                "status": "ERROR", "error": "connection reset",
                "conversation_id": "x509-HTTP-401",
                "usage": {"note": "x509: certificate has expired HTTP 401"},
                "response": "user text: x509: certificate has expired HTTP 401",
            },
        }
        self.assertEqual(agy_backend.parse_output(json.dumps(resp_only), "", 3, model="m")["error_reason"], "上游流连接中断")
        cyc = {}
        for i in range(24):
            cyc[f"k{i}"] = cyc
        t0 = time.monotonic()
        self.assertEqual(agy_backend._extract_err_texts(cyc), [])
        self.assertLess(time.monotonic() - t0, 0.2)
        big_case = {f"p{i}": i for i in range(25)}
        big_case["DETAILS"] = "x509: certificate has expired"
        self.assertIn("x509: certificate has expired", agy_backend._extract_err_texts(big_case))
        # 双队列优先 BFS 防饿死与概念去重防挤占回归用例（含 15 个非优先兄弟 dict 与纯大小写变体）
        wide_errors = [{"f" + str(j): f"v{j}" for j in range(16)} for _ in range(8)]
        wide_meta = {f"m{j}": [f"v{i}" for i in range(8)] for j in range(18)}
        wide_d0 = {f"d{j}": [f"v{i}" for i in range(6)] for j in range(20)}
        dup_msgs = {("M" if i % 2 else "m") + "essage" + ("" if i == 0 else " " * i): "noise" for i in range(40)}
        dup_msgs["details"] = [{"reason": "x509: certificate has expired"}]
        pure_case_msgs = {"".join(ch.upper() if (i >> b) & 1 else ch for b, ch in enumerate("message")): "noise" for i in range(40)}
        pure_case_msgs["details"] = [{"reason": "x509: certificate has expired"}]
        wide_siblings = {f"n{i}": {f"c{j}": "x" for j in range(24)} for i in range(15)}
        for starve_obj in (
            {"event": "error", "error": {"error": "connection reset", "errors": wide_errors, "details": [{"reason": "x509: certificate has expired"}]}},
            {"event": "error", "error": {"error": "connection reset", "meta": wide_meta, "cause": "x509: certificate has expired"}},
            {"event": "error", "error": {"error": "connection reset", "details": [wide_d0, {"reason": "x509: certificate has expired"}]}},
            {"event": "error", "error": {"error": "connection reset", **dup_msgs}},
            {"event": "error", "error": {"error": "connection reset", **pure_case_msgs}},
            {"event": "error", "error": {"error": "connection reset", "details": [{"reason": "x509: certificate has expired"}], **wide_siblings}},
        ):
            self.assertIn("x509: certificate has expired", agy_backend._extract_top_obj_err_texts(starve_obj))
            self.assertNotEqual(agy_backend.parse_output(json.dumps(starve_obj), "", 3, model="m")["error_reason"], "上游流连接中断")
        # 24 键含 dup_prio（code + CODE）不得重复入队挤掉第 24 位 target
        dup_slot = {"error": "connection reset", "code": "noise", "CODE": "noise2"}
        for j in range(20):
            dup_slot[f"x{j}"] = "n"
        dup_slot["target"] = "x509: certificate has expired"
        self.assertIn("x509: certificate has expired", agy_backend._extract_err_texts(dup_slot))
        # 双向互不饿死：>300 个深层优先节点不得饿死同级未知非优先标量/列表及标准 error_description/errors
        deep_prio_12 = {pk: "noise" for pk in agy_backend._PRIORITY_ERR_KEYS[:12]}
        wide_prio_details = [{"code": "E", "detail": [dict(deep_prio_12) for _ in range(3)]} for _ in range(8)]
        rev_hint = {"event": "error", "error": {"error": "connection reset", "details": wide_prio_details, "custom_hint": "x509: certificate has expired"}}
        self.assertIn("x509: certificate has expired", agy_backend._extract_top_obj_err_texts(rev_hint))
        self.assertNotEqual(agy_backend.parse_output(json.dumps(rev_hint), "", 3, model="m")["error_reason"], "上游流连接中断")
        rev_list = {"event": "error", "error": {"error": "connection reset", "details": wide_prio_details, "custom_list": [{"code": 401, "reason": "x509: certificate has expired"}]}}
        rev_list_txts = agy_backend._extract_top_obj_err_texts(rev_list)
        self.assertIn("HTTP 401", rev_list_txts)
        self.assertIn("x509: certificate has expired", rev_list_txts)
        self.assertEqual(agy_backend.parse_output(json.dumps(rev_list), "", 3, model="m")["error_reason"], "认证失败")
        rev_oauth = {"event": "error", "error": {"error": "connection reset", "details": wide_prio_details, "error_description": "x509: certificate has expired", "errors": [{"code": 401, "reason": "x509: certificate has expired"}]}}
        rev_oauth_txts = agy_backend._extract_top_obj_err_texts(rev_oauth)
        self.assertIn("HTTP 401", rev_oauth_txts)
        self.assertIn("x509: certificate has expired", rev_oauth_txts)
        self.assertEqual(agy_backend.parse_output(json.dumps(rev_oauth), "", 3, model="m")["error_reason"], "认证失败")
        # 逐层分桶 BFS 混合负载回归（meta/d0/details/errors + custom_list + 非优先饱和 rev_oauth + 浅层 errors 与深度 4 details）
        for mixed_obj, expect_x509 in (
            ({"event": "error", "error": {"error": "connection reset", "meta": wide_meta, "custom_list": [{"code": 401, "reason": "x509: certificate has expired"}]}}, True),
            ({"event": "error", "error": {"error": "connection reset", "details": [wide_d0, {"reason": "x509: certificate has expired"}], "custom_list": [{"code": 401}]}}, True),
            ({"event": "error", "error": {"error": "connection reset", "details": [{f"x{j}": "noise" for j in range(20)} for _ in range(8)], "custom_list": [{"code": 401, "reason": "x509: certificate has expired"}]}}, True),
            ({"event": "error", "error": {"error": "connection reset", "details": [{f"x{j}": "noise" for j in range(20)} for _ in range(8)], "errors": [{f"e{j}": "noise" for j in range(20)} for _ in range(8)], "custom_list": [{"code": 401, "reason": "x509: certificate has expired"}]}}, True),
        ):
            m_txts = agy_backend._extract_top_obj_err_texts(mixed_obj)
            self.assertIn("HTTP 401", m_txts)
            if expect_x509:
                self.assertIn("x509: certificate has expired", m_txts)
            self.assertEqual(agy_backend.parse_output(json.dumps(mixed_obj), "", 3, model="m")["error_reason"], "认证失败")
        sat_leaf = dict(deep_prio_12, **{f"noise{j}": "n" for j in range(12)})
        sat_details = [{"code": "E", "detail": [dict(sat_leaf) for _ in range(3)]} for _ in range(8)]
        sat_siblings = {f"s{i}": {f"c{j}": "n" for j in range(24)} for i in range(22)}
        rev_oauth_sat = {
            "event": "error",
            "error": {
                "error": "connection reset",
                "details": sat_details,
                "error_description": "x509: certificate has expired",
                "errors": [{"code": 401, "reason": "x509: certificate has expired"}],
                **sat_siblings,
            },
        }
        sat_txts = agy_backend._extract_top_obj_err_texts(rev_oauth_sat)
        self.assertIn("HTTP 401", sat_txts)
        self.assertIn("x509: certificate has expired", sat_txts)
        self.assertEqual(agy_backend.parse_output(json.dumps(rev_oauth_sat), "", 3, model="m")["error_reason"], "认证失败")
        shallow_err_vs_d4_details = {
            "event": "error",
            "error": {
                "error": "connection reset",
                "errors": [dict(deep_prio_12) for _ in range(8)],
                "details": [{"code": "E", "detail": [{"reason": "x509: certificate has expired"}]}],
            },
        }
        self.assertIn("x509: certificate has expired", agy_backend._extract_top_obj_err_texts(shallow_err_vs_d4_details))
        # _ordered_dict_keys limit < len(head) 严格截断；菱形 DAG 精确去重返回 1 份
        all_prio = {pk: i for i, pk in enumerate(agy_backend._PRIORITY_ERR_KEYS)}
        self.assertEqual(len(agy_backend._ordered_dict_keys(all_prio, limit=5, priority_only=False)), 5)
        leaf_d = {"reason": "x509: certificate has expired"}
        for _ in range(4):
            leaf_d = {"detail": leaf_d, "cause": leaf_d}
        self.assertEqual(agy_backend._extract_err_texts(leaf_d), ["x509: certificate has expired"])
        for extra_perm in (
            "connection reset: tlsv1 alert bad certificate",
            "connection reset: tlsv1 alert certificate_expired",
            "connection reset: tlsv1 alert certificate unknown",
            "connection reset: tlsv13 alert certificate required",
            "connection reset: tls: unsupported certificate",
            "connection reset: tls: certificate unknown",
            "connection reset: tls: unknown_certificate",
            "connection reset: tls: expired certificate",
            "connection reset: sslv3 alert bad certificate",
            "connection reset: tls: unknown certificate",
            "connection reset: unable to verify the first certificate",
            "connection reset: CERT_UNTRUSTED",
            "connection reset: ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN",
        ):
            self.assertNotEqual(agy_backend.parse_output("", extra_perm, 3, model="m")["error_reason"], "上游流连接中断", msg=extra_perm)

        # stdout 含用户粘贴的伪造 tls 日志时不得污染错误分类
        spoof_stdout = "\n".join([
            json.dumps({"event": "step_update", "step_update": {"text": "user pasted: tls: received record with version 0 when expecting version 303"}}),
            json.dumps({"event": "result", "result": {"status": "ERROR", "conversation_id": "s1"}}),
        ])
        for se in ("", "exit status 1"):
            p_sp = agy_backend.parse_output(spoof_stdout, se, 1, session="s1", model="gemini-4-neon-medium")
            self.assertEqual(p_sp["error_reason"], "进程异常退出")

        k = self._make_kernel(dual_lane=False)
        try:
            lead = k.roles.get_lead()
            k.roles.set_role(lead["name"], backend="gemini", model="gemini-4-neon-medium", effort="medium", fallback=["gemini", "codex"])
            k.roles.update_session(
                lead["name"], expected_backend="gemini", expected_generation=k.roles.get_lead()["generation"],
                session="sess-keep-1", session_rounds=2, context_ratio=0.1,
            )
            gen_before = k.roles.get_lead()["generation"]

            # 1) 第一次 TLS 失败 -> 同底座保留 sess-keep-1 重试成功，不切 codex、generation 不变
            lt1 = k.mailbox.enqueue(lead["name"], "第 1 次瞬时 TLS", sender="user")
            calls1 = []

            def _inv_retry_ok(backend, *a, **kw):
                calls1.append((backend, kw.get("session")))
                if len(calls1) == 1:
                    return {"ok": False, "text": "", "session": "sess-keep-1", "model": "gemini-4-neon-medium", "usage": {}, "error_kind": "unavailable", "error_reason": "上游流连接中断"}
                return {"ok": True, "text": "恢复正常", "session": "sess-keep-1", "model": "gemini-4-neon-medium", "usage": {}}

            with mock.patch.object(k.runner, "_invoke_backend", side_effect=_inv_retry_ok):
                r1 = k.runner.run_letter(lead["name"], lt1)
            self.assertTrue(r1["ok"])
            self.assertEqual(calls1, [("gemini", "sess-keep-1"), ("gemini", "sess-keep-1")])
            self.assertEqual(k.roles.get_lead()["backend"], "gemini")
            self.assertEqual(k.roles.get_lead()["generation"], gen_before)

            # 2) 连续 2 次 TLS 失败 -> 第 2 次后正常切到 codex
            lt2 = k.mailbox.enqueue(lead["name"], "连续两次 TLS 失败", sender="user")
            calls2 = []

            def _inv_retry_then_fb(backend, *a, **kw):
                calls2.append((backend, kw.get("session")))
                if backend == "gemini":
                    return {"ok": False, "text": "", "session": "sess-keep-1", "model": "gemini-4-neon-medium", "usage": {}, "error_kind": "unavailable", "error_reason": "上游流连接中断"}
                return {"ok": True, "text": "已切备用", "session": "cx-1", "model": "gpt-6.2-sol", "usage": {}}

            with mock.patch.object(k.runner, "_invoke_backend", side_effect=_inv_retry_then_fb):
                r2 = k.runner.run_letter(lead["name"], lt2)
            self.assertTrue(r2["ok"])
            self.assertEqual(calls2, [("gemini", "sess-keep-1"), ("gemini", "sess-keep-1"), ("codex", None)])
            self.assertEqual(k.roles.get_lead()["backend"], "codex")

            # 3) run_task 同样先同底座重试 1 次并保持进入本轮时的 session 不变（避免脏 session 污染 CLI -r）
            t1 = k.tasks.create(owner_role=lead["name"], backend="gemini", text="task tls retry")
            t1["fallback"] = ["codex"]
            tcalls = []

            def _inv_task_retry_ok(backend, *a, **kw):
                tcalls.append((backend, kw.get("session")))
                if len(tcalls) == 1:
                    return {"ok": False, "text": "", "session": "ts-1", "model": "gemini-4-neon-medium", "usage": {}, "error_kind": "unavailable", "error_reason": "上游流连接中断"}
                return {"ok": True, "text": "task ok", "session": "ts-1", "model": "gemini-4-neon-medium", "usage": {}}

            with mock.patch.object(k.runner, "_invoke_backend", side_effect=_inv_task_retry_ok):
                rt = k.runner.run_task(t1)
            self.assertTrue(rt["ok"])
            self.assertEqual(tcalls, [("gemini", None), ("gemini", None)])

            t1b = k.tasks.create(owner_role=lead["name"], backend="gemini", text="task tls retry keep session")
            t1b["session"] = "ts-keep"
            t1b["fallback"] = ["codex"]
            tcalls_b = []

            def _inv_task_keep_ok(backend, *a, **kw):
                tcalls_b.append((backend, kw.get("session")))
                if len(tcalls_b) == 1:
                    return {"ok": False, "text": "", "session": "-evil", "model": "gemini-4-neon-medium", "usage": {}, "error_kind": "unavailable", "error_reason": "上游流连接中断"}
                return {"ok": True, "text": "task ok", "session": "ts-keep", "model": "gemini-4-neon-medium", "usage": {}}

            with mock.patch.object(k.runner, "_invoke_backend", side_effect=_inv_task_keep_ok):
                rtb = k.runner.run_task(t1b)
            self.assertTrue(rtb["ok"])
            self.assertEqual(tcalls_b, [("gemini", "ts-keep"), ("gemini", "ts-keep")])

            t2 = k.tasks.create(owner_role=lead["name"], backend="gemini", text="task tls fallback")
            t2["fallback"] = ["codex"]
            tcalls2 = []

            def _inv_task_retry_then_fb(backend, *a, **kw):
                tcalls2.append(backend)
                if backend == "gemini":
                    return {"ok": False, "text": "", "session": "ts-2", "model": "gemini-4-neon-medium", "usage": {}, "error_kind": "unavailable", "error_reason": "上游流连接中断"}
                return {"ok": True, "text": "task fb ok", "session": "cx-t2", "model": "gpt-6.2-sol", "usage": {}}

            with mock.patch.object(k.runner, "_invoke_backend", side_effect=_inv_task_retry_then_fb):
                rt2 = k.runner.run_task(t2)
            self.assertTrue(rt2["ok"])
            self.assertEqual(tcalls2, ["gemini", "gemini", "codex"])
        finally:
            k.stop()


if __name__ == "__main__":
    unittest.main()
