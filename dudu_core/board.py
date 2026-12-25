"""Agent 管理看板（R8）：用量与成本汇总、健康事件、员工卡快照、飞书卡片与单页服务端渲染本机 HTTP 服务。"""
import datetime as dt
import hmac
import html
import json
import logging
import math
import os
import secrets
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .approvals import extract_approval_dir_targets, format_match_brief
from .authz import AuthzError, build_board_authz_view
from .backends import agy as agy_backend, codex as codex_backend, dsh as dsh_backend
from .config import assistant_name, board_port, get_setting, load_config
from .paths import (
    BEIJING, append_jsonl, atomic_bytes, atomic_json, board_info_path,
    board_token_path, fmt_bj, health_log_path, read_json, read_jsonl, roles_path, runs_root, state_dir,
)
from .jobs import public_job_view
from .projects import parse_project_card
from .tasks import TaskError, resolve_task_spec
from .usage import CUMULATIVE_SESSION_BACKENDS, TOKEN_FIELDS, UNREPORTED, USAGE_SCOPE_DELTA, list_usage

ASTRA_WARN_RATIO = 0.20

_PRICING_RESERVED = frozenset({"currency", "subscriptions", "models"})
_BOARD_UI_PATH = Path(__file__).with_name("board_ui.html")
_BOARD_UI_LOCK = threading.Lock()
_BOARD_UI_CACHE = {"mtime_ns": None, "html": ""}


def _load_board_ui_html():
    st_mtime = _BOARD_UI_PATH.stat().st_mtime_ns
    with _BOARD_UI_LOCK:
        if _BOARD_UI_CACHE["mtime_ns"] != st_mtime or not _BOARD_UI_CACHE["html"]:
            _BOARD_UI_CACHE["html"] = _BOARD_UI_PATH.read_text(encoding="utf-8")
            _BOARD_UI_CACHE["mtime_ns"] = st_mtime
        return _BOARD_UI_CACHE["html"]


def fmt_time(ts, full=False):
    return fmt_bj(ts, "%Y-%m-%d %H:%M:%S" if full else "%m-%d %H:%M")


def fmt_duration(seconds):
    sec = max(0, int(seconds))
    if sec < 60:
        return f"{sec}秒"
    if sec < 3600:
        m, s = divmod(sec, 60)
        return f"{m}分{s}秒" if s else f"{m}分"
    h, rem = divmod(sec, 3600)
    return f"{h}小时{rem // 60}分"


def _fmt_tokens(n):
    if n is None:
        return UNREPORTED
    v = int(n)
    return f"{v / 1_000_000:.2f}M" if v >= 1_000_000 else (f"{v / 1_000:.1f}k" if v >= 1_000 else str(v))


def _esc(val):
    return html.escape(str(val if val is not None else ""))


def _one_line(text, limit=80):
    first = next((ln.strip() for ln in str(text or "").splitlines() if ln.strip()), "（无内容）")
    return (first[: limit - 1] + "…") if len(first) > limit else first


def letter_title(letter, limit=36):
    if letter.get("title"):
        t = str(letter["title"]).strip()
        return (t[: limit - 1] + "…") if len(t) > limit else t
    return _one_line(letter.get("text") or "无标题任务", limit)


def _lookup_rate(backend, model, cfg):
    pricing = cfg.get("pricing") if isinstance(cfg.get("pricing"), dict) else {}
    combined = {**{k: v for k, v in pricing.items() if k not in _PRICING_RESERVED},
                **(pricing.get("models") if isinstance(pricing.get("models"), dict) else {})}
    lmap = {str(k).strip().casefold(): v for k, v in combined.items() if isinstance(k, str)}
    bl, ml = str(backend or "").strip().casefold(), str(model or "").strip().casefold()
    entry = next((lmap[k] for k in (ml, f"{bl}/{ml}" if ml else "", bl) if k and k in lmap), None)
    if (isinstance(entry, str) and entry.strip().lower() in ("subscription", "订阅", "订阅内")) or (isinstance(entry, dict) and entry.get("subscription") is True):
        return "subscription", None
    if isinstance(entry, dict):
        rates = {k: entry.get(k, entry.get(f"{k}_per_million")) for k in ("input", "output", "cache", "thinking")}
        if any(isinstance(v, (int, float)) and not isinstance(v, bool) for v in (rates["input"], rates["output"], rates["cache"])):
            return "priced", {k: float(v or 0.0) for k, v in rates.items()}
    subs = pricing.get("subscriptions") if isinstance(pricing.get("subscriptions"), list) else cfg.get("subscription_backends", ["claude", "gemini"])
    sset = {str(s).strip().casefold() for s in (subs or ()) if str(s).strip()}
    return ("subscription", None) if ((ml and ml in sset) or (bl and bl in sset)) else ("unpriced", None)


def _empty_bucket():
    return dict(runs=0, reported_runs=0, unreported_runs=0, input_tokens=0, output_tokens=0,
                cache_tokens=0, thinking_tokens=0, total_tokens=0, cost=0.0,
                input_cost=0.0, output_cost=0.0, cache_cost=0.0, thinking_cost=0.0,
                priced_runs=0, subscription_runs=0, unpriced_runs=0)


def _fmt_cost(v, sym):
    return f"{sym}{v:.2f}" if (v == 0 or v >= 1.0) else f"{sym}{v:.4f}"


def _finalize_bucket(b, sym):
    out = dict(b)
    if out["priced_runs"] > 0:
        v = out["cost"]
        amt = _fmt_cost(v, sym)
        out.update(cost_amount=round(v, 6), cost_text=f"{amt} + 订阅内" if out["subscription_runs"] > 0 else amt)
        cparts = [
            f"{lbl} {_fmt_cost(out[k], sym)}"
            for lbl, k in (("入", "input_cost"), ("缓", "cache_cost"), ("出", "output_cost"), ("思", "thinking_cost"))
            if out.get(k, 0.0) > 0
        ]
        cb = " / ".join(cparts) if cparts else amt
        out["cost_breakdown_text"] = f"{cb} + 订阅内" if (cparts and out["subscription_runs"] > 0) else (cb if cparts else out["cost_text"])
    else:
        out.update(cost_amount=None, cost_text="订阅内" if out["subscription_runs"] > 0 else "—")
        out["cost_breakdown_text"] = out["cost_text"]
    in_t, ca_t, out_t, th_t = (
        _fmt_tokens(out["input_tokens"]), _fmt_tokens(out["cache_tokens"]),
        _fmt_tokens(out["output_tokens"]), _fmt_tokens(out["thinking_tokens"]),
    )
    out.update(input_text=in_t, cache_text=ca_t, output_text=out_t, thinking_text=th_t)
    if out["reported_runs"] > 0:
        out["tokens_text"] = _fmt_tokens(out["total_tokens"])
        parts = [f"入 {in_t}", f"缓 {ca_t}", f"出 {out_t}"]
        if out["thinking_tokens"] > 0:
            parts.append(f"思 {th_t}")
        out["tokens_breakdown_text"] = " / ".join(parts)
    else:
        lbl = UNREPORTED if out["runs"] > 0 else "0"
        out["tokens_text"] = lbl
        out["tokens_breakdown_text"] = lbl
    return out


def summarize_usage(state_base, cfg, *, now=None):
    ts = float(time.time() if now is None else now)
    today0 = dt.datetime.fromtimestamp(ts, BEIJING).replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
    cutoffs = {"today": today0, "7d": ts - 7 * 86400.0, "30d": ts - 30 * 86400.0}
    cur = str(((cfg.get("pricing") or {}).get("currency") if isinstance(cfg.get("pricing"), dict) else None) or "USD").strip().upper()
    sym = "$" if cur == "USD" else ("¥" if cur in ("CNY", "RMB") else f"{cur} ")
    new_win = lambda: {w: _empty_bucket() for w in cutoffs}
    overall, by_role, by_project, by_model, role_proj = new_win(), {}, {}, {}, {}

    # 识别无状态角色（read_only 与社交群角色每轮均为全新会话，历史旧行不做跨行差分）
    stateless_roles = set()
    try:
        raw_roles = read_json(roles_path(state_base), default=None)
    except (OSError, ValueError, TypeError):
        raw_roles = None
    role_ro_map = {}
    if isinstance(raw_roles, list):
        for ritem in raw_roles:
            if isinstance(ritem, dict) and ritem.get("name"):
                is_ro = bool(ritem.get("read_only"))
                role_ro_map[str(ritem["name"])] = is_ro
                if is_ro:
                    stateless_roles.add(str(ritem["name"]))
    sg_cfg = ((cfg.get("feishu") or {}).get("social_groups") if isinstance(cfg.get("feishu"), dict) else None) or {}
    if isinstance(sg_cfg, dict):
        for gentry in sg_cfg.values():
            if isinstance(gentry, dict) and isinstance(gentry.get("role"), str) and gentry["role"].strip():
                grole = gentry["role"].strip()
                if role_ro_map.get(grole) is not False:
                    stateless_roles.add(grole)
    dm_cfg = cfg.get("dm_escrow") if isinstance(cfg.get("dm_escrow"), dict) else {}
    if isinstance(dm_cfg.get("role"), str) and dm_cfg["role"].strip():
        dm_role = dm_cfg["role"].strip()
        if role_ro_map.get(dm_role) is not False:
            stateless_roles.add(dm_role)

    legacy_prev = {}
    def _clear_other_role_backends(role_name, cur_bk):
        for k in [k for k in legacy_prev if k[0] == "role" and k[1] == role_name and k[2] != cur_bk]:
            legacy_prev.pop(k, None)

    for row in list_usage(state_base):
        t = row.get("time")
        if not isinstance(t, (int, float)) or isinstance(t, bool) or not math.isfinite(t) or t > ts + 300:
            continue
        role, proj = str(row.get("role") or "未知"), (str(row["project"]).strip() if row.get("project") else "未归类")
        backend, model = str(row.get("backend") or ""), str(row.get("model") or "")
        bk_low = backend.strip().lower()
        st_low = str(row.get("status") or "").strip().lower()
        lid = str(row.get("letter_id") or "")
        is_task_row = bool(row.get("is_task") or lid.startswith("t-"))
        is_stateless_row = bool(is_task_row or role in stateless_roles)
        vals0 = {k: row.get(k) if (type(row.get(k)) is int and row.get(k) >= 0) else None for k in TOKEN_FIELDS}
        sess_legacy = str(row.get("session_id") or "").strip()

        if row.get("usage_scope") == USAGE_SCOPE_DELTA:
            vals = vals0
            if not is_stateless_row and bk_low in CUMULATIVE_SESSION_BACKENDS:
                _clear_other_role_backends(role, "")
        else:
            if not is_stateless_row and bk_low:
                _clear_other_role_backends(role, bk_low)
            if not any(v is not None for v in vals0.values()):
                if not is_stateless_row and bk_low in CUMULATIVE_SESSION_BACKENDS and st_low in ("handoff", "handoff_failed"):
                    legacy_prev.pop(("role", role, bk_low), None)
                    if sess_legacy:
                        legacy_prev.pop(("sess", bk_low, sess_legacy), None)
                vals = vals0
            else:
                raw_total_in = (vals0["input_tokens"] or 0) if bk_low == "codex" else ((vals0["input_tokens"] or 0) + (vals0["cache_tokens"] or 0))
                raw_out = vals0["output_tokens"] or 0
                vals = dict(vals0)
                if bk_low == "codex" and vals["input_tokens"] is not None and vals["cache_tokens"] is not None:
                    vals["input_tokens"] = max(0, vals["input_tokens"] - vals["cache_tokens"])
                if not is_stateless_row and bk_low in CUMULATIVE_SESSION_BACKENDS:
                    lkey = ("sess", bk_low, sess_legacy) if sess_legacy else ("role", role, bk_low)
                    prev = legacy_prev.get(lkey)
                    same_seg = (
                        prev is not None
                        and raw_total_in >= prev["_raw_total_in"]
                        and raw_out >= prev["_raw_out"]
                        and all((vals[k] is None or prev.get(k) is None or vals[k] >= prev[k]) for k in TOKEN_FIELDS)
                    )
                    dvals = {
                        k: ((vals[k] - (prev.get(k) or 0)) if (same_seg and vals[k] is not None) else vals[k])
                        for k in TOKEN_FIELDS
                    }
                    if st_low in ("handoff", "handoff_failed"):
                        legacy_prev.pop(lkey, None)
                    else:
                        legacy_prev[lkey] = {
                            **{
                                k: (vals[k] if vals[k] is not None else (prev.get(k) if (same_seg and prev) else None))
                                for k in TOKEN_FIELDS
                            },
                            "_raw_total_in": raw_total_in,
                            "_raw_out": raw_out,
                        }
                    vals = dvals

        if t < cutoffs["30d"]:
            continue

        mkey = f"{backend}/{model}" if model else (backend or "unknown")
        mode, rates = _lookup_rate(backend, model, cfg)
        has_tok = any(v is not None for v in vals.values())
        tok_sum = sum(v or 0 for v in vals.values())
        in_c, ca_c, out_c, th_c = (
            ((vals["input_tokens"] or 0) * rates["input"] / 1_000_000.0,
             (vals["cache_tokens"] or 0) * rates["cache"] / 1_000_000.0,
             (vals["output_tokens"] or 0) * rates["output"] / 1_000_000.0,
             (vals["thinking_tokens"] or 0) * rates["thinking"] / 1_000_000.0)
            if (has_tok and mode == "priced" and rates) else (0.0, 0.0, 0.0, 0.0)
        )
        run_cost = in_c + ca_c + out_c + th_c
        targets = (overall, by_role.setdefault(role, new_win()), by_project.setdefault(proj, new_win()),
                   by_model.setdefault(mkey, new_win()), role_proj.setdefault(role, {}).setdefault(proj, new_win()))
        for w, start in cutoffs.items():
            if t < start:
                continue
            for box in targets:
                b = box[w]
                b["runs"] += 1
                if has_tok:
                    b["reported_runs"] += 1
                    for k, v in vals.items():
                        b[k] += v or 0
                    b["total_tokens"] += tok_sum
                    if mode == "priced" and rates:
                        b["priced_runs"] += 1
                        b["cost"] += run_cost
                        b["input_cost"] += in_c
                        b["cache_cost"] += ca_c
                        b["output_cost"] += out_c
                        b["thinking_cost"] += th_c
                    else:
                        b["subscription_runs" if mode == "subscription" else "unpriced_runs"] += 1
                else:
                    b["unreported_runs"] += 1
                    if mode in ("subscription", "unpriced"):
                        b[f"{mode}_runs"] += 1

    fin = lambda box: {w: _finalize_bucket(b, sym) for w, b in box.items()}
    return {
        "currency_symbol": sym, "overall": fin(overall),
        "by_role": {r: {**fin(b), "by_project": {p: fin(pb) for p, pb in sorted(role_proj.get(r, {}).items())}} for r, b in sorted(by_role.items())},
        "by_project": {p: fin(b) for p, b in sorted(by_project.items())},
        "by_model": {m: fin(b) for m, b in sorted(by_model.items())},
    }


def record_health_event(state_base, *, role, kind, message, level="alert", project=None, run_id=None, letter_id=None, timestamp=None):
    ts = float(time.time() if timestamp is None else timestamp)
    rec = {"time": ts, "time_text": fmt_time(ts), "role": str(role or ""), "project": project,
           "kind": str(kind or "info"), "level": str(level or "alert"), "message": str(message or ""), "run_id": run_id, "letter_id": letter_id}
    append_jsonl(health_log_path(state_base), rec)
    return rec


def _safe_health_ts(ts_val):
    if isinstance(ts_val, bool):
        return None
    try:
        ts = float(ts_val)
    except (TypeError, ValueError):
        return None
    return ts if math.isfinite(ts) else None


def list_health_events(state_base, *, role=None, limit=50):
    rows = sorted(
        (r for r in read_jsonl(health_log_path(state_base)) if not role or r.get("role") == role),
        key=lambda r: (_safe_health_ts(r.get("time")) or 0.0),
        reverse=True,
    )
    return rows[:limit] if limit else rows


def _is_within_24h(ts_val, now):
    ts = _safe_health_ts(ts_val)
    return ts is not None and (now - ts) < 86400


class BoardBuilder:
    def __init__(self, *, state_base, roles, mailbox, tasks, projects, skills, tools,
                 approvals=None, authz=None, jobs=None, resources=None, config_override=None, wall_clock=time.time, live_status_fn=None):
        self.base, self.roles, self.mailbox, self.tasks = state_dir(state_base), roles, mailbox, tasks
        self.projects, self.skills, self.tools, self.approvals = projects, skills, tools, approvals
        self.authz = authz
        self.jobs, self.resources = jobs, resources
        self.config_override, self.wall_clock, self.live_status_fn = config_override, wall_clock, live_status_fn

    def snapshot(self, *, project_filter=None):
        now, cfg = float(self.wall_clock()), load_config(self.config_override)
        usage_sum = summarize_usage(self.base, cfg, now=now)
        empty_u = _finalize_bucket(_empty_bucket(), usage_sum["currency_symbol"])
        all_projs, ov_entries = self.projects.list_projects(), self.projects.overview_entries()
        proj_by_id, ov_map = {p["id"]: p for p in all_projs}, {e["id"]: e for e in ov_entries}
        health_all, tools_all = list_health_events(self.base, limit=200), self.tools.list_calls(limit=100)
        live_map = self.live_status_fn() if callable(self.live_status_fn) else {}

        proj_warn = {}
        for ev in health_all:
            if (pid := ev.get("project")) and pid not in proj_warn and ev.get("kind") in ("card_not_updated", "card_updated"):
                proj_warn[pid] = ev.get("kind") == "card_not_updated" and _is_within_24h(ev.get("time"), now)

        dual_lane = bool(get_setting("lead.dual_lane", False, config=cfg))
        agents = []
        for role in self.roles.list_roles():
            rname = role["name"]
            is_lead_r = bool(role.get("lead"))
            running, queued = self.mailbox.role_snapshot(rname, lane=("fg" if (is_lead_r and dual_lane) else None))
            bg_running, bg_queued = (
                self.mailbox.role_snapshot(rname, lane="bg")
                if is_lead_r else (None, [])
            )
            if is_lead_r and not dual_lane:
                # 单道模式下仅在热回滚遗留真实后台执行中轮次时展示 bg_lane，且不遮蔽同时在跑的前台轮次。
                if bg_running is not None and bg_running.get("claimed_lane") != "bg":
                    bg_running = None
                if bg_running is not None and running is not None and running.get("id") == bg_running.get("id"):
                    fg_cand, _ = self.mailbox.role_snapshot(rname, lane="fg")
                    running = fg_cand if (fg_cand is not None and fg_cand.get("id") != bg_running.get("id")) else None
                bg_queued = []
            finished = self.mailbox.recent_finished(rname, limit=5)
            active_tasks = [
                {"id": t["id"], "title": t.get("title") or _one_line(t.get("text"), 32), "backend": t["backend"],
                 "tier": t.get("tier") or "", "effective_tier": t.get("effective_tier") or t.get("tier") or "",
                 "model": t.get("model") or "",
                 "effort": resolve_effective_effort(t["backend"], t.get("model") or "", t.get("effort") or "", cfg=cfg),
                 "backend_spec": format_backend_spec(t["backend"], t.get("model") or "", t.get("effort") or "", cfg=cfg),
                 "status": t["status"], "project": t.get("project"),
                 "elapsed_text": fmt_duration(now - float(t.get("started_at") or t.get("created") or now))}
                for t in self.tasks.list_tasks(statuses=("running", "queued"), owner_role=rname)
            ]
            lp = (live_map.get(rname) or {}).get("phase")
            if running is not None:
                el = max(0.0, now - float(running.get("started_at") or running.get("created") or now))
                st, lbl = (("switching", "换底座中") if lp == "switching" else (("retrying", "卡住重试中") if (lp == "retrying" or int(running.get("stall_count") or 0) > 0) else ("running", "在干活")))
                now_box = {"state": st, "state_label": lbl, "letter_id": running["id"], "title": letter_title(running),
                           "project": running.get("project"), "started_at": running.get("started_at"),
                           "elapsed_seconds": int(el), "elapsed_text": fmt_duration(el), "active_tasks": active_tasks}
            else:
                now_box = {"state": "idle", "state_label": "空闲", "letter_id": None, "title": "", "project": None,
                           "started_at": None, "elapsed_seconds": 0, "elapsed_text": "", "active_tasks": active_tasks}
            if is_lead_r and (dual_lane or bg_running is not None):
                bg_lp = (live_map.get(f"{rname}:bg") or {}).get("phase")
                if bg_running is not None:
                    bg_el = max(0.0, now - float(bg_running.get("started_at") or bg_running.get("created") or now))
                    bg_st, bg_lbl = (("switching", "换底座中") if bg_lp == "switching" else (("retrying", "卡住重试中") if (bg_lp == "retrying" or int(bg_running.get("stall_count") or 0) > 0) else ("running", "在干活")))
                    bg_box = {"enabled": dual_lane, "state": bg_st, "state_label": bg_lbl, "letter_id": bg_running["id"],
                              "title": letter_title(bg_running), "elapsed_text": fmt_duration(bg_el), "queued_count": len(bg_queued)}
                else:
                    bg_box = {"enabled": dual_lane, "state": "idle", "state_label": "空闲", "letter_id": None,
                              "title": "", "elapsed_text": "", "queued_count": len(bg_queued)}
                now_box["bg_lane"] = bg_box

            rh = [ev for ev in health_all if ev.get("role") == rname]
            lcard = next((ev for ev in rh if ev.get("kind") in ("card_not_updated", "card_updated")), None)
            cwarn = bool(lcard and lcard.get("kind") == "card_not_updated" and _is_within_24h(lcard.get("time"), now))
            now_box.update(
                card_warning=cwarn,
                card_warning_text=lcard["message"] if cwarn else "",
                card_warning_project=(lcard.get("project") if cwarn else None),
            )
            lissue = next((ev for ev in rh if ev.get("level") in ("warning", "alert")), None)
            hst = "warning" if cwarn else ("alert" if lissue and lissue.get("level") == "alert" and _is_within_24h(lissue.get("time"), now) else "ok")
            folder = Path(role["files"])
            agents.append({
                "profile": {
                    "name": rname, "lead": bool(role.get("lead")), "duty": role["duty"],
                    "projects": [{"id": p["id"], "name": p["name"]} for p in self.projects.projects_for_role(rname, role.get("projects"))],
                    "backend": role["backend"], "model": role.get("model") or "",
                    "effort": resolve_effective_effort(role["backend"], role.get("model") or "", role.get("effort") or "", cfg=cfg),
                    "backend_spec": format_backend_spec(role["backend"], role.get("model") or "", role.get("effort") or "", cfg=cfg),
                    "fallback": list(role.get("fallback") or []), "created_at": role.get("created_at"), "created_text": fmt_time(role.get("created_at")),
                    "files": {"dir": str(folder), "role": str(folder / "ROLE.md"), "memory": str(folder / "MEMORY.md"), "handoff": str(folder / "HANDOFF.md")},
                    "skills": self.skills.resolve_for_role(role.get("skills")),
                },
                "now": now_box,
                "queue": {"count": len(queued), "items": [
                    {"id": q["id"], "title": letter_title(q), "from": q.get("from", "user"), "project": q.get("project") or "",
                     "waited_seconds": max(0, int(now - float(q.get("created") or now))), "waited_text": fmt_duration(now - float(q.get("created") or now))}
                    for q in queued
                ]},
                "recent": [{"id": l["id"], "time": l.get("finished_at") or l.get("created"), "time_text": fmt_time(l.get("finished_at") or l.get("created")),
                            "project": l.get("project") or "未归类", "summary": _one_line(l.get("result") or ""),
                            "status": l["status"], "ok": l["status"] == "done", "card_updated": l.get("card_updated")} for l in finished],
                "usage": usage_sum["by_role"].get(rname) or {"today": empty_u, "7d": empty_u, "30d": empty_u, "by_project": {}},
                "health": {"status": hst, "card_warning": cwarn, "last_event": f"{lissue['time_text']} {lissue['message']}" if lissue else "正常",
                           "recent_events": [{"time_text": e.get("time_text"), "level": e.get("level"), "kind": e.get("kind"), "message": e.get("message")} for e in rh[:5]]},
                "recent_tools": [{"call_id": tc.get("call_id"), "time_text": fmt_time(tc.get("time")), "tool": tc.get("tool"),
                                  "mode": tc.get("mode"), "status": tc.get("status"), "returncode": tc.get("returncode")}
                                 for tc in tools_all if tc.get("role") == rname][:5],
            })

        proj_views = []
        for p in all_projs:
            pid, ov = p["id"], ov_map.get(p["id"]) or parse_project_card(p["card_path"])
            proj_views.append({
                "id": pid, "name": p["name"], "status": p.get("status", "active"), "source": p.get("source", "yaml"),
                "departments": p.get("departments") or [], "paths": p.get("paths") or [], "card_path": p["card_path"], "card_exists": p["card_exists"],
                "progress": ov["progress"] if ov else "（未建项目卡）", "blocker": ov["blocker"] if ov else "无",
                "updated_text": ov["updated_text"] if ov else "—", "card_warning": bool(proj_warn.get(pid, False)),
                "usage": usage_sum["by_project"].get(pid) or {"today": empty_u, "7d": empty_u, "30d": empty_u},
            })
        proj_views.sort(key=lambda p: p["id"])
        proj_views.sort(key=lambda p: "" if p["updated_text"] == "—" else p["updated_text"], reverse=True)
        proj_views.sort(
            key=lambda p: (
                1 if p["card_exists"] else 0,
                1 if p["departments"] else 0,
                1 if (p["usage"]["30d"]["runs"] > 0) else 0,
            ),
            reverse=True,
        )

        if clean_f := str(project_filter or "").strip():
            rid = self.projects.resolve_project_id(clean_f) or clean_f
            tset = {clean_f.casefold(), rid.casefold(), *([proj_by_id[rid]["name"].casefold()] if rid in proj_by_id else ())}
            agents = [ag for ag in agents if ag["profile"]["lead"] or ({p["id"].casefold() for p in ag["profile"]["projects"]} & tset)
                      or ({p["name"].casefold() for p in ag["profile"]["projects"]} & tset) or (str(ag["now"].get("project") or "").casefold() in tset)]

        raw_rg = (cfg.get("board") or {}).get("role_groups") if isinstance(cfg.get("board"), dict) else None
        extra_rg = []
        seen_rg = {"other", "__proto__", "constructor", "prototype"}
        if isinstance(raw_rg, list):
            for item in raw_rg:
                if not isinstance(item, dict):
                    continue
                raw_id, raw_name, groles = item.get("id"), item.get("name"), item.get("roles")
                if not isinstance(raw_id, str) or not isinstance(raw_name, str) or not isinstance(groles, list):
                    continue
                gid, gname = raw_id.strip(), raw_name.strip()
                if not gid or not gname or gid in seen_rg:
                    continue
                clean_roles = [r.strip() for r in groles if isinstance(r, str) and r.strip()]
                seen_rg.add(gid)
                raw_num = item.get("num")
                gnum = raw_num.strip() if isinstance(raw_num, str) and raw_num.strip() else f"{len(extra_rg) + 1:02d}"
                extra_rg.append({"id": gid, "num": gnum, "name": gname, "roles": clean_roles})
        pending_rows = []
        pdir_cfg = get_setting("paths.projects", "~/Projects", config=cfg)
        kdir_cfg = get_setting("paths.knowledge", "~/dudu-workspace", config=cfg)
        for apr in self.tools.list_approvals(statuses=("pending",)):
            safe = {k: v for k, v in apr.items() if k != "env"}
            dirs = extract_approval_dir_targets(
                apr,
                declared_params=apr.get("declared_params") or (),
                path_params=apr.get("path_params") or (),
                free_params=apr.get("free_params") or (),
                bool_params=apr.get("bool_params") or (),
                disallowed_broad_dirs=(str(Path(pdir_cfg).expanduser()),),
                auto_exclude_dirs=(str(Path(kdir_cfg).expanduser()), str(Path(pdir_cfg).expanduser())),
            )
            safe["has_dir_targets"] = bool(dirs)
            safe["default_dir"] = next(iter(dirs.values())) if dirs else ""
            pending_rows.append(safe)
        authz_view = build_board_authz_view(
            cfg, self.authz, roles_store=self.roles, tools_store=self.tools,
            state_base=self.base, config_override=self.config_override,
        )
        return {
            "generated_at": now, "generated_text": fmt_time(now, full=True), "project_filter": clean_f,
            "assistant_name": assistant_name(cfg),
            **({"role_groups": extra_rg} if extra_rg else {}),
            "agents": agents, "projects": proj_views, "overview": ov_entries, "overview_text": self.projects.format_overview(), "usage": usage_sum,
            "task_dispatch": summarize_task_dispatch(self.tasks, cfg, state_base=self.base, now=now),
            "recent_tools": [{"call_id": tc.get("call_id"), "time_text": fmt_time(tc.get("time")), "tool": tc.get("tool"),
                              "mode": tc.get("mode"), "role": tc.get("role"), "task_id": tc.get("task_id"),
                              "project": tc.get("project") or "", "status": tc.get("status"),
                              "returncode": tc.get("returncode"), "duration_ms": tc.get("duration_ms")} for tc in tools_all[:30]],
            "pending_approvals": pending_rows,
            "standing_approvals": self.approvals.list_rules(include_revoked=True) if self.approvals is not None else [],
            "active_approvals_count": len(self.approvals.list_rules(include_revoked=False)) if self.approvals is not None else 0,
            "authz": authz_view,
            "active_jobs": [public_job_view(j, include_command=False) for j in self.jobs.list_jobs(statuses=("queued", "running", "draining"), limit=30)] if self.jobs is not None else [],
            "recent_jobs": [public_job_view(j, include_command=False) for j in self.jobs.list_jobs(statuses=("done", "failed", "cancelled", "exited", "unknown"), limit=10)] if self.jobs is not None else [],
            "resource_locks": self.resources.snapshot(now=now) if self.resources is not None else {"groups": []},
        }


def _agent_status_brief(agent):
    n = agent["now"]
    base = {"idle": "空闲", "retrying": f"卡住重试中（{n['title']}，已跑 {n['elapsed_text']}）",
            "switching": f"换底座中（{n['title']}，已跑 {n['elapsed_text']}）"}.get(n["state"], f"在干活：{n['title']}（已跑 {n['elapsed_text']}）")
    if n.get("active_tasks"):
        base += f"｜任务会话 {len(n['active_tasks'])} 个"
    if n.get("card_warning"):
        base += "｜[黄标:项目卡未更新]"
    return base


def summarize_task_dispatch(tasks, cfg, *, state_base=None, now=None):
    ts = float(time.time() if now is None else now)
    today0_dt = dt.datetime.fromtimestamp(ts, BEIJING).replace(hour=0, minute=0, second=0, microsecond=0)
    today0 = today0_dt.timestamp()
    date_str = today0_dt.strftime("%Y-%m-%d")
    if hasattr(tasks, "list_tasks_since"):
        rows = list(tasks.list_tasks_since(today0))
    else:
        rows = [
            t for t in tasks.list_tasks()
            if isinstance(t.get("created"), (int, float)) and not isinstance(t.get("created"), bool) and float(t["created"]) >= today0
        ]
    by_me = {}
    by_tier = {}
    astra_count = 0
    for t in rows:
        b = str(t.get("backend") or "unknown").strip().lower()
        model = str(t.get("model") or "").strip()
        effort = str(t.get("effort") or "").strip().lower()
        raw_runs = t.get("runs")
        if not model and state_base is not None and isinstance(raw_runs, list) and raw_runs:
            last_rid = raw_runs[-1]
            if isinstance(last_rid, str) and (rid_s := last_rid.strip()) and rid_s != "." and "/" not in rid_s and "\\" not in rid_s and ".." not in rid_s:
                rdir = runs_root(state_base) / rid_s
                try:
                    res_obj = read_json(rdir / "result.json", None)
                except (OSError, ValueError):
                    res_obj = None
                try:
                    meta_obj = read_json(rdir / "meta.json", None)
                except (OSError, ValueError):
                    meta_obj = None
                if isinstance(res_obj, dict) and str(res_obj.get("model") or "").strip():
                    model = str(res_obj["model"]).strip()
                if not model and isinstance(meta_obj, dict) and str(meta_obj.get("model") or "").strip():
                    model = str(meta_obj["model"]).strip()
                if not effort and isinstance(meta_obj, dict) and str(meta_obj.get("effort") or "").strip():
                    effort = str(meta_obj["effort"]).strip().lower()
        if not model and b in ("codex", "gemini", "claude", "deepseek"):
            try:
                spec = resolve_task_spec(b, tier=t.get("tier") or "", effort=effort, cfg=cfg, allow_task_defaults=False)
            except TaskError:
                spec = resolve_task_spec(b, cfg=cfg, allow_task_defaults=False)
            model, effort = spec["model"], spec["effort"]
        if b in ("claude", "gemini"):
            if agy_backend.is_no_effort_model(model):
                effort = ""
            else:
                low_m = model.strip().lower()
                effort = next((suf[1:] for suf in agy_backend.EFFORT_SUFFIXES if low_m.endswith(suf)), "") or effort or resolve_effective_effort(b, model, "", cfg=cfg)
        elif not effort and b in ("codex", "deepseek"):
            effort = resolve_effective_effort(b, model, "", cfg=cfg)
        label_key = f"{model} ({effort})" if effort else (model or b)
        slot = by_me.setdefault(label_key, {"key": label_key, "backend": b, "model": model, "effort": effort, "count": 0})
        slot["count"] += 1
        tier_key = str(t.get("effective_tier") or t.get("tier") or "").strip().lower() or "unspecified"
        by_tier[tier_key] = by_tier.get(tier_key, 0) + 1
        if model.lower().startswith("gpt-6.3-astra"):
            astra_count += 1

    total = len(rows)
    me_list = sorted(by_me.values(), key=lambda x: (-x["count"], x["key"]))
    for item in me_list:
        ratio = (item["count"] / total) if total else 0.0
        item["ratio"] = round(ratio, 4)
        item["pct_text"] = f"{ratio * 100:.1f}%"
    tier_order = ("light", "standard", "heavy", "unspecified")
    tier_list = []
    for tk in (*tier_order, *sorted(k for k in by_tier if k not in tier_order)):
        cnt = by_tier.get(tk, 0)
        if cnt:
            ratio = cnt / total
            tier_list.append({"tier": tk, "count": cnt, "ratio": round(ratio, 4), "pct_text": f"{ratio * 100:.1f}%"})
    astra_ratio = (astra_count / total) if total else 0.0
    astra_pct = f"{astra_ratio * 100:.1f}%"
    astra_warning = bool(total > 0 and astra_ratio > ASTRA_WARN_RATIO)
    astra_warn_text = (
        f"提示：gpt-6.3-astra 占今日外派任务 {astra_pct}（{astra_count}/{total}），已超过 20% 阈值，请复核是否可降档"
        if astra_warning else ""
    )
    if total > 0:
        dist_txt = "、".join(f"{it['key']} {it['count']}单({it['pct_text']})" for it in me_list[:6])
        if len(me_list) > 6:
            dist_txt += f" 等共 {len(me_list)} 组"
        summary = f"今日外派分档（{total}单）：{dist_txt}｜gpt-6.3-astra {astra_count}/{total}（{astra_pct}）"
        if astra_warning:
            summary += f"｜{astra_warn_text}"
    else:
        summary = f"今日外派分档（{date_str}）：0 单"
    return {
        "date": date_str, "total": total, "by_model_effort": me_list, "by_tier": tier_list,
        "astra_count": astra_count, "astra_ratio": round(astra_ratio, 4), "astra_pct_text": astra_pct,
        "astra_threshold": ASTRA_WARN_RATIO, "astra_warning": astra_warning, "astra_warning_text": astra_warn_text,
        "summary_text": summary,
    }


def resolve_effective_effort(backend, model="", effort="", *, cfg=None):
    b = str(backend or "").strip().lower()
    if b in ("claude", "gemini"):
        if agy_backend.is_no_effort_model(model):
            return ""
        eff_in = str(effort or "").strip().lower() or "high"
        m = agy_backend.resolve_model(b, model=model, effort=eff_in, cfg=cfg)
        if agy_backend.is_no_effort_model(m):
            return ""
        low = m.lower()
        return next((suf[1:] for suf in ("-xhigh", "-high", "-medium", "-low") if low.endswith(suf)), None) or eff_in
    if b == "codex":
        return codex_backend.resolve_effort(effort=effort, cfg=cfg)
    if b == "deepseek":
        cand = str(effort or "").strip().lower()
        return cand if cand in ("low", "medium", "high", "max") else "high"
    return str(effort or "").strip().lower()


def format_model_tail(backend, model="", effort="", *, cfg=None):
    b = str(backend or "").strip().lower()
    if b in ("claude", "gemini"):
        eff_in = str(effort or "").strip().lower() or "high"
        m = agy_backend.resolve_model(b, model=model, effort=eff_in, cfg=cfg)
        eff = resolve_effective_effort(b, model=m, effort=eff_in, cfg=cfg)
        return f"{m}（{eff}）" if eff else m
    if b == "codex":
        m = codex_backend.resolve_model(model=model, cfg=cfg)
        eff = codex_backend.resolve_effort(effort=effort, cfg=cfg)
        return f"{m}（{eff}）" if eff else m
    if b == "deepseek":
        return dsh_backend.resolve_model(model=model, cfg=cfg)
    return f"{b}/{model}" if (b and model) else str(model or backend or "")


def format_backend_spec(backend, model="", effort="", *, cfg=None):
    b = str(backend or "").strip().lower()
    if b in ("claude", "gemini"):
        eff_in = str(effort or "").strip().lower() or "high"
        m = agy_backend.resolve_model(b, model=model, effort=eff_in, cfg=cfg)
        eff = resolve_effective_effort(b, model=m, effort=eff_in, cfg=cfg)
        return f"{b}（{m}｜强度：{eff}）" if eff else f"{b}（{m}）"
    if b == "codex":
        m = codex_backend.resolve_model(model=model, cfg=cfg)
        eff = codex_backend.resolve_effort(effort=effort, cfg=cfg)
        return f"codex（{m}｜强度：{eff}）" if eff else f"codex（{m}）"
    if b == "deepseek":
        m = dsh_backend.resolve_model(model=model, cfg=cfg)
        return f"deepseek（{m}）"
    return f"{b}/{model}" if model else str(backend or "")


def _backend_label(p, *, cfg=None):
    return format_backend_spec(p.get("backend"), p.get("model") or "", p.get("effort") or "", cfg=cfg)


def _bucket_cost_part(b):
    cost_t = b.get("cost_text") or "—"
    cb = b.get("cost_breakdown_text") or cost_t
    return f"{cost_t}（{cb}）" if (b.get("priced_runs", 0) > 0 and cb != cost_t) else cost_t


def _bucket_brief(b):
    tok = b.get("tokens_text") or "0"
    tb = b.get("tokens_breakdown_text") or tok
    tok_s = f"{tok}（{tb}）" if (tb and tb != tok) else tok
    return f"{tok_s}｜{_bucket_cost_part(b)}"


def format_status_text(roles, mailbox, tasks, *, now=None, cfg=None):
    ts, cfg_eff, lines = float(time.time() if now is None else now), (cfg if cfg is not None else load_config()), []
    dual_lane = bool(get_setting("lead.dual_lane", False, config=cfg_eff))
    for role in roles.list_roles():
        is_lead_r = bool(role.get("lead"))
        running, queued = mailbox.role_snapshot(role["name"], lane=("fg" if (is_lead_r and dual_lane) else None))
        drain_bg_run = None
        if is_lead_r and not dual_lane:
            cand_bg, _ = mailbox.role_snapshot(role["name"], lane="bg")
            if cand_bg is not None and cand_bg.get("claimed_lane") == "bg":
                drain_bg_run = cand_bg
                if running is not None and running.get("id") == drain_bg_run.get("id"):
                    fg_cand, _ = mailbox.role_snapshot(role["name"], lane="fg")
                    running = fg_cand if (fg_cand is not None and fg_cand.get("id") != drain_bg_run.get("id")) else None
        rcnt = mailbox.running_count(role["name"]) if hasattr(mailbox, "running_count") else (1 if running else 0)
        eff_rcnt = max(0, rcnt - (1 if drain_bg_run is not None else 0))
        spec = format_backend_spec(role.get("backend"), role.get("model") or "", role.get("effort") or "", cfg=cfg_eff)
        if running is not None:
            proj = f"｜项目：{running['project']}" if running.get("project") else ""
            dur = fmt_duration(ts - float(running.get("started_at") or running.get("created") or ts))
            pnote = f"（{eff_rcnt} 个并行子会话）" if (eff_rcnt > 1 and not (is_lead_r and dual_lane)) else ""
            busy = f"在忙{pnote}：「{letter_title(running, 28)}」（已跑 {dur}{proj}）"
        else:
            busy = "空闲"
        lines.append(f"{role['name']}｜底座：{spec}｜{busy}｜排队 {len(queued)} 封")
        if is_lead_r and dual_lane:
            bg_run, bg_q = mailbox.role_snapshot(role["name"], lane="bg")
            if bg_run is not None:
                bg_dur = fmt_duration(ts - float(bg_run.get("started_at") or bg_run.get("created") or ts))
                bg_busy = f"在忙：「{letter_title(bg_run, 28)}」（已跑 {bg_dur}）"
            else:
                bg_busy = "空闲"
            lines.append(f"{role['name']}:bg｜后台道｜{bg_busy}｜排队 {len(bg_q)} 封")
        elif drain_bg_run is not None:
            bg_dur = fmt_duration(ts - float(drain_bg_run.get("started_at") or drain_bg_run.get("created") or ts))
            lines.append(f"{role['name']}:bg｜后台道（回滚排空中）｜在忙：「{letter_title(drain_bg_run, 28)}」（已跑 {bg_dur}）")
    rt, qt = tasks.list_tasks(statuses=("running",)), tasks.list_tasks(statuses=("queued",))
    if rt or qt:
        lines.append(f"任务会话｜运行中 {len(rt)} 个｜排队 {len(qt)} 个")
        for label, items, ts_key in (("运行中", rt, "started_at"), ("排队中", qt, "created")):
            for t in items[:8]:
                tspec = format_backend_spec(t.get("backend"), t.get("model") or "", t.get("effort") or "", cfg=cfg_eff)
                eff_tier = t.get("effective_tier") or t.get("tier") or ""
                tier_part = f"｜档位：{eff_tier}" if eff_tier else ""
                proj = f"｜项目：{t['project']}" if t.get("project") else ""
                dur = fmt_duration(ts - float(t.get(ts_key) or t.get("created") or ts))
                act = "跑" if label == "运行中" else "等"
                lines.append(f"  - 任务 {t['id']}：{t.get('owner_role') or '未知'} → {tspec}｜{label}{tier_part}｜「{letter_title(t, 28)}」{proj}（已{act} {dur}）")
            if len(items) > 8:
                lines.append(f"  - 其余 {len(items) - 8} 个{label}任务会话未展开")
    td = summarize_task_dispatch(tasks, cfg_eff, state_base=getattr(tasks, "base", None), now=ts)
    if td["total"] > 0:
        lines.append(td["summary_text"])
    return "\n".join(lines)


def format_roster_text(roles, projects=None, *, assistant_label=""):
    role_rows = roles.list_roles() if hasattr(roles, "list_roles") else list(roles or ())
    lead = next((r for r in role_rows if r.get("lead")), None)
    depts = [r for r in role_rows if not r.get("lead")]
    proj_list = projects.list_projects() if hasattr(projects, "list_projects") else list(projects or ())
    proj_by_id = {p["id"]: p for p in proj_list if isinstance(p, dict) and p.get("id")}

    def _proj_names(r):
        if hasattr(projects, "projects_for_role"):
            items = projects.projects_for_role(r["name"], r.get("projects"))
            return "、".join(f"{p['name']}({p['id']})" for p in items) or "无"
        names = [f"{proj_by_id[p]['name']}({p})" if p in proj_by_id else str(p) for p in (r.get("projects") or ())]
        for p in proj_list:
            if isinstance(p, dict) and r["name"] in (p.get("departments") or ()):
                lbl = f"{p.get('name') or p['id']}({p['id']})"
                if lbl not in names:
                    names.append(lbl)
        return "、".join(names) or "无"

    cfg_eff = roles._cfg() if hasattr(roles, "_cfg") else load_config()

    def _rline(r):
        return f"- {r['name']}｜底座：{_backend_label(r, cfg=cfg_eff)}｜项目：{_proj_names(r)}｜职责：{r['duty']}"

    sample = depts[0]["name"] if depts else "研发部"
    aname = str(assistant_label or "").strip() or assistant_name()
    return "\n".join([
        f"【{aname} 团队名册】", "",
        "主理：", _rline(lead) if lead else "- （未配置主理）", "",
        "部门：", *([_rline(r) for r in depts] or ["- （暂无部门）"]), "",
        "团队群用法：",
        f"- 直接点名部门：「{sample}，修一下 bug」「{sample} 修一下 bug」或「@{sample} 请查一下」（结果回原话题）",
        "- 不点名或点主理：由主理分派与汇总，最终回复回到原话题",
        "- 群内可用快捷指令：/状态、/看板（含 /看板 <角色名|项目>）、/名册、/mr、/meego",
        "- 绑定、底座切换与对外审批授权（/绑定、/授权、/同意、/拒绝、/同意并以后不再问、/切换、撤销授权）仅限私聊处理",
    ])


def format_board_text(snapshot, *, url=""):
    o = snapshot["usage"]["overall"]
    aname = str(snapshot.get("assistant_name") or "").strip() or "PA"
    lines = [
        f"{aname} Agent 管理看板（{snapshot['generated_text']}）", *([f"本机网页：{url}"] if url else []),
        *(f"- {a['profile']['name']}｜{a['profile'].get('backend_spec') or _backend_label(a['profile'])}｜{_agent_status_brief(a)}｜排队 {a['queue']['count']}｜今日 {_bucket_brief(a['usage']['today'])}"
          for a in snapshot["agents"]),
        f"总计：今日 {_bucket_brief(o['today'])}｜7天 {_bucket_brief(o['7d'])}｜30天 {_bucket_brief(o['30d'])}",
        *([snapshot["task_dispatch"]["summary_text"]] if (isinstance(snapshot.get("task_dispatch"), dict) and snapshot["task_dispatch"].get("total", 0) > 0) else ()),
    ]
    return "\n".join(lines)


def format_agent_detail(agent):
    p, n, q, u, h = agent["profile"], agent["now"], agent["queue"], agent["usage"], agent["health"]
    projs_txt = "、".join(f"{x['name']}({x['id']})" for x in p["projects"]) or "无"
    skills_txt = "、".join(f"{s['name']}({s['path'] or '未登记'})" for s in p["skills"]) or "无"
    spec = p.get("backend_spec") or _backend_label(p)
    return "\n".join([
        f"【员工卡：{p['name']}】（{'主理' if p['lead'] else '部门'}）", f"职责：{p['duty']}",
        f"挂靠项目：{projs_txt}", f"底座与模型：{spec}｜备用链：{' → '.join(p['fallback']) or '无'}",
        f"创建时间：{p['created_text']}", f"三份文件：{p['files']['role']} | {p['files']['memory']} | {p['files']['handoff']}",
        f"引用技能：{skills_txt}", "", f"现在：{_agent_status_brief(agent)}",
        *(f"  - 任务会话 {t['id']}（{t.get('backend_spec') or t['backend']}｜{t['status']}｜{t['elapsed_text']}）：{t['title']}" for t in n["active_tasks"]),
        f"排队：{q['count']} 封", *(f"  - {it['id']}｜来自 {it['from']}｜已等 {it['waited_text']}｜{it['title']}" for it in q["items"][:5]),
        "最近 5 次交付：",
        *([f"  - {d['time_text']}｜[{d['project']}]｜{'成功' if d['ok'] else '失败'}{'（未更新项目卡）' if d.get('card_updated') is False else ''}｜{d['summary']}" for d in agent["recent"]] or ["  - 暂无"]),
        f"用量与成本：今日 {_bucket_brief(u['today'])}｜近 7 天 {_bucket_brief(u['7d'])}｜近 30 天 {_bucket_brief(u['30d'])}",
        f"健康：{h['status']}｜{h['last_event']}",
        *(["近期工具：" + "、".join(f"{t['tool']}({t['status']})" for t in agent["recent_tools"][:5])] if agent["recent_tools"] else []),
    ])


def build_board_card(snapshot, *, url=""):
    o = snapshot["usage"]["overall"]
    alines = []
    for a in snapshot["agents"]:
        p, n = a["profile"], a["now"]
        spec = p.get("backend_spec") or _backend_label(p)
        today_u = (a.get("usage") or {}).get("today") or {}
        u_txt = _bucket_brief(today_u) if today_u.get("runs", 0) else f"{today_u.get('tokens_text', '0')} / {today_u.get('cost_text', '—')}"
        line = f"**{p['name']}**（{spec}）：{_agent_status_brief(a)}｜排队 {a['queue']['count']}｜今日 {u_txt}"
        if n.get("state") == "idle" and not n.get("active_tasks") and a.get("recent"):
            r0 = a["recent"][0]
            line += f"\n  最近交付：{r0['time_text']} [{r0['project']}] {r0['summary']}"
        for t in (n.get("active_tasks") or [])[:3]:
            tp = f"｜{t['project']}" if t.get("project") else ""
            line += f"\n  - 任务 {t['id']}（{t.get('backend_spec') or t['backend']}｜{t['status']}｜{t['elapsed_text']}{tp}）：{t['title']}"
        alines.append(line)
    if not alines:
        alines = ["暂无角色"]

    all_ps = snapshot.get("projects") or []
    active_ps = [p for p in all_ps if p.get("card_exists") or p.get("departments") or ((p.get("usage") or {}).get("30d", {}).get("runs", 0) > 0)]
    if len(active_ps) >= 5:
        shown_ps = active_ps[:10]
    else:
        seen_ids = {p["id"] for p in active_ps}
        shown_ps = (active_ps + [p for p in all_ps if p["id"] not in seen_ids])[:8]
    hidden_cnt = max(0, len(all_ps) - len(shown_ps))

    plines = []
    for p in shown_ps:
        depts = "、".join(p.get("departments") or ())
        meta = f"{p['id']}｜{depts}" if depts else p["id"]
        u7 = (p.get("usage") or {}).get("7d") or {}
        u7_txt = _bucket_brief(u7) if u7.get("runs", 0) else (u7.get("cost_text") or "—")
        plines.append(f"- **{p['name']}**（{meta}）{' [黄标:项目卡未更新]' if p.get('card_warning') else ''}：{p['progress']}｜卡点：{p['blocker']}｜7天 {u7_txt}")
    if hidden_cnt:
        plines.append(f"- 其余 {hidden_cnt} 个未建卡/静默项目已折叠（发 `/看板 <项目名>` 查看）")
    if not plines:
        plines = ["- 暂无项目卡"]

    elements = [
        {"tag": "div", "text": {"tag": "lark_md", "content": "**员工卡概览**\n" + "\n".join(alines)}}, {"tag": "hr"},
        {"tag": "div", "text": {"tag": "lark_md", "content": "**项目总览**\n" + "\n".join(plines)}}, {"tag": "hr"},
        {"tag": "div", "text": {"tag": "lark_md", "content": (
            f"**用量与成本总计**\n- 今日：{_bucket_brief(o['today'])}\n"
            f"- 近 7 天：{_bucket_brief(o['7d'])}\n- 近 30 天：{_bucket_brief(o['30d'])}"
            + (f"\n- {snapshot['task_dispatch']['summary_text']}" if (isinstance(snapshot.get("task_dispatch"), dict) and snapshot["task_dispatch"].get("total", 0) > 0) else "")
            + (f"\n- 有效长期授权：{snapshot.get('active_approvals_count', 0)} 条（待确认 {len(snapshot.get('pending_approvals') or [])} 条）")
            + (f"\n- 本机只读看板：{url}" if url else "")
            + "\n- 刷新发 `/看板`；查看单个员工卡或项目发 `/看板 <角色名|项目>`"
        )}},
    ]
    aname = str(snapshot.get("assistant_name") or "").strip() or assistant_name()
    return {"config": {"wide_screen_mode": True, "update_multi": True},
            "header": {"title": {"tag": "plain_text", "content": f"{aname} Agent 管理看板（{snapshot['generated_text']}）"}, "template": "blue"}, "elements": elements}


def build_outward_approval_card(apr, *, project_label="", dir_targets=None, interactive=True, resolved_status=None, resolved_note=""):
    cmd_str = " ".join(apr.get("command") or [])
    irrev = "\n- **风险提示**：该工具标记为不可逆动作" if apr.get("irreversible") else ""
    eff_dirs = dir_targets if dir_targets is not None else extract_approval_dir_targets(
        apr,
        declared_params=apr.get("declared_params") or (),
        path_params=apr.get("path_params") or (),
        free_params=apr.get("free_params") or (),
    )
    dir_hint = ""
    if eff_dirs and not apr.get("authz_managed"):
        first_dir = next(iter(eff_dirs.values()))
        dir_hint = (
            f"\n如需按目录长期放行（同目标批量发文件免逐个确认），可回复：`/同意目录 {apr['id']}`"
            f"（默认放行 `{first_dir}`，也可写 `/同意目录 {apr['id']} <上层目录>`）。"
        )
    job_hint = ""
    if isinstance(apr.get("job_spec"), dict):
        js = apr["job_spec"]
        mg = ",".join(js.get("mutex_groups") or ()) or "无"
        if js.get("soft_deadline_at"):
            sd = fmt_bj(js["soft_deadline_at"], "%H:%M")
        elif js.get("soft_deadline"):
            sd = f"{js['soft_deadline']}（批准启动后起算）"
        else:
            sd = "无"
        job_hint = f"\n- **执行模式**：后台原生托管作业（退出自动回调）｜互斥组：{mg}（{js.get('mutex_mode') or 'exclusive'}）｜软止损：{sd}"
    base_body = (
        f"- **申请编号**：`{apr['id']}`\n- **工具**：{apr['tool']}"
        + (f"（{apr['description']}）" if apr.get("description") else "")
        + f"\n- **发起方**：{apr.get('caller_role') or '未知'}"
        + (f"（任务 {apr['task_id']}）" if apr.get("task_id") else "")
        + job_hint
        + f"\n- **完整命令**：`{cmd_str}`{irrev}"
    )
    topic = str(project_label or apr.get("project") or apr.get("tool") or "对外工具").strip()
    caller = str(apr.get("caller_role") or "系统").strip()
    status_norm = str(resolved_status or "").strip().lower()
    elements = []
    if status_norm:
        if status_norm == "approved":
            template = "green"
            title = f"【已同意｜{topic}｜{caller}】对外工具已放行：{apr['tool']}"
        elif status_norm == "rejected":
            template = "red"
            title = f"【已拒绝｜{topic}｜{caller}】对外工具已拒绝：{apr['tool']}"
        else:
            template = "grey"
            title = f"【已处理｜{topic}｜{caller}】对外工具审批：{apr['tool']}"
        note_text = str(resolved_note or resolved_status).strip()[:600]
        elements.append({"tag": "markdown", "content": f"{base_body}\n- **处理结果**：{note_text}"})
    else:
        template = "orange"
        title = f"【待审批｜{topic}｜{caller}】对外工具执行确认：{apr['tool']}"
        hint_prefix = "可直接点下方按钮处理，或回复文字" if interactive else "请直接回复文字"
        body = (
            f"{base_body}\n"
            + f"{hint_prefix}：`/同意 {apr['id']}`、`/拒绝 {apr['id']}`，或回复「以后这类不再问 {apr['id']}」。"
            + dir_hint
        )
        elements.append({"tag": "markdown", "content": body})
        if interactive:
            btn_specs = [
                ("同意本次", "primary_filled", "approve_once"),
                ("同意并长期放行", "default", "approve_always"),
            ]
            if eff_dirs and not apr.get("authz_managed"):
                btn_specs.append(("按目录放行", "default", "approve_dir"))
            btn_specs.append(("拒绝", "danger", "reject"))
            cols = [
                {
                    "tag": "column",
                    "width": "auto",
                    "elements": [{
                        "tag": "button",
                        "text": {"tag": "plain_text", "content": label},
                        "type": btype,
                        "size": "small",
                        "behaviors": [{
                            "type": "callback",
                            "value": {
                                "dudu_action": "approval_decide",
                                "approval_id": str(apr["id"]),
                                "decision": dec,
                            },
                        }],
                    }],
                }
                for label, btype, dec in btn_specs
            ]
            elements.append({
                "tag": "column_set",
                "flex_mode": "flow",
                "horizontal_spacing": "small",
                "columns": cols,
            })
    return {
        "schema": "2.0",
        "config": {"update_multi": True, "width_mode": "default", "enable_forward": False},
        "header": {"title": {"tag": "plain_text", "content": title}, "template": template},
        "body": {"direction": "vertical", "vertical_spacing": "medium", "elements": elements},
    }


def render_board_html(snapshot=None, *, token=""):
    del token  # 令牌仅经 URL 查询参数与 X-Dudu-Token 请求头传递，严禁写入 HTML 源码。
    page_html = _load_board_ui_html()
    aname = (str(snapshot.get("assistant_name") or "").strip() if isinstance(snapshot, dict) else "") or assistant_name()
    if aname != "Dudu":
        esc_name = _esc(aname)
        page_html = page_html.replace("<title>Dudu 指挥台</title>", f"<title>{esc_name} 指挥台</title>", 1)
        page_html = page_html.replace(
            '<span class="brand-title" id="brand-title">Dudu 指挥台</span>',
            f'<span class="brand-title" id="brand-title">{esc_name} 指挥台</span>',
            1,
        )
    return page_html


_ALLOWED_BOARD_POST_PATHS = frozenset({
    "/api/board/approvals/decide",
    "/api/board/authz/upsert",
    "/api/board/authz/revoke",
})
_MAX_BOARD_POST_BYTES = 64 * 1024


class _BoardHTTPServer(ThreadingHTTPServer):
    allow_reuse_address, daemon_threads = True, True

    def __init__(self, address, handler_cls, *, builder, token, action_handler=None):
        self.builder, self.token, self.action_handler = builder, token, action_handler
        super().__init__(address, handler_cls)


class _BoardHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        logging.debug("board-http: " + fmt, *args)

    def _authorized(self, query):
        cands = [*(query.get("token") or [])[:1]]
        if hdr := self.headers.get("X-Dudu-Token"):
            cands.append(hdr.strip())
        if (auth := self.headers.get("Authorization") or "").lower().startswith("bearer "):
            cands.append(auth[7:].strip())
        return any(hmac.compare_digest(c, self.server.token) for c in cands if isinstance(c, str))

    def _authorized_post(self):
        cands = []
        if hdr := self.headers.get("X-Dudu-Token"):
            cands.append(hdr.strip())
        if (auth := self.headers.get("Authorization") or "").lower().startswith("bearer "):
            cands.append(auth[7:].strip())
        return any(hmac.compare_digest(c, self.server.token) for c in cands if isinstance(c, str))

    def _send(self, code, ctype, body):
        raw = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(int(code))
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _method_not_allowed(self):
        self._send(HTTPStatus.METHOD_NOT_ALLOWED, "application/json; charset=utf-8", json.dumps({"ok": False, "error": "仅允许读取或经鉴权的指定审批/授权操作接口"}, ensure_ascii=False))

    do_PUT = do_PATCH = do_DELETE = _method_not_allowed

    def do_POST(self):
        parsed = urlsplit(self.path)
        if parsed.path not in _ALLOWED_BOARD_POST_PATHS or not callable(getattr(self.server, "action_handler", None)):
            self._method_not_allowed()
            return
        if (self.headers.get("Sec-Fetch-Site") or "").strip().lower() == "cross-site":
            self._send(HTTPStatus.FORBIDDEN, "application/json; charset=utf-8", json.dumps({"ok": False, "error": "拒绝跨站写请求"}, ensure_ascii=False))
            return
        if (origin := (self.headers.get("Origin") or "").strip()):
            try:
                op, hp = urlsplit(origin), (self.headers.get("Host") or "").strip()
                if not op.netloc or not hp or op.netloc.lower() != hp.lower():
                    self._send(HTTPStatus.FORBIDDEN, "application/json; charset=utf-8", json.dumps({"ok": False, "error": "拒绝跨源或匿名源写请求"}, ensure_ascii=False))
                    return
            except ValueError:
                self._send(HTTPStatus.FORBIDDEN, "application/json; charset=utf-8", json.dumps({"ok": False, "error": "Origin 头无效"}, ensure_ascii=False))
                return
        if not self._authorized_post():
            self._send(HTTPStatus.UNAUTHORIZED, "application/json; charset=utf-8", json.dumps({"ok": False, "error": "未授权：POST 操作必须通过 X-Dudu-Token 或 Bearer 请求头携带有效令牌"}, ensure_ascii=False))
            return
        if (self.headers.get("Transfer-Encoding") or "").strip():
            self._send(HTTPStatus.BAD_REQUEST, "application/json; charset=utf-8", json.dumps({"ok": False, "error": "不支持 Transfer-Encoding 分块请求体"}, ensure_ascii=False))
            return
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            length = -1
        if length < 0 or length > _MAX_BOARD_POST_BYTES:
            self._send(HTTPStatus.BAD_REQUEST, "application/json; charset=utf-8", json.dumps({"ok": False, "error": "请求体大小无效或超过 64KB 上限"}, ensure_ascii=False))
            return
        if length > 0:
            ctype = (self.headers.get("Content-Type") or "").strip().lower()
            if not ctype or not ctype.startswith("application/json"):
                self._send(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "application/json; charset=utf-8", json.dumps({"ok": False, "error": "请求体 Content-Type 须为 application/json"}, ensure_ascii=False))
                return
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8")) if raw else {}
        except ValueError:
            self._send(HTTPStatus.BAD_REQUEST, "application/json; charset=utf-8", json.dumps({"ok": False, "error": "请求体须为合法 JSON"}, ensure_ascii=False))
            return
        if not isinstance(payload, dict):
            self._send(HTTPStatus.BAD_REQUEST, "application/json; charset=utf-8", json.dumps({"ok": False, "error": "请求体须为 JSON 对象"}, ensure_ascii=False))
            return
        try:
            res = self.server.action_handler(parsed.path, payload)
        except PermissionError as exc:
            self._send(HTTPStatus.FORBIDDEN, "application/json; charset=utf-8", json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
            return
        except (AuthzError, ValueError) as exc:
            self._send(HTTPStatus.BAD_REQUEST, "application/json; charset=utf-8", json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
            return
        except Exception:
            logging.exception("board action failed: %s", parsed.path)
            self._send(HTTPStatus.INTERNAL_SERVER_ERROR, "application/json; charset=utf-8", json.dumps({"ok": False, "error": "内部错误，请查看服务日志"}, ensure_ascii=False))
            return
        status_code = int(res.get("status", HTTPStatus.OK)) if isinstance(res, dict) and not res.get("ok", True) else HTTPStatus.OK
        self._send(status_code, "application/json; charset=utf-8", json.dumps(res, ensure_ascii=False))

    def do_GET(self):
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query, keep_blank_values=False)
        if not self._authorized(query):
            self._send(HTTPStatus.UNAUTHORIZED, "text/plain; charset=utf-8", "未授权：请使用 dudu board --url 获取带令牌链接。\n")
            return
        if parsed.path == "/api/board":
            pf = (query.get("project") or [""])[0].strip()
            snap = self.server.builder.snapshot(project_filter=pf or None)
            self._send(HTTPStatus.OK, "application/json; charset=utf-8", json.dumps(snap, ensure_ascii=False))
        elif parsed.path in ("/", "/index.html", "/projects", "/usage", "/approvals"):
            cfg = load_config(getattr(self.server.builder, "config_override", None))
            self._send(
                HTTPStatus.OK,
                "text/html; charset=utf-8",
                render_board_html({"assistant_name": assistant_name(cfg)}, token=self.server.token),
            )
        else:
            self._send(HTTPStatus.NOT_FOUND, "text/plain; charset=utf-8", "Not Found\n")


def load_or_create_board_token(state_base):
    p = board_token_path(state_base)
    try:
        if p.is_file() and len(ex := p.read_text(encoding="utf-8").strip()) >= 24:
            os.chmod(p, 0o600)
            return ex
    except OSError:
        pass
    tok = secrets.token_urlsafe(32)
    atomic_bytes(p, (tok + "\n").encode("utf-8"), mode=0o600)
    return tok


class BoardServer:
    def __init__(self, state_base, *, builder, config_override=None, port=None, action_handler=None):
        self.base, self.builder, self.config_override, self._explicit_port = state_dir(state_base), builder, config_override, port
        self.action_handler = action_handler
        self.token, self._server, self._thread, self.port = load_or_create_board_token(self.base), None, None, None

    def url(self):
        return f"http://127.0.0.1:{self.port}/?token={self.token}" if self.port is not None else ""

    def start(self):
        cfg = load_config(self.config_override)
        if self._explicit_port is None and not bool(get_setting("board.enabled", True, config=cfg)):
            return None
        desired = int(self._explicit_port) if self._explicit_port is not None else board_port(cfg)
        try:
            srv = _BoardHTTPServer(("127.0.0.1", desired), _BoardHandler, builder=self.builder, token=self.token, action_handler=self.action_handler)
        except OSError as exc:
            if desired == 0:
                raise
            logging.warning("看板端口 %s 被占用（%s），改用系统分配的本机空闲端口", desired, exc)
            srv = _BoardHTTPServer(("127.0.0.1", 0), _BoardHandler, builder=self.builder, token=self.token, action_handler=self.action_handler)
        self._server, self.port = srv, int(srv.server_address[1])
        atomic_json(board_info_path(self.base), {"host": "127.0.0.1", "port": self.port, "url": self.url(), "started_at": time.time()})
        self._thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.2}, name="dudu-board-http", daemon=True)
        self._thread.start()
        return self.url()

    def stop(self):
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except OSError:
                pass
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        self.port = None
