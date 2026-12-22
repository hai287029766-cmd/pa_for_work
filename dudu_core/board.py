"""Agent 管理看板（R8）：用量与成本汇总、健康事件、员工卡快照、飞书卡片与单页服务端渲染本机 HTTP 服务。"""
import datetime as dt
import hmac
import html
import json
import logging
import os
import secrets
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .approvals import extract_approval_dir_targets, format_match_brief
from .backends import agy as agy_backend, codex as codex_backend, dsh as dsh_backend
from .config import assistant_name, board_port, get_setting, load_config
from .paths import (
    BEIJING, append_jsonl, atomic_bytes, atomic_json, board_info_path,
    board_token_path, fmt_bj, health_log_path, read_jsonl, state_dir,
)
from .projects import parse_project_card
from .usage import UNREPORTED, list_usage

_PRICING_RESERVED = frozenset({"currency", "subscriptions", "models"})
_PAGE_CSS = (
    'body{font-family:-apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif;margin:0;background:#f5f7fa;color:#1f2937}'
    'header{background:#111827;color:#fff;padding:12px 20px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px}'
    'header h1{font-size:17px;margin:0}nav a{color:#cbd5e1;text-decoration:none;margin-right:14px;font-size:14px;padding:4px 8px;border-radius:4px}'
    'nav a:hover{background:#374151;color:#fff}main{max-width:1280px;margin:18px auto;padding:0 16px}'
    '.bar{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;margin-bottom:14px}'
    '.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px;margin-bottom:16px}'
    '.kpi{background:#fff;border:1px solid #e5e7eb;border-radius:8px;padding:12px 14px}.kpi .label{font-size:12px;color:#6b7280}.kpi .val{font-size:18px;font-weight:600;margin-top:4px}'
    'table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e5e7eb;border-radius:8px;overflow:hidden;margin-bottom:18px;font-size:13px}'
    'th,td{padding:9px 11px;border-bottom:1px solid #eef0f3;text-align:left;vertical-align:top}th{background:#f9fafb;font-weight:600;color:#374151}h2{font-size:15px;margin:20px 0 10px}'
    '.badge{display:inline-block;padding:2px 7px;border-radius:10px;font-size:12px;font-weight:500}.b-ok{background:#dcfce7;color:#166534}.b-run{background:#dbeafe;color:#1e40af}'
    '.b-warn{background:#fef9c3;color:#854d0e;border:1px solid #fde047}.b-alert{background:#fee2e2;color:#991b1b}'
    '.muted{color:#6b7280;font-size:12px}select{padding:5px 8px;border:1px solid #d1d5db;border-radius:5px;font-size:13px}ul.compact{margin:4px 0 0 16px;padding:0}ul.compact li{margin:2px 0}'
)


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

    for row in list_usage(state_base):
        t = row.get("time")
        if not isinstance(t, (int, float)) or t < cutoffs["30d"] or t > ts + 300:
            continue
        role, proj = str(row.get("role") or "未知"), (str(row["project"]).strip() if row.get("project") else "未归类")
        backend, model = str(row.get("backend") or ""), str(row.get("model") or "")
        mkey = f"{backend}/{model}" if model else (backend or "unknown")
        mode, rates = _lookup_rate(backend, model, cfg)
        vals = {k: row.get(k) if type(row.get(k)) is int else None for k in ("input_tokens", "output_tokens", "cache_tokens", "thinking_tokens")}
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


def list_health_events(state_base, *, role=None, limit=50):
    rows = sorted((r for r in read_jsonl(health_log_path(state_base)) if not role or r.get("role") == role), key=lambda r: float(r.get("time") or 0.0), reverse=True)
    return rows[:limit] if limit else rows


class BoardBuilder:
    def __init__(self, *, state_base, roles, mailbox, tasks, projects, skills, tools,
                 approvals=None, config_override=None, wall_clock=time.time, live_status_fn=None):
        self.base, self.roles, self.mailbox, self.tasks = state_dir(state_base), roles, mailbox, tasks
        self.projects, self.skills, self.tools, self.approvals = projects, skills, tools, approvals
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
                proj_warn[pid] = ev.get("kind") == "card_not_updated"

        agents = []
        for role in self.roles.list_roles():
            rname = role["name"]
            running, queued = self.mailbox.role_snapshot(rname)
            finished = self.mailbox.recent_finished(rname, limit=5)
            active_tasks = [
                {"id": t["id"], "title": t.get("title") or _one_line(t.get("text"), 32), "backend": t["backend"],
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

            rh = [ev for ev in health_all if ev.get("role") == rname]
            lcard = next((ev for ev in rh if ev.get("kind") in ("card_not_updated", "card_updated")), None)
            cwarn = bool(lcard and lcard.get("kind") == "card_not_updated")
            now_box.update(card_warning=cwarn, card_warning_text=lcard["message"] if cwarn else "")
            lissue = next((ev for ev in rh if ev.get("level") in ("warning", "alert")), None)
            hst = "warning" if cwarn else ("alert" if lissue and lissue.get("level") == "alert" and (now - float(lissue.get("time") or 0.0)) < 86400 else "ok")
            folder = Path(role["files"])
            agents.append({
                "profile": {
                    "name": rname, "lead": bool(role.get("lead")), "duty": role["duty"],
                    "projects": [{"id": p["id"], "name": p["name"]} for p in self.projects.projects_for_role(rname, role.get("projects"))],
                    "backend": role["backend"], "model": role.get("model") or "", "effort": role.get("effort") or "high",
                    "backend_spec": format_backend_spec(role["backend"], role.get("model") or "", role.get("effort") or "high", cfg=cfg),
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

        return {
            "generated_at": now, "generated_text": fmt_time(now, full=True), "project_filter": clean_f,
            "assistant_name": assistant_name(cfg),
            "agents": agents, "projects": proj_views, "overview": ov_entries, "overview_text": self.projects.format_overview(), "usage": usage_sum,
            "recent_tools": [{"call_id": tc.get("call_id"), "time_text": fmt_time(tc.get("time")), "tool": tc.get("tool"),
                              "mode": tc.get("mode"), "role": tc.get("role"), "task_id": tc.get("task_id"),
                              "project": tc.get("project") or "", "status": tc.get("status"),
                              "returncode": tc.get("returncode"), "duration_ms": tc.get("duration_ms")} for tc in tools_all[:30]],
            "pending_approvals": self.tools.list_approvals(statuses=("pending",)),
            "standing_approvals": self.approvals.list_rules(include_revoked=True) if self.approvals is not None else [],
            "active_approvals_count": len(self.approvals.list_rules(include_revoked=False)) if self.approvals is not None else 0,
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


def format_model_tail(backend, model="", effort="", *, cfg=None):
    b = str(backend or "").strip().lower()
    if b in ("claude", "gemini"):
        m = agy_backend.resolve_model(b, model=model, effort=effort or "high", cfg=cfg)
        low = m.lower()
        eff = next((suf[1:] for suf in ("-xhigh", "-high", "-medium", "-low") if low.endswith(suf)), None)
        if not eff:
            eff = str(effort or "").strip().lower()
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
        m = agy_backend.resolve_model(b, model=model, effort=effort or "high", cfg=cfg)
        low = m.lower()
        eff = next((suf[1:] for suf in ("-xhigh", "-high", "-medium", "-low") if low.endswith(suf)), None)
        if not eff:
            eff = str(effort or "").strip().lower()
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
    for role in roles.list_roles():
        running, queued = mailbox.role_snapshot(role["name"])
        rcnt = mailbox.running_count(role["name"]) if hasattr(mailbox, "running_count") else (1 if running else 0)
        spec = format_backend_spec(role.get("backend"), role.get("model") or "", role.get("effort") or "high", cfg=cfg_eff)
        if running is not None:
            proj = f"｜项目：{running['project']}" if running.get("project") else ""
            dur = fmt_duration(ts - float(running.get("started_at") or running.get("created") or ts))
            pnote = f"（{rcnt} 个并行子会话）" if rcnt > 1 else ""
            busy = f"在忙{pnote}：「{letter_title(running, 28)}」（已跑 {dur}{proj}）"
        else:
            busy = "空闲"
        lines.append(f"{role['name']}｜底座：{spec}｜{busy}｜排队 {len(queued)} 封")
    rt, qt = tasks.list_tasks(statuses=("running",)), tasks.list_tasks(statuses=("queued",))
    if rt or qt:
        lines.append(f"任务会话｜运行中 {len(rt)} 个｜排队 {len(qt)} 个")
        for label, items, ts_key in (("运行中", rt, "started_at"), ("排队中", qt, "created")):
            for t in items[:8]:
                tspec = format_backend_spec(t.get("backend"), t.get("model") or "", t.get("effort") or "high", cfg=cfg_eff)
                proj = f"｜项目：{t['project']}" if t.get("project") else ""
                dur = fmt_duration(ts - float(t.get(ts_key) or t.get("created") or ts))
                act = "跑" if label == "运行中" else "等"
                lines.append(f"  - 任务 {t['id']}：{t.get('owner_role') or '未知'} → {tspec}｜{label}｜「{letter_title(t, 28)}」{proj}（已{act} {dur}）")
            if len(items) > 8:
                lines.append(f"  - 其余 {len(items) - 8} 个{label}任务会话未展开")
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

    def _rline(r):
        return f"- {r['name']}｜底座：{_backend_label(r)}｜项目：{_proj_names(r)}｜职责：{r['duty']}"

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
        *(f"  - 任务会话 {t['id']}（{t['backend']}｜{t['status']}｜{t['elapsed_text']}）：{t['title']}" for t in n["active_tasks"]),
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
            line += f"\n  - 任务 {t['id']}（{t['backend']}｜{t['status']}｜{t['elapsed_text']}{tp}）：{t['title']}"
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
            + (f"\n- 有效长期授权：{snapshot.get('active_approvals_count', 0)} 条（待确认 {len(snapshot.get('pending_approvals') or [])} 条）")
            + (f"\n- 本机只读看板：{url}" if url else "")
            + "\n- 刷新发 `/看板`；查看单个员工卡或项目发 `/看板 <角色名|项目>`"
        )}},
    ]
    aname = str(snapshot.get("assistant_name") or "").strip() or assistant_name()
    return {"config": {"wide_screen_mode": True, "update_multi": True},
            "header": {"title": {"tag": "plain_text", "content": f"{aname} Agent 管理看板（{snapshot['generated_text']}）"}, "template": "blue"}, "elements": elements}


def build_outward_approval_card(apr, *, project_label="", dir_targets=None):
    cmd_str = " ".join(apr.get("command") or [])
    irrev = "\n- **风险提示**：该工具标记为不可逆动作" if apr.get("irreversible") else ""
    eff_dirs = dir_targets if dir_targets is not None else extract_approval_dir_targets(
        apr,
        declared_params=apr.get("declared_params") or (),
        path_params=apr.get("path_params") or (),
        free_params=apr.get("free_params") or (),
    )
    dir_hint = ""
    if eff_dirs:
        first_dir = next(iter(eff_dirs.values()))
        dir_hint = (
            f"\n如需按目录长期放行（同目标批量发文件免逐个确认），可回复：`/同意目录 {apr['id']}`"
            f"（默认放行 `{first_dir}`，也可写 `/同意目录 {apr['id']} <上层目录>`）。"
        )
    body = (
        f"- **申请编号**：`{apr['id']}`\n- **工具**：{apr['tool']}"
        + (f"（{apr['description']}）" if apr.get("description") else "")
        + f"\n- **发起方**：{apr.get('caller_role') or '未知'}"
        + (f"（任务 {apr['task_id']}）" if apr.get("task_id") else "")
        + f"\n- **完整命令**：`{cmd_str}`{irrev}\n"
        + f"请直接回复文字：`/同意 {apr['id']}`、`/拒绝 {apr['id']}`，或回复「以后这类不再问 {apr['id']}」。"
        + dir_hint
    )
    elements = [{"tag": "div", "text": {"tag": "lark_md", "content": body}}]
    topic = str(project_label or apr.get("project") or apr.get("tool") or "对外工具").strip()
    caller = str(apr.get("caller_role") or "系统").strip()
    return {"config": {"wide_screen_mode": True, "update_multi": True},
            "header": {"title": {"tag": "plain_text", "content": f"【待审批｜{topic}｜{caller}】对外工具执行确认：{apr['tool']}"}, "template": "orange"}, "elements": elements}


def render_board_html(snapshot, *, token):
    u, o, pf = snapshot["usage"], snapshot["usage"]["overall"], snapshot.get("project_filter") or ""
    opts = ['<option value="">全部项目</option>'] + [
        f'<option value="{_esc(p["id"])}"{" selected" if pf in (p["id"], p["name"]) else ""}>{_esc(p["name"])}（{_esc(p["id"])}）</option>'
        for p in snapshot["projects"]
    ]
    agent_rows = []
    for ag in snapshot["agents"]:
        p, n, q, au, h = ag["profile"], ag["now"], ag["queue"], ag["usage"], ag["health"]
        st_cls = "b-ok" if n["state"] == "idle" else ("b-run" if n["state"] == "running" else "b-warn")
        st_html = f'<span class="badge {st_cls}">{_esc(n["state_label"])}</span>'
        if n["title"]:
            st_html += f'<div>{_esc(n["title"])} <span class="muted">({_esc(n["elapsed_text"])})</span></div>'
        if n["active_tasks"]:
            st_html += f'<div class="muted">任务会话：{len(n["active_tasks"])} 个</div>'
        if n["card_warning"]:
            st_html += f'<div><span class="badge b-warn">项目卡未更新</span> <span class="muted">{_esc(n["card_warning_text"])}</span></div>'
        q_html = f"<strong>{q['count']}</strong> 封" + (
            "<ul class='compact'>" + "".join(f"<li>{_esc(it['title'])} <span class='muted'>({_esc(it['from'])} · {_esc(it['waited_text'])})</span></li>" for it in q["items"][:5]) + "</ul>"
            if q["items"] else ""
        )
        rec_items = [
            f"<li><span class='muted'>{_esc(r['time_text'])}</span> [{_esc(r['project'])}] {'成功' if r['ok'] else '失败'}"
            + (" <span class='badge b-warn'>未更新卡</span>" if r.get("card_updated") is False else "")
            + f"：{_esc(r['summary'])}</li>"
            for r in ag["recent"]
        ]
        rec_html = ("<ul class='compact'>" + "".join(rec_items) + "</ul>") if rec_items else "暂无"
        h_cls = "b-ok" if h["status"] == "ok" else ("b-warn" if h["status"] == "warning" else "b-alert")
        t_html = ("<div class='muted'>工具：" + "、".join(_esc(f"{t['tool']}({t['status']})") for t in ag["recent_tools"][:3]) + "</div>") if ag["recent_tools"] else ""
        ag_projs = "、".join(f"{x['name']}({x['id']})" for x in p["projects"]) or "无"
        ag_skills = "、".join(s["name"] for s in p["skills"]) or "无"
        agent_rows.append(
            f"<tr><td><strong>{_esc(p['name'])}</strong> <span class='muted'>（{'主理' if p['lead'] else '部门'}）</span><br>{_esc(p['duty'])}"
            f"<br><span class='muted'>底座：{_esc(p.get('backend_spec') or _backend_label(p))}｜备用：{_esc(' → '.join(p['fallback']) or '无')}</span>"
            f"<br><span class='muted'>项目：{_esc(ag_projs)}｜技能：{_esc(ag_skills)}</span>"
            f"<br><span class='muted'>文件：{_esc(p['files']['dir'])}</span></td><td>{st_html}</td><td>{q_html}</td><td>{rec_html}</td>"
            f"<td>今日：{_esc(_bucket_brief(au['today']))}<br>7天：{_esc(_bucket_brief(au['7d']))}<br>30天：{_esc(_bucket_brief(au['30d']))}</td>"
            f"<td><span class='badge {h_cls}'>{_esc(h['status'])}</span><div class='muted'>{_esc(h['last_event'])}</div>{t_html}</td></tr>"
        )

    proj_rows = [
        f"<tr><td><strong>{_esc(p['name'])}</strong> <span class='muted'>({_esc(p['id'])})</span>"
        + (" <span class='badge b-warn'>项目卡未更新</span>" if p["card_warning"] else "")
        + f"<br><span class='muted'>{_esc(p['card_path'])}</span></td>"
        + ("<td><span class='badge b-ok'>已建卡</span>" if p["card_exists"] else "<td><span class='muted'>未建卡</span>")
        + f" <span class='muted'>{_esc(p['status'])}/{_esc(p['source'])}</span></td>"
        + f"<td>{_esc(p['progress'])}</td><td>{_esc(p['blocker'])}</td><td>{_esc('、'.join(p['departments']) or '无')}</td><td>{_esc(p['updated_text'])}</td>"
        + f"<td>7天：{_esc(_bucket_brief(p['usage']['7d']))}<br>30天：{_esc(_bucket_brief(p['usage']['30d']))}</td></tr>"
        for p in snapshot["projects"]
    ]

    def _u_cell(b):
        tb = b.get("tokens_breakdown_text") or b.get("tokens_text") or "0"
        return f"{_esc(b['tokens_text'])} / <strong>{_esc(_bucket_cost_part(b))}</strong><div class='muted'>{_esc(tb)}</div>"

    def _u_tbl(title, mp):
        trs = "".join(
            f"<tr><td><strong>{_esc(k)}</strong></td><td>{_u_cell(b['today'])}</td>"
            f"<td>{_u_cell(b['7d'])}</td><td>{_u_cell(b['30d'])}</td></tr>"
            for k, b in mp.items()
        ) or '<tr><td colspan="4" class="muted">暂无用量记录</td></tr>'
        return f"<h3>{_esc(title)}</h3><table><thead><tr><th>维度</th><th>今日</th><th>近 7 天</th><th>近 30 天</th></tr></thead><tbody>{trs}</tbody></table>"

    tool_rows = "".join(
        f"<tr><td>{_esc(tc['time_text'])}</td><td>{_esc(tc['tool'])}</td><td>{_esc(tc['mode'])}</td>"
        f"<td>{_esc(tc['role'])}{(' (' + _esc(tc['task_id']) + ')') if tc.get('task_id') else ''}</td>"
        f"<td>{_esc(tc['status'])}</td><td>{_esc(tc.get('duration_ms', ''))} ms</td></tr>"
        for tc in snapshot["recent_tools"]
    ) or '<tr><td colspan="6" class="muted">暂无工具调用记录</td></tr>'

    rules, pending = snapshot.get("standing_approvals") or [], snapshot.get("pending_approvals") or []
    rule_rows = "".join(
        f"<tr><td><strong>#{_esc(r['id'])}</strong><br>"
        + ("<span class='badge b-alert'>已撤销</span>" if r.get("revoked") else "<span class='badge b-ok'>有效</span>")
        + f"</td><td>{_esc(r.get('scope') or '')}</td><td><code>{_esc(format_match_brief(r.get('match')))}</code></td>"
        + ("<td><span class='badge b-warn'>每次告知</span></td>" if r.get("irreversible_notify") else "<td><span class='muted'>否</span></td>")
        + f"<td>{_esc(r.get('created_text') or fmt_time(r.get('created')))}</td><td>{r.get('used_count', 0)}"
        + (f"<div class='muted'>最近：{_esc(fmt_time(r['last_used_at']))}</div>" if r.get("last_used_at") else "")
        + f"</td><td><code>{_esc((r.get('evidence') or {}).get('message_id') or '—')}</code>"
        + (f"<div class='muted'>{_esc((r.get('evidence') or {}).get('excerpt'))}</div>" if (r.get("evidence") or {}).get("excerpt") else "")
        + "</td></tr>"
        for r in rules
    ) or '<tr><td colspan="7" class="muted">暂无长期授权记录</td></tr>'

    pending_rows = "".join(
        f"<tr><td><code>{_esc(p['id'])}</code></td><td>{_esc(p.get('tool') or '')}</td><td>{_esc(p.get('caller_role') or '')}</td>"
        f"<td><code>{_esc(p.get('args_summary') or ' '.join(p.get('args') or []))}</code></td><td>{_esc(fmt_time(p.get('created_at')))}</td></tr>"
        for p in pending
    ) or '<tr><td colspan="5" class="muted">暂无待本人确认的对外动作</td></tr>'

    ag_body = "".join(agent_rows) or '<tr><td colspan="6" class="muted">无匹配角色</td></tr>'
    pr_body = "".join(proj_rows) or '<tr><td colspan="7" class="muted">暂无项目</td></tr>'
    aname = str(snapshot.get("assistant_name") or "").strip() or assistant_name()
    return (
        '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta http-equiv="refresh" content="5">'
        f"<title>{_esc(aname)} Agent 管理看板</title><style>{_PAGE_CSS}</style></head><body>"
        f"<header><h1>{_esc(aname)} Agent 管理看板（只读）</h1>"
        "<nav><a href='#agents'>员工卡</a><a href='#projects'>项目</a><a href='#usage'>用量与成本</a><a href='#approvals'>授权清单</a></nav></header>"
        f"<main><div class='bar'><form method='get' action='/'><input type='hidden' name='token' value='{_esc(token)}'>按项目筛选：<select name='project' onchange='this.form.submit()'>{''.join(opts)}</select></form>"
        f"<div class='muted'>更新时间：{_esc(snapshot['generated_text'])}（每 5 秒自动刷新）</div></div>"
        f"<div class='cards'><div class='kpi'><div class='label'>角色数</div><div class='val'>{len(snapshot['agents'])}</div></div>"
        f"<div class='kpi'><div class='label'>今日用量 / 金额</div><div class='val'>{_esc(o['today']['tokens_text'])} / {_esc(_bucket_cost_part(o['today']))}</div><div class='muted'>{_esc(o['today'].get('tokens_breakdown_text') or '')}</div></div>"
        f"<div class='kpi'><div class='label'>近 7 天用量 / 金额</div><div class='val'>{_esc(o['7d']['tokens_text'])} / {_esc(_bucket_cost_part(o['7d']))}</div><div class='muted'>{_esc(o['7d'].get('tokens_breakdown_text') or '')}</div></div>"
        f"<div class='kpi'><div class='label'>有效授权 / 待确认</div><div class='val'>{snapshot.get('active_approvals_count', 0)} / {len(pending)}</div></div></div>"
        f"<h2 id='agents'>员工卡</h2><table><thead><tr><th>画像</th><th>现在</th><th>排队</th><th>最近 5 次交付</th><th>用量与成本</th><th>健康与工具</th></tr></thead><tbody>{ag_body}</tbody></table>"
        f"<h2 id='projects'>项目总览（共 {len(snapshot['projects'])} 个）</h2><table><thead><tr><th>项目</th><th>状态</th><th>当前进度</th><th>卡点</th><th>相关部门</th><th>最近更新</th><th>花费</th></tr></thead><tbody>{pr_body}</tbody></table>"
        f"<h2 id='usage'>用量与成本</h2>{_u_tbl('按角色拆分（含派出任务会话）', u['by_role'])}{_u_tbl('按项目拆分', u['by_project'])}{_u_tbl('按底座 / 模型拆分', u['by_model'])}"
        f"<h3>近期工具调用记录</h3><table><thead><tr><th>时间</th><th>工具</th><th>方式</th><th>调用方</th><th>结果</th><th>耗时</th></tr></thead><tbody>{tool_rows}</tbody></table>"
        f"<h2 id='approvals'>授权清单（approvals.json）</h2><table><thead><tr><th>编号 / 状态</th><th>授权范围</th><th>匹配条件</th><th>不可逆告知</th><th>创建时间</th><th>已用次数</th><th>依据</th></tr></thead><tbody>{rule_rows}</tbody></table>"
        f"<h3>待确认对外动作</h3><table><thead><tr><th>申请编号</th><th>工具</th><th>调用方</th><th>参数摘要</th><th>发起时间</th></tr></thead><tbody>{pending_rows}</tbody></table>"
        "</main></body></html>"
    )


class _BoardHTTPServer(ThreadingHTTPServer):
    allow_reuse_address, daemon_threads = True, True

    def __init__(self, address, handler_cls, *, builder, token):
        self.builder, self.token = builder, token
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

    def _send(self, code, ctype, body):
        raw = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(int(code))
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _method_not_allowed(self):
        self._send(HTTPStatus.METHOD_NOT_ALLOWED, "application/json; charset=utf-8", json.dumps({"ok": False, "error": "看板严格只读，不允许写操作"}, ensure_ascii=False))

    do_POST = do_PUT = do_PATCH = do_DELETE = _method_not_allowed

    def do_GET(self):
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query, keep_blank_values=False)
        if not self._authorized(query):
            self._send(HTTPStatus.UNAUTHORIZED, "text/plain; charset=utf-8", "未授权：请使用 dudu board --url 获取带令牌链接。\n")
            return
        pf = (query.get("project") or [""])[0].strip()
        snap = self.server.builder.snapshot(project_filter=pf or None)
        if parsed.path == "/api/board":
            self._send(HTTPStatus.OK, "application/json; charset=utf-8", json.dumps(snap, ensure_ascii=False))
        elif parsed.path in ("/", "/index.html", "/projects", "/usage", "/approvals"):
            self._send(HTTPStatus.OK, "text/html; charset=utf-8", render_board_html(snap, token=self.server.token))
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
    def __init__(self, state_base, *, builder, config_override=None, port=None):
        self.base, self.builder, self.config_override, self._explicit_port = state_dir(state_base), builder, config_override, port
        self.token, self._server, self._thread, self.port = load_or_create_board_token(self.base), None, None, None

    def url(self):
        return f"http://127.0.0.1:{self.port}/?token={self.token}" if self.port is not None else ""

    def start(self):
        cfg = load_config(self.config_override)
        if self._explicit_port is None and not bool(get_setting("board.enabled", True, config=cfg)):
            return None
        desired = int(self._explicit_port) if self._explicit_port is not None else board_port(cfg)
        try:
            srv = _BoardHTTPServer(("127.0.0.1", desired), _BoardHandler, builder=self.builder, token=self.token)
        except OSError as exc:
            if desired == 0:
                raise
            logging.warning("看板端口 %s 被占用（%s），改用系统分配的本机空闲端口", desired, exc)
            srv = _BoardHTTPServer(("127.0.0.1", 0), _BoardHandler, builder=self.builder, token=self.token)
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
