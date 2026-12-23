"""每轮 token 用量流水：usage/YYYY-MM.jsonl。

从 CLI 输出解析净新输入、输出、缓存、思考 token；读不到的字段一律记「未上报」，不估算。
对跨轮续聊返回会话累计值的底座（codex / gemini / claude），按 (backend, session_id)
持久化累计高水位并落盘本轮增量（usage_scope="delta"）。
"""
import datetime as dt
import json
import math
import re
import time

from .paths import append_jsonl, atomic_json, file_lock, read_jsonl, roles_path, runs_root, usage_root

UNREPORTED = "未上报"
TOKEN_FIELDS = ("input_tokens", "output_tokens", "cache_tokens", "thinking_tokens")
CUMULATIVE_SESSION_BACKENDS = frozenset({"codex", "gemini", "claude"})
USAGE_SCOPE_DELTA = "delta"
_MONTH_FILE_RE = re.compile(r"^\d{4}-\d{2}\.jsonl$")


def _safe_read_json(path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return default


def _safe_float(val, default=0.0):
    if isinstance(val, bool):
        return default
    try:
        out = float(val)
    except (TypeError, ValueError):
        return default
    return out if math.isfinite(out) else default


def normalize_token_field(raw_usage, key):
    if isinstance(raw_usage, dict) and type(val := raw_usage.get(key)) is int and val >= 0:
        return val
    return UNREPORTED


def usage_file_for_time(state_base=None, timestamp=None):
    ts = float(time.time() if timestamp is None else timestamp)
    return usage_root(state_base) / f"{dt.datetime.fromtimestamp(ts).strftime('%Y-%m')}.jsonl"


def session_watermarks_path(state_base=None):
    return usage_root(state_base) / "session_watermarks.json"


def session_watermarks_lock_path(state_base=None):
    return usage_root(state_base) / "session_watermarks.lock"


def _active_role_watermark_keys(state_base):
    raw_roles = _safe_read_json(roles_path(state_base), default=[])
    keys = set()
    if isinstance(raw_roles, list):
        for ritem in raw_roles:
            if not isinstance(ritem, dict) or ritem.get("read_only"):
                continue
            rbk = str(ritem.get("backend") or "").strip().lower()
            rsess = str(ritem.get("session") or "").strip()
            if rbk in CUMULATIVE_SESSION_BACKENDS and rsess:
                keys.add(f"{rbk}:{rsess}")
    return keys


def _row_recorded_session(state_base, row):
    sess = str(row.get("session_id") or "").strip()
    if sess:
        return sess
    last_rid = str(row.get("run_id") or "").strip()
    if not last_rid or "/" in last_rid or "\\" in last_rid or ".." in last_rid:
        return ""
    rdir = runs_root(state_base) / last_rid
    for fname in ("result.json", "meta.json"):
        data = _safe_read_json(rdir / fname, default=None)
        if isinstance(data, dict) and isinstance(data.get("session"), str) and data["session"].strip():
            return data["session"].strip()
    return ""


def _seed_legacy_watermark(state_base, *, role, backend, session_id):
    """升级冷启动：从最近月份旧格式 YYYY-MM.jsonl 逆序回溯同角色同底座最后一条已上报旧行作为水位种子。

    遇全字段未上报（非 handoff）的旧行或刚升级后的未上报 delta 行时跳过继续向前找，
    防止断流/重试/未上报轮次提前中断种子导致整段历史累计被重复计费。
    """
    folder = usage_root(state_base)
    if not folder.is_dir():
        return None
    files = sorted(
        (p for p in folder.glob("*.jsonl") if p.is_file() and _MONTH_FILE_RE.match(p.name)),
        reverse=True,
    )[:2]
    for path in files:
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            continue
        for raw_ln in reversed(lines):
            if not raw_ln.strip():
                continue
            try:
                row = json.loads(raw_ln)
            except ValueError:
                continue
            if not isinstance(row, dict):
                continue
            if str(row.get("role") or "") != role:
                continue
            if str(row.get("backend") or "").strip().lower() != backend:
                continue
            if row.get("is_task") or str(row.get("letter_id") or "").startswith("t-"):
                continue
            st_low = str(row.get("status") or "").strip().lower()
            if st_low in ("handoff", "handoff_failed"):
                return None
            recorded_sess = _row_recorded_session(state_base, row)
            if recorded_sess and recorded_sess != session_id:
                return None
            vals = {f: normalize_token_field(row, f) for f in TOKEN_FIELDS}
            has_reported = any(type(v) is int for v in vals.values())
            if not has_reported:
                continue
            if row.get("usage_scope") == USAGE_SCOPE_DELTA:
                return None
            if backend == "codex" and type(vals["input_tokens"]) is int and type(vals["cache_tokens"]) is int:
                vals["input_tokens"] = max(0, vals["input_tokens"] - vals["cache_tokens"])
            seed = {f: v for f, v in vals.items() if type(v) is int and v >= 0}
            return seed or None
    return None


def record_usage(state_base=None, *, run_id, letter_id, role, backend, model="",
                 project=None, status="ok", raw_usage=None, timestamp=None,
                 session_id=None, is_task=False, is_resumed=None):
    ts = float(time.time() if timestamp is None else timestamp)
    bk = str(backend or "").strip().lower()
    eff_session = str(session_id or "").strip()
    eff_is_task = bool(is_task or str(letter_id or "").startswith("t-"))
    cur_tokens = {field: normalize_token_field(raw_usage, field) for field in TOKEN_FIELDS}
    reported = any(type(v) is int for v in cur_tokens.values())

    if reported and eff_session and bk in CUMULATIVE_SESSION_BACKENDS:
        wm_path = session_watermarks_path(state_base)
        with file_lock(session_watermarks_lock_path(state_base), exclusive=True):
            raw_entries = _safe_read_json(wm_path, default={})
            entries = raw_entries if isinstance(raw_entries, dict) else {}
            wm_key = f"{bk}:{eff_session}"
            use_prev = (is_resumed is True) or (is_resumed is None and not eff_is_task)
            prev = entries.get(wm_key) if (use_prev and isinstance(entries.get(wm_key), dict)) else None
            if prev is None and is_resumed is True and not eff_is_task and wm_key not in entries:
                prev = _seed_legacy_watermark(
                    state_base, role=str(role), backend=bk, session_id=eff_session,
                )
            delta_tokens = {}
            next_wm = {}
            for field in TOKEN_FIELDS:
                c = cur_tokens[field]
                if type(c) is int:
                    p = prev.get(field) if isinstance(prev, dict) else None
                    if type(p) is int and p >= 0:
                        delta_tokens[field] = (c - p) if c >= p else c
                    else:
                        delta_tokens[field] = c
                    next_wm[field] = c
                else:
                    delta_tokens[field] = UNREPORTED
                    p = prev.get(field) if isinstance(prev, dict) else None
                    if type(p) is int and p >= 0:
                        next_wm[field] = p
            entries[wm_key] = {**next_wm, "role": str(role), "last_run_id": str(run_id), "updated_at": ts}
            if len(entries) > 500:
                cutoff = ts - 30 * 86400.0
                active_keys = _active_role_watermark_keys(state_base)
                entries = {
                    k: v for k, v in entries.items()
                    if k == wm_key or k in active_keys or (isinstance(v, dict) and _safe_float(v.get("updated_at")) >= cutoff)
                }
            atomic_json(wm_path, entries, mode=0o600)
    else:
        delta_tokens = cur_tokens

    row = {
        "time": ts, "run_id": str(run_id), "letter_id": str(letter_id or ""),
        "role": str(role), "project": project, "backend": str(backend), "model": str(model or ""),
        "status": str(status), "usage_status": "已上报" if reported else UNREPORTED,
        "usage_scope": USAGE_SCOPE_DELTA, "session_id": eff_session, "is_task": eff_is_task,
        **delta_tokens,
    }
    append_jsonl(usage_file_for_time(state_base, ts), row)
    return row


def list_usage(state_base=None, month=None):
    folder = usage_root(state_base)
    if not folder.is_dir():
        return []
    files = [folder / f"{month}.jsonl"] if month else sorted(folder.glob("*.jsonl"))
    return [row for path in files if path.is_file() for row in read_jsonl(path)]
