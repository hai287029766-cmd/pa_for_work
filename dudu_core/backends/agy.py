"""Antigravity (agy) 底座适配（主理与部门默认 --dangerously-skip-permissions + permissions.deny 护栏；一次性任务会话强制 --sandbox）。"""
import itertools
import json
import logging
import os
import re
import stat
import sys
import tempfile
import time
from pathlib import Path

from ..config import get_setting, knowledge_dir, projects_dir
from ..paths import BIN_DIR, ROOT, has_forbidden_char, socket_path
from ..permissions import (
    SANDBOX_EXEC, _RULE_META_CHARS, _SESSION_UUID_RE, _dir_has_symlink, _is_safe_owned_dir, absolute,
    agy_extra_write_guard_sbpl, agy_readonly_sbpl, agy_settings_payload, filter_safe_tool_paths, is_ancestor,
    is_under, protected_paths, resolved, safe_task_read_path, sandbox_wrap, task_read_boundary,
)
from . import EMPTY_REPLY_TEXT, SOFT_TIMEOUT_EXIT_CODE, STEP_BUDGET_EXIT_CODE, _PERM_TLS_CERT_RE, _resolve_exec, budget_exceeded_result, child_env, classify_error, exec_backend, extract_usage, fail_result, ok_result, resolve_cli_binary, resolve_cli_model, stream_objects

_PERMISSION_DENIED_RE = re.compile(r"auto-denied|required the .* permission|permission check failed", re.I)
_TRANSIENT_MODEL_CATALOG_RE = re.compile(r"invalid model selection[^\r\n]*model[ \t]+(\S+)[ \t]+is not recognized as a known model", re.I)
_MODEL_FLAG_RE = re.compile(r"--model(?:[ \t]+|=)(?:\"([^\r\n\"]+)\"|'([^\r\n']+)'|([^\s)\"'\r\n]+))", re.I)
_PERM_AUTH_REVOKED_RE = re.compile(r"invalid_grant|token has been revoked|certificate revoked|permission denied|operation not permitted", re.I)
_DUDU_UNSAFE_QUOTED_CHARS = "\u0080-\u009f\u2028\u2029"
_DUDU_SAFE_NON_ASCII = (
    "\u00a1-\u00ac"
    "\u00ae-\u167f"
    "\u1681-\u180d"
    "\u180f-\u1fff"
    "\u2010-\u2027"
    "\u2030-\u205e"
    "\u2070-\u2fff"
    "\u3001-\ud7ff"
    "\ue000-\ufefe"
    "\uff00-\uffef"
    "\U00010000-\U0010fffd"
)
_DUDU_TOOL_ARG_RE = (
    f"(?:'[^'\\x00-\\x1f\\x7f{_DUDU_UNSAFE_QUOTED_CHARS}]*'"
    f'|"[^"$`\\\\!\\x00-\\x1f\\x7f{_DUDU_UNSAFE_QUOTED_CHARS}]*"'
    f"|[A-Za-z0-9_./:@%+,{_DUDU_SAFE_NON_ASCII}-][A-Za-z0-9_./:@%+=,{_DUDU_SAFE_NON_ASCII}-]*)"
)
_RG_NON_FLAG_ARG_RE = (
    f"(?:'[^-'\\x00-\\x1f\\x7f{_DUDU_UNSAFE_QUOTED_CHARS}][^'\\x00-\\x1f\\x7f{_DUDU_UNSAFE_QUOTED_CHARS}]*'"
    f'|"[^-"$`\\\\!\\x00-\\x1f\\x7f{_DUDU_UNSAFE_QUOTED_CHARS}][^"$`\\\\!\\x00-\\x1f\\x7f{_DUDU_UNSAFE_QUOTED_CHARS}]*"'
    f"|[A-Za-z0-9_./:@%+,{_DUDU_SAFE_NON_ASCII}][A-Za-z0-9_./:@%+=,{_DUDU_SAFE_NON_ASCII}-]*)"
)
_SAFE_UNQUOTED_ROOT_RE = re.compile(rf"^[A-Za-z0-9_./:@%+,{_DUDU_SAFE_NON_ASCII}-]+$")
_BAD_RO_ROOT_CHARS = frozenset("\"'$`\\!\r\n\0")


_RE2_META_RE = re.compile(r"([.^$*+?()[\]{}|\\])")


def _re2_escape(text):
    """仅转义 Go RE2 元字符，避免 re.escape 把空格转成非法 \\ 。"""
    return _RE2_META_RE.sub(r"\\\1", str(text))


def _build_ro_fs_command_pats(safe_ro_allows):
    """为只读 agy 构造 Go RE2 兼容的 ls/rg/find 正则（仅限白名单目录内、禁 .. 穿越与危险参数）；因 macOS 禁嵌套 sandbox_apply，同时写入 command 与 unsandboxed，由外层 agy_readonly_sbpl 兜底。"""
    roots = absolute([p for p in (safe_ro_allows or ()) if p])
    if not roots:
        return []
    dq_no_slash = f'[^"$`\\\\!\\x00-\\x1f\\x7f{_DUDU_UNSAFE_QUOTED_CHARS}/]'
    dq_no_dot_slash = f'[^."$`\\\\!\\x00-\\x1f\\x7f{_DUDU_UNSAFE_QUOTED_CHARS}/]'
    seg_dq = f"(?:{dq_no_dot_slash}{dq_no_slash}*|\\.(?:{dq_no_dot_slash}{dq_no_slash}*)?)"

    sq_no_slash = f"[^'\\x00-\\x1f\\x7f{_DUDU_UNSAFE_QUOTED_CHARS}/]"
    sq_no_dot_slash = f"[^.'\\x00-\\x1f\\x7f{_DUDU_UNSAFE_QUOTED_CHARS}/]"
    seg_sq = f"(?:{sq_no_dot_slash}{sq_no_slash}*|\\.(?:{sq_no_dot_slash}{sq_no_slash}*)?)"

    uq_no_dot_slash = f"[A-Za-z0-9_:@%+=,{_DUDU_SAFE_NON_ASCII}-]"
    uq_no_slash = f"[A-Za-z0-9_.:@%+=,{_DUDU_SAFE_NON_ASCII}-]"
    seg_uq = f"(?:{uq_no_dot_slash}{uq_no_slash}*|\\.(?:{uq_no_dot_slash}{uq_no_slash}*)?)"

    path_alts = []
    for raw_r in roots:
        r = str(raw_r).rstrip("/")
        if not r or not r.startswith("/"):
            continue
        if has_forbidden_char(r) or any(ch in _BAD_RO_ROOT_CHARS for ch in r) or any(ch in _RULE_META_CHARS for ch in r):
            continue
        r_esc = _re2_escape(r)
        is_file = False
        try:
            is_file = Path(r).is_file()
        except OSError:
            is_file = False
        if is_file:
            path_alts.append(f'"{r_esc}"')
            path_alts.append(f"'{r_esc}'")
            if _SAFE_UNQUOTED_ROOT_RE.fullmatch(r):
                path_alts.append(r_esc)
        else:
            path_alts.append(f'"{r_esc}(?:/{seg_dq})*/?"')
            path_alts.append(f"'{r_esc}(?:/{seg_sq})*/?'")
            if _SAFE_UNQUOTED_ROOT_RE.fullmatch(r):
                path_alts.append(f"{r_esc}(?:/{seg_uq})*/?")
    if not path_alts:
        return []
    ro_path_re = "(?:" + "|".join(dict.fromkeys(path_alts)) + ")"
    rg_opt_no_e = (
        "(?:-[nilFSwcvHo]+"
        "|--line-number|--no-heading|--with-filename|--files-with-matches"
        "|--ignore-case|--smart-case|--fixed-strings|--word-regexp|--count|--hidden"
        "|(?:-[CABm]|--max-count|--max-depth) [0-9]{1,4}"
        "|(?:-t|--type) [A-Za-z0-9_-]{1,24}"
        f"|(?:-g|--glob|--iglob) {_DUDU_TOOL_ARG_RE})"
    )
    rg_opt = f"(?:{rg_opt_no_e}|-e {_DUDU_TOOL_ARG_RE})"
    return [
        f"^ls(?: -[laR1htSnrFdp]+)*(?: {ro_path_re})+$",
        f"^rg(?: {rg_opt_no_e})* (?:-- {_DUDU_TOOL_ARG_RE}|{_RG_NON_FLAG_ARG_RE})(?: {ro_path_re})+$",
        f"^rg(?: {rg_opt_no_e})* --files(?: {rg_opt_no_e})*(?: {ro_path_re})+$",
        f"^rg(?: {rg_opt})* -e {_DUDU_TOOL_ARG_RE}(?: {rg_opt})*(?: {ro_path_re})+$",
        f"^find(?: {ro_path_re})+(?: (?:-(?:maxdepth|mindepth) [0-9]{{1,2}}|-type [fd]|-(?:name|iname|path) {_DUDU_TOOL_ARG_RE}|-not|-and|-or))*$",
    ]

NO_EFFORT_MODELS = frozenset({"gemini-pro-orchestrator-neon", "gemini-pro-orchestrator"})
EFFORT_SUFFIXES = ("-low", "-medium", "-high", "-xhigh")
_MODEL_FAMILY_EFFORTS = (
    ("gemini-4-neon-", ("low", "medium", "high", "xhigh")),
    ("gemini-helium-", ("low", "medium", "high", "xhigh")),
    ("gemini-4-hydrogen-", ("low", "medium", "high", "xhigh")),
    ("gemini-4-carbon-", ("low", "medium", "high")),
    ("claude-opus-5-5-", ("low", "medium", "high")),
    ("claude-sonnet-5-5-", ("low", "medium", "high")),
)
DEFAULT_MODELS = {
    "claude": {"low": "claude-opus-5-5-low", "medium": "claude-opus-5-5-medium", "high": "claude-opus-5-5-high"},
    "gemini": {"low": "gemini-4-neon-low", "medium": "gemini-4-neon-medium", "high": "gemini-4-neon-high", "xhigh": "gemini-4-neon-xhigh"},
}
NON_EXEC_TOOLS = frozenset({"todo_list", "todo", "update_steps"})


def is_no_effort_model(model):
    m = str(model or "").strip().lower()
    if not m:
        return False
    tail = m.rsplit("/", 1)[-1]
    return tail in NO_EFFORT_MODELS or tail.startswith("gemini-pro-orchestrator")


def _is_known_agy_model(model):
    tail = str(model or "").strip().lower().rsplit("/", 1)[-1]
    if not tail:
        return False
    if tail in NO_EFFORT_MODELS:
        return True
    return any(tail.startswith(pref) and tail[len(pref):] in supported for pref, supported in _MODEL_FAMILY_EFFORTS)


def adapt_model_effort(backend, base_model, effort, *, cfg=None):
    eff = str(effort or "").strip().lower()
    m = str(base_model or "").strip()
    if eff and m and not is_no_effort_model(m):
        low_tail = m.lower().rsplit("/", 1)[-1]
        for pref, supported in _MODEL_FAMILY_EFFORTS:
            if low_tail.startswith(pref):
                if eff in supported:
                    return f"{pref}{eff}"
                break
    return resolve_model(backend, model=None, effort=eff or "high", cfg=cfg)


def resolve_binary(cfg=None):
    return resolve_cli_binary("DUDU_AGY", "paths.agy", "agy", (Path.home() / ".local/bin/agy",), cfg=cfg)


def resolve_model(backend, model=None, effort="high", cfg=None):
    if isinstance(model, str) and model.strip():
        return model.strip()
    eff = str(effort or "").strip().lower() or "high"
    if eff in (table := DEFAULT_MODELS.get(backend, DEFAULT_MODELS["claude"])):
        return table[eff]
    return resolve_cli_model(None, "agy.gemini_model" if backend == "gemini" else "agy.claude_model",
                             "gemini-4-neon-high" if backend == "gemini" else "claude-opus-5-5-high", cfg=cfg)


def agy_result(frame):
    if not isinstance(frame, dict):
        return None
    if frame.get("event") == "result":
        frame = frame.get("result")
    elif "event" in frame:
        return None
    return frame if isinstance(frame, dict) and ("status" in frame or "response" in frame) else None


def agy_terminal(frame):
    res = agy_result(frame)
    return res is not None and "status" in res and "conversation_id" in res


def agy_tool_activity(clock=None):
    running, seen_steps = {}, set()
    def observe(frame):
        step = frame.get("step_update") if isinstance(frame, dict) and frame.get("event") == "step_update" else None
        if isinstance(step, dict) and step.get("step_type") == "tool" and type(step.get("step_index")) is int:
            tc = step.get("tool_call") if isinstance(step.get("tool_call"), dict) else {}
            fn = step.get("function") if isinstance(step.get("function"), dict) else {}
            name = next((v.strip() for v in (step.get("tool_name"), step.get("name"), step.get("tool"), tc.get("name"), fn.get("name")) if isinstance(v, str) and v.strip()), "")
            if name.lower() not in NON_EXEC_TOOLS:
                if step.get("state") == "ACTIVE":
                    if step["step_index"] not in seen_steps:
                        seen_steps.add(step["step_index"])
                        observe.step_count += 1
                    running.setdefault(step["step_index"], {"since": float((clock or time.monotonic)()), "tool": name or "tool"})
                elif step.get("state") in ("DONE", "ERROR", "CANCELED", "INTERRUPTED"):
                    running.pop(step["step_index"], None)
        return bool(running)
    observe.running = running
    observe.step_count = 0
    return observe


_PRIORITY_ERR_KEYS = (
    "code", "status", "status_code", "http_status", "http_code",
    "message", "short_error", "error", "error_description",
    "reason", "detail", "details", "errors", "description", "cause",
)
_PRIORITY_ERR_RANK = {k: idx for idx, k in enumerate(_PRIORITY_ERR_KEYS)}
_HTTP_CODE_KEYS = frozenset({"code", "status", "status_code", "http_status", "http_code"})
_ASCII_HTTP_3DIGIT_RE = re.compile(r"^[0-9]{3}$")


def _ordered_dict_keys(d, *, limit=24, priority_only=False):
    first_by_concept = {}
    dup_prio = []
    for k in d:
        if isinstance(k, str) and (kl := k.lower()) in _PRIORITY_ERR_RANK:
            if kl not in first_by_concept:
                first_by_concept[kl] = k
            else:
                dup_prio.append(k)
    head = [first_by_concept[pk] for pk in _PRIORITY_ERR_KEYS if pk in first_by_concept]
    if priority_only:
        return [*head, *dup_prio][:limit]
    out_keys = list(head)
    picked = set(head)
    for k in itertools.chain(dup_prio, d.keys()):
        if len(out_keys) >= limit:
            break
        if k not in picked:
            picked.add(k)
            out_keys.append(k)
    return out_keys[:limit]


def _extract_err_texts(raw_v, *, _init_key="", _level_cap=512, _max_depth=5, _pre_visited=()):
    if raw_v is None or isinstance(raw_v, bool):
        return []
    visited_ids = {id(o) for o in _pre_visited}
    keep_alive = list(_pre_visited)
    init_k = str(_init_key or "")
    init_prio = (not init_k) or (init_k.lower() in _PRIORITY_ERR_RANK)
    cur_prio = [(raw_v, init_k)] if init_prio else []
    cur_other = [] if init_prio else [(raw_v, init_k)]
    out = []
    for depth in range(_max_depth + 1):
        if not cur_prio and not cur_other:
            break
        nxt_prio, nxt_other = [], []
        for from_prio, bucket in ((True, cur_prio), (False, cur_other)):
            used = 0
            for cur, key in bucket:
                if used >= _level_cap:
                    break
                if cur is None or isinstance(cur, bool):
                    continue
                if isinstance(cur, (dict, list, tuple)):
                    oid = id(cur)
                    if oid in visited_ids:
                        continue
                    if depth >= _max_depth:
                        continue
                    visited_ids.add(oid)
                    keep_alive.append(cur)
                    used += 1
                    if isinstance(cur, dict):
                        for k in _ordered_dict_keys(cur, limit=24, priority_only=False):
                            k_str = k if isinstance(k, str) else str(k)
                            is_p = isinstance(k, str) and (k.lower() in _PRIORITY_ERR_RANK)
                            (nxt_prio if is_p else nxt_other).append((cur[k], k_str))
                    else:
                        tgt = nxt_prio if from_prio else nxt_other
                        for item in itertools.islice(cur, 8):
                            tgt.append((item, key))
                    continue
                used += 1
                k_low = key.lower()
                if isinstance(cur, str):
                    s = cur.strip()
                    if not s:
                        continue
                    if k_low in _HTTP_CODE_KEYS and _ASCII_HTTP_3DIGIT_RE.fullmatch(s):
                        n = int(s)
                        if n in (401, 402, 403, 429) or 500 <= n <= 599:
                            out.append(f"HTTP {n}")
                            continue
                    out.append(s)
                elif isinstance(cur, (int, float)):
                    if isinstance(cur, int) and k_low in _HTTP_CODE_KEYS and (cur in (401, 402, 403, 429) or 500 <= cur <= 599):
                        out.append(f"HTTP {cur}")
                    else:
                        out.append(str(cur))
        cur_prio, cur_other = nxt_prio, nxt_other
    return out


def _extract_top_obj_err_texts(obj):
    if not isinstance(obj, dict):
        return []
    out = []
    for k in _ordered_dict_keys(obj, limit=24, priority_only=True):
        out.extend(_extract_err_texts(obj[k], _init_key=k, _level_cap=512, _max_depth=5, _pre_visited=(obj,)))
    return out


def parse_output(stdout, stderr, returncode, *, session=None, model=""):
    parsed = None
    if raw := (stdout or "").strip():
        try:
            parsed = agy_result(json.loads(raw))
        except ValueError:
            pass
    frames = list(stream_objects(stdout or ""))
    if parsed is None:
        for f in frames:
            if cand := agy_result(f):
                parsed = cand
    actual_s = (parsed.get("conversation_id") if isinstance(parsed, dict) else None) or next(
        (f["conversation_id"].strip() for f in frames if isinstance(f.get("conversation_id"), str) and f["conversation_id"].strip()), session,
    )
    usage = extract_usage(parsed.get("usage") if isinstance(parsed, dict) else None)
    last_step_usage = None
    perm_notes = []
    for f in frames:
        if f.get("event") == "step_update" and isinstance(su := f.get("step_update"), dict):
            if isinstance(su.get("usage"), dict):
                su_ext = extract_usage(su["usage"])
                if type(su_ext.get("cache_tokens")) is int and su_ext["cache_tokens"] >= 0:
                    if last_step_usage is None or su.get("step_type") != "tool" or su_ext["cache_tokens"] > 0:
                        last_step_usage = su_ext
            if su.get("step_type") == "tool" and su.get("state") == "ERROR":
                err_blob = "\n".join(str(x) for x in (su.get("error"), su.get("output"), su.get("result"), su.get("message")) if x)
                if err_blob and _PERMISSION_DENIED_RE.search(err_blob):
                    tn = str(su.get("tool_name") or "tool")
                    ti = su.get("tool_info") if isinstance(su.get("tool_info"), dict) else {}
                    tparams = ti.get("parameters") if isinstance(ti.get("parameters"), dict) else {}
                    target = str(tparams.get("Path") or "")[:180]
                    perm_notes.append(f"{tn}:{target}" if target else tn)
    if last_step_usage is not None:
        usage["step_cache_tokens"] = last_step_usage["cache_tokens"]
        usage["step_window_tokens"] = (last_step_usage.get("input_tokens") or 0) + last_step_usage["cache_tokens"]
    if isinstance(parsed, dict) and isinstance(parsed.get("denied_actions"), list) and parsed["denied_actions"]:
        for item in parsed["denied_actions"][:5]:
            perm_notes.append(str(item.get("action") or item.get("display_name") or item)[:120] if isinstance(item, dict) else str(item)[:120])
    if perm_notes:
        logging.info("沙箱或权限拦截（agy）：model=%s，session=%s，数量=%d，详情=%s", model, actual_s or "-", len(perm_notes), " | ".join(perm_notes[:5]))
    if returncode in (STEP_BUDGET_EXIT_CODE, SOFT_TIMEOUT_EXIT_CODE):
        partial = ""
        if isinstance(parsed, dict) and isinstance(parsed.get("response"), str) and parsed["response"].strip():
            partial = parsed["response"].strip()
        else:
            seen_tools = []
            for f in stream_objects(stdout or ""):
                st = f.get("step_update") if f.get("event") == "step_update" else None
                if isinstance(st, dict):
                    if isinstance(st.get("response"), str) and st["response"].strip():
                        partial = st["response"].strip()
                    elif isinstance(st.get("text"), str) and st["text"].strip():
                        partial = st["text"].strip()
                    if st.get("step_type") == "tool" and st.get("state") == "ACTIVE" and st.get("tool_name"):
                        seen_tools.append(str(st["tool_name"]))
            if not partial and seen_tools:
                partial = f"已执行 {len(seen_tools)} 步工具调用（最近：{', '.join(seen_tools[-5:])}）"
        reason = "超出任务工具调用步数预算，已优雅中止" if returncode == STEP_BUDGET_EXIT_CODE else "达到任务软超时预算，已优雅中止"
        return budget_exceeded_result(reason, partial_text=partial, session=actual_s, model=model, usage=usage, code=returncode)
    if returncode == 0 and isinstance(parsed, dict) and parsed.get("status") == "SUCCESS":
        resp = parsed.get("response")
        if isinstance(resp, str) and resp.strip():
            return ok_result(resp.strip(), session=actual_s, model=model, usage=usage)
        denied = parsed.get("denied_actions")
        has_denied = isinstance(denied, list) and len(denied) > 0
        if has_denied or _PERMISSION_DENIED_RE.search(stderr or ""):
            actions = list(dict.fromkeys(
                str(x.get("action") or x.get("display_name") or "").strip() if isinstance(x, dict) else str(x or "").strip()
                for x in (denied if isinstance(denied, list) else ())
            ))
            actions = [a for a in actions if a]
            return fail_result(
                f"工具权限被沙箱拦截（{', '.join(actions) or 'permission'}）",
                kind="permission_denied", session=actual_s, model=model, usage=usage, code=returncode,
            )
        return ok_result(EMPTY_REPLY_TEXT, session=actual_s, model=model, usage=usage)
    frame_errs = [
        txt
        for f in frames
        if isinstance(f, dict) and (f.get("event") in ("error", "result") or f.get("type") == "error")
        for txt in _extract_top_obj_err_texts(f)
    ]
    parsed_errs = _extract_top_obj_err_texts(parsed) if isinstance(parsed, dict) else []
    err_only = "\n".join(p for p in ((stderr or "").strip(), *parsed_errs, *frame_errs) if p)
    has_tool_step = any(
        f.get("event") == "step_update"
        and isinstance(f.get("step_update"), dict)
        and f["step_update"].get("step_type") == "tool"
        for f in frames
    )
    has_resp_text = bool(isinstance(parsed, dict) and isinstance(parsed.get("response"), str) and parsed["response"].strip())
    kind, reason = classify_error(err_only, returncode)
    if (
        returncode != 0
        and kind == "unavailable"
        and reason == "进程异常退出"
        and not has_tool_step
        and not has_resp_text
        and not perm_notes
        and all((usage.get(k) or 0) == 0 for k in ("input_tokens", "output_tokens", "cache_tokens", "thinking_tokens", "step_cache_tokens", "step_window_tokens"))
        and _is_known_agy_model(model)
        and not _PERM_TLS_CERT_RE.search(err_only)
        and not _PERMISSION_DENIED_RE.search(err_only)
        and not _PERM_AUTH_REVOKED_RE.search(err_only)
    ):
        m_cat = _TRANSIENT_MODEL_CATALOG_RE.search(err_only)
        model_tail = str(model or "").strip().lower().rsplit("/", 1)[-1]
        if m_cat:
            msg_m = m_cat.group(1).strip().strip("\"'").lower().rsplit("/", 1)[-1]
            flag_matches = [
                next(g for g in fm.groups() if g).strip().lower().rsplit("/", 1)[-1]
                for fm in _MODEL_FLAG_RE.finditer(m_cat.group(0))
            ]
            if msg_m == model_tail and all(fm == model_tail for fm in flag_matches):
                kind, reason = "unavailable", "上游模型目录瞬时拉取失败"
    return fail_result(reason, kind=kind, session=actual_s, model=model, usage=usage, code=returncode)


def build_argv(binary, prompt, *, model, effort="high", session=None, add_dirs=(), settings_path=None, use_sandbox=False, no_server=False, log_file=None):
    eff = "" if is_no_effort_model(model) else (str(effort or "").strip().lower() or "high")
    inc_eff = bool(eff) and not is_no_effort_model(model) and not str(model or "").strip().lower().endswith(EFFORT_SUFFIXES)
    dir_args = [a for s in dict.fromkeys(str(resolved(Path(d).expanduser())) for d in add_dirs if d and Path(d).expanduser().is_dir()) for a in ("--add-dir", s)]
    return [
        binary, "--model", model, *(["--effort", eff] if inc_eff else []),
        "--sandbox" if use_sandbox else "--dangerously-skip-permissions",
        *(["--no-server"] if no_server else []),
        *(["--log-file", str(log_file)] if log_file else []),
        *(["--settings", str(settings_path)] if settings_path else []),
        "--output-format", "stream-json", "--input-format", "text", "--print-timeout", "0s",
        *dir_args, *(["-r", session] if session else []), f"-p={prompt}",
    ]


def _is_real_dir(path):
    try:
        return stat.S_ISDIR(Path(path).lstat().st_mode)
    except OSError:
        return False


def _task_skill_read_roots(home=None):
    h = Path(home).expanduser() if home is not None else Path.home()
    out = []
    skill_parents = []
    if _is_real_dir(h / ".agents"):
        out.append(h / ".agents")
    for p in (h / ".agents/skills", h / ".codex/skills", h / ".claude/skills"):
        if _is_real_dir(p.parent) and _is_real_dir(p):
            skill_parents.append(p)
            if p.parent != h / ".agents":
                out.append(p)
    allowed_targets = [resolved(p) for p in skill_parents]
    codex_dir = h / ".codex"
    if _is_real_dir(codex_dir):
        try:
            for cand in codex_dir.iterdir():
                if (cand.name == "team-skills" or cand.name.startswith("team-skills-")) and _is_real_dir(cand):
                    allowed_targets.append(resolved(cand))
        except OSError:
            pass
    for parent in skill_parents:
        try:
            entries = list(parent.iterdir())
        except OSError:
            continue
        for entry in entries:
            try:
                if not entry.is_symlink():
                    continue
                target = resolved(entry)
                if not target.is_dir():
                    continue
                if not any(target.is_relative_to(ar) for ar in allowed_targets):
                    continue
                out.append(target)
                if _is_real_dir(target.parent / "references") and any(target.parent.is_relative_to(ar) for ar in allowed_targets):
                    out.append(target.parent)
            except OSError:
                continue
    return out


def run(prompt, *, backend="claude", model=None, effort="high", session=None, cwd=None, cfg=None,
        idle=1200, first_byte_idle=None, extra_env=None, add_dirs=(), read_dirs=(), writable_roots=None, repo=None,
        task_session=False, lead=False, tool_read_dirs=(), tool_state_dirs=(),
        extra_write_deny=(), state_base=None, config_override=None, clock=time.monotonic, stop_event=None,
        cancel_event=None, stdout_log=None, process_meta=None, on_spawn=None,
        read_only=False, read_allow_roots=None, max_tool_steps=None, soft_timeout=None):
    eff_in = str(effort or "").strip().lower() or "high"
    rmodel, binary = resolve_model(backend, model=model, effort=eff_in, cfg=cfg), resolve_binary(cfg)
    eff = "" if is_no_effort_model(rmodel) else eff_in
    if not binary:
        return fail_result("CLI 不存在", session=session, model=rmodel, code=127)
    w_den, r_den = protected_paths(cfg, state_base=state_base, config_override=config_override)
    if read_only:
        if not Path(SANDBOX_EXEC).is_file():
            return fail_result("Gemini 只读硬沙箱需要 macOS sandbox-exec，当前环境不可用", kind="permission_denied", session=None, model=rmodel, code=126)
        raw_ro = list(read_allow_roots) if read_allow_roots is not None else []
        safe_ro_allows = []
        for rd in raw_ro:
            if not isinstance(rd, (str, Path)):
                continue
            raw_s = str(rd)
            if "\0" in raw_s or has_forbidden_char(raw_s) or any(ch in _RULE_META_CHARS for ch in raw_s):
                continue
            rd_s = raw_s.strip()
            if not rd_s:
                continue
            p_cand = Path(rd_s).expanduser()
            if not p_cand.is_absolute():
                continue
            try:
                rp = resolved(p_cand)
                if not (rp.is_dir() or rp.is_file()):
                    continue
            except (OSError, RuntimeError, ValueError):
                continue
            rp_s = str(rp)
            if has_forbidden_char(rp_s) or any(ch in _RULE_META_CHARS for ch in rp_s):
                continue
            if is_under(rd_s, r_den) or is_under(rp, r_den) or is_ancestor(rd_s, r_den) or is_ancestor(rp, r_den):
                continue
            uid = os.getuid()
            rt_blocks = [
                f"/private/tmp/dudu-task-{uid}",
                f"/private/tmp/dudu-worktrees-{uid}",
                f"/private/tmp/dudu-core-{uid}",
            ]
            if (is_under(rd_s, rt_blocks) or is_under(rp, rt_blocks)
                    or is_ancestor(rd_s, rt_blocks) or is_ancestor(rp, rt_blocks)
                    or any(part.lower().startswith(("dudu-dsh-", "dudu-agy-cfg-", "dudu-rg-")) for part in (*p_cand.parts, *rp.parts))):
                continue
            safe_ro_allows.append(rp_s)
        safe_ro_allows = filter_safe_tool_paths(safe_ro_allows, write_protected=w_den, read_protected=r_den)
        ro_allow_rules = [f"read_file({p})" for p in absolute(safe_ro_allows)]
        is_soc = bool((process_meta or {}).get("is_social"))
        sp_meta = ((process_meta or {}).get("social_policy") or {}) if is_soc else {}
        sp_serious = (
            bool(sp_meta["serious_mode"]) if "serious_mode" in sp_meta
            else ((not str(sp_meta.get("fun_guide") or "").strip()) and (str(sp_meta.get("meme_mode") or "").strip().lower() == "off"))
        ) if is_soc else False
        allow_soc_memo = is_soc and (not sp_serious) and (str(sp_meta.get("social_trigger") or "bot") != "owner")
        ro_ops = (
            "tools list|tool [A-Za-z0-9_.:-]{1,64}|ask-owner|social-memo" if allow_soc_memo
            else ("tools list|tool [A-Za-z0-9_.:-]{1,64}|ask-owner" if is_soc else "tools list|tool [A-Za-z0-9_.:-]{1,64}")
        )
        dudu_ro_pats = [
            f"^(?:{_re2_escape(p)}|dudu) (?:{ro_ops})(?: {_DUDU_TOOL_ARG_RE})*$"
            for p in absolute([BIN_DIR / "dudu"])
        ]
        fs_ro_pats = _build_ro_fs_command_pats(safe_ro_allows)
        payload = agy_settings_payload(
            cfg, state_base=state_base, config_override=config_override,
            lead_state_readonly=False, agy_brain_session=None, extra_write_deny=extra_write_deny,
        )
        # 三层只读纵深：无 --dangerously-skip-permissions、无 proceed-in-sandbox、无 --add-dir，
        # 叠加强制 --sandbox --no-server 与外层 macOS sandbox-exec（agy_readonly_sbpl）。
        # macOS 禁止在已生效的外层 sandbox-exec 内嵌套调用 sandbox_apply（exit 71），
        # 因此将严格正则白名单（dudu_ro_pats 与 fs_ro_pats）同时写入 command 与 unsandboxed：
        # 仅命中白名单的单条命令可经 BypassSandbox=true 在外层只读沙箱内直跑，未命中命令仍由 agy --sandbox 自动拒绝。
        payload["agentMode"] = ""
        payload["enableTerminalSandbox"] = True
        payload["permissions"]["deny"] = list(dict.fromkeys([
            *(payload["permissions"].get("deny") or ()),
            "write_file(/)", "edit_file(/)",
            "write_file(/System/Volumes/Data)", "edit_file(/System/Volumes/Data)",
        ]))
        payload["permissions"]["allow"] = list(dict.fromkeys([
            *ro_allow_rules,
            *(f"{op}(regex:{pat})" for pat in (*dudu_ro_pats, *fs_ro_pats) for op in ("command", "unsandboxed")),
        ]))
        _safe_ro_env_keys = {
            "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG",
            "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
            "http_proxy", "https_proxy", "all_proxy", "no_proxy",
            "DUDU_ROLE", "DUDU_TOKEN", "DUDU_STATE", "DUDU_SOCKET", "DUDU_NO_LOCAL_TOOLS",
            "TMPDIR", "TEMP", "TMP",
        }
        with tempfile.TemporaryDirectory(prefix="dudu-agy-cfg-") as cdir:
            work_tmp = Path(cdir) / "tmp"
            work_tmp.mkdir(mode=0o700, parents=True, exist_ok=True)
            sp = Path(cdir) / "settings.json"
            sp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
            os.chmod(sp, 0o600)
            merged = {
                "DUDU_SOCKET": str(socket_path(state_base)),
                **(extra_env or {}),
                "DUDU_NO_LOCAL_TOOLS": "1",
                "TMPDIR": str(work_tmp), "TEMP": str(work_tmp), "TMP": str(work_tmp),
            }
            full_env = child_env(proxy=str(get_setting("proxy", "", config=cfg) or ""), extra=merged, include_dudu_bin=True)
            env = {k: v for k, v in full_env.items() if k in _safe_ro_env_keys or k.startswith("LC_")}
            argv = build_argv(binary, prompt, model=rmodel, effort=eff, session=None, add_dirs=(), settings_path=sp, use_sandbox=True, no_server=True, log_file=(work_tmp / "agy.log"))
            ro_prof = agy_readonly_sbpl(
                cfg, state_base=state_base, config_override=config_override,
                read_allow_roots=safe_ro_allows, extra_writable=(work_tmp,),
                allow_write_files=(), allow_read_files=(sp,),
                allow_unix_sockets=(socket_path(state_base),), agy_binary=binary,
            )
            argv = sandbox_wrap(_resolve_exec(argv), ro_prof)
            return exec_backend(argv, env=env, cwd=work_tmp, idle=idle, first_byte_idle=first_byte_idle, terminal=agy_terminal, frame_activity=agy_tool_activity(clock=clock),
                                parse_fn=parse_output, session=None, model=rmodel, clock=clock, stop_event=stop_event,
                                cancel_event=cancel_event, stdout_log=stdout_log, process_meta=process_meta, on_spawn=on_spawn,
                                max_tool_steps=max_tool_steps, soft_timeout=soft_timeout)
    s_reads = filter_safe_tool_paths(tool_read_dirs, write_protected=w_den, read_protected=r_den)
    s_states = filter_safe_tool_paths(tool_state_dirs, write_protected=w_den, read_protected=r_den)

    valid_brain_sess = (
        session.strip()
        if (task_session and isinstance(session, str) and _SESSION_UUID_RE.fullmatch(session.strip()))
        else None
    )
    payload = agy_settings_payload(
        cfg, state_base=state_base, config_override=config_override,
        lead_state_readonly=bool(lead and not task_session),
        agy_brain_session=valid_brain_sess,
        extra_write_deny=extra_write_deny,
    )
    want_cfg_sb = bool(
        get_setting("agy.sandbox_lead" if lead else "agy.sandbox_departments", False, config=cfg)
        or get_setting("agy.sandbox", False, config=cfg)
    )
    if task_session:
        r_den, r_den_strict, blocked_exact, kb_roots, runtime_blocked = task_read_boundary(
            cfg, r_den=r_den, state_base=state_base, config_override=config_override,
        )

        raw_tid = (process_meta or {}).get("task_id")
        task_id = raw_tid if (isinstance(raw_tid, str) and not has_forbidden_char(raw_tid) and re.fullmatch(r"t-[A-Za-z0-9-]+", raw_tid)) else ""
        task_root = runtime_blocked["task_root"]
        wt_root_res = runtime_blocked["worktrees_root"]
        allowed_scratches = ()
        if task_id and runtime_blocked.get("task_root_safe"):
            try:
                cand_sc = task_root / task_id
                if not cand_sc.is_symlink() and _is_safe_owned_dir(cand_sc):
                    allowed_scratches = (resolved(cand_sc),)
            except (OSError, ValueError):
                allowed_scratches = ()
        allowed_wt_child = None
        if task_id and runtime_blocked.get("worktrees_root_safe"):
            try:
                wc = wt_root_res / task_id
                if not wc.is_symlink() and _is_safe_owned_dir(wc):
                    allowed_wt_child = resolved(wc)
            except (OSError, ValueError):
                allowed_wt_child = None

        def _safe_writable_path(p):
            return safe_task_read_path(
                p, r_den=r_den, r_den_strict=r_den_strict, blocked_exact=blocked_exact,
                kb_roots=kb_roots, runtime_blocked=runtime_blocked,
                allowed_scratch_dirs=allowed_scratches,
                allow_worktree_child=allowed_wt_child, allow_worktrees_root=False,
            )

        def _safe_explicit_read_dir(p):
            return safe_task_read_path(
                p, r_den=r_den, r_den_strict=r_den_strict, blocked_exact=blocked_exact,
                kb_roots=kb_roots, runtime_blocked=runtime_blocked,
                allowed_scratch_dirs=(), allow_worktree_child=None, allow_worktrees_root=False,
            )

        def _overlaps_repo(p):
            return bool(repo_abs) and (
                is_under(p, repo_abs) or is_under(resolved(p), repo_abs)
                or is_ancestor(p, repo_abs) or is_ancestor(resolved(p), repo_abs)
            )

        repo_abs = set(absolute([repo])) if repo else set()
        safe_w = []
        for p in filter_safe_tool_paths(writable_roots or (), write_protected=w_den, read_protected=r_den):
            if _overlaps_repo(p):
                continue
            if (rp := _safe_writable_path(p)) is not None:
                safe_w.append(str(rp))
        safe_w = sorted(set(safe_w))
        if repo_abs:
            repo_deny = list(repo_abs)
            if sys.platform == "darwin":
                repo_deny = list(dict.fromkeys([
                    *repo_deny,
                    *(f"/System/Volumes/Data{rp}" for rp in repo_deny if rp.startswith("/") and not rp.casefold().startswith("/system/")),
                ]))
            payload["permissions"]["deny"] = list(dict.fromkeys([*payload["permissions"]["deny"], *(f"{op}({rp})" for rp in repo_deny for op in ("write_file", "edit_file"))]))

        safe_cwd_dirs = filter_safe_tool_paths([cwd], write_protected=w_den, read_protected=r_den) if cwd else []
        safe_cwd_w = [str(rp) for d in safe_cwd_dirs if (rp := _safe_writable_path(d)) is not None]
        raw_add_dirs = [
            *(rp for d in (*safe_w, *safe_cwd_w) if (rp := _safe_writable_path(d)) is not None),
            *(rp for d in (*s_reads, *s_states) if (rp := _safe_explicit_read_dir(d)) is not None),
        ]
        dirs = sorted({str(rp) for rp in raw_add_dirs if not _overlaps_repo(rp)})

        wt_root = Path(f"/private/tmp/dudu-worktrees-{os.getuid()}")
        wt_safe = [wt_root] if _is_safe_owned_dir(wt_root) else []
        wt_safe_ro = [
            rp for p in wt_safe
            if (rp := safe_task_read_path(
                p, r_den=r_den, r_den_strict=r_den_strict, blocked_exact=blocked_exact,
                kb_roots=kb_roots, runtime_blocked=runtime_blocked, allow_worktrees_root=True,
            )) is not None
        ]
        cache_dir = Path.home() / ".cache"
        safe_cache = [cache_dir] if _is_real_dir(cache_dir) else []
        safe_add_dirs = filter_safe_tool_paths(add_dirs or (), write_protected=w_den, read_protected=r_den)
        def _safe_is_dir(p):
            try:
                return p.is_dir()
            except (OSError, ValueError):
                return False

        safe_read_dirs = [
            rp for rd in (read_dirs or ())
            if (rp := _safe_explicit_read_dir(rd)) is not None and _safe_is_dir(rp)
        ]
        ro_candidates = [
            projects_dir(cfg),
            knowledge_dir(cfg),
            ROOT,
            *safe_cache,
            *_task_skill_read_roots(),
            *([repo] if repo else ()),
            *s_reads,
            *s_states,
            *safe_add_dirs,
            *safe_read_dirs,
        ]
        ro_paths = sorted({
            *(rp for p in ro_candidates if (rp := _safe_explicit_read_dir(p)) is not None),
            *(resolved(p) for p in (*safe_w, *safe_cwd_w)),
            *wt_safe_ro,
        })
        # 剪枝已被更上层安全只读目录覆盖的子目录，避免 settings.json 冗余（如 projects_dir 下的 worktree）
        ro_pruned = [p for p in ro_paths if not any(p != q and p.is_relative_to(q) for q in ro_paths)]
        ro_safe = [str(p) for p in ro_pruned]

        dudu_pats = [
            f"^{re.escape(p)} (?:tools list|tool [A-Za-z0-9_.:-]{{1,64}}|task finish)(?: {_DUDU_TOOL_ARG_RE})*$"
            for p in absolute([BIN_DIR / "dudu"])
        ]
        brain_ro_allows = []
        if valid_brain_sess:
            home_gem = Path.home() / ".gemini"
            home_cli = home_gem / "antigravity-cli"
            home_brain = home_cli / "brain"
            sess_brain = home_brain / valid_brain_sess
            if (
                not home_gem.is_symlink() and _is_safe_owned_dir(home_gem)
                and not home_cli.is_symlink() and _is_safe_owned_dir(home_cli)
                and not home_brain.is_symlink() and _is_safe_owned_dir(home_brain)
                and sess_brain.is_dir() and not sess_brain.is_symlink() and _is_safe_owned_dir(sess_brain)
                and not _dir_has_symlink(sess_brain)
            ):
                brain_ro_allows = absolute([sess_brain])
        allow_rules = [
            *(f"read_file({p})" for p in absolute([*ro_safe, *brain_ro_allows])),
            *(f"{op}({p})" for p in absolute(safe_w) for op in ("write_file", "edit_file")),
            *(f"{op}(regex:{pat})" for pat in dudu_pats for op in ("command", "unsandboxed")),
        ]
        payload["agentMode"] = ""
        payload["enableTerminalSandbox"] = True
        payload["toolPermission"] = "proceed-in-sandbox"
        payload["permissions"]["allow"] = list(dict.fromkeys(allow_rules))
    else:
        safe_role_reads = []
        for rd in (read_dirs or ()):
            if not isinstance(rd, (str, Path)):
                continue
            raw_s = str(rd)
            if "\0" in raw_s or has_forbidden_char(raw_s) or any(ch in _RULE_META_CHARS for ch in raw_s):
                continue
            rd_s = raw_s.strip()
            if not rd_s:
                continue
            try:
                rp = resolved(rd_s)
                if not rp.is_dir():
                    continue
            except (OSError, RuntimeError, ValueError):
                continue
            rp_s = str(rp)
            if has_forbidden_char(rp_s) or any(ch in _RULE_META_CHARS for ch in rp_s):
                continue
            if is_under(rd_s, r_den) or is_under(rp, r_den) or is_ancestor(rd_s, r_den) or is_ancestor(rp, r_den):
                continue
            safe_role_reads.append(rp_s)
        raw_dirs = [*([cwd] if cwd else ()), *add_dirs, *(() if want_cfg_sb else safe_role_reads), knowledge_dir(cfg), projects_dir(cfg), *s_reads, *s_states]
        dirs = [d for d in raw_dirs if d and not is_under(d, r_den) and not is_under(resolved(d), r_den)]
        if want_cfg_sb and safe_role_reads:
            payload["permissions"]["allow"] = list(dict.fromkeys([
                *(payload["permissions"].get("allow") or ()),
                *(f"read_file({p})" for p in absolute(safe_role_reads)),
            ]))
    eff_cwd = cwd
    if want_cfg_sb and not task_session and extra_write_deny:
        # 显式启用 agy.sandbox_lead 时保留内层 --sandbox（不放开子命令读 OAuth token），并剔除被拒文件的祖先目录防止终端写权限穿透。
        use_outer_bg_sb = False
        use_sb = True
        payload["enableTerminalSandbox"] = True
        ew_abs = absolute([x for x in extra_write_deny if x])
        safe_bg_dirs = [d for d in dirs if not is_ancestor(resolved(d), ew_abs)]
        if cwd:
            sc = Path(cwd) / "scratch"
            if not sc.is_symlink():
                try:
                    sc.mkdir(mode=0o700, exist_ok=True)
                except OSError:
                    pass
                if sc.is_dir() and not sc.is_symlink() and _is_safe_owned_dir(sc):
                    eff_cwd = sc
                    safe_bg_dirs.append(str(resolved(sc)))
        dirs = list(dict.fromkeys(safe_bg_dirs))
        payload["permissions"]["allow"] = list(dict.fromkeys([
            *(payload["permissions"].get("allow") or ()),
            *(f"read_file({p})" for p in absolute([d for d in (knowledge_dir(cfg), cwd) if d])),
        ]))
    else:
        use_outer_bg_sb = bool(not task_session and extra_write_deny and Path(SANDBOX_EXEC).is_file())
        if use_outer_bg_sb:
            use_sb = False
            payload["enableTerminalSandbox"] = False
        else:
            use_sb = True if task_session else want_cfg_sb
    merged = {"DUDU_SOCKET": str(socket_path(state_base)), **(extra_env or {}), **({"DUDU_NO_LOCAL_TOOLS": "1"} if task_session else {})}
    env = child_env(proxy=str(get_setting("proxy", "", config=cfg) or ""), extra=merged, include_dudu_bin=True)
    with tempfile.TemporaryDirectory(prefix="dudu-agy-cfg-") as cdir:
        sp = Path(cdir) / "settings.json"
        sp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        os.chmod(sp, 0o600)
        argv = build_argv(binary, prompt, model=rmodel, effort=eff, session=session, add_dirs=dirs, settings_path=sp, use_sandbox=use_sb)
        if use_outer_bg_sb:
            log_files = [Path(stdout_log), Path(stdout_log).parent / "stderr.log"] if stdout_log else ()
            guard_prof = agy_extra_write_guard_sbpl(
                cfg,
                state_base=state_base,
                config_override=config_override,
                extra_write_deny=extra_write_deny,
                lead_state_readonly=bool(lead and not task_session),
                full_workspace_sandbox=False,
                writable_roots=(),
                allow_write_files=log_files,
                allow_unix_sockets=(socket_path(state_base),),
                agy_binary=binary,
            )
            argv = sandbox_wrap(_resolve_exec(argv), guard_prof)
        return exec_backend(argv, env=env, cwd=eff_cwd, idle=idle, first_byte_idle=first_byte_idle, terminal=agy_terminal, frame_activity=agy_tool_activity(clock=clock),
                            parse_fn=parse_output, session=session, model=rmodel, clock=clock, stop_event=stop_event,
                            cancel_event=cancel_event, stdout_log=stdout_log, process_meta=process_meta, on_spawn=on_spawn,
                            max_tool_steps=max_tool_steps, soft_timeout=soft_timeout)
