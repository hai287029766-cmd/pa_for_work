"""通用语音通道文本提炼与回执去重工具（零外部平台依赖）。"""
import math
import re

from .backends import clean_protocol_residue

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")
_FENCE_BLOCK_RE = re.compile(r"```.*?```", re.S)
_URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")
_MD_LINK_RE = re.compile(r"\[([^\]\[]+)\]\((https?://[^)]+)\)")
_UNIX_PATH_RE = re.compile(r"(?:~|/Users|/private/tmp|/var|/tmp|/etc|/opt|/home)/[^\s,;，；。！？）)\"`']+")
_SIG_TAIL_LINE_RE = re.compile(
    r"^[ \t]*[—-]{1,2}[ \t]*(?:gemini|claude|codex|gpt|o\d|deepseek|kimi|glm|qwen|主理)[^\n]*$",
    re.I,
)
_INLINE_CODE_RE = re.compile(r"`([^`]+)`")
_MD_EMPH_RE = re.compile(r"(\*\*|__|\*|~~)")
_MD_HEADING_RE = re.compile(r"^\s{0,3}#{1,6}\s*", re.M)
_TABLE_SEP_RE = re.compile(r"^\s*\|?(?:\s*:?-+:?\s*\|)+\s*:?-+:?\s*\|?\s*$")
_MULTI_SPACE_RE = re.compile(r"[ \t]{2,}")
_MULTI_PUNCT_RE = re.compile(r"([。；！？])[。；，、\s]+")
_SOCK_PATH_RE = re.compile(r"(?:[A-Za-z0-9_./~-]+/)?[A-Za-z0-9_.-]+\.sock(?![A-Za-z0-9_.-])")

_DECISION_CUES = (
    "需要你定", "要你定", "要你确认", "待你确认", "请你拍板", "拍板",
    "A（推荐）", "B（推荐）", "（推荐）", "(推荐)", "回『", "/同意 ", "是否同意", "请选择",
    "需要你决定", "等你拍板", "你怎么定",
)
_DECISION_HEADINGS = frozenset({
    "需要你定的事", "需要你决定", "需要你拍板", "要你定的事", "要你定", "要你确认",
    "待你确认", "待你决定", "待你拍板", "待审批", "待审批动作",
})
_NEGATION_VAL_RE = re.compile(
    r"^(?:目前)?(?:暂无|没有|均无|无|已归零|0[ \t]*(?:项|条|个))(?=$|[（(])"
)
_NEGATED_CLAUSES = frozenset({
    "没有需要你定的事", "没有需要你决定的事", "没有需要你拍板的事", "没有需要你确认的事",
    "目前没有需要你定的事", "目前没有需要你决定的事", "目前没有需要你拍板的事", "目前没有需要你确认的事",
    "暂无需要你定的事", "暂无需要你决定的事", "暂无待确认", "暂无待确认事项", "暂无待拍板", "暂无待决策", "暂无待审批",
    "暂无待确认的事项", "没有待确认事项", "没有待确认的事", "没有待拍板事项", "没有待审批事项", "没有待审批动作",
    "无需拍板", "无需你拍板", "无需你定", "无需你决定", "无需你确认", "无需确认",
    "不需要拍板", "不需要你拍板", "不需要你定", "不需要你决定", "不需要你确认", "不需要确认",
    "不用拍板", "不用你拍板", "不用你定", "不用你决定", "不用你确认",
    "待审批0项", "待审批0条", "待审批0个", "待审批动作0项", "待审批已归零", "待审批动作已归零",
})
_LINE_PREFIX_RE = re.compile(r"^[ \t]*(?:>[ \t]*)*(?:#{1,6}[ \t]+)?(?:(?:[-*+]|\d+[.、)])[ \t]+)?")
_CLAUSE_SPLIT_RE = re.compile(r"([，,。！!；;]+)")

_KNOWN_SPOKEN_TAILS = (
    "详细文字已同步飞书私聊，你可以直接说怎么定，或继续追问。",
    "完整版已留飞书私聊。",
)
_DEDUP_STRIP_RE = re.compile(r"[\s#*_`~>—\-，,。！!？?；;：:、（）()\[\]｜|]+")


def _norm_md_token(s):
    t = _LINE_PREFIX_RE.sub("", str(s or ""))
    t = t.replace("**", "").replace("__", "").strip()
    end = len(t)
    while end > 0 and (t[end - 1] in "：:" or t[end - 1].isspace()):
        end -= 1
    return t[:end]


def _strip_negated_clause(clause):
    norm = _norm_md_token(clause)
    if not norm:
        return clause, False
    compact = re.sub(r"[ \t]+", "", norm)
    if compact in _NEGATED_CLAUSES:
        return "", True
    if "：" in norm or ":" in norm:
        head, val = re.split(r"[：:]", norm, maxsplit=1)
        head_n = _norm_md_token(head)
        val_n = val.replace("**", "").replace("__", "").strip()
        if head_n in _DECISION_HEADINGS:
            m_neg = _NEGATION_VAL_RE.match(val_n)
            if m_neg:
                return val_n[m_neg.end():].strip(), True
    return clause, False


def _strip_leading_negation_word(line):
    m = _LINE_PREFIX_RE.match(line)
    prefix_end = m.end() if m else 0
    rest = line[prefix_end:]
    rest_clean = rest.lstrip("*_ ")
    if not rest_clean:
        return line, False
    parts = _CLAUSE_SPLIT_RE.split(rest_clean)
    first_val = parts[0].replace("**", "").replace("__", "").strip()
    m_neg = _NEGATION_VAL_RE.match(first_val)
    if m_neg:
        tail = first_val[m_neg.end():].strip()
        rest_after = "".join(parts[1:])
        return f"{tail}{rest_after}", True
    return line, False


def _strip_negated_decision_cues(text):
    """仅用于分类判定：白名单整行/整句剥离明确否定的决策措辞，杜绝双重否定误吞与正则回溯。"""
    raw_lines = str(text or "").splitlines()
    out = []
    pending_heading_idx = None
    for raw_ln in raw_lines:
        ln_norm = _norm_md_token(raw_ln)
        if not ln_norm:
            out.append(raw_ln)
            continue
        if pending_heading_idx is not None:
            stripped_ln, matched_neg = _strip_leading_negation_word(raw_ln)
            if matched_neg:
                out[pending_heading_idx] = ""
                pending_heading_idx = None
                raw_ln = stripped_ln
                if not raw_ln.strip():
                    out.append("")
                    continue
            else:
                pending_heading_idx = None
        if _norm_md_token(raw_ln) in _DECISION_HEADINGS:
            pending_heading_idx = len(out)
            out.append(raw_ln)
            continue
        parts = _CLAUSE_SPLIT_RE.split(raw_ln)
        changed = False
        rebuilt = []
        for idx in range(0, len(parts), 2):
            clause = parts[idx]
            sep = parts[idx + 1] if idx + 1 < len(parts) else ""
            rem, was_stripped = _strip_negated_clause(clause)
            if was_stripped:
                changed = True
                if rem:
                    rebuilt.append(rem + sep)
                continue
            rebuilt.append(clause + sep)
        out.append("".join(rebuilt) if changed else raw_ln)
    return "\n".join(out)


def _safe_pos_ts(raw_ts):
    if isinstance(raw_ts, bool):
        return None
    try:
        ts = float(raw_ts)
    except (TypeError, ValueError, OverflowError):
        return None
    return ts if (math.isfinite(ts) and ts > 0) else None


def _safe_created_ts(item):
    raw_ts = item.get("created_at") if isinstance(item, dict) else None
    if isinstance(raw_ts, bool):
        return None
    try:
        ts = float(raw_ts)
    except (TypeError, ValueError, OverflowError):
        return None
    return ts if math.isfinite(ts) else None


def sanitize_line(text, limit=460):
    """清除全部 C0/DEL/C1 控制字符与行分隔符，折叠空白。"""
    s = str(text or "")
    s = _CONTROL_RE.sub(" ", s)
    s = _MULTI_SPACE_RE.sub(" ", s).strip()
    if limit and len(s) > limit:
        s = s[: max(1, limit - 1)].rstrip("，、；,;: ") + "…"
    return s


def _shorten_path(match):
    raw = match.group(0).rstrip(".,;:，。；：")
    name = raw.rstrip("/").rsplit("/", 1)[-1]
    return name or "文件"


def _replace_bare_url(match):
    raw = match.group(0)
    stripped = raw.rstrip(".,;:!?)")
    trailing = raw[len(stripped):]
    return f"（链接见飞书私聊）{trailing}"


def _strip_markdown_for_speech(text):
    s = str(text or "").strip()
    has_rich = False
    if "```" in s:
        has_rich = True
        s = _FENCE_BLOCK_RE.sub("（代码或命令已留飞书私聊）", s)
    if "http://" in s or "https://" in s:
        has_rich = True
    s = _MD_LINK_RE.sub(lambda m: f"{m.group(1)}（链接见飞书私聊）", s)
    s = _URL_RE.sub(_replace_bare_url, s)
    if _UNIX_PATH_RE.search(s):
        has_rich = True
        s = _UNIX_PATH_RE.sub(_shorten_path, s)
    lines_raw = s.splitlines()
    last_idx = len(lines_raw) - 1
    while last_idx >= 0 and not lines_raw[last_idx].strip():
        last_idx -= 1
    if last_idx > 0 and _SIG_TAIL_LINE_RE.match(lines_raw[last_idx]):
        s = "\n".join(lines_raw[:last_idx]).rstrip()
    s = _MD_HEADING_RE.sub("", s)
    s = _INLINE_CODE_RE.sub(lambda m: m.group(1), s)
    s = _MD_EMPH_RE.sub("", s)

    out_lines = []
    for raw_ln in s.splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        if _TABLE_SEP_RE.match(ln):
            has_rich = True
            continue
        if "|" in ln and ln.count("|") >= 2:
            has_rich = True
            cells = [c.strip() for c in ln.strip("|").split("|") if c.strip()]
            ln = "，".join(cells)
        ln = re.sub(r"^[-*+]\s+", "", ln)
        ln = re.sub(r"^>\s*", "", ln)
        if ln.startswith("【") and "】" in ln[:32] and ln.count("｜") >= 1 and ln.endswith("】"):
            continue
        if ln:
            out_lines.append(ln)
    return out_lines, has_rich


def _sanitize_error_for_speech(raw_err):
    lines, _ = _strip_markdown_for_speech(str(raw_err or ""))
    joined = "；".join(lines)
    joined = _SOCK_PATH_RE.sub("本机通道", joined)
    return sanitize_line(joined, 110) or "执行出错"


def _extract_decision_lines(lines):
    """优先保留首句结论、强选项/问句/风险行，再补其余编号背景与说明。"""
    if not lines:
        return []
    strong_opt = []
    numbered = []
    others = []
    seen = {lines[0]}
    keep_mode = False
    strong_cues = (
        "（推荐）", "(推荐)", "建议选", "回『", "/同意 ", "是否同意", "请选择", "你怎么定",
        "请你拍板", "等你拍板", "拍板", "需要你定", "要你定", "需要你决定", "要你确认",
        "待你确认", "审批", "选项", "不可恢复", "不可逆",
    )
    keep_cues = strong_cues + ("建议", "推荐", "风险")
    for ln in lines[1:]:
        if ln in seen:
            continue
        is_strong = bool(
            re.match(r"^(?:[ABCabc][、.：:]|-\s*[ABC])", ln)
            or any(k in ln for k in strong_cues)
        )
        is_numbered = bool(re.match(r"^\d+[、.)]", ln))
        if any(k in ln for k in keep_cues):
            keep_mode = True
        if is_strong:
            strong_opt.append(ln)
            seen.add(ln)
        elif is_numbered:
            numbered.append(ln)
            seen.add(ln)
        elif keep_mode:
            others.append(ln)
            seen.add(ln)
    if not strong_opt and not numbered and not others:
        return list(lines)
    return [lines[0]] + strong_opt + numbered + others


def humanize_for_voice(raw_text, *, pending_approvals=None, classify_fn=None, action_tag=None):
    """将回复转为自然口语版本，保留需决策项与选项影响，过滤控制字符。"""
    if classify_fn is None:
        from .loop import _parse_meta_and_classify
        classify_fn = _parse_meta_and_classify
    cleaned = clean_protocol_residue(str(raw_text or "")) or str(raw_text or "").strip()
    cleaned_no_code = _strip_negated_decision_cues(_FENCE_BLOCK_RE.sub("", cleaned))
    parsed_tag, _meta_topic, _ = classify_fn(cleaned_no_code)
    eff_tag = str(action_tag).strip() if action_tag else parsed_tag
    _, _, body_clean = classify_fn(cleaned)
    body_no_code = _strip_negated_decision_cues(_FENCE_BLOCK_RE.sub("", body_clean))
    lines, has_rich = _strip_markdown_for_speech(body_clean)
    joined_raw = "；".join(lines)
    needs_decision = (
        eff_tag in ("需决策", "待审批")
        or bool(pending_approvals)
        or any(cue in body_no_code for cue in _DECISION_CUES)
    )

    approval_lines = []
    if pending_approvals:
        for apr in pending_approvals[:2]:
            tool_n = sanitize_line(apr.get("tool") or "对外工具", 24)
            role_n = sanitize_line(apr.get("caller_role") or "角色", 16)
            risk = "，不可逆" if apr.get("irreversible") else ""
            approval_lines.append(f"另外有待审批：{role_n}申请执行{tool_n}{risk}，需你在飞书私聊回复同意或拒绝")

    if not lines and not approval_lines:
        spoken = "已处理完毕，完整记录已留飞书私聊。"
        headline = "已处理完毕"
        return {"spoken": spoken, "headline": headline, "points": [], "needs_decision": needs_decision, "action_tag": eff_tag}

    chosen = _extract_decision_lines(lines) if (needs_decision and lines) else list(lines)
    all_for_meta = chosen + approval_lines
    headline = sanitize_line(all_for_meta[0], 76)
    points = []
    for ln in all_for_meta[1:5]:
        pt = sanitize_line(ln, 38)
        if pt:
            points.append(pt)

    tail = "详细文字已同步飞书私聊，你可以直接说怎么定，或继续追问。" if needs_decision else (
        "完整版已留飞书私聊。" if (has_rich or len(joined_raw) > 220) else ""
    )
    approval_segs = [sanitize_line(ln, 140).rstrip("。；;") for ln in approval_lines if sanitize_line(ln, 140)]
    approval_reserve = (len("。".join(approval_segs)) + 1) if approval_segs else 0
    total_budget = 460 if needs_decision else 420
    max_body = max(60, total_budget - (len(tail) + 1 if tail else 0) - approval_reserve)

    parts = []
    used = 0
    for ln in chosen:
        seg = sanitize_line(ln, 430).rstrip("。；;")
        if not seg:
            continue
        add_len = len(seg) + (1 if parts else 0)
        if used + add_len > max_body:
            if not parts:
                parts.append(seg[: max(1, max_body - 1)] + "…")
            else:
                if max_body - used >= 14:
                    rem = max_body - used - 2
                    parts.append(seg[:rem] + "…")
            break
        parts.append(seg)
        used += add_len
    parts.extend(approval_segs)

    spoken_body = "。".join(parts)
    if spoken_body and spoken_body[-1] not in "。！？…":
        spoken_body += "。"
    spoken_body = _MULTI_PUNCT_RE.sub(r"\1", spoken_body)
    spoken = sanitize_line(f"{spoken_body}{tail}" if tail else spoken_body, 500)
    return {
        "spoken": spoken,
        "headline": headline or sanitize_line(spoken, 76),
        "points": points,
        "needs_decision": needs_decision,
        "action_tag": eff_tag,
    }


def should_include_spoken_preview(body_clean, spoken, *, has_pending_approvals=False):
    """仅当正文为单行纯文本且口语播报未新增决策/截断提示或路径改写时，才省去重复预览；有待审批提醒或多行/富文本时一律展示。"""
    if has_pending_approvals:
        return True
    raw_b = str(body_clean or "").strip()
    raw_s = str(spoken or "").strip()
    if not raw_s:
        return False
    if (
        "\n" in raw_b
        or "http://" in raw_b
        or "https://" in raw_b
        or "```" in raw_b
    ):
        return True
    norm_b = _DEDUP_STRIP_RE.sub("", raw_b)
    norm_s = _DEDUP_STRIP_RE.sub("", raw_s)
    if not norm_s or norm_b == norm_s:
        return False
    return True
