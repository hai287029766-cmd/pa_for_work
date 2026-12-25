"""结构化回执信封（envelope）校验、纯字段路由器与当日事件摘要追加写入。

硬约束：路由函数只读信封结构化字段（status / needs_lead / needs_owner），
严禁对 summary 或正文做任何关键词匹配、正则或模型分类。
"""
import json
import os
import re
import stat
import time
from pathlib import Path

from .paths import atomic_json, file_lock, fmt_bj, has_forbidden_char, state_dir
from .permissions import _is_safe_owned_dir, resolved

VALID_ENVELOPE_STATUSES = ("ok", "failed", "timeout", "blocked")
VALID_ENVELOPE_ROUTES = ("digest_only", "fg", "bg")
_WS_RE = re.compile(r"\s+")
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_MAX_SUMMARY_CHARS = 300
_MAX_REF_CHARS = 300
_MAX_REFS = 20
MAX_ENVELOPE_BYTES = 64 * 1024


def sanitize_envelope_text(text, limit=_MAX_SUMMARY_CHARS):
    """剥离 ANSI 转义序列与非法控制/格式字符，规范化为单行安全文本。"""
    s = _ANSI_RE.sub("", str(text or ""))
    s = "".join(" " if (ch == "\0" or has_forbidden_char(ch)) else ch for ch in s)
    return _WS_RE.sub(" ", s).strip()[:limit]


def _clean_one_line(text, limit=_MAX_SUMMARY_CHARS):
    raw = str(text or "")
    if "\0" in raw:
        return ""
    s = _WS_RE.sub(" ", raw).strip()
    return s[:limit]


def parse_strict_bool(value, *, label="布尔字段"):
    if type(value) is bool:
        return value
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "1", "yes"):
            return True
        if low in ("false", "0", "no"):
            return False
    raise ValueError(f"{label} 必须为 true 或 false：{value!r}")


def validate_envelope(raw):
    """校验并规范化回执信封；返回 (envelope_dict, '') 或 (None, error_reason)。"""
    if not isinstance(raw, dict):
        return None, "信封缺失或不是对象"
    status = raw.get("status")
    if not isinstance(status, str) or status.strip().lower() not in VALID_ENVELOPE_STATUSES:
        return None, f"status 非法：{status!r}"
    status_norm = status.strip().lower()
    needs_lead = raw.get("needs_lead")
    needs_owner = raw.get("needs_owner")
    if type(needs_lead) is not bool:
        return None, f"needs_lead 须为布尔值：{needs_lead!r}"
    if type(needs_owner) is not bool:
        return None, f"needs_owner 须为布尔值：{needs_owner!r}"
    raw_sum = raw.get("summary")
    if not isinstance(raw_sum, str) or "\0" in raw_sum or has_forbidden_char(raw_sum, allow_cc=("\t", "\n", "\r")):
        return None, "summary 须为不含控制字符的非空字符串"
    summary = _clean_one_line(raw_sum, _MAX_SUMMARY_CHARS)
    if not summary:
        return None, "summary 不能为空"
    raw_refs = raw.get("refs")
    refs = []
    if raw_refs is None:
        refs = []
    elif isinstance(raw_refs, (list, tuple)):
        for item in raw_refs:
            if not isinstance(item, str) or "\0" in item or has_forbidden_char(item, allow_cc=()):
                return None, f"refs 项须为不含控制字符的字符串：{item!r}"
            cleaned = _clean_one_line(item, _MAX_REF_CHARS)
            if cleaned and cleaned not in refs:
                refs.append(cleaned)
            if len(refs) >= _MAX_REFS:
                break
    else:
        return None, "refs 须为字符串数组"
    return {
        "status": status_norm,
        "needs_lead": needs_lead,
        "needs_owner": needs_owner,
        "summary": summary,
        "refs": refs,
    }, ""


def make_envelope(*, status, needs_lead, needs_owner, summary, refs=()):
    """构造并校验信封；无效时抛出 ValueError。"""
    env, err = validate_envelope({
        "status": status,
        "needs_lead": bool(needs_lead) if type(needs_lead) is bool else needs_lead,
        "needs_owner": bool(needs_owner) if type(needs_owner) is bool else needs_owner,
        "summary": summary,
        "refs": list(refs or ()),
    })
    if env is None:
        raise ValueError(f"回执信封无效：{err}")
    return env


def make_safe_envelope(*, status, needs_lead, needs_owner, summary, refs=(), fallback_summary="回执完成"):
    """面向内部产生方的安全信封构造器：先净化 ANSI 与控制/格式字符，绝不因异常输出抛 ValueError。"""
    clean_sum = sanitize_envelope_text(summary, _MAX_SUMMARY_CHARS) or sanitize_envelope_text(fallback_summary, _MAX_SUMMARY_CHARS) or "回执完成"
    clean_refs = []
    for item in (refs or ()):
        cr = sanitize_envelope_text(item, _MAX_REF_CHARS)
        if cr and cr not in clean_refs:
            clean_refs.append(cr)
        if len(clean_refs) >= _MAX_REFS:
            break
    st_norm = str(status or "failed").strip().lower()
    if st_norm not in VALID_ENVELOPE_STATUSES:
        st_norm = "failed"
    return make_envelope(
        status=st_norm,
        needs_lead=bool(needs_lead),
        needs_owner=bool(needs_owner),
        summary=clean_sum,
        refs=clean_refs,
    )


def classify_envelope_route(envelope):
    """纯字段路由器：严格只读 status / needs_lead / needs_owner，不读 summary 或正文。

    返回：
    - 'digest_only'：status=ok 且 needs_lead=false 且 needs_owner=false（仅追加当日事件摘要，不唤醒会话）
    - 'fg'：needs_owner=true（进前台道推给老板）
    - 'bg'：status!=ok 或 needs_lead=true 或信封缺失/非法（进后台道，不丢不猜）
    """
    valid, _err = validate_envelope(envelope)
    if valid is None:
        return "bg"
    if valid["status"] == "ok" and valid["needs_lead"] is False and valid["needs_owner"] is False:
        return "digest_only"
    if valid["needs_owner"] is True:
        return "fg"
    return "bg"


def daily_event_digest_path(lead_role_dir, *, ts=None):
    return Path(lead_role_dir) / "events" / f"{fmt_bj(time.time() if ts is None else float(ts), '%Y-%m-%d')}.md"


def append_daily_event(state_base, lead_role_dir, *, source, status, summary, todo="无", refs=(), ts=None):
    """原子安全追加一行到主理当日事件摘要文件（<lead_dir>/events/YYYY-MM-DD.md），严防软链穿透。"""
    eff_ts = float(time.time() if ts is None else ts)
    lock_path = state_dir(state_base) / "daily_events.lock"
    lroot = Path(lead_role_dir)
    ev_dir = lroot / "events"
    dst = ev_dir / f"{fmt_bj(eff_ts, '%Y-%m-%d')}.md"
    src_s = (sanitize_envelope_text(source, 80) or "system").replace("|", "｜")
    st_s = (sanitize_envelope_text(status, 24) or "ok").replace("|", "｜")
    sum_s = (sanitize_envelope_text(summary, _MAX_SUMMARY_CHARS) or "（无摘要）").replace("|", "｜")
    todo_s = (sanitize_envelope_text(todo, 120) or "无").replace("|", "｜")
    clean_refs = [c.replace("|", "｜") for x in (refs or ()) if (c := sanitize_envelope_text(x, 180))]
    ref_part = f" | 引用：{', '.join(clean_refs[:8])}" if clean_refs else ""
    line = f"- {fmt_bj(eff_ts, '%H:%M:%S')} | 来源：{src_s} | 状态：{st_s} | 结论：{sum_s} | 待办：{todo_s}{ref_part}\n"
    with file_lock(lock_path, exclusive=True):
        if lroot.is_symlink() or not _is_safe_owned_dir(lroot):
            raise PermissionError(f"角色目录不安全或为软链接：{lroot}")
        if ev_dir.exists() or ev_dir.is_symlink():
            if ev_dir.is_symlink() or not _is_safe_owned_dir(ev_dir):
                raise PermissionError(f"事件摘要目录不安全或为软链接：{ev_dir}")
        else:
            ev_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        if ev_dir.is_symlink() or not _is_safe_owned_dir(ev_dir) or resolved(ev_dir).parent != resolved(lroot):
            raise PermissionError(f"事件摘要目录路径校验失败：{ev_dir}")
        if dst.is_symlink():
            raise PermissionError(f"事件摘要文件禁止为软链接：{dst}")
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(dst), flags, 0o600)
        except OSError as exc:
            raise PermissionError(f"打开事件摘要文件被拒绝：{dst}（{exc}）") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
                raise PermissionError(f"事件摘要文件不是安全单链普通文件：{dst}")
            if resolved(dst).parent != resolved(ev_dir):
                raise PermissionError(f"事件摘要文件越出目录：{dst}")
            payload = (f"# 事件摘要（{fmt_bj(eff_ts, '%Y-%m-%d')}）\n\n" + line) if st.st_size == 0 else line
            data = payload.encode("utf-8")
            view = memoryview(data)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("写入事件摘要文件返回 0 字节")
                written += n
            os.fsync(fd)
        finally:
            os.close(fd)
    return dst


def format_envelope_block(envelope):
    valid, err = validate_envelope(envelope)
    if valid is None:
        return f"【回执信封】（缺失或非法：{err}）"
    refs_s = "、".join(valid["refs"][:6]) if valid["refs"] else "无"
    return (
        f"【回执信封】status={valid['status']}｜needs_lead={str(valid['needs_lead']).lower()}"
        f"｜needs_owner={str(valid['needs_owner']).lower()}\n"
        f"一句话结论：{valid['summary']}\n"
        f"引用：{refs_s}"
    )


def load_envelope_file(path):
    """安全读取脚本写出的 envelope.json（防软链、防超大文件）；缺失返回 (None, '')，非法返回 (None, reason)。"""
    p = Path(path)
    if p.is_symlink():
        return None, "信封文件禁止为软链接"
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(p), flags)
    except FileNotFoundError:
        return None, ""
    except OSError as exc:
        return None, f"读取信封文件失败：{exc}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "信封文件不是普通文件"
        if st.st_size <= 0:
            return None, "信封文件为空"
        if st.st_size > MAX_ENVELOPE_BYTES:
            return None, f"信封文件超过上限（{MAX_ENVELOPE_BYTES}B）"
        chunks, total = [], 0
        while total <= MAX_ENVELOPE_BYTES:
            buf = os.read(fd, min(16384, MAX_ENVELOPE_BYTES + 1 - total))
            if not buf:
                break
            chunks.append(buf)
            total += len(buf)
        if total > MAX_ENVELOPE_BYTES:
            return None, f"信封文件超过上限（{MAX_ENVELOPE_BYTES}B）"
        raw = json.loads(b"".join(chunks).decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return None, f"读取信封文件失败：{exc}"
    finally:
        os.close(fd)
    return validate_envelope(raw)


def write_envelope_file(path, envelope):
    valid, err = validate_envelope(envelope)
    if valid is None:
        raise ValueError(f"回执信封无效：{err}")
    atomic_json(Path(path), valid)
    return valid
