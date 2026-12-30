"""飞书收发通道：消息与卡片交互双事件长连接（G14）、后台异步发信（G12）、30 天滚动清理（S3）与授权依据核验（G1）。"""
import hashlib
import json
import logging
import os
import queue
import re
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from .backends import clean_protocol_residue
from .config import assistant_name, get_setting, load_config
from .media import extract_image_keys
from .paths import BEIJING, atomic_json, file_lock, read_json, state_dir

IM_PATH = "/open-apis/im/v1/messages"
PINS_PATH = "/open-apis/im/v1/pins"
CARD_UPDATE_PATH = "/open-apis/interactive/v1/card/update"
CHUNK_LIMIT = 3500
EVENT_MESSAGE = "im.message.receive_v1"
EVENT_CARD_ACTION = "card.action.trigger"
_ALLOWED_CARD_DECISIONS = frozenset({"approve_once", "approve_always", "approve_dir", "reject"})
STATE_RETENTION_SECONDS, EVIDENCE_TTL_SECONDS, MAX_SEND_RETRIES = 30 * 86400.0, 24 * 3600.0, 20
_ERR_SIGNAL_RE = re.compile(r"failed_precondition|disconnected|connection closed|connection reset|\"ok\"\s*:\s*false|fatal|\beof\b|exiting", re.I)
_REPLY_GONE_CODES = frozenset({230002, 230011, 230013, 230014, 230025, 230027, 231003})
_REPLY_GONE_RE = re.compile(r"not\s*found|not\s*exist|recalled|deleted|withdraw|cannot\s*reply|invalid.*message|不存在|已撤回|已删除|不可回复|无法回复", re.I)
_FENCE_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})")
_SEP_CELL_RE = re.compile(r"^:?-+:?$")
_BR_RE = re.compile(r"<br\s*/?>", re.I)
_QUOTE_PREFIX_RE = re.compile(r"^([ \t]*>\s?)(.*)$")
_GENERIC_2COL_HEADERS = frozenset({"说明", "内容", "描述", "详情", "解释", "备注", "含义", "值", "结果"})
_INDEX_COL_HEADERS = frozenset({"序号", "编号", "#", "No.", "no.", "ID", "id"})


def _split_md_table_row(line):
    m = _QUOTE_PREFIX_RE.match(line)
    prefix, body = (m.group(1), m.group(2).strip()) if m else ("", line.strip())
    if not body or "|" not in body:
        return None
    cells, cur = [], []
    in_code, tick_len, has_sep, i, n = False, 0, False, 0, len(body)
    while i < n:
        ch = body[i]
        if not in_code and ch == "\\" and i + 1 < n and body[i + 1] == "|":
            cur.append("|")
            i += 2
            continue
        if ch == "`":
            j = i
            while j < n and body[j] == "`":
                j += 1
            run = j - i
            if not in_code:
                if ("`" * run) in body[j:]:
                    in_code, tick_len = True, run
            elif run == tick_len:
                in_code, tick_len = False, 0
            cur.append(body[i:j])
            i = j
            continue
        if not in_code and ch == "|":
            has_sep = True
            cells.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    cells.append("".join(cur))
    if not has_sep:
        return None
    if body.startswith("|") and cells and cells[0] == "":
        cells = cells[1:]
    if len(cells) > 1 and cells[-1] == "" and body.rstrip().endswith("|") and not body.rstrip().endswith("\\|"):
        cells = cells[:-1]
    cleaned = [_BR_RE.sub(" / ", c).strip() for c in cells]
    return (prefix, cleaned) if len(cleaned) >= 2 else None


def _strip_outer_bold(text):
    s = str(text or "").strip()
    while len(s) > 4:
        if s.startswith("**") and s.endswith("**") and "**" not in s[2:-2]:
            s = s[2:-2].strip()
        elif s.startswith("__") and s.endswith("__") and "__" not in s[2:-2]:
            s = s[2:-2].strip()
        else:
            break
    return s


def _format_table_list_item(headers, cells):
    ncols = len(headers)
    row = (cells + [""] * ncols)[:ncols]
    if ncols == 2:
        h1 = headers[1]
        c0, c1 = _strip_outer_bold(row[0]), row[1]
        if c0 and c1:
            return f"- **{c0}**：{c1}" if (not h1 or h1 in _GENERIC_2COL_HEADERS) else f"- **{c0}** — {h1}：{c1}"
        if c0:
            return f"- **{c0}**"
        if c1:
            return f"- {h1}：{c1}" if (h1 and h1 not in _GENERIC_2COL_HEADERS) else f"- {c1}"
        return ""
    use_idx = headers[0] in _INDEX_COL_HEADERS and row[0].isdigit() and bool(_strip_outer_bold(row[1]))
    if use_idx:
        lead = f"{row[0]}. {_strip_outer_bold(row[1])}"
        rest_pairs = [(h, v) for h, v in zip(headers[2:], row[2:]) if v]
    else:
        lead = _strip_outer_bold(row[0])
        rest_pairs = [(h, v) for h, v in zip(headers[1:], row[1:]) if v]
    rest = "｜".join(f"{h}：{v}" if h else v for h, v in rest_pairs)
    if lead and rest:
        return f"- **{lead}** — {rest}"
    if lead:
        return f"- **{lead}**"
    return f"- {rest}" if rest else ""


def rewrite_markdown_tables(md_text):
    """将飞书 post md 不支持的 GFM 管道表格转为高可读性加粗列表（保留代码块与常规文本）。"""
    text = str(md_text or "")
    if "|" not in text:
        return text
    lines = text.splitlines()
    out, i, total = [], 0, len(lines)
    fence_char, fence_len = "", 0
    while i < total:
        line = lines[i]
        fm = _FENCE_RE.match(line)
        if fm:
            marker = fm.group(1)
            if not fence_char:
                fence_char, fence_len = marker[0], len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len and not line[fm.end():].strip():
                fence_char, fence_len = "", 0
            out.append(line)
            i += 1
            continue
        if fence_char:
            out.append(line)
            i += 1
            continue

        parsed_hdr = _split_md_table_row(line)
        if parsed_hdr and i + 2 < total:
            prefix, headers = parsed_hdr
            parsed_sep = _split_md_table_row(lines[i + 1])
            if (any(headers) and parsed_sep and parsed_sep[0] == prefix and len(parsed_sep[1]) == len(headers)
                    and all(_SEP_CELL_RE.fullmatch(c) for c in parsed_sep[1])):
                j, rows = i + 2, []
                while j < total:
                    cand = _split_md_table_row(lines[j])
                    if not cand or cand[0] != prefix or _FENCE_RE.match(lines[j]):
                        break
                    rows.append(cand[1])
                    j += 1
                if rows:
                    blank = prefix.rstrip()
                    if out and out[-1].strip() and out[-1] != blank:
                        out.append(blank)
                    for r in rows:
                        if item := _format_table_list_item(headers, r):
                            out.append(f"{prefix}{item}")
                    if j < total and lines[j].strip() and lines[j] != blank:
                        out.append(blank)
                    i = j
                    continue
        out.append(line)
        i += 1
    result = "\n".join(out)
    return result + ("\n" if text.endswith("\n") else "")


_AT_ALL_TAG_RE = re.compile(r"<\s*at\b[^>]*(?:user_id|id)\s*=\s*[\"']?all[\"']?[^>]*>(.*?)</\s*at\s*>", re.I | re.S)
_AT_EXIST_RE = re.compile(r"<\s*at\b[^>]*>.*?</\s*at\s*>", re.I | re.S)
_INLINE_CODE_OR_AT_RE = re.compile(r"(`+[^`]*?`+|<\s*at\b[^>]*>.*?</\s*at\s*>)", re.I | re.S)


def _neutralize_at_all(seg):
    seg = _AT_ALL_TAG_RE.sub(lambda m: "＠" + ((m.group(1) or "所有人").strip() or "所有人"), seg)
    seg = re.sub(r"@所有人", "＠所有人", seg)
    seg = re.sub(r"(?<![A-Za-z0-9_])@all(?![A-Za-z0-9_])", "＠all", seg, flags=re.I)
    return seg


def render_feishu_mentions(md_text, member_map=None):
    """将 [@姓名] / @姓名 渲染为飞书 <at user_id=\"ou_...\">，并硬性拦截 @所有人 / user_id=all。"""
    text = str(md_text or "")
    if "@" not in text and "<at" not in text.lower():
        return text
    valid_members = {
        str(name).strip(): str(oid).strip()
        for name, oid in (member_map or {}).items()
        if str(name).strip() and str(oid).strip().startswith("ou_")
    }
    ordered_names = sorted(valid_members, key=len, reverse=True)
    name_pat = None
    if ordered_names:
        joined = "|".join(re.escape(n) for n in ordered_names)
        name_pat = re.compile(rf"(?:\[@({joined})\]|(?<![A-Za-z0-9_])@({joined}))(?=$|[\s,，.。!！?？:：;；)）\]】、])")

    def _transform_plain(seg):
        seg = _neutralize_at_all(seg)
        if not name_pat:
            return seg
        return name_pat.sub(
            lambda m: f'<at user_id="{valid_members[n]}">{n}</at>' if (n := (m.group(1) or m.group(2))) in valid_members else m.group(0),
            seg,
        )

    def _transform_line(line):
        parts = _INLINE_CODE_OR_AT_RE.split(line)
        out = []
        for idx, p in enumerate(parts):
            if idx % 2 == 1:
                if p.startswith("`"):
                    out.append(p)
                else:
                    out.append(_AT_ALL_TAG_RE.sub(lambda m: "＠" + ((m.group(1) or "所有人").strip() or "所有人"), p))
            else:
                out.append(_transform_plain(p))
        return "".join(out)

    lines, out_lines, fence_char, fence_len = text.splitlines(), [], "", 0
    for ln in lines:
        fm = _FENCE_RE.match(ln)
        if fm:
            marker = fm.group(1)
            if not fence_char:
                fence_char, fence_len = marker[0], len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len and not ln[fm.end():].strip():
                fence_char, fence_len = "", 0
            out_lines.append(ln)
        elif fence_char:
            out_lines.append(ln)
        else:
            out_lines.append(_transform_line(ln))
    res = "\n".join(out_lines)
    return res + ("\n" if text.endswith("\n") else "")


class LarkAPIError(RuntimeError):
    def __init__(self, code, reason):
        self.code, self.reason = code, str(reason)
        super().__init__(f"飞书 API 失败（{code}）：{reason}")


def _is_reply_target_gone(exc):
    if not isinstance(exc, LarkAPIError):
        return False
    try:
        if exc.code is not None and int(exc.code) in _REPLY_GONE_CODES:
            return True
    except (TypeError, ValueError):
        pass
    return bool(_REPLY_GONE_RE.search(exc.reason))


def resolve_lark_cli(cfg=None):
    for raw in ((os.environ.get("DUDU_LARK_CLI") or "").strip(), str(get_setting("paths.lark_cli", "", config=cfg) or "").strip()):
        if raw:
            return str(Path(raw).expanduser())
    if found := shutil.which("lark-cli"):
        return found
    default = Path.home() / ".local/share/npm/bin/lark-cli"
    return str(default) if default.is_file() else "lark-cli"


def split_chunks(text, limit=CHUNK_LIMIT):
    rem = str(text or "")
    while len(rem) > limit:
        stop = rem.rfind("\n", 0, limit + 1)
        stop = stop if stop > 0 else limit
        yield rem[:stop]
        rem = rem[stop:].removeprefix("\n")
    if rem:
        yield rem


def _parse_json_obj(raw):
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return None
    return raw if isinstance(raw, dict) else None


def unpack_content(msg_type, raw_content, mentions=()):
    content = _parse_json_obj(raw_content)
    if content is None:
        content = {"text": str(raw_content or "")}
    names = {}
    for m in mentions or ():
        if isinstance(m, dict):
            ident = m.get("id", "")
            if isinstance(ident, dict):
                ident = ident.get("open_id") or ident.get("user_id") or ident.get("union_id") or ""
            if label := (m.get("name") or ident):
                for k in (ident, m.get("key")):
                    if k:
                        names[str(k)] = str(label)
    attachments, paragraphs = [], []
    if msg_type == "text":
        paragraphs.append(str(content.get("text") or ""))
    elif msg_type in ("image", "file"):
        attachments.append({"type": msg_type, "key": content.get(f"{msg_type}_key"), "name": content.get("file_name") or msg_type})
    elif msg_type == "post":
        body = content if "content" in content else (content.get("zh_cn") or next((v for v in content.values() if isinstance(v, dict)), {}))
        if body.get("title") or content.get("text"):
            paragraphs.append(str(body.get("title") or content.get("text")))
        for line in body.get("content") or ():
            if not isinstance(line, list):
                continue
            parts = []
            for p in line:
                if not isinstance(p, dict):
                    continue
                tag = p.get("tag")
                if tag == "img":
                    attachments.append({"type": "image", "key": p.get("image_key"), "name": "image"})
                elif tag == "a" and p.get("href"):
                    href, cap = str(p["href"]), str(p.get("text") or "")
                    parts.append(f"{cap} <{href}>" if cap and cap != href else href)
                elif tag == "at":
                    ident = str(p.get("user_id") or p.get("open_id") or p.get("text") or "未知")
                    parts.append("@" + str(names.get(ident) or p.get("user_name") or ident).lstrip("@"))
                else:
                    parts.append(str(p.get("text") or p.get("href") or ""))
            paragraphs.append("".join(parts))
    elif isinstance(content.get("text"), str):
        paragraphs.append(content["text"])
    words = "\n".join(p for p in paragraphs if p).strip()
    for key in sorted(names, key=len, reverse=True):
        if key.startswith("@"):
            words = words.replace(key, "@" + names[key].lstrip("@"))
    return re.sub(r"@_user_[0-9]+\b", "@未解析用户", words), attachments


def _mentions_target(mentions, target_open_id=""):
    tgt = str(target_open_id or "").strip()
    if not tgt or not isinstance(mentions, (list, tuple)):
        return False
    for m in mentions:
        if not isinstance(m, dict):
            continue
        ident = m.get("id")
        if isinstance(ident, dict):
            ident = ident.get("open_id") or ident.get("user_id") or ident.get("union_id") or ""
        if str(ident or m.get("open_id") or "").strip() == tgt:
            return True
    return False


def normalize_card_action(raw, *, owner_open_id, dm_chat_id, log_drop=False):
    """规范化并严格校验飞书卡片交互回调：仅放行已配对本人私聊中的审批按钮点击（fail-closed）。"""
    def _drop(reason, extra=""):
        if log_drop:
            logging.info("card.action.trigger 丢弃：原因=%s%s", reason, f"（{extra}）" if extra else "")
        return None

    if not isinstance(raw, dict):
        return _drop("事件体不是对象")
    owner, exp_chat = str(owner_open_id or "").strip(), str(dm_chat_id or "").strip()
    if not owner or not exp_chat:
        return _drop("尚未完成本人私聊配对")

    if isinstance(raw.get("event"), dict) and isinstance(raw.get("header"), dict):
        hdr, ev = raw["header"], raw["event"]
        ev_type = str(hdr.get("event_type") or "").strip()
        if ev_type != EVENT_CARD_ACTION:
            return _drop("非卡片交互事件", ev_type)
        eid = str(hdr.get("event_id") or "").strip()
        op = ev.get("operator") if isinstance(ev.get("operator"), dict) else {}
        ctx = ev.get("context") if isinstance(ev.get("context"), dict) else {}
        act = ev.get("action") if isinstance(ev.get("action"), dict) else {}
        op_id = str(op.get("open_id") or "").strip()
        cid = str(ctx.get("open_chat_id") or "").strip()
        mid = str(ctx.get("open_message_id") or "").strip()
        tok = str(ev.get("token") or "").strip()
        atag = str(act.get("tag") or "").strip()
        aval = act.get("value")
    else:
        ev_type = str(raw.get("type") or "").strip()
        if ev_type != EVENT_CARD_ACTION:
            return _drop("非卡片交互事件", ev_type)
        eid = str(raw.get("event_id") or "").strip()
        op_id = str(raw.get("operator_id") or "").strip()
        cid = str(raw.get("chat_id") or "").strip()
        mid = str(raw.get("message_id") or "").strip()
        tok = str(raw.get("token") or "").strip()
        atag = str(raw.get("action_tag") or "").strip()
        aval = raw.get("action_value")

    if op_id != owner or cid != exp_chat:
        return _drop("非本人或非配对私聊", f"op_match={op_id == owner},chat_match={cid == exp_chat}")
    if atag != "button":
        return _drop("非按钮动作", atag)
    if isinstance(aval, str):
        aval = _parse_json_obj(aval)
    if not isinstance(aval, dict):
        return _drop("按钮载荷不是对象")
    if str(aval.get("dudu_action") or "").strip() != "approval_decide":
        return _drop("非审批卡片动作", str(aval.get("dudu_action") or ""))
    apr_id = str(aval.get("approval_id") or "").strip()
    dec = str(aval.get("decision") or "").strip().lower()
    if not apr_id or dec not in _ALLOWED_CARD_DECISIONS:
        return _drop("审批编号缺失或决策非法", f"apr={apr_id},dec={dec}")
    if not eid:
        if not tok:
            return _drop("event_id 与 token 同时缺失")
        eid = hashlib.sha256(json.dumps([tok, mid, apr_id, dec], ensure_ascii=False).encode("utf-8")).hexdigest()[:24]
    return {
        "event_kind": "card_action",
        "event_id": eid,
        "dedup_key": f"card:{eid}",
        "operator_id": op_id,
        "chat_id": cid,
        "message_id": mid,
        "token": tok,
        "dudu_action": "approval_decide",
        "approval_id": apr_id,
        "decision": dec,
    }


def _mentions_bot(mentions, *, bot_open_id=""):
    return _mentions_target(mentions, bot_open_id)


def normalize_inbound_message(raw, *, owner_open_id, dm_chat_id, team_chat_id="", allow_rebind=False,
                              social_groups=None, bot_open_id="", bot_app_id=""):
    if not isinstance(raw, dict) or raw.get("deleted"):
        return None
    owner, exp_chat, team_chat = str(owner_open_id or "").strip(), str(dm_chat_id or "").strip(), str(team_chat_id or "").strip()
    unpaired = not (owner and exp_chat)

    if isinstance(raw.get("event"), dict) and isinstance(raw["event"].get("message"), dict):
        ev, msg = raw["event"], raw["event"]["message"]
        s = ev.get("sender") if isinstance(ev.get("sender"), dict) else {}
        sb = s.get("sender_id") if isinstance(s.get("sender_id"), dict) else {}
        stype, sid = s.get("sender_type"), sb.get("open_id") or s.get("id")
        sname = str(s.get("name") or "").strip()
        s_open_bot = str(s.get("open_bot_id") or "").strip()
        src, content = msg, msg.get("content") or "{}"
    elif raw.get("type") in (None, EVENT_MESSAGE) and ("message_id" in raw):
        s = raw.get("sender") if isinstance(raw.get("sender"), dict) else {}
        stype = s.get("sender_type") if s else raw.get("sender_type")
        sid = s.get("id") if s else raw.get("sender_id")
        sname = str((s.get("name") if s else "") or "").strip()
        s_open_bot = str((s.get("open_bot_id") if s else "") or "").strip()
        body = raw.get("body") if isinstance(raw.get("body"), dict) else {}
        src, content = raw, body.get("content") if "content" in body else (raw.get("content") or "{}")
    else:
        return None

    stype = str(stype or "").strip()
    ident = src.get("message_id") or ""
    if not isinstance(ident, str) or not ident.strip():
        return None
    clean_sender = str(sid or "").strip()
    raw_ctype = str(src.get("chat_type") or "").strip()
    clean_chat = str(src.get("chat_id") or ("" if raw_ctype == "group" else exp_chat)).strip()
    chat_type = raw_ctype or ("group" if (team_chat and clean_chat == team_chat and clean_chat != exp_chat) else "p2p")
    msg_type = src.get("message_type") or src.get("msg_type") or "text"
    if not clean_sender or not clean_chat or chat_type not in ("p2p", "group") or msg_type not in ("text", "post", "image", "file"):
        return None

    is_team = bool(chat_type == "group" and not unpaired and team_chat and clean_chat == team_chat)
    social_cfg = (
        social_groups.get(clean_chat)
        if (chat_type == "group" and not is_team and not unpaired and isinstance(social_groups, dict))
        else None
    )
    is_social = isinstance(social_cfg, dict)
    social_trigger = ""
    if is_social:
        self_ids = {x for x in (str(bot_open_id or "").strip(), str(bot_app_id or "").strip()) if x}
        if clean_sender in self_ids or (s_open_bot and s_open_bot in self_ids):
            return None
        if stype == "app":
            if not bool(social_cfg.get("allow_bot_senders", False)):
                return None
        elif stype and stype != "user":
            return None
        mentions_list = src.get("mentions") or ()
        if _mentions_target(mentions_list, bot_open_id):
            social_trigger = "bot"
        elif (bool(social_cfg.get("watch_owner_mentions", False))
              and clean_sender != owner
              and _mentions_target(mentions_list, owner)):
            social_trigger = "owner"
        else:
            return None
    else:
        if stype and stype != "user":
            return None
        if chat_type == "group":
            if is_team:
                if clean_sender != owner:
                    return None
            else:
                return None

    mentions = list(src.get("mentions") or ())
    text, attachments = unpack_content(msg_type, content, mentions=mentions)
    rebind_cmd = (not is_team and not is_social) and (text.strip() == "/绑定" or text.strip().startswith(("/绑定 ", "/绑定\t")))
    owner_ok = (clean_sender == owner) and (clean_chat == team_chat if is_team else (not exp_chat or clean_chat == exp_chat))
    if chat_type != "group" and not unpaired and not owner_ok and not (allow_rebind and rebind_cmd):
        return None
    mid = ident.strip()
    root_id = str(src.get("root_id") or "").strip()
    parent_id = str(src.get("parent_id") or src.get("reply_to") or "").strip()
    thread_id = str(src.get("thread_id") or "").strip()
    created = str(src.get("create_time") or "0")
    return {
        "message_id": mid, "chat_id": clean_chat, "chat_type": chat_type, "is_team": is_team,
        "is_social": is_social, "social_trigger": social_trigger, "sender_is_bot": (stype == "app"),
        "sender_name": sname, "sender_open_bot_id": s_open_bot,
        "social_config": dict(social_cfg) if is_social else None, "mentions": mentions,
        "sender_id": clean_sender, "msg_type": msg_type, "text": text, "attachments": attachments,
        "root_id": root_id, "parent_id": parent_id, "thread_id": thread_id,
        "reply_target_id": root_id or parent_id or mid,
        "create_time_ms": int(created) if created.isdecimal() else int(time.time() * 1000),
        "unpaired": unpaired, "rebind": (chat_type != "group" and not unpaired and not owner_ok and rebind_cmd),
    }


class Lark:
    def __init__(self, state_base=None, *, binary=None, profile=None, config_override=None):
        self.base = state_dir(state_base)
        self.base.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._explicit_binary, self._explicit_profile, self.config_override = binary, profile, config_override
        self._bot_open_id, self._bot_app_id, self._bot_lock = "", "", threading.Lock()

    def _exec_cli(self, sub_args, *, cwd=None, timeout=30, err_label="飞书 CLI"):
        cfg = load_config(self.config_override)
        binary = self._explicit_binary or resolve_lark_cli(cfg)
        profile = self._explicit_profile if self._explicit_profile is not None else str(get_setting("feishu.profile", "dudu", config=cfg) or "").strip()
        args = [binary, *(["--profile", profile] if profile else []), *sub_args]
        try:
            res = subprocess.run(args, capture_output=True, text=True, cwd=cwd, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"{err_label} 超时") from None
        except FileNotFoundError:
            raise RuntimeError(f"未找到 lark-cli：{binary}") from None
        raw = (res.stdout or res.stderr or "").strip()
        if not isinstance(resp := _parse_json_obj(raw), dict):
            raise RuntimeError(f"{err_label} 未返回合法 JSON：{raw[:200]}")
        if not (resp.get("ok") is True or ("ok" not in resp and resp.get("code") == 0)) or res.returncode != 0:
            err = resp.get("error") if isinstance(resp.get("error"), dict) else {}
            raise LarkAPIError(err.get("code") or resp.get("code"), err.get("message") or err.get("msg") or resp.get("msg") or raw[:120])
        return resp.get("data") if isinstance(resp.get("data"), dict) else {}

    def api(self, method, path, params=None, data=None, *, timeout=30):
        args = ["api", method, path, "--as", "bot"]
        if params:
            args += ["--params", json.dumps(params, ensure_ascii=False)]
        with tempfile.TemporaryDirectory(dir=str(self.base)) as td:
            if data is not None:
                atomic_json(Path(td) / "request.json", data)
                args += ["--data", "@request.json"]
            return self._exec_cli(args, cwd=td, timeout=timeout, err_label=f"飞书 API {method} {path}")

    def _send_msg(self, chat_id, msg_type, content, uuid_str, *, timeout=30):
        return self.api("POST", IM_PATH, params={"receive_id_type": "chat_id"}, timeout=timeout, data={
            "receive_id": chat_id, "msg_type": msg_type, "uuid": uuid_str, "content": json.dumps(content, ensure_ascii=False),
        })

    def _reply_msg(self, message_id, msg_type, content, uuid_str, *, reply_in_thread=True, timeout=30):
        return self.api("POST", f"{IM_PATH}/{message_id}/reply", timeout=timeout, data={
            "msg_type": msg_type, "uuid": uuid_str, "reply_in_thread": bool(reply_in_thread),
            "content": json.dumps(content, ensure_ascii=False),
        })

    def react_ok(self, message_id):
        try:
            self.api("POST", f"{IM_PATH}/{message_id}/reactions", data={"reaction_type": {"emoji_type": "OK"}}, timeout=10)
            return True
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            logging.warning("飞书 OK 表情发送失败（%s）：%s", message_id, exc)
            return False

    def send_text(self, chat_id, body, uuid_str):
        return self._send_msg(chat_id, "text", {"text": body}, uuid_str)

    def reply_text(self, message_id, body, uuid_str, *, reply_in_thread=True):
        return self._reply_msg(message_id, "text", {"text": body}, uuid_str, reply_in_thread=reply_in_thread)

    @staticmethod
    def _post_md_content(md_text):
        return {"zh_cn": {"title": "", "content": [[{"tag": "md", "text": rewrite_markdown_tables(md_text)}]]}}

    def send_post_md(self, chat_id, md_text, uuid_str):
        reply = self._send_msg(chat_id, "post", self._post_md_content(md_text), uuid_str, timeout=20)
        if not isinstance(reply, dict) or not reply.get("message_id"):
            raise RuntimeError("飞书发送结果缺少 message_id")
        return reply

    def reply_post_md(self, message_id, md_text, uuid_str, *, reply_in_thread=True):
        return self._reply_msg(message_id, "post", self._post_md_content(md_text), uuid_str, reply_in_thread=reply_in_thread, timeout=20)

    def send_image(self, chat_id, image_url, uuid_str, *, timeout=35):
        return self._exec_cli(
            ["im", "+messages-send", "--chat-id", str(chat_id), "--image", str(image_url), "--as", "bot", "--idempotency-key", str(uuid_str), "--json"],
            timeout=timeout, err_label="飞书发送图片",
        )

    def reply_image(self, message_id, image_url, uuid_str, *, reply_in_thread=True, timeout=35):
        args = ["im", "+messages-reply", "--message-id", str(message_id), "--image", str(image_url), "--as", "bot", "--idempotency-key", str(uuid_str), "--json"]
        if reply_in_thread:
            args.append("--reply-in-thread")
        return self._exec_cli(args, timeout=timeout, err_label="飞书回复图片")

    def send_card(self, chat_id, card, uuid_str):
        return self._send_msg(chat_id, "interactive", card, uuid_str, timeout=20)

    def reply_card(self, message_id, card, uuid_str, *, reply_in_thread=True):
        return self._reply_msg(message_id, "interactive", card, uuid_str, reply_in_thread=reply_in_thread, timeout=20)

    def patch_card(self, message_id, card):
        return self.api("PATCH", f"{IM_PATH}/{message_id}", data={"content": json.dumps(card, ensure_ascii=False)}, timeout=20)

    def update_card_by_token(self, token, card, *, timeout=15):
        return self.api("POST", CARD_UPDATE_PATH, data={"token": str(token), "card": card}, timeout=timeout)

    def message_read_users(self, message_id, *, timeout=10):
        mid = str(message_id or "").strip()
        if not mid or mid.startswith("sent-"):
            return []
        users, page_token, seen_tokens, completed = [], "", set(), False
        for _ in range(5):
            params = {"user_id_type": "open_id", "page_size": 50}
            if page_token:
                params["page_token"] = page_token
            res = self.api("GET", f"{IM_PATH}/{mid}/read_users", params=params, timeout=timeout)
            if not isinstance(res, dict):
                raise RuntimeError("飞书已读接口返回结构异常")
            chunk = res.get("items")
            if not isinstance(chunk, list):
                chunk = res.get("read_user_list")
            if not isinstance(chunk, list):
                raise RuntimeError("飞书已读接口缺少 items 列表")
            users.extend(u for u in chunk if isinstance(u, dict))
            if not res.get("has_more"):
                completed = True
                break
            next_token = str(res.get("page_token") or "").strip()
            if not next_token or next_token in seen_tokens:
                raise RuntimeError("飞书已读接口分页游标异常")
            seen_tokens.add(next_token)
            page_token = next_token
        if not completed:
            raise RuntimeError("飞书已读接口分页超过上限")
        return users

    def pin_message(self, message_id):
        return self.api("POST", PINS_PATH, data={"message_id": str(message_id)}, timeout=15)

    def unpin_message(self, message_id):
        return self.api("DELETE", f"{PINS_PATH}/{message_id}", timeout=15)

    def get_bot_open_id(self):
        with self._bot_lock:
            if self._bot_open_id:
                return self._bot_open_id
        try:
            res = self.api("GET", "/open-apis/bot/v3/info", timeout=10)
            bid = str(res.get("open_id") or (res.get("bot") or {}).get("open_id") or "").strip()
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            logging.warning("查询机器人 open_id 失败：%s", exc)
            return ""
        if bid:
            with self._bot_lock:
                self._bot_open_id = bid
        return bid

    def get_bot_app_id(self):
        with self._bot_lock:
            if self._bot_app_id:
                return self._bot_app_id
        cfg = load_config(self.config_override)
        binary = self._explicit_binary or resolve_lark_cli(cfg)
        profile = self._explicit_profile if self._explicit_profile is not None else str(get_setting("feishu.profile", "dudu", config=cfg) or "").strip()
        args = [binary, *(["--profile", profile] if profile else []), "auth", "status", "--json"]
        try:
            res = subprocess.run(args, capture_output=True, text=True, timeout=8)
        except (OSError, subprocess.SubprocessError):
            return ""
        resp = _parse_json_obj((res.stdout or res.stderr or "").strip()) or {}
        data = resp.get("data") if isinstance(resp.get("data"), dict) else {}
        aid = str(resp.get("appId") or resp.get("app_id") or data.get("appId") or data.get("app_id") or "").strip()
        if aid:
            with self._bot_lock:
                self._bot_app_id = aid
        return aid

    def get_chat_name(self, chat_id):
        cid = str(chat_id or "").strip()
        if not cid:
            return ""
        try:
            res = self.api("GET", f"/open-apis/im/v1/chats/{cid}", timeout=8)
            return str((res or {}).get("name") or "").strip()
        except (OSError, RuntimeError, subprocess.SubprocessError):
            return ""

    def get_user_name(self, open_id):
        oid = str(open_id or "").strip()
        if not oid.startswith("ou_"):
            return ""
        try:
            res = self.api("GET", f"/open-apis/contact/v3/users/{oid}", params={"user_id_type": "open_id"}, timeout=8)
            user = res.get("user") if isinstance((res or {}).get("user"), dict) else (res or {})
            return str(user.get("name") or user.get("en_name") or "").strip()
        except (OSError, RuntimeError, subprocess.SubprocessError):
            return ""

    def list_chat_messages_enriched(self, chat_id, *, page_size=25):
        if not chat_id:
            return None
        psize = max(1, min(50, int(page_size or 25)))
        try:
            res = self._exec_cli(
                ["im", "+chat-messages-list", "--chat-id", str(chat_id), "--as", "bot", "--page-size", str(psize), "--no-reactions", "--json"],
                timeout=12, err_label="拉取群历史消息",
            )
            msgs = res.get("messages") if isinstance(res, dict) else None
            return msgs if isinstance(msgs, list) else None
        except (OSError, RuntimeError, subprocess.SubprocessError):
            return None

    def get_message(self, message_id):
        mid = str(message_id or "").strip()
        if not mid:
            return None
        try:
            data = self.api("GET", f"{IM_PATH}/{mid}", timeout=10)
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            logging.warning("拉取被引用原消息失败（%s）：%s", mid, exc)
            return None
        items = data.get("items") if isinstance(data, dict) else None
        if isinstance(items, list) and items and isinstance(items[0], dict):
            return items[0]
        msg = data.get("message") if isinstance(data, dict) else None
        return msg if isinstance(msg, dict) else None

    def list_messages(self, chat_id, boundary_ms=None, *, max_pages=None, page_size=50, container_id_type="chat"):
        if not chat_id:
            return []
        psize = max(1, min(50, int(page_size or 50)))
        params = {"container_id_type": str(container_id_type or "chat"), "container_id": chat_id, "sort_type": "ByCreateTimeDesc", "page_size": str(psize)}
        items, seen, pages = [], set(), 0
        while True:
            data = self.api("GET", IM_PATH, params=params, timeout=15)
            pages += 1
            page = data.get("items") if isinstance(data.get("items"), list) else []
            reached = False
            for x in page:
                if not isinstance(x, dict):
                    continue
                if _is_before_cursor(x, boundary_ms):
                    reached = True
                    continue
                items.append(x)
            tok = data.get("page_token")
            if reached or (max_pages is not None and pages >= int(max_pages)) or not data.get("has_more") or not tok or tok in seen:
                return items
            seen.add(tok)
            params = dict(params, page_token=tok)


def _is_before_cursor(item, boundary_ms):
    if boundary_ms is None or not isinstance(item, dict):
        return False
    raw = str(item.get("create_time", "")).strip()
    return raw.isdecimal() and int(raw) < boundary_ms


def _to_epoch_sec(val, default):
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return float(val) / 1000.0 if float(val) > 1e11 else float(val)
    return float(default)


class FeishuChannel:
    def __init__(self, state_base=None, *, config_override=None, lark=None, clock=time.monotonic,
                 wall_clock=time.time, on_wake=None, enable_listener=True, has_active_pairing_fn=None,
                 send_retry_base=2.0, max_send_retries=MAX_SEND_RETRIES):
        self.base, self.config_override = state_dir(state_base), config_override
        self.lark = lark if lark is not None else Lark(self.base, config_override=config_override)
        self.clock, self.wall_clock, self.on_wake = clock, wall_clock, on_wake
        self.enable_listener, self.has_active_pairing_fn = enable_listener, has_active_pairing_fn
        self.send_retry_base, self.max_send_retries = float(send_retry_base), int(max_send_retries)
        self.state_path, self.lock_path = self.base / "feishu_state.json", self.base / "feishu_state.lock"
        self._pushed = queue.Queue(maxsize=1024)
        self._card_pushed = queue.Queue(maxsize=256)
        self._stop, self._outbox_wake = threading.Event(), threading.Event()
        self._proc_lock, self._deliver_lock = threading.Lock(), threading.Lock()
        self._procs, self._threads, self._outbox_thread = {}, [], None
        self._chat_members, self._sender_names, self._member_lock = {}, {}, threading.Lock()
        self._chat_names, self._user_lookup_done = {}, set()
        self.connected, self.card_connected = False, False
        self.card_actions_enabled = bool(get_setting("feishu.card_actions", True, config=self._cfg()))
        self.next_poll_at, self.next_social_poll_at, self.needs_catchup_poll = 0.0, 0.0, False

    def _cfg(self):
        return load_config(self.config_override)

    def _load_state_unlocked(self):
        d = read_json(self.state_path, {})
        d = d if isinstance(d, dict) else {}
        for k, v in (("seen", {}), ("poll_cursor_ms", 0), ("team_poll_cursor_ms", 0), ("social_poll_cursors", {}), ("deliveries", {}), ("owner_evidences", {}), ("team_roster", {})):
            d.setdefault(k, v)
        return d

    def _resolve_bot_open_id(self, cfg):
        explicit = str(get_setting("feishu.bot_open_id", "", config=cfg) or "").strip()
        return explicit or self.lark.get_bot_open_id()

    def _resolve_bot_app_id(self, cfg):
        explicit = str(get_setting("feishu.bot_app_id", "", config=cfg) or "").strip()
        return explicit or self.lark.get_bot_app_id()

    def remember_chat_member(self, chat_id, *, name, open_id, raw_id="", is_bot=False):
        cid, nm, oid = str(chat_id or "").strip(), str(name or "").strip().lstrip("@"), str(open_id or "").strip()
        rid = str(raw_id or "").strip()
        if not nm:
            return
        with self._member_lock:
            if rid:
                self._sender_names[rid] = nm
            if oid:
                self._sender_names[oid] = nm
            if cid and oid.startswith("ou_"):
                bucket = self._chat_members.setdefault(cid, {})
                bucket[nm] = {"open_id": oid, "is_bot": bool(is_bot)}

    def get_chat_member_map(self, chat_id):
        cid = str(chat_id or "").strip()
        with self._member_lock:
            return {k: v["open_id"] for k, v in (self._chat_members.get(cid) or {}).items() if v.get("open_id")}

    def format_chat_members_for_prompt(self, chat_id):
        cid = str(chat_id or "").strip()
        with self._member_lock:
            items = list((self._chat_members.get(cid) or {}).items())
        if not items:
            return ""
        humans = [f"[@{n}]" for n, info in items if not info.get("is_bot")]
        bots = [f"[@{n}]" for n, info in items if info.get("is_bot")]
        lines = []
        if humans:
            lines.append("群成员：" + "、".join(humans[:25]))
        if bots:
            lines.append("同事机器人：" + "、".join(bots[:15]))
        return "\n".join(lines)

    def resolve_chat_name(self, chat_id, *, cfg=None):
        cid = str(chat_id or "").strip()
        if not cid:
            return ""
        c = cfg if cfg is not None else self._cfg()
        sg = (c.get("feishu") or {}).get("social_groups") or {}
        if isinstance(sg.get(cid), dict):
            cfg_name = str(sg[cid].get("name") or "").strip()
            if cfg_name:
                with self._member_lock:
                    self._chat_names[cid] = cfg_name
                return cfg_name
        with self._member_lock:
            if cid in self._chat_names:
                return self._chat_names[cid] or cid
        nm = self.lark.get_chat_name(cid)
        with self._member_lock:
            self._chat_names[cid] = nm
        return nm or cid

    def resolve_actor_name(self, actor_id, *, chat_id="", fallback_name="", is_bot=False, cfg=None):
        aid = str(actor_id or "").strip()
        fb = str(fallback_name or "").strip()
        if fb and not fb.startswith(("ou_", "cli_", "oc_")):
            if aid:
                if chat_id and aid.startswith("ou_"):
                    self.remember_chat_member(chat_id, name=fb, open_id=aid, raw_id=aid, is_bot=is_bot)
                else:
                    with self._member_lock:
                        self._sender_names[aid] = fb
            return fb
        if not aid:
            return fb
        c = cfg if cfg is not None else self._cfg()
        if aid in {x for x in (self._resolve_bot_open_id(c), self._resolve_bot_app_id(c)) if x}:
            return assistant_name(c)
        with self._member_lock:
            if cached := self._sender_names.get(aid):
                return cached
            already_looked = aid in self._user_lookup_done
        if already_looked:
            return fb or aid
        if not is_bot and aid.startswith("ou_"):
            with self._member_lock:
                self._user_lookup_done.add(aid)
            if nm := self.lark.get_user_name(aid):
                if chat_id:
                    self.remember_chat_member(chat_id, name=nm, open_id=aid, raw_id=aid, is_bot=False)
                else:
                    with self._member_lock:
                        self._sender_names[aid] = nm
                return nm
        return fb or aid

    def replace_known_ids(self, text, *, chat_id="", cfg=None):
        s = str(text or "")
        if not s:
            return s
        c = cfg if cfg is not None else self._cfg()

        def _map_id(raw_id):
            if raw_id.startswith("oc_"):
                return self.resolve_chat_name(raw_id, cfg=c)
            return self.resolve_actor_name(raw_id, chat_id=chat_id, cfg=c)

        def _sub_labeled(m):
            sep, raw_id = m.group(1) or "", m.group(2)
            mapped = _map_id(raw_id)
            if not mapped or mapped == raw_id:
                return m.group(0)
            prefix = s[max(0, m.start() - 24):m.start()]
            if mapped in prefix:
                return ""
            return f"{sep}{mapped}"

        out = re.sub(
            r"([，,、\s]*)?(?:open_id|app_id|chat_id|群ID|群id)\s*[:：=]?\s*((?:oc|ou|cli)_[A-Za-z0-9_]+)",
            _sub_labeled,
            s,
            flags=re.I,
        )
        out = re.sub(
            r"\b((?:oc|ou|cli)_[A-Za-z0-9_]+)\b",
            lambda m: _map_id(m.group(1)),
            out,
        )
        return re.sub(r"（\s*）|\(\s*\)", "", out)

    def _harvest_mentions_and_sender(self, chat_id, item, *, cfg=None):
        bot_oid = self._resolve_bot_open_id(cfg) if cfg is not None else ""
        bot_aid = self._resolve_bot_app_id(cfg) if cfg is not None else ""
        for m in (item.get("mentions") or ()):
            if not isinstance(m, dict):
                continue
            ident = m.get("id")
            if isinstance(ident, dict):
                ident = ident.get("open_id") or ident.get("user_id") or ident.get("union_id") or ""
            oid, nm = str(ident or m.get("open_id") or "").strip(), str(m.get("name") or "").strip()
            if oid.startswith("ou_") and nm and oid != bot_oid:
                self.remember_chat_member(chat_id, name=nm, open_id=oid, is_bot=False)
        sender = item.get("sender") if isinstance(item.get("sender"), dict) else {}
        stype = str(sender.get("sender_type") or item.get("sender_type") or "").strip()
        raw_sid = str(sender.get("id") or item.get("sender_id") or "").strip()
        s_name = str(sender.get("name") or item.get("sender_name") or "").strip()
        open_bot_id = str(sender.get("open_bot_id") or item.get("sender_open_bot_id") or "").strip()
        if raw_sid in (bot_oid, bot_aid) or (open_bot_id and open_bot_id == bot_oid):
            return
        if stype == "app" and s_name and open_bot_id.startswith("ou_"):
            self.remember_chat_member(chat_id, name=s_name, open_id=open_bot_id, raw_id=raw_sid, is_bot=True)
        elif stype != "app" and s_name and raw_sid.startswith("ou_"):
            self.remember_chat_member(chat_id, name=s_name, open_id=raw_sid, raw_id=raw_sid, is_bot=False)

    def _format_context_lines(self, items, *, limit, exclude_message_id="", chat_id="", cfg=None):
        excl = str(exclude_message_id or "").strip()
        all_items = [x for x in items if isinstance(x, dict)]
        for x in all_items:
            if chat_id:
                self._harvest_mentions_and_sender(chat_id, x, cfg=cfg)
        filtered = [x for x in all_items if not x.get("deleted") and str(x.get("message_id") or "").strip() != excl]
        ordered = sorted(filtered, key=lambda r: (int(r["create_time"]) if str(r.get("create_time", "")).isdecimal() else 0, str(r.get("message_id") or "")))[-int(limit):]
        lines = []
        import datetime as _dt
        with self._member_lock:
            name_map = dict(self._sender_names)
        for x in ordered:
            ct = str(x.get("create_time") or "").strip()
            if ct.isdecimal():
                ts = _dt.datetime.fromtimestamp(int(ct) / 1000.0, BEIJING).strftime("%H:%M")
            elif len(ct) >= 5 and ":" in ct:
                ts = ct[-5:]
            else:
                ts = "--:--"
            sender = x.get("sender") if isinstance(x.get("sender"), dict) else {}
            stype = str(sender.get("sender_type") or x.get("sender_type") or "").strip()
            sid = str(sender.get("id") or x.get("sender_id") or "成员").strip()
            sname = str(sender.get("name") or name_map.get(sid) or "").strip()
            if not sname and stype != "app" and sid.startswith("ou_"):
                resolved = self.resolve_actor_name(sid, chat_id=chat_id, cfg=cfg)
                if resolved and not resolved.startswith("ou_"):
                    sname = resolved
            who = (f"{sname}[同事机器人]" if sname else "机器人") if stype == "app" else (sname or sid)
            body = x.get("body") if isinstance(x.get("body"), dict) else {}
            raw_c = body.get("content") if "content" in body else (x.get("content") or "{}")
            mtype = x.get("msg_type") or x.get("message_type") or "text"
            if isinstance(raw_c, str) and not raw_c.lstrip().startswith("{"):
                one = re.sub(r"\s+", " ", raw_c).strip()
                atts = []
            else:
                txt, atts = unpack_content(mtype, raw_c, mentions=x.get("mentions") or ())
                one = re.sub(r"\s+", " ", txt).strip()
            if not one and atts:
                one = "[附件]"
            if one:
                lines.append(f"[{ts}] {who}: {one[:300]}")
        return "\n".join(lines)

    def fetch_recent_group_context(self, chat_id, *, limit=15, exclude_message_id=""):
        if not chat_id or int(limit or 0) <= 0:
            return ""
        cfg = self._cfg()
        psize = min(50, max(int(limit) + 5, 20))
        items = self.lark.list_chat_messages_enriched(chat_id, page_size=psize)
        if items is None:
            try:
                items = self.lark.list_messages(chat_id, max_pages=1, page_size=psize)
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                logging.warning("拉取群聊上下文失败（%s）：%s", chat_id, exc)
                return ""
        return self._format_context_lines(items, limit=limit, exclude_message_id=exclude_message_id, chat_id=chat_id, cfg=cfg)

    def fetch_quoted_message(self, parent_id, *, chat_id=""):
        pid = str(parent_id or "").strip()
        if not pid:
            return None
        item = self.lark.get_message(pid)
        if not isinstance(item, dict) or item.get("deleted"):
            return None
        if chat_id:
            self._harvest_mentions_and_sender(chat_id, item, cfg=self._cfg())
        with self._member_lock:
            name_map = dict(self._sender_names)
        sender = item.get("sender") if isinstance(item.get("sender"), dict) else {}
        stype = str(sender.get("sender_type") or item.get("sender_type") or "").strip()
        sid = str(sender.get("id") or item.get("sender_id") or "成员").strip()
        sname = str(sender.get("name") or name_map.get(sid) or "").strip()
        if not sname and stype != "app" and sid.startswith("ou_"):
            resolved = self.resolve_actor_name(sid, chat_id=chat_id)
            if resolved and not resolved.startswith("ou_"):
                sname = resolved
        who = (f"{sname}[同事机器人]" if sname else "机器人") if stype == "app" else (sname or sid)
        body = item.get("body") if isinstance(item.get("body"), dict) else {}
        raw_c = body.get("content") if "content" in body else (item.get("content") or "{}")
        mtype = item.get("msg_type") or item.get("message_type") or "text"
        if isinstance(raw_c, str) and not raw_c.lstrip().startswith("{"):
            txt = raw_c
            atts = [{"type": "image", "key": k, "name": "image"} for k in extract_image_keys(raw_c)]
        else:
            txt, atts = unpack_content(mtype, raw_c, mentions=item.get("mentions") or ())
        tagged_atts = [{**a, "source_message_id": pid} for a in (atts or ()) if isinstance(a, dict)]
        clean_txt = str(txt or "").strip()[:2000]
        if not clean_txt and not tagged_atts:
            return None
        return {"message_id": pid, "sender": who, "text": clean_txt, "attachments": tagged_atts}

    def find_recent_chat_images(self, chat_id, *, exclude_message_id="", limit=5):
        if not chat_id or int(limit or 0) <= 0:
            return []
        psize = min(20, max(int(limit) + 3, 8))
        items = self.lark.list_chat_messages_enriched(chat_id, page_size=psize)
        if items is None:
            try:
                items = self.lark.list_messages(chat_id, max_pages=1, page_size=psize)
            except (OSError, RuntimeError, subprocess.SubprocessError):
                return []
        excl = str(exclude_message_id or "").strip()
        ordered = sorted(
            [x for x in (items or ()) if isinstance(x, dict) and not x.get("deleted") and str(x.get("message_id") or "").strip() != excl],
            key=lambda r: (int(r["create_time"]) if str(r.get("create_time", "")).isdecimal() else 0, str(r.get("message_id") or "")),
            reverse=True,
        )[:int(limit)]
        out, seen = [], set()
        for x in ordered:
            mid = str(x.get("message_id") or "").strip()
            body = x.get("body") if isinstance(x.get("body"), dict) else {}
            raw_c = body.get("content") if "content" in body else (x.get("content") or "{}")
            mtype = x.get("msg_type") or x.get("message_type") or "text"
            keys = []
            if isinstance(raw_c, str) and not raw_c.lstrip().startswith("{"):
                keys = extract_image_keys(raw_c)
            else:
                _, atts = unpack_content(mtype, raw_c, mentions=x.get("mentions") or ())
                keys = [str(a.get("key") or "").strip() for a in atts if isinstance(a, dict) and a.get("type") == "image" and a.get("key")]
                if not keys:
                    keys = extract_image_keys(raw_c)
            for k in keys:
                if (mid, k) in seen:
                    continue
                seen.add((mid, k))
                out.append({"type": "image", "key": k, "name": "近期群图片", "source_message_id": mid})
                if len(out) >= 2:
                    return out
        return out

    def fetch_thread_context(self, chat_id, *, thread_id="", root_id="", limit=5, exclude_message_id=""):
        if int(limit or 0) <= 0:
            return ""
        tid, rid = str(thread_id or "").strip(), str(root_id or "").strip()
        items = None
        if tid:
            try:
                items = self.lark.list_messages(tid, max_pages=1, page_size=min(50, max(int(limit) + 5, 15)), container_id_type="thread")
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                logging.warning("拉取话题上下文失败（%s），尝试按根消息降级：%s", tid, exc)
                items = None
        if items is None and chat_id and rid:
            try:
                raw_items = self.lark.list_messages(chat_id, max_pages=1, page_size=50)
                items = [
                    x for x in raw_items if isinstance(x, dict) and (
                        str(x.get("message_id") or "").strip() == rid
                        or str(x.get("root_id") or "").strip() == rid
                        or str(x.get("parent_id") or "").strip() == rid
                    )
                ]
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                logging.warning("按根消息降级拉取话题上下文失败（%s/%s）：%s", chat_id, rid, exc)
                return ""
        return self._format_context_lines(items or (), limit=limit, exclude_message_id=exclude_message_id, chat_id=chat_id, cfg=self._cfg())

    def get_team_roster(self):
        with file_lock(self.lock_path, exclusive=False):
            rec = self._load_state_unlocked().get("team_roster")
            return dict(rec) if isinstance(rec, dict) else {}

    def set_team_roster(self, record):
        return self._mutate_state(lambda st: st.__setitem__("team_roster", dict(record or {})))

    def _prune_state_unlocked(self, st, now):
        cutoff = float(now) - STATE_RETENTION_SECONDS
        st["seen"] = {k: v for k, v in st["seen"].items() if _to_epoch_sec(v, now) >= cutoff}
        st["owner_evidences"] = {k: v for k, v in st["owner_evidences"].items() if isinstance(v, dict) and _to_epoch_sec(v.get("time_ms"), now) >= cutoff}
        st["deliveries"] = {
            k: v for k, v in st["deliveries"].items()
            if isinstance(v, dict) and (not v.get("done") or _to_epoch_sec(v.get("sent_at") or v.get("failed_at") or v.get("created_at"), now) >= cutoff)
        }
        st["_pruned_at"] = float(now)

    def prune_state(self):
        with file_lock(self.lock_path, exclusive=True):
            st = self._load_state_unlocked()
            self._prune_state_unlocked(st, float(self.wall_clock()))
            atomic_json(self.state_path, st)

    def _mutate_state(self, mutator):
        now = float(self.wall_clock())
        with file_lock(self.lock_path, exclusive=True):
            st = self._load_state_unlocked()
            res = mutator(st)
            if now - float(st.get("_pruned_at") or 0.0) >= 3600.0:
                self._prune_state_unlocked(st, now)
            atomic_json(self.state_path, st)
            return res

    def _wake(self):
        if callable(self.on_wake):
            try:
                self.on_wake()
            except Exception:
                pass

    @staticmethod
    def _terminate_proc(proc):
        if proc is None or proc.poll() is not None:
            return
        for fn in (lambda: (proc.stdin and proc.stdin.close(), proc.wait(timeout=1.0)),
                   lambda: (proc.terminate(), proc.wait(timeout=1.5)),
                   lambda: proc.kill()):
            try:
                fn()
                if proc.poll() is not None:
                    return
            except (OSError, subprocess.TimeoutExpired):
                continue

    def _run_consumer(self, event_key=EVENT_MESSAGE):
        is_msg = (event_key == EVENT_MESSAGE)
        dest_q = self._pushed if is_msg else self._card_pushed
        while not self._stop.is_set():
            cfg = self._cfg()
            delay = max(0.05, float(get_setting("feishu.reconnect_delay", 2.0, config=cfg) or 2.0))
            profile = str(get_setting("feishu.profile", "dudu", config=cfg) or "").strip()
            cmd = [resolve_lark_cli(cfg), *(["--profile", profile] if profile else []), "event", "consume", event_key, "--as", "bot"]
            try:
                proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            except OSError as exc:
                logging.warning("飞书事件长连接启动失败（%s）：%s", event_key, exc)
                if is_msg:
                    self.connected, self.needs_catchup_poll = False, True
                else:
                    self.card_connected = False
                self._wake()
                self._stop.wait(delay)
                continue

            with proc:
                with self._proc_lock:
                    if self._stop.is_set():
                        self._terminate_proc(proc)
                        break
                    self._procs[event_key] = proc

                def read_stderr(child):
                    try:
                        for line in child.stderr:
                            if self._stop.is_set():
                                break
                            s = line.rstrip("\r\n")
                            low = s.lower()
                            if _ERR_SIGNAL_RE.search(s):
                                logging.warning("飞书长连接 stderr 报错断连（%s）：%s", event_key, s[:240])
                                if is_msg:
                                    self.connected, self.needs_catchup_poll = False, True
                                else:
                                    self.card_connected = False
                                self._terminate_proc(child)
                                self._wake()
                                break
                            if "[event] ready" in low or ("ready" in low and "error" not in low):
                                if is_msg:
                                    if not self.connected:
                                        self.needs_catchup_poll = True
                                    self.connected = True
                                else:
                                    self.card_connected = True
                                self._wake()
                    except (OSError, ValueError):
                        pass

                err_t = threading.Thread(target=read_stderr, args=(proc,), daemon=True)
                err_t.start()
                try:
                    for raw_line in proc.stdout:
                        if self._stop.is_set():
                            break
                        if not (line := raw_line.strip()):
                            continue
                        if isinstance(ev := _parse_json_obj(line), dict):
                            if is_msg:
                                self.connected = True
                            else:
                                self.card_connected = True
                            try:
                                dest_q.put_nowait(ev)
                            except queue.Full:
                                logging.warning("飞书入站队列已满（%s），丢弃 1 条推送事件", event_key)
                            self._wake()
                except (OSError, ValueError):
                    pass
                finally:
                    if is_msg:
                        self.connected, self.needs_catchup_poll = False, True
                    else:
                        self.card_connected = False
                    self._terminate_proc(proc)
                    with self._proc_lock:
                        if self._procs.get(event_key) is proc:
                            self._procs.pop(event_key, None)
                    err_t.join(timeout=1.0)
                    self._wake()

            if self._stop.is_set():
                break
            self._stop.wait(delay)

    def _outbox_loop(self):
        while not self._stop.is_set():
            self._outbox_wake.clear()
            self._outbox_wake.wait(timeout=min(1.0, max(0.05, self._deliver_pending_once())))

    def start(self):
        self._stop.clear()
        self._outbox_wake.clear()
        self._outbox_thread = threading.Thread(target=self._outbox_loop, name="dudu-feishu-outbox", daemon=True)
        self._outbox_thread.start()
        if self.enable_listener:
            t_msg = threading.Thread(target=self._run_consumer, args=(EVENT_MESSAGE,), daemon=True)
            t_msg.start()
            self._threads.append(t_msg)
            self.card_actions_enabled = bool(get_setting("feishu.card_actions", True, config=self._cfg()))
            if self.card_actions_enabled:
                t_card = threading.Thread(target=self._run_consumer, args=(EVENT_CARD_ACTION,), daemon=True)
                t_card.start()
                self._threads.append(t_card)
        else:
            self.card_actions_enabled = bool(get_setting("feishu.card_actions", True, config=self._cfg()))

    def stop(self):
        with self._proc_lock:
            self._stop.set()
            procs = list(self._procs.values())
        self._outbox_wake.set()
        for p in procs:
            self._terminate_proc(p)
        for t in (*self._threads, *([self._outbox_thread] if self._outbox_thread else ())):
            t.join(timeout=2.0)
        self._threads.clear()
        self._outbox_thread, self.connected, self.card_connected = None, False, False

    def check_heartbeat(self):
        """G14：仅检查消费子进程是否存活，不再以 60 秒静默误判断线或杀进程。"""
        with self._proc_lock:
            proc = self._procs.get(EVENT_MESSAGE)
        if proc is not None and proc.poll() is not None:
            self.connected, self.needs_catchup_poll = False, True
            return False
        return self.connected

    check_connection = check_heartbeat

    def record_approval_evidence(self, evidence_id, *, tool, sender_id, excerpt="", kind="approve_always", chat_id="", approval_id=""):
        owner = str(get_setting("owner.open_id", "", config=self._cfg()) or "").strip()
        eid, tool_s, sender_s = str(evidence_id or "").strip(), str(tool or "").strip(), str(sender_id or "").strip()
        if not owner or not eid or not tool_s or sender_s != owner:
            return None
        entry = {
            "id": eid, "message_id": eid, "action": "approve_always", "kind": str(kind or "approve_always"),
            "tool": tool_s, "approval_id": str(approval_id or ""), "sender_id": sender_s,
            "chat_id": str(chat_id or "").strip(), "excerpt": str(excerpt or "").strip()[:500],
            "time_ms": int(float(self.wall_clock()) * 1000), "consumed": False,
        }
        self._mutate_state(lambda st: st["owner_evidences"].__setitem__(eid, entry))
        return dict(entry)

    def verify_owner_evidence(self, evidence_id, *, tool, consume=True):
        eid, tool_s = str(evidence_id or "").strip(), str(tool or "").strip()
        owner = str(get_setting("owner.open_id", "", config=self._cfg()) or "").strip()
        if not eid or not tool_s or not owner:
            return None
        now = float(self.wall_clock())

        def _check(st):
            rec = st["owner_evidences"].get(eid)
            if (not isinstance(rec, dict) or str(rec.get("sender_id") or "").strip() != owner
                or rec.get("action") != "approve_always" or str(rec.get("tool") or "").strip() != tool_s or rec.get("consumed")):
                return None
            age = now - _to_epoch_sec(rec.get("time_ms"), 0.0)
            if age < -300.0 or age > EVIDENCE_TTL_SECONDS:
                return None
            if consume:
                rec.update(consumed=True, consumed_at=now)
            return dict(rec)

        return self._mutate_state(_check)

    def accept_raw(self, raw_item, *, allow_rebind=None):
        cfg = self._cfg()
        if allow_rebind is None:
            allow_rebind = bool(self.has_active_pairing_fn()) if callable(self.has_active_pairing_fn) else False
        sg = get_setting("feishu.social_groups", {}, config=cfg)
        bot_oid = self._resolve_bot_open_id(cfg) if (isinstance(sg, dict) and sg) else ""
        bot_aid = self._resolve_bot_app_id(cfg) if (isinstance(sg, dict) and sg) else ""
        norm = normalize_inbound_message(
            raw_item, owner_open_id=get_setting("owner.open_id", "", config=cfg),
            dm_chat_id=get_setting("feishu.dm_chat_id", "", config=cfg),
            team_chat_id=get_setting("feishu.team_chat_id", "", config=cfg), allow_rebind=allow_rebind,
            social_groups=sg, bot_open_id=bot_oid, bot_app_id=bot_aid,
        )
        if norm is None:
            return None
        if norm.get("is_social"):
            self._harvest_mentions_and_sender(norm["chat_id"], raw_item if isinstance(raw_item, dict) else {}, cfg=cfg)
            self._harvest_mentions_and_sender(norm["chat_id"], norm, cfg=cfg)
        mid, unpaired, rebind = norm["message_id"], bool(norm.get("unpaired")), bool(norm.get("rebind"))

        def _mark(st):
            if mid in st["seen"]:
                return False
            st["seen"][mid] = int(float(self.wall_clock()) * 1000)
            if not unpaired and not rebind:
                if norm.get("is_social"):
                    sc = st.setdefault("social_poll_cursors", {})
                    sc[norm["chat_id"]] = max(int(sc.get(norm["chat_id"]) or 0), norm["create_time_ms"])
                else:
                    ckey = "team_poll_cursor_ms" if norm.get("is_team") else "poll_cursor_ms"
                    st[ckey] = max(int(st.get(ckey) or 0), norm["create_time_ms"])
            return True

        if not self._mutate_state(_mark):
            return None
        scfg = norm.get("social_config") or {}
        defer_fast_react = bool(norm.get("is_social")) and bool(scfg.get("fast_reply", False))
        is_owner_watch = bool(norm.get("is_social")) and norm.get("social_trigger") == "owner"
        should_react = (not norm.get("is_social")) or (bool(scfg.get("react_ok", False)) and not defer_fast_react and not is_owner_watch)
        if not unpaired and not rebind and should_react:
            self.lark.react_ok(mid)
        return norm

    def poll_once(self, *, social_only=False):
        cfg = self._cfg()
        dm = str(get_setting("feishu.dm_chat_id", "", config=cfg) or "").strip()
        team = str(get_setting("feishu.team_chat_id", "", config=cfg) or "").strip()
        sg = get_setting("feishu.social_groups", {}, config=cfg)
        targets = [] if social_only else [*([] if not dm else [(dm, "poll_cursor_ms", "p2p", False)]), *([] if (not team or team == dm) else [(team, "team_poll_cursor_ms", "group", False)])]
        with file_lock(self.lock_path, exclusive=False):
            st = self._load_state_unlocked()
        if isinstance(sg, dict) and sg:
            sc_map = st.get("social_poll_cursors") or {}
            init_needed = [scid for scid in sg if scid and scid not in (dm, team) and not int(sc_map.get(scid) or 0)]
            if init_needed:
                now_ms = int(float(self.wall_clock()) * 1000)
                def _init_cursors(s):
                    m = s.setdefault("social_poll_cursors", {})
                    for scid in init_needed:
                        m.setdefault(scid, now_ms)
                self._mutate_state(_init_cursors)
            for scid, gentry in sg.items():
                if not scid or scid in (dm, team) or int(sc_map.get(scid) or 0) <= 0:
                    continue
                if social_only and not (isinstance(gentry, dict) and (gentry.get("allow_bot_senders") or gentry.get("watch_owner_mentions"))):
                    continue
                targets.append((scid, f"social:{scid}", "group", True))
        if not targets:
            return []
        out = []
        for cid, ckey, default_ctype, is_sc in targets:
            cursor_ms = (int((st.get("social_poll_cursors") or {}).get(cid) or 0) if is_sc else int(st.get(ckey) or 0)) or None
            try:
                items = self.lark.list_messages(cid, boundary_ms=cursor_ms, **({"max_pages": 2} if is_sc else {}))
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                logging.warning("飞书轮询拉取失败（%s）：%s", cid, exc)
                continue
            ordered = sorted((r for r in items if isinstance(r, dict)),
                             key=lambda r: (int(r["create_time"]) if str(r.get("create_time", "")).isdecimal() else 0, str(r.get("message_id") or "")))
            for it in ordered:
                if _is_before_cursor(it, cursor_ms):
                    continue
                if not it.get("chat_id") or not it.get("chat_type"):
                    it = {**it, "chat_id": it.get("chat_id") or cid, "chat_type": it.get("chat_type") or default_ctype}
                if (m := self.accept_raw(it)) is not None:
                    out.append(m)
        return out

    def _drain_queue(self, q, accept_fn):
        out = []
        while True:
            try:
                raw = q.get_nowait()
            except queue.Empty:
                return out
            if (item := accept_fn(raw)) is not None:
                out.append(item)

    def accept_card_action(self, raw_item):
        cfg = self._cfg()
        logging.info("card.action.trigger 收到原始回调事件")
        norm = normalize_card_action(
            raw_item,
            owner_open_id=get_setting("owner.open_id", "", config=cfg),
            dm_chat_id=get_setting("feishu.dm_chat_id", "", config=cfg),
            log_drop=True,
        )
        if norm is None:
            return None
        dkey = norm["dedup_key"]

        def _mark(st):
            if dkey in st["seen"]:
                return False
            st["seen"][dkey] = int(float(self.wall_clock()) * 1000)
            return True

        if not self._mutate_state(_mark):
            logging.info("card.action.trigger 丢弃：原因=重复事件去重（event_id=%s，apr=%s）", norm["event_id"], norm["approval_id"])
            return None
        logging.info("card.action.trigger 已接收：event_id=%s，apr=%s，decision=%s", norm["event_id"], norm["approval_id"], norm["decision"])
        return norm

    def step_receive_card_actions(self):
        return self._drain_queue(self._card_pushed, self.accept_card_action)

    def refresh_card_after_action(self, *, token="", message_id="", card):
        tok, mid = str(token or "").strip(), str(message_id or "").strip()
        if tok:
            try:
                self.lark.update_card_by_token(tok, card)
                return True
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                logging.warning("卡片 token 延时刷新失败，尝试按 message_id 降级更新（%s）：%s", mid or "no-mid", exc)
        if mid:
            try:
                self.lark.patch_card(mid, card)
                return True
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                logging.warning("卡片 patch 降级更新失败（%s）：%s", mid, exc)
        return False

    def step_receive(self):
        accepted = self._drain_queue(self._pushed, self.accept_raw)
        self.check_heartbeat()
        now = float(self.clock())
        cfg = self._cfg()
        interval = float(get_setting("feishu.poll_interval", 30, config=cfg) or 30)
        if (not self.connected or self.needs_catchup_poll) and (self.needs_catchup_poll or now >= self.next_poll_at):
            self.needs_catchup_poll, self.next_poll_at = False, now + interval
            accepted.extend(self.poll_once())
        else:
            sg = get_setting("feishu.social_groups", {}, config=cfg)
            has_passive_social = isinstance(sg, dict) and any(
                isinstance(v, dict) and (v.get("allow_bot_senders") or v.get("watch_owner_mentions"))
                for v in sg.values()
            )
            if has_passive_social and now >= self.next_social_poll_at:
                self.next_social_poll_at = now + min(interval, 15.0)
                accepted.extend(self.poll_once(social_only=True))
        return accepted

    def _stage_delivery(self, key, *, kind, chat_id, text="", card=None, patch_message_id="", reply_to="", reply_in_thread=False, enqueue_only=False):
        cid, rto = str(chat_id or "").strip(), str(reply_to or "").strip()
        if not cid and not patch_message_id and not rto:
            return False
        now = float(self.wall_clock())

        def _stage(st):
            rec = st["deliveries"].get(key)
            if rec and rec.get("done"):
                return True
            if rec is None:
                extra = {"reply_to": rto, "reply_in_thread": bool(reply_in_thread)} if rto else {}
                if kind in ("card", "patch_card"):
                    dig = hashlib.sha256(f"{cid}:{rto}:{kind}:{key}".encode("utf-8")).hexdigest()[:20]
                    st["deliveries"][key] = {
                        "kind": kind, "chat_id": cid, "card": card, "patch_message_id": patch_message_id, **extra,
                        "parts": [{"uuid": f"dudu-card-{dig}", "sent": False, "message_id": None, "retry_at": 0.0, "attempts": 0}],
                        "done": False, "failed": False, "created_at": now,
                    }
                elif kind == "image":
                    img_url = str(text or "").strip()
                    dig = hashlib.sha256(f"{cid}:{rto}:{key}".encode("utf-8")).hexdigest()[:20]
                    st["deliveries"][key] = {
                        "kind": "image", "chat_id": cid, "text": img_url, **extra, "done": False, "failed": False, "created_at": now,
                        "parts": [{"uuid": f"dudu-img-{dig}", "body": img_url, "sent": False, "message_id": None, "retry_at": 0.0, "attempts": 0}],
                    }
                else:
                    cleaned = clean_protocol_residue(str(text or "")) or str(text or "").strip() or "（空回复）"
                    if kind == "post_md":
                        cleaned = rewrite_markdown_tables(cleaned)
                    chunks = list(split_chunks(cleaned, CHUNK_LIMIT)) or [cleaned]
                    dig = hashlib.sha256(f"{cid}:{rto}:{key}".encode("utf-8")).hexdigest()[:20]
                    st["deliveries"][key] = {
                        "kind": kind if kind in ("text", "post_md") else "text",
                        "text": cleaned, "chat_id": cid, **extra, "done": False, "failed": False, "created_at": now,
                        "parts": [{"uuid": f"dudu-{dig}-{i}", "body": c if len(chunks) == 1 else f"（{i}/{len(chunks)}）\n{c}",
                                   "sent": False, "message_id": None, "retry_at": 0.0, "attempts": 0} for i, c in enumerate(chunks, 1)],
                    }
            return False

        if self._mutate_state(_stage):
            return True
        if enqueue_only:
            return True
        if self._outbox_thread is not None and self._outbox_thread.is_alive():
            self._outbox_wake.set()
            return True
        return self._deliver_record(key)

    def _dm_chat(self):
        return str(get_setting("feishu.dm_chat_id", "", config=self._cfg()) or "").strip()

    def send(self, key, text):
        return self._stage_delivery(key, kind="text", chat_id=self._dm_chat(), text=text)

    def send_md(self, key, text, *, enqueue_only=False):
        return self._stage_delivery(key, kind="post_md", chat_id=self._dm_chat(), text=text, enqueue_only=enqueue_only)

    def send_to_chat(self, key, chat_id, text):
        return self._stage_delivery(key, kind="text", chat_id=chat_id, text=text)

    def send_card(self, key, card):
        return self._stage_delivery(key, kind="card", chat_id=self._dm_chat(), card=card)

    def send_reply(self, key, chat_id, reply_to, text, *, reply_in_thread=True):
        return self._stage_delivery(key, kind="text", chat_id=chat_id, text=text, reply_to=reply_to, reply_in_thread=reply_in_thread)

    def send_reply_md(self, key, chat_id, reply_to, text, *, reply_in_thread=True, enqueue_only=False):
        return self._stage_delivery(key, kind="post_md", chat_id=chat_id, text=text, reply_to=reply_to, reply_in_thread=reply_in_thread, enqueue_only=enqueue_only)

    def send_reply_image(self, key, chat_id, reply_to, image_url, *, reply_in_thread=False):
        return self._stage_delivery(key, kind="image", chat_id=chat_id, text=image_url, reply_to=reply_to, reply_in_thread=reply_in_thread)

    def send_reply_card(self, key, chat_id, reply_to, card, *, reply_in_thread=True):
        return self._stage_delivery(key, kind="card", chat_id=chat_id, card=card, reply_to=reply_to, reply_in_thread=reply_in_thread)

    def patch_or_send_card(self, key, card, *, message_id=""):
        return self._stage_delivery(key, kind="patch_card" if message_id else "card", chat_id=self._dm_chat(), card=card, patch_message_id=str(message_id or ""))

    def _send_or_reply(self, kind, cid, rto, in_thread, rec, part):
        if kind == "patch_card" and rec.get("patch_message_id"):
            try:
                return self.lark.patch_card(rec["patch_message_id"], rec["card"])
            except (OSError, RuntimeError, subprocess.SubprocessError) as pexc:
                logging.warning("飞书原地刷新卡片失败（%s），改发新卡片：%s", rec["patch_message_id"], pexc)
                return self.lark.send_card(cid, rec["card"], part["uuid"])
        if rto:
            try:
                if kind == "card":
                    return self.lark.reply_card(rto, rec["card"], part["uuid"], reply_in_thread=in_thread)
                if kind == "post_md":
                    return self.lark.reply_post_md(rto, part["body"], part["uuid"], reply_in_thread=in_thread)
                if kind == "image":
                    return self.lark.reply_image(rto, part["body"], part["uuid"], reply_in_thread=in_thread)
                return self.lark.reply_text(rto, part["body"], part["uuid"], reply_in_thread=in_thread)
            except LarkAPIError as rexc:
                if not (_is_reply_target_gone(rexc) and cid):
                    raise
                logging.warning("原消息回复不可用（%s：%s），降级直发到会话 %s", rto, rexc, cid)
        if kind == "card":
            return self.lark.send_card(cid, rec["card"], part["uuid"])
        if kind == "post_md":
            return self.lark.send_post_md(cid, part["body"], part["uuid"])
        if kind == "image":
            return self.lark.send_image(cid, part["body"], part["uuid"])
        return self.lark.send_text(cid, part["body"], part["uuid"])

    def _deliver_record(self, key):
        with self._deliver_lock:
            now = float(self.wall_clock())
            with file_lock(self.lock_path, exclusive=False):
                rec = self._load_state_unlocked()["deliveries"].get(key)
                if not rec or rec.get("done"):
                    return True
                cid, rto = rec.get("chat_id") or self._dm_chat(), str(rec.get("reply_to") or "").strip()
                in_thread, parts = bool(rec.get("reply_in_thread", True)), list(rec.get("parts") or ())
            if not cid and not rec.get("patch_message_id") and not rto:
                return False
            for idx, part in enumerate(parts):
                if part.get("sent") or part.get("failed"):
                    continue
                if float(part.get("retry_at") or 0.0) > now:
                    return False
                try:
                    res = self._send_or_reply(rec.get("kind") or "text", cid, rto, in_thread, rec, part)
                    mid = (res or {}).get("message_id") or f"sent-{part['uuid']}"
                except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                    att, fnow = int(part.get("attempts") or 0) + 1, float(self.wall_clock())
                    if att >= self.max_send_retries:
                        logging.error("飞书发信重试 %d 次仍失败，已标记失败并停止重试（%s）：%s", att, key, exc)
                        self._mutate_state(lambda st, i=idx, a=att, e=str(exc), t=fnow: (
                            (r := st["deliveries"].get(key)) and i < len(r["parts"]) and (
                                r["parts"][i].update(attempts=a, failed=True, error=e),
                                r.update(done=True, failed=True, failed_at=t, error=e),
                            )
                        ))
                    else:
                        bo = min(300.0, self.send_retry_base * (2 ** min(att - 1, 7)))
                        logging.warning("飞书发信失败，第 %d/%d 次退避 %.1fs 重试（%s）：%s", att, self.max_send_retries, bo, key, exc)
                        self._mutate_state(lambda st, i=idx, a=att, n=fnow + bo, e=str(exc): (
                            (r := st["deliveries"].get(key)) and i < len(r["parts"]) and r["parts"][i].update(attempts=a, retry_at=n, last_error=e)
                        ))
                    return False

                def _mark_sent(st, i=idx, m=mid):
                    now_ts = float(self.wall_clock())
                    if m and not str(m).startswith("sent-"):
                        st["seen"][str(m)] = int(now_ts * 1000)
                    if (r := st["deliveries"].get(key)) and i < len(r["parts"]):
                        r["parts"][i].update(sent=True, message_id=m)
                        if all(p.get("sent") for p in r["parts"]):
                            r.update(done=True, sent_at=now_ts)

                self._mutate_state(_mark_sent)
            return True

    def _deliver_pending_once(self):
        now = float(self.wall_clock())
        with file_lock(self.lock_path, exclusive=False):
            pending = [(k, v) for k, v in self._load_state_unlocked()["deliveries"].items() if isinstance(v, dict) and not v.get("done")]
        next_wait = 1.0
        for key, rec in pending:
            if self._stop.is_set():
                break
            nxt = next((p for p in (rec.get("parts") or ()) if not p.get("sent") and not p.get("failed")), None)
            if nxt is None:
                continue
            if (rem := float(nxt.get("retry_at") or 0.0) - now) > 0:
                next_wait = min(next_wait, rem)
            else:
                self._deliver_record(key)
        return next_wait

    def flush_outbox(self):
        if self._outbox_thread is not None and self._outbox_thread.is_alive():
            self._outbox_wake.set()
        else:
            self._deliver_pending_once()

    def wait_outbox(self, timeout=5.0):
        deadline = time.monotonic() + float(timeout)
        while time.monotonic() < deadline:
            now = float(self.wall_clock())
            with file_lock(self.lock_path, exclusive=False):
                has_ready = any(
                    isinstance(v, dict) and not v.get("done")
                    and any(not p.get("sent") and not p.get("failed") and float(p.get("retry_at") or 0.0) <= now for p in (v.get("parts") or ()))
                    for v in self._load_state_unlocked()["deliveries"].values()
                )
            if not has_ready:
                return True
            self.flush_outbox()
            time.sleep(0.02)
        return False

    def is_message_read_by(self, message_id, user_open_id):
        """查询某条机器人发出消息是否已被指定用户阅读；接口异常或占位编号返回 None（fail-closed）。"""
        mid = str(message_id or "").strip()
        uid = str(user_open_id or "").strip()
        if not mid or mid.startswith("sent-") or not uid:
            return None
        try:
            users = self.lark.message_read_users(mid, timeout=10)
        except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as exc:
            logging.warning("查询飞书消息已读状态失败（%s）：%s", mid, exc)
            return None
        return any(str(u.get("user_id") or "").strip() == uid for u in users if isinstance(u, dict))

    def send_echo_parts(self, token, parts, *, operation="install"):
        hint = "未写入" if operation == "install" else "未启用"
        if not (cid := self._dm_chat()):
            raise RuntimeError(f"缺少本人私聊配置，无法回显命令，{hint}")
        sent = 0
        try:
            for idx, text in enumerate(parts, 1):
                self.lark.send_post_md(cid, text, f"dudu-rtcmd-{token}-{idx}")
                sent += 1
        except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as exc:
            if sent > 0:
                try:
                    self.lark.send_post_md(cid, f"【内核回显】上面的回显未发完，本次{'安装' if operation == 'install' else '启用'}已中止，{hint}", f"dudu-rtcmd-{token}-abort")
                except (OSError, RuntimeError, subprocess.SubprocessError, ValueError):
                    pass
            raise RuntimeError(f"私聊回显命令失败，{hint}：{exc}") from exc
