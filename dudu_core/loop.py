"""单进程内核主循环：收信 → 路由 → 调度角色信箱与任务会话 → 例行检查 → 恢复接管 → 后台发信。"""
import copy
import hashlib
import hmac
import json
import logging
import os
import queue
import re
import shutil
import signal
import subprocess
import threading
import time
import unicodedata
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from .approvals import (
    ApprovalError, ApprovalsStore, build_rule_from_approval,
    extract_approval_dir_targets, format_match_brief, validate_match,
)
from .authz import (
    AuthzError, AuthzStore, TOOL_CATALOG_DEFAULTS, evaluate_authz, extract_call_context,
    format_authz_list, format_policy_brief, is_authz_managed_tool, merge_effective_policies,
)
from .backends import active_role_for_pid, clean_protocol_residue, kill_active_matching, kill_all_active, pid_belongs_to_pgid
from .board import (
    BoardBuilder, BoardServer, build_board_card, build_outward_approval_card,
    format_agent_detail, format_backend_spec, format_board_text, format_model_tail,
    format_roster_text, format_status_text, letter_title,
)
from .config import (
    ConfigError, assistant_name, clear_pairing_identity, ensure_owner_key, get_config_value, get_setting, knowledge_dir, load_config,
    max_parallel, projects_dir, read_owner_key, rollback_config, set_config_value, set_pairing_identity,
)
from .feishu import FeishuChannel, render_feishu_mentions
from .ipc import IPCServer
from .jobs import JobError, JobManager, public_job_view, redact_receipt_value, validate_job_options
from .mailbox import Mailbox, eff_lead_lane
from .media import enrich_image_attachments, format_enriched_images_block
from .pairing import PairingError, PairingStore, is_paired
from .paths import has_forbidden_char, read_json, state_dir
from .permissions import _is_safe_owned_dir, resolved
from .projects import ProjectError, ProjectStore
from .resources import ResourceCoordinator
from .roles import RoleError, RoleStore
from .routines import RoutineError, RoutineManager
from .runner import Runner, TokenRegistry
from .skills import SkillStore
from .social_fast import fast_social_triage
from .social_memory import SocialMemoryStore
from .tasks import TASK_BACKENDS, TaskStore, format_batch_summary, format_multi_batch_summary
from .tools_reg import ToolStore, _execution_mode, _validate_extra_args, is_readonly_tool_call, validate_host_internal_call
from .voice_format import _safe_created_ts, _safe_pos_ts, humanize_for_voice, sanitize_line, should_include_spoken_preview
from .worktree import remove_worktree

_REVOKE_RULE_RE = re.compile(r"^(?:/?撤销(?:长期)?授权\s*|/?撤销第\s*)(\d+)(?:\s*条(?:长期)?(?:授权)?)?[。！!.\s]*$")
_ALWAYS_APPROVE_EXACT = frozenset({
    "以后这类不再问", "同意并以后这类不再问", "同意并以后不再问",
    "以后这类不用问我", "直接发，以后这类不用问我", "直接发,以后这类不用问我",
})
_DIR_APPROVE_EXACT = frozenset({
    "同意目录", "同意并放行目录", "同意并放行该目录", "同意并放行所在目录",
    "同意并按目录放行", "同意并按所在目录长期放行", "按目录长期放行",
})
_BULK_REJECT_CMDS = frozenset({"/拒绝全部", "/拒绝所有", "/清空审批"})
_BULK_REJECT_ARGS = frozenset({"全部", "所有", "all", "--all", "*"})
_DM_ONLY_PREFIXES = (
    "/绑定", "/授权", "/盯", "/同意", "/拒绝", "/拒绝全部", "/拒绝所有", "/清空审批",
    "/同意目录", "/同意并按目录放行", "/同意并以后不再问", "/同意并以后这类不再问", "/长期同意", "/切换", "/助手名", "/改名",
)

# S1：集中式 IPC 权限矩阵（无令牌默认仅允许只读操作）
READ_ONLY_OPS = frozenset({
    "status", "board_url", "board_snapshot", "project_list", "project_show",
    "roles_list", "skills_list", "tools_list", "tool_meta", "routines_list", "approvals_list", "approvals_show", "config_get",
    "authz_list", "authz_check",
    "job_list", "job_show",
})
TASK_ALLOWED_OPS = frozenset({"tool_plan", "tool_record", "tools_list", "tool_meta", "task_finish"})
SOCIAL_ALLOWED_OPS = frozenset({"tool_plan", "tool_record", "tool_meta", "ask_owner", "social_memo"})
ROLE_RO_ALLOWED_OPS = frozenset({"status", "roles_list", "tools_list", "tool_meta", "tool_plan", "tool_record", "job_list", "job_show", "authz_list", "authz_check"})
MAX_ASK_OWNER_PER_RUN = 3
MAX_SOCIAL_MEMO_PER_RUN = 2
MAX_LEAD_ESCALATE_PER_RUN = 3
SOCIAL_MEME_LOW_MIN_REPLIES = 4
SOCIAL_MEME_LOW_COOLDOWN_SEC = 600.0
_MEME_BATTLE_KEYWORDS = ("斗图", "表情包", "吊图")
OWNER_ONLY_OPS = frozenset({"pair_generate", "authz_upsert", "authz_revoke"})
_OWNER_DENY_MSG = {
    "pair_generate": "dudu pair 仅允许本人在宿主机终端直接调用",
    "authz_upsert": "统一授权策略写入仅允许本人在宿主机终端或管理看板操作",
    "authz_revoke": "统一授权策略撤销仅允许本人在宿主机终端或管理看板操作",
}
_LEAD_ONLY_GROUPS = (
    ({"project_add", "project_link", "project_unlink"}, "部门不能修改项目登记或挂靠关系（仅允许主理调用）"),
    ({"skills_add", "skills_remove"}, "部门不能修改技能登记（仅允许主理调用）"),
    ({"tools_add", "tools_remove"}, "部门不能修改工具登记（仅允许主理调用）"),
    ({"approvals_add", "approvals_revoke", "approvals_tighten"}, "部门不能新增、撤销或修改长期授权（仅允许主理调用）"),
    ({"config_get", "config_set", "config_rollback"}, "部门不能查看或修改内核配置（仅允许主理调用）"),
    ({"roles_add", "roles_set", "roles_remove"}, "部门不能修改角色表（roles add/set/remove 只允许主理调用）"),
    ({"routines_install", "routines_upsert", "routines_remove", "routines_enable", "routines_disable"}, "部门不能管理例行任务（routines install/upsert/remove/enable/disable 仅允许主理调用）"),
    ({"job_adopt"}, "部门不能直接纳管宿主机任意 PID（job adopt 仅允许主理或宿主机本人调用）"),
)
_LEAD_DENY_MSG = {op: msg for ops, msg in _LEAD_ONLY_GROUPS for op in ops}


def _fmt_cfg_val(v):
    return json.dumps(v, ensure_ascii=False) if (isinstance(v, (dict, list, bool)) or v is None) else str(v)


def _match_cmd(body, prefix):
    return body == prefix or body.startswith((prefix + " ", prefix + "\t"))


def _is_bulk_reject_cmd(body):
    if body in _BULK_REJECT_CMDS:
        return True
    parts = body.split()
    return len(parts) == 2 and parts[0] == "/拒绝" and parts[1].lower() in _BULK_REJECT_ARGS


def _is_dm_only_cmd(body):
    return (
        any(_match_cmd(body, p) for p in _DM_ONLY_PREFIXES)
        or _REVOKE_RULE_RE.match(body) is not None
        or body.rstrip("。！!.") in _ALWAYS_APPROVE_EXACT
        or body.rstrip("。！!.") in _DIR_APPROVE_EXACT
    )


def _format_quoted_block(quoted):
    if not isinstance(quoted, dict):
        return ""
    who = str(quoted.get("sender") or "成员").strip()
    txt = str(quoted.get("text") or "").strip()
    q_atts = quoted.get("attachments") or []
    att_note = f"\n[被引用原消息附件：{json.dumps(q_atts, ensure_ascii=False)}]" if q_atts else ""
    body = (txt + att_note).strip() or "（无正文）"
    return f"【当前消息直接引用/回复的原消息（发送者：{who}）】\n{body}"


def _reply_anchor(letter):
    if not isinstance(letter, dict):
        return {}
    out = {}
    if letter.get("reply_to"):
        out.update({
            "reply_chat_id": letter.get("reply_chat_id") or "", "reply_to": letter.get("reply_to") or "",
            "reply_in_thread": bool(letter.get("reply_in_thread", True)), "is_team": bool(letter.get("is_team", False)),
        })
    if letter.get("channel_tag"):
        out["channel_tag"] = str(letter["channel_tag"]).strip()[:24]
    if letter.get("origin_query"):
        out["origin_query"] = str(letter["origin_query"]).strip()[:300]
    orig_ts = _safe_pos_ts(letter.get("origin_created")) or (_safe_pos_ts(letter.get("created")) if letter.get("channel_tag") else None)
    if orig_ts is not None:
        out["origin_created"] = orig_ts
    return out


def _is_no_reply(text):
    t = str(text or "").strip().strip("`").strip()
    return t.upper() == "[NO_REPLY]"


_LETTER_REPLY_BLOCK_RE = re.compile(
    r"(?is)\[LETTER_REPLY\s*[:：]\s*([A-Za-z0-9_.:-]+)\s*\]\s*(.*?)\s*\[/LETTER_REPLY\]"
)


def _extract_batch_letter_replies(text, valid_ids):
    """从合并批处理输出中解析按 letter_id 分段的独立回信字典。"""
    allowed = {str(x).strip() for x in (valid_ids or ()) if str(x or "").strip()}
    if not allowed:
        return {}
    out = {}
    for m in _LETTER_REPLY_BLOCK_RE.finditer(str(text or "")):
        lid = m.group(1).strip()
        if lid in allowed:
            out[lid] = m.group(2).strip()
    return out


_META_LINE_RE = re.compile(r"(?im)^[ \t]*\[META\s*[:：]\s*([^\]]+?)\][ \t]*(?:\r?\n|$)")
_MODEL_HEADER_LINE_RE = re.compile(
    r"^[ \t]*【(需决策|需你拍板|待拍板|待决策|待确认|待审批|待你审批|已交付|结果交付|已完成|纯告知|进展告知|后台动态)[｜|]([^】]+)】[ \t]*(?:\r?\n|$)"
)
_ACTION_SYNONYMS = {
    "需决策": "需决策", "需你拍板": "需决策", "待拍板": "需决策", "待决策": "需决策", "待确认": "需决策",
    "待审批": "待审批", "待你审批": "待审批",
    "已交付": "已交付", "结果交付": "已交付", "已完成": "已交付",
    "纯告知": "纯告知", "进展告知": "纯告知", "后台动态": "纯告知", "告知": "纯告知",
}
_DECISION_BODY_RE = re.compile(
    r"(?:需要你定的事|需要你拍板|待你决定|待你拍板|请你拍板|等你拍板|等你定|可直接回「|请确认[：:]|^[ \t]*(?:\*\*)?(?:A|B|C|1[\.、]\s*.*)[（(]推荐[）)])",
    re.M,
)
_COURTESY_PREFIX_RE = re.compile(
    r"^(?:请你?|麻烦|劳驾)?(?:帮我|帮忙|给)?(?:看(?:一下|看|下)|查(?:一下|查|下)|核(?:对|实|查)(?:一下)?|问一下|问下|确认(?:一下)?|处理(?:一下)?|整理(?:一下)?|总结(?:一下)?|让|把)?[ \t,，:：]*"
)
_SYS_PREFIX_RE = re.compile(r"^【[^】]+】[ \t]*")


def _derive_short_topic(text, limit=12):
    """从用户输入或信件内容提取 4–12 字的简短事项标签；提取不到返回「日常事务」。"""
    s = str(text or "").strip()
    if not s:
        return "日常事务"
    if "\n【当前消息】\n" in s:
        s = s.split("\n【当前消息】\n", 1)[1].strip()
    elif s.startswith("【当前消息】"):
        s = s[len("【当前消息】"):].strip()
    else:
        for hdr in ("【当前话题近期上文", "【当前消息直接引用/回复的原消息"):
            if s.startswith(hdr) and "\n\n" in s:
                s = s.split("\n\n", 1)[1].strip()
    for line in s.splitlines():
        ln = line.strip()
        if not ln:
            continue
        ln = _META_LINE_RE.sub("", ln).strip()
        ln = _SYS_PREFIX_RE.sub("", ln).strip()
        ln = re.sub(r"^[#>*\-•\s]+", "", ln)
        ln = re.sub(r"\*{1,2}([^*]+)\*{1,2}", r"\1", ln)
        ln = _COURTESY_PREFIX_RE.sub("", ln).strip()
        clause = re.split(r"[。！？!?；;\n，,]+", ln, maxsplit=1)[0].strip(" \t\r\n\"'“”‘’`·—-")
        if clause:
            return clause[:limit]
    return "日常事务"


def _normalize_action_tag(raw_tag, default="已交付"):
    key = re.sub(r"\s+", "", str(raw_tag or ""))
    return _ACTION_SYNONYMS.get(key, default)


def _parse_meta_and_classify(raw_text, *, has_pending_children=False, is_result_letter=False):
    """提取并剥离 [META:行动性质|事项短名]，结合待决特征校验兜底升档。"""
    s = str(raw_text or "")
    matches = [m.group(1).strip() for m in _META_LINE_RE.finditer(s) if m.group(1).strip()]
    body = re.sub(r"\n{3,}", "\n\n", _META_LINE_RE.sub("", s)).strip()
    meta_action, meta_topic = "", ""
    if matches:
        parts = [p.strip() for p in re.split(r"[｜|]", matches[-1], maxsplit=1)]
        if parts:
            meta_action = parts[0]
        if len(parts) > 1 and parts[1]:
            meta_topic = parts[1][:16]
    if hm := _MODEL_HEADER_LINE_RE.match(body):
        if not meta_action:
            meta_action = hm.group(1).strip()
        if not meta_topic:
            segs = [x.strip() for x in re.split(r"[｜|]", hm.group(2)) if x.strip()]
            if segs:
                meta_topic = segs[0][:16]
        body = body[hm.end():].lstrip()
    default_tag = "纯告知" if (has_pending_children and not is_result_letter) else "已交付"
    tag = _normalize_action_tag(meta_action, default=default_tag)
    if tag != "待审批" and _DECISION_BODY_RE.search(body):
        tag = "需决策"
    return tag, meta_topic, body


_MEME_TAG_RE = re.compile(r"\[MEME\s*[:：]\s*([^\]]+?)\]", flags=re.I)


def _extract_social_meme(raw_text):
    """提取正文中首个 [MEME:关键词] 标签并从回复文本中剥离全部标签，返回 (clean_text, meme_query)。"""
    s = str(raw_text or "")
    matches = [m.group(1).strip() for m in _MEME_TAG_RE.finditer(s) if m.group(1).strip()]
    clean = re.sub(r"\n{3,}", "\n\n", _MEME_TAG_RE.sub("", s)).strip()
    return clean, (matches[0] if matches else "")


def _normalize_meme_mode(scfg_or_policy):
    raw = str((scfg_or_policy or {}).get("meme_mode") or "low").strip().lower()
    return raw if raw in ("off", "low", "normal") else "low"


def _is_direct_meme_battle(has_inbound_media, inbound_text):
    return bool(has_inbound_media) or any(k in str(inbound_text or "") for k in _MEME_BATTLE_KEYWORDS)


def _strip_bot_mentions(text, mentions, bot_open_id):
    res, bot = str(text or "").strip(), str(bot_open_id or "").strip()
    tokens = []
    for m in mentions or ():
        if not isinstance(m, dict):
            continue
        ident = m.get("id")
        if isinstance(ident, dict):
            ident = ident.get("open_id") or ident.get("user_id") or ident.get("union_id") or ""
        if bot and str(ident or m.get("open_id") or "").strip() != bot:
            continue
        for raw in (m.get("name"), m.get("key"), ident):
            s = str(raw or "").strip().lstrip("@")
            if s:
                tokens.append(s)
    for tok in sorted(set(tokens), key=len, reverse=True):
        res = re.sub(rf"(?<!\S)@{re.escape(tok)}(?:[\s,，:：]+|$)", "", res)
    return res.strip()


_PRIVILEGED_TOOL_FLAGS = (
    "--config", "--state", "--state-dir", "--caller-role", "--pat-file", "--lark-cli",
    "--profile", "--meegle-bin", "--watcher-cache-dir", "--allowed-wiki-spaces",
    "--allowed-domains", "--advance-cursor", "--init-baseline", "--wait-seconds",
    "--send", "--wait-login",
)
_SOCIAL_TOOL_SPECS = {
    "web-search": {"value": frozenset({"--query", "-q", "--limit", "-n", "--engine"}), "bool": frozenset({"--json"}), "single_groups": ()},
    "meme-search": {"value": frozenset({"--query", "-q", "--limit", "-n", "--min-size"}), "bool": frozenset({"--json"}), "single_groups": ()},
    "gitlab-read": {"value": frozenset({"--url", "--repo", "--mr", "--file", "--ref", "--max-chars"}), "bool": frozenset({"--json"}), "single_groups": ()},
    "meego-query": {"value": frozenset({"--action", "-a", "--space", "-s", "--type", "-t", "--assignee", "--user", "--role", "--status", "--priority", "--keyword", "-k", "--limit", "-n", "--id", "--name"}), "bool": frozenset({"--all", "--json"}), "single_groups": ()},
    "feishu-doc-read": {"value": frozenset({"--action", "-a", "--url", "--doc", "-u", "--doc-type", "--scope", "--keyword", "-k", "--max-chars"}), "bool": frozenset({"--json"}), "single_groups": (frozenset({"--url", "--doc", "-u"}),)},
    "life-lbs": {"value": frozenset({"--action", "-a", "--keyword", "-k", "--types", "--city", "-c", "--address", "--radius", "--limit", "-n", "--from", "--to", "--mode", "--date", "--genre", "--brand", "--query", "-q", "--number", "--company"}), "bool": frozenset({"--json"}), "single_groups": ()},
    "mcp-bridge": {"value": frozenset({"--server", "-s", "--tool", "-t", "--args"}), "bool": frozenset({"--list", "--json"}), "single_groups": (frozenset({"--server", "-s"}),)},
    "web-read": {"value": frozenset({"--url"}), "bool": frozenset({"--no-notify", "--json", "--dry-run"}), "single_groups": (frozenset({"--url"}),)},
    "mr-dashboard": {"value": frozenset({"--days"}), "bool": frozenset({"--text", "--json", "--dry-run"}), "single_groups": ()},
    "meego-dashboard": {"value": frozenset({"--days"}), "bool": frozenset({"--text", "--json", "--dry-run"}), "single_groups": ()},
}


def _reject_privileged_tool_flags(args, label):
    for raw_a in args or ():
        sa = str(raw_a or "").strip()
        if sa == "--":
            raise PermissionError(f"{label}禁止传入参数分隔符 --")
        if not sa.startswith("-") or sa == "-":
            continue
        fname = sa.split("=", 1)[0]
        if any(pf == fname or (len(fname) >= 3 and pf.startswith(fname)) for pf in _PRIVILEGED_TOOL_FLAGS):
            raise PermissionError(f"{label}禁止传入受保护参数或缩写：{fname}")


def _validate_social_tool_args(tool, args):
    tname = tool["name"]
    items = [str(x) for x in (args or ())]
    _reject_privileged_tool_flags(items, "外部普通群")
    spec = _SOCIAL_TOOL_SPECS.get(tname)
    if spec is not None:
        val_flags, bool_flags = spec["value"], spec["bool"]
        single_groups = spec["single_groups"]
        group_counts = [0] * len(single_groups)
        i = 0
        while i < len(items):
            tok = items[i]
            if not tok or tok == "--" or not tok.startswith("-"):
                raise PermissionError(f"外部普通群调用 {tname} 不允许位置参数或空参数：{tok!r}")
            if "=" in tok:
                flag, _val = tok.split("=", 1)
                if flag in bool_flags:
                    raise PermissionError(f"外部普通群调用 {tname} 的开关参数不接受赋值：{flag}")
                if flag not in val_flags:
                    raise PermissionError(f"外部普通群调用 {tname} 禁止未授权或缩写参数：{flag}")
                i += 1
            elif tok in bool_flags:
                flag = tok
                i += 1
            elif tok in val_flags:
                flag = tok
                if i + 1 >= len(items):
                    raise PermissionError(f"外部普通群调用 {tname} 的参数缺少取值：{flag}")
                i += 2
            else:
                raise PermissionError(f"外部普通群调用 {tname} 禁止未授权或缩写参数：{tok}")
            for gidx, grp in enumerate(single_groups):
                if flag in grp:
                    group_counts[gidx] += 1
        for gidx, grp in enumerate(single_groups):
            if group_counts[gidx] != 1:
                raise PermissionError(f"外部普通群调用 {tname} 须且仅允许指定一个 {' / '.join(sorted(grp))}")
        return

    declared = set()
    for p in (*(tool.get("params") or ()), *(tool.get("free_params") or ())):
        k = str(p).strip().lstrip("-")
        if k:
            declared.add(f"--{k}")
            declared.add(f"--{k.replace('_', '-')}")
    i = 0
    while i < len(items):
        tok = items[i]
        if not tok or tok == "--" or not tok.startswith("-"):
            raise PermissionError(f"外部普通群调用 {tname} 不允许位置参数或空参数：{tok!r}")
        flag = tok.split("=", 1)[0]
        if flag not in declared:
            raise PermissionError(f"外部普通群调用 {tname} 禁止未声明或缩写参数：{flag}")
        if "=" not in tok:
            if i + 1 >= len(items):
                raise PermissionError(f"外部普通群调用 {tname} 的参数缺少取值：{flag}")
            i += 2
        else:
            i += 1


def _extract_flag_value(args, names):
    """提取命令行参数中指定开关的值（支持 --flag val 与 --flag=val）；仅允许传入唯一非空值。"""
    vals, items, i = [], list(args or ()), 0
    flag_set = set(names)
    while i < len(items):
        a = str(items[i] or "")
        if a in flag_set and i + 1 < len(items):
            vals.append(str(items[i + 1] or "").strip())
            i += 2
            continue
        for flag in flag_set:
            if a.startswith(flag + "="):
                vals.append(a[len(flag) + 1:].strip())
                break
        i += 1
    if len(vals) != 1 or not vals[0]:
        raise PermissionError(f"外部普通群调用参数须且仅允许指定一个 {' / '.join(sorted(flag_set))}")
    return vals[0]


def _extract_web_read_url(args):
    urls, items, i = [], list(args or ()), 0
    while i < len(items):
        a = str(items[i] or "")
        if a == "--url" and i + 1 < len(items):
            urls.append(str(items[i + 1] or "").strip())
            i += 2
            continue
        if a.startswith("--url="):
            urls.append(a[6:].strip())
        elif not a.startswith("-") and a.lower().startswith(("http://", "https://")):
            urls.append(a.strip())
        i += 1
    if len(urls) != 1 or not urls[0]:
        raise PermissionError("外部普通群调用 web-read 须且仅允许传入一个明确的目标 URL")
    return urls[0]


def _host_matches_allowlist(host, domains):
    h = str(host or "").strip().lower().rstrip(".")
    if not h:
        return False
    for raw in domains or ():
        d = str(raw or "").strip().lower().rstrip(".")
        if not d:
            continue
        if d.startswith("*."):
            base = d[2:]
            if base and (h == base or h.endswith("." + base)):
                return True
        elif d.startswith("."):
            base = d[1:]
            if base and (h == base or h.endswith("." + base)):
                return True
        elif h == d:
            return True
    return False


def _parse_team_mention(body, roles):
    text = unicodedata.normalize("NFC", str(body or "").strip())
    if not text or text.startswith("/"):
        return None, text
    at_mode = text.startswith("@")
    probe = text[1:] if at_mode else text
    probe_cf = probe.casefold()
    taken = set()
    for r in roles:
        rn = unicodedata.normalize("NFC", r["name"]).casefold()
        if rn:
            taken.add(rn)
        for al in (r.get("aliases") or ()):
            ac = unicodedata.normalize("NFC", str(al or "").strip()).casefold()
            if ac:
                taken.add(ac)
    candidates = []
    for r in roles:
        if r.get("lead"):
            continue
        rname = unicodedata.normalize("NFC", r["name"])
        candidates.append((rname, r["name"], 0))
        for al in (r.get("aliases") or ()):
            a_clean = unicodedata.normalize("NFC", str(al or "").strip())
            if a_clean and a_clean.casefold() != rname.casefold():
                candidates.append((a_clean, r["name"], 1))
        if len(rname) == 4 and all("\u4e00" <= ch <= "\u9fff" for ch in rname):
            swapped = rname[2:] + rname[:2]
            if swapped.casefold() not in taken:
                candidates.append((swapped, r["name"], 2))
    candidates.sort(key=lambda item: (-len(item[0]), item[2]))
    for trig, target_name, _prio in candidates:
        if not probe_cf.startswith(trig.casefold()):
            continue
        tail = probe[len(trig):]
        if at_mode:
            if tail and not (tail[0].isspace() or tail[0] in "，,：:"):
                continue
            return target_name, tail.lstrip(" \t\r\n，,：:").strip()
        if m := re.match(r"^(?:[ \t]*[，,：:][ \t\r\n]*(.*)|[ \t]+[\r\n \t]*(.+))$", tail, re.S):
            content = m.group(1) if m.group(1) is not None else m.group(2)
            return target_name, content.strip()
    return None, text


class Kernel:
    def __init__(self, state_base=None, *, config_override=None, lark=None,
                 enable_feishu_listener=True, enable_ipc=True, enable_board=True,
                 clock=time.monotonic, wall_clock=time.time):
        self.base = state_dir(state_base)
        self.base.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.config_override, self.clock, self.wall_clock = config_override, clock, wall_clock
        ensure_owner_key(config_override)

        self.stop_event, self.wake_event, self.completed_queue = threading.Event(), threading.Event(), queue.Queue()
        self._active_lock, self._roster_lock = threading.Lock(), threading.Lock()
        self._active_roles, self._active_social, self._active_tasks, self._outward_threads = {}, {}, {}, []
        self._takeovers_started, self._pending_restart_keys, self.restart_requested = False, [], False
        self._ask_owner_counts, self._social_memo_counts = {}, {}
        self._lead_escalate_counts = {}
        self._bot_reply_history, self._bot_circuit_dm = {}, {}
        self._social_meme_state = {}
        self._explicit_deliveries = set()
        self._bg_logged_letters = set()
        self._flush_lock = threading.Lock()
        self._last_task_flush_at = {}
        self._last_artifact_prune_at = 0.0

        self.roles = RoleStore(self.base, config_override=config_override)
        self.projects = ProjectStore(self.base, config_override=config_override, clock=wall_clock)
        self.skills, self.approvals = SkillStore(self.base), ApprovalsStore(self.base, clock=wall_clock)
        self.authz = AuthzStore(self.base, clock=wall_clock)
        self.pairing = PairingStore(self.base, clock=wall_clock)
        self.tools = ToolStore(self.base, approvals=self.approvals, authz=self.authz, roles=self.roles, config_override=config_override, clock=wall_clock)
        self.mailbox = Mailbox(self.base, clock=wall_clock)
        self.social_memory = SocialMemoryStore(self.base, clock=wall_clock)
        self.tasks = TaskStore(self.base, config_override=config_override, projects=self.projects, clock=wall_clock)
        self.tokens = TokenRegistry()
        self.feishu = FeishuChannel(
            self.base, config_override=config_override, lark=lark, clock=clock, wall_clock=wall_clock,
            on_wake=self.wake, enable_listener=enable_feishu_listener, has_active_pairing_fn=self.pairing.has_active_code,
        )
        self.runner = Runner(
            self.roles, self.mailbox, tasks=self.tasks, projects=self.projects, skills=self.skills,
            tools=self.tools, feishu=self.feishu, state_base=self.base, config_override=config_override,
            token_registry=self.tokens, clock=clock, wall_clock=wall_clock, stop_event=self.stop_event,
        )
        self.resources = ResourceCoordinator(
            self.base, config_override=config_override, wall_clock=wall_clock,
            on_release=self._on_resource_released,
        )
        self.routines = RoutineManager(
            self.base, roles=self.roles, mailbox=self.mailbox, feishu=self.feishu, tasks=self.tasks,
            config_override=config_override, wall_clock=wall_clock, on_wake=self.wake,
            resources=self.resources,
        )
        self.jobs = JobManager(
            self.base, resources=self.resources, mailbox=self.mailbox, roles=self.roles,
            tools=self.tools, config_override=config_override, wall_clock=wall_clock, on_wake=self.wake,
        )
        self.board_builder = BoardBuilder(
            state_base=self.base, roles=self.roles, mailbox=self.mailbox, tasks=self.tasks,
            projects=self.projects, skills=self.skills, tools=self.tools, approvals=self.approvals,
            authz=self.authz,
            jobs=self.jobs, resources=self.resources,
            config_override=config_override, wall_clock=wall_clock, live_status_fn=self.runner.get_live_status,
        )
        self.board = BoardServer(self.base, builder=self.board_builder, config_override=config_override, action_handler=self._handle_board_http_action) if enable_board else None
        self.ipc = IPCServer(self.handle_ipc, state_base=self.base) if enable_ipc else None

        self.roles.ensure_lead()
        self.mailbox.archive_finished()
        self.mailbox.prune_notified_events()
        self.tasks.archive_finished()

        self.recovered_letters, self.takeover_letters, self.recovered_tasks, self.takeover_tasks, self._pending_takeovers = [], [], [], [], []
        self._recover_on_startup()
        self.prune_runtime_artifacts()
        self._ipc_handlers = self._build_ipc_handlers()

    def _on_resource_released(self):
        self.routines.notify_resource_released()
        self.wake()

    def prune_runtime_artifacts(self, *, now=None):
        ts = float(self.wall_clock() if now is None else now)
        ok_res, reason = self.resources.try_acquire(
            "kernel:prune_runtime_artifacts", ["disk_heavy"], mode="exclusive",
            owner_kind="kernel", label="prune_runtime_artifacts", now=ts, track_wait=False,
        )
        if not ok_res:
            self._last_artifact_prune_at = ts
            return {"skipped": True, "reason": reason, "routine_runs": 0, "runs": 0, "job_runs": 0}
        try:
            protected = set()
            for _rn, lt in self.mailbox.list_running():
                protected.update(str(x).strip() for x in (lt.get("runs") or ()) if str(x or "").strip())
            for t in self.tasks.list_running():
                protected.update(str(x).strip() for x in (t.get("runs") or ()) if str(x or "").strip())
            for _kind, _rn, _obj, meta, *_rest in self._pending_takeovers:
                if isinstance(meta, dict) and meta.get("run_id"):
                    protected.add(str(meta["run_id"]).strip())
            r_cnt = self.routines.prune_runs(now=ts)
            run_cnt = self.runner.prune_runs(protected_run_ids=protected, now=ts)
            j_cnt = self.jobs.prune_runs(now=ts)
            self._last_artifact_prune_at = ts
            return {"routine_runs": r_cnt, "runs": run_cnt, "job_runs": j_cnt}
        finally:
            self.resources.release("kernel:prune_runtime_artifacts")

    def _recover_on_startup(self):
        # 必须先于 routines.step() 恢复托管作业及其互斥租约，杜绝重启租约真空期。
        self.jobs.recover_on_startup(now=float(self.wall_clock()))
        all_running_letters = self.mailbox.list_running()
        primary_letters = [(rn, lt) for rn, lt in all_running_letters if not lt.get("bundled_into")]
        companion_letters = [(rn, lt) for rn, lt in all_running_letters if lt.get("bundled_into")]
        items = []
        for rn, lt in primary_letters:
            r = self.roles.get_role(rn)
            runs = list(lt.get("runs") or [])
            last_rid = runs[-1] if runs else None
            meta_lane = None
            if last_rid and isinstance(m_obj := read_json(self.runner.base / "runs" / str(last_rid) / "meta.json"), dict):
                meta_lane = m_obj.get("lane") if m_obj.get("lane") in ("fg", "bg") else None
            is_bg_lt = (meta_lane == "bg") if meta_lane is not None else (lt.get("claimed_lane") == "bg")
            ds = (r.get("bg_session") if (r and r.get("lead") and is_bg_lt) else (r.get("session") if r else None))
            items.append(("letter", rn, lt, (r["backend"] if r else None), ds, ((r.get("model") or "") if r else ""), ("bg" if is_bg_lt else "fg")))
        items.extend(("task", None, t, t.get("backend"), t.get("session"), t.get("model") or "", None) for t in self.tasks.list_running())
        for kind, rn, obj, db, ds, dm, rec_lane in items:
            runs = list(obj.get("runs") or [])
            st, meta = self.runner.inspect_run(runs[-1] if runs else None, default_backend=db, default_session=ds, default_model=dm)
            if st in ("alive", "completed") and meta is not None:
                if kind == "task" and obj.get("mutex_groups"):
                    self.resources.try_acquire(
                        f"task:{obj['id']}", obj["mutex_groups"], mode=obj.get("mutex_mode", "exclusive"),
                        owner_kind="task", label=obj.get("title") or obj["id"],
                        now=float(self.wall_clock()), track_wait=False, force_reattach=True,
                    )
                (self.takeover_letters if kind == "letter" else self.takeover_tasks).append(obj)
                self._pending_takeovers.append((kind, rn, obj, meta, rec_lane))
            elif kind == "letter":
                if (req := self.mailbox.mark_stalled_requeue(rn, obj["id"])) is not None:
                    self.recovered_letters.append(req)
            elif (req := self.tasks.mark_stalled_requeue(obj["id"])) is not None:
                self.recovered_tasks.append(req)
        takeover_primaries = {obj["id"] for kind, _rn, obj, _meta, *_rest in self._pending_takeovers if kind == "letter"}
        for rn, lt in companion_letters:
            if lt.get("bundled_into") not in takeover_primaries:
                cur = self.mailbox.get_letter(rn, lt["id"])
                if cur is not None and cur.get("status") == "running":
                    if (req := self.mailbox.mark_stalled_requeue(rn, lt["id"])) is not None:
                        self.recovered_letters.append(req)
        self.routines.recover_on_startup(now=float(self.wall_clock()))
        active_job_aprs = {
            str(j["approval_id"]): str(j["id"])
            for j in self.jobs.list_jobs(statuses=("queued", "running", "draining"), limit=500)
            if j.get("approval_id")
        }
        done_job_aprs = {
            str(j["approval_id"]): str(j["id"])
            for j in self.jobs.list_jobs(statuses=("done",), include_done=True, limit=500)
            if j.get("approval_id")
        }
        self.reconciled_unknown_approvals = self.tools.reconcile_interrupted_approvals(
            now=float(self.wall_clock()),
            include_approved=True,
            active_job_aprs=active_job_aprs,
            done_job_aprs=done_job_aprs,
        )
        for uapr in self.reconciled_unknown_approvals:
            u_id, u_tool, u_caller = uapr["id"], uapr["tool"], uapr.get("caller_role") or "未知"
            u_msg = (
                f"【结果不明｜需先对账｜{self._project_label(uapr.get('project')) or u_tool}】\n"
                f"对外工具「{u_tool}」（申请：{u_id}，发起方：{u_caller}）在执行中途遇到服务重启或中断，外部动作可能已生效。\n"
                f"已标记为 unknown，请先核对外部实际状态再决定是否补发，切勿盲目重跑。"
            )
            if u_caller and u_caller != "user" and self.roles.get_role(u_caller):
                from .envelope import make_safe_envelope
                u_ro = self.roles.get_role(u_caller)
                u_env = make_safe_envelope(
                    status="timeout", needs_lead=True, needs_owner=False,
                    summary=f"对外工具「{u_tool}」（{u_id}）中断结果不明，请先对账",
                    refs=[str(u_id), str(u_tool)],
                )
                self.mailbox.enqueue(
                    u_caller, u_msg, sender="system", project=uapr.get("project"), kind="tool_result",
                    event_key=f"outward-unknown:{u_id}",
                    lane=("bg" if (u_ro and u_ro.get("lead")) else None), envelope=u_env,
                )
            if self.feishu is not None and is_paired(load_config(self.config_override)):
                self.feishu.send(f"outward-unknown-{u_id}", u_msg)

    def _start_takeovers(self):
        if self._takeovers_started:
            return
        self._takeovers_started = True
        while self._pending_takeovers:
            item = self._pending_takeovers.pop(0)
            kind, rn, obj, meta = item[0], item[1], item[2], item[3]
            rec_lane = item[4] if len(item) >= 5 else None
            tk_lane = rec_lane if (kind == "letter" and rec_lane in ("fg", "bg")) else (
                "bg" if (kind == "letter" and isinstance(meta, dict) and meta.get("lane") == "bg") else "fg"
            )
            self._spawn_worker(kind, obj, role_name=rn, takeover_meta=meta, lane=tk_lane)

    def wake(self):
        self.wake_event.set()

    def start(self):
        self.stop_event.clear()
        for svc in (self.ipc, self.board, self.feishu):
            if svc is not None:
                svc.start()
        self._start_takeovers()
        self.wake()
        return self

    def stop(self):
        self.stop_event.set()
        self.wake_event.set()
        for svc in (self.feishu, self.board, self.ipc):
            if svc is not None:
                svc.stop()
        kill_all_active()
        self.routines.stop()
        self.jobs.stop_watchers()
        with self._active_lock:
            threads = (
                [e["thread"] for e in self._active_roles.values()]
                + [e["thread"] for e in self._active_social.values()]
                + [e["thread"] for e in self._active_tasks.values()]
                + list(self._outward_threads)
            )
            self._outward_threads.clear()
        for t in threads:
            t.join(timeout=3.0)
        with self._active_lock:
            self._active_roles.clear()
            self._active_social.clear()
            self._active_tasks.clear()

    def __enter__(self):
        return self.start()

    def __exit__(self, *_exc):
        self.stop()

    def active_count(self):
        with self._active_lock:
            return len(self._active_roles) + len(self._active_social) + len(self._active_tasks)

    def format_status(self):
        base = format_status_text(self.roles, self.mailbox, self.tasks, now=float(self.wall_clock()), cfg=load_config(self.config_override))
        unknowns = self.tools.list_approvals(statuses=("unknown",))
        if unknowns:
            ids = "、".join(u["id"] for u in unknowns[:5])
            suffix = f" 等 {len(unknowns)} 条" if len(unknowns) > 5 else ""
            base += f"\n待对账外部动作（unknown）：{len(unknowns)} 条（编号：{ids}{suffix}）"
        return base

    def refresh_team_roster(self, *, force=False):
        with self._roster_lock:
            cfg = load_config(self.config_override)
            team_chat = str((cfg.get("feishu") or {}).get("team_chat_id") or "").strip()
            text = format_roster_text(self.roles, self.projects, assistant_label=assistant_name(cfg))
            if not team_chat:
                return {"ok": False, "skipped": True, "reason": "no_team_chat", "text": text}
            digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
            cur = self.feishu.get_team_roster()
            old_mid = str(cur.get("message_id") or "").strip()
            if not force and cur.get("chat_id") == team_chat and cur.get("digest") == digest and old_mid:
                return {"ok": True, "skipped": True, "changed": False, "message_id": old_mid, "pinned": bool(cur.get("pinned")), "text": text}
            try:
                res = self.feishu.lark.send_text(team_chat, text, f"dudu-roster-{digest[:12]}-{uuid.uuid4().hex[:8]}")
                new_mid = str((res or {}).get("message_id") or "").strip()
                if not new_mid:
                    raise RuntimeError("飞书发送名册未返回 message_id")
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                logging.warning("发送团队群名册失败：%s", exc)
                return {"ok": False, "skipped": False, "changed": False, "error": str(exc), "text": text}
            pinned, unpinned = False, ""
            try:
                self.feishu.lark.pin_message(new_mid)
                pinned = True
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                logging.warning("置顶团队群名册失败（%s）：%s", new_mid, exc)
            if pinned and old_mid and old_mid != new_mid:
                try:
                    self.feishu.lark.unpin_message(old_mid)
                    unpinned = old_mid
                except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                    logging.warning("取消旧团队群名册置顶失败（%s）：%s", old_mid, exc)
            self.feishu.set_team_roster({"message_id": new_mid, "digest": digest, "chat_id": team_chat, "pinned": pinned})
            return {"ok": True, "skipped": False, "changed": True, "message_id": new_mid, "pinned": pinned, "unpinned": unpinned, "text": text}

    def _maybe_refresh_roster_async(self):
        fcfg = load_config(self.config_override).get("feishu") or {}
        if not str(fcfg.get("team_chat_id") or "").strip() or not bool(fcfg.get("auto_pin_roster", True)):
            return
        if not self.feishu.get_team_roster().get("message_id"):
            return
        def _run():
            try:
                self.refresh_team_roster(force=False)
            except Exception as exc:
                logging.warning("后台刷新团队群置顶名册失败：%s", exc)
        t = threading.Thread(target=_run, name="dudu-roster-refresh", daemon=True)
        with self._active_lock:
            self._outward_threads = [x for x in self._outward_threads if x.is_alive()]
            self._outward_threads.append(t)
        t.start()

    def _handle_roster_cmd(self, mid, body, *, is_team, reply_text):
        cfg_local = load_config(self.config_override)
        team_chat = str((cfg_local.get("feishu") or {}).get("team_chat_id") or "").strip()
        if not team_chat:
            return reply_text(f"roster-{mid}", format_roster_text(self.roles, self.projects, assistant_label=assistant_name(cfg_local)))
        force = body[len("/名册"):].strip().lower() in ("强制", "force", "--force", "-f")
        res = self.refresh_team_roster(force=force)
        if not is_team:
            note = ("（已同步更新并置顶团队群名册）" if (res.get("ok") and res.get("changed") and res.get("pinned"))
                    else ("（已发送团队群名册，但置顶未成功）" if (res.get("ok") and res.get("changed"))
                          else ("（团队群名册已是最新，未重复发送）" if res.get("skipped")
                                else f"（团队群名册刷新失败：{res.get('error', '未知错误')}）")))
            return reply_text(f"roster-{mid}", res["text"] + "\n\n" + note)
        if not res.get("ok"):
            return reply_text(f"roster-{mid}", f"团队群名册发送失败：{res.get('error', '未知错误')}")
        if res.get("skipped"):
            return reply_text(f"roster-{mid}", "当前团队群名册已是最新，未重复发送（如需强制重发请发 `/名册 强制`）。")
        return reply_text(f"roster-{mid}", "已在团队群发送并置顶最新名册。" if res.get("pinned") else "已发送最新名册到团队群，但置顶未成功。")

    def _handle_bind(self, msg_id, body, sender_id, chat_id, *, rebind=False):
        ok, detail = self.pairing.consume(body[len("/绑定"):].strip(), sender_id=sender_id, chat_id=chat_id)
        if not ok:
            if detail:
                self.feishu.send_to_chat(f"pair-err-{msg_id}", chat_id, f"{'重新绑定失败' if rebind else '未配对'}：{detail}")
            return
        try:
            set_pairing_identity(sender_id, chat_id, path=self.config_override, clock=self.wall_clock)
        except ConfigError as exc:
            self.feishu.send_to_chat(f"pair-fail-{msg_id}", chat_id, f"配对写入配置失败（{exc}）")
            return
        self.feishu.send_to_chat(f"pair-ok-{msg_id}", chat_id, f"{'重新绑定成功' if rebind else '配对成功'}！已绑定本人（{sender_id}）与私聊会话（{chat_id}），并写入配置。")

    def _resolve_pending_id(self, explicit_id, *, msg_id, hint):
        if raw := str(explicit_id or "").strip():
            return raw
        pending = self.tools.list_approvals(statuses=("pending",))
        if len(pending) == 1:
            return pending[0]["id"]
        if len(pending) > 1:
            listing = "\n".join(f"- {p['id']}｜{p['tool']}（{p.get('args_summary', '')}）" for p in pending[:10])
            self.feishu.send(f"cmd-{msg_id}", f"当前有 {len(pending)} 条待确认申请，请写明申请编号（{hint}；如需一键清废单可发 /拒绝全部）：\n{listing}")
        else:
            self.feishu.send(f"cmd-{msg_id}", f"当前没有待确认的对外工具申请（{hint}）。")
        return None

    def _enrich_inbound_images(self, atts, *, default_mid="", cfg=None):
        items = list(atts or ())
        if not any(isinstance(a, dict) and str(a.get("type") or "").strip().lower() == "image" for a in items):
            return items
        cfg_obj = cfg if isinstance(cfg, dict) else load_config(self.config_override)
        raw_prof = str((cfg_obj.get("feishu") or {}).get("profile") or "").strip()
        prof = "" if (not raw_prof or raw_prof == "default") else raw_prof
        return enrich_image_attachments(
            items, default_message_id=default_mid, cfg=cfg_obj, state_base=self.base, profile=prof, identity="bot",
        )

    def route_inbound(self, msg):
        mid, body = msg["message_id"], (msg.get("text") or "").strip()
        atts = [
            ({**a, "source_message_id": a.get("source_message_id") or mid} if isinstance(a, dict) else a)
            for a in (msg.get("attachments") or ())
        ]
        cid, sid = str(msg.get("chat_id") or "").strip(), str(msg.get("sender_id") or "").strip()
        is_team, is_social = bool(msg.get("is_team")), bool(msg.get("is_social"))
        rtarget = str(msg.get("reply_target_id") or mid).strip() if is_team else ""
        cfg, is_bind = load_config(self.config_override), _match_cmd(body, "/绑定")
        reply_text = (lambda k, t: self.feishu.send_reply(k, cid, rtarget, t, reply_in_thread=True)) if is_team else self.feishu.send
        reply_card = (lambda k, c: self.feishu.send_reply_card(k, cid, rtarget, c, reply_in_thread=True)) if is_team else self.feishu.send_card

        if is_team:
            owner_id = str((cfg.get("owner") or {}).get("open_id") or "").strip()
            if not is_paired(cfg) or not sid or not owner_id or sid != owner_id:
                return
            if _is_dm_only_cmd(body):
                reply_text(f"cmd-{mid}", "该指令仅限私聊操作，请回私聊处理。")
                return
        elif is_social:
            if not is_paired(cfg):
                return
            scfg = msg.get("social_config") or {}
            role_name = str(scfg.get("role") or "").strip()
            chat_name = self.feishu.resolve_chat_name(cid, cfg=cfg)
            role_obj = self.roles.get_role(role_name)
            if role_obj is None:
                self.feishu.send(f"social-missing-{mid}", f"普通群「{chat_name}」路由失败：未找到角色「{role_name}」。")
                return
            bot_oid = self.feishu._resolve_bot_open_id(cfg)
            clean_body = _strip_bot_mentions(body, msg.get("mentions") or (), bot_oid)
            social_trigger = str(msg.get("social_trigger") or "bot").strip()
            sender_is_bot = bool(msg.get("sender_is_bot", False))
            sender_name = str(msg.get("sender_name") or "").strip()
            resolved_sender = self.feishu.resolve_actor_name(sid, chat_id=cid, fallback_name=sender_name, is_bot=sender_is_bot, cfg=cfg)
            sender_display = f"{resolved_sender}（同事机器人）" if sender_is_bot else resolved_sender
            if sender_is_bot and self._bot_loop_blocked(cid, sid):
                logging.info("普通群外部机器人触发熔断静默（群=%s，发送者=%s）", cid, sid)
                if social_trigger == "owner" and self._allow_bot_circuit_dm(cid, sid):
                    self.feishu.send(
                        f"bot-circuit-{mid}",
                        f"【纯告知｜{chat_name}｜系统】普通群熔断提醒：群「{chat_name}」内同事机器人「{resolved_sender}」180 秒内连续触发已达上限（2 次），已自动静默防刷屏。",
                    )
                return
            ctx_limit = 15 if scfg.get("context_messages") is None else int(scfg.get("context_messages"))
            parent_id = str(msg.get("parent_id") or "").strip()
            msg_thread_id = str(msg.get("thread_id") or "").strip()
            msg_root_id = str(msg.get("root_id") or "").strip()
            in_thread = bool(scfg["reply_in_thread"]) if scfg.get("reply_in_thread") is not None else bool(msg_thread_id)
            reply_target = str(msg.get("reply_target_id") or mid).strip() if in_thread else mid
            ctx_text = ""
            if ctx_limit > 0:
                if msg_thread_id or (in_thread and ((msg_root_id and msg_root_id != mid) or (parent_id and parent_id != mid))):
                    ctx_text = self.feishu.fetch_thread_context(
                        cid, thread_id=msg_thread_id,
                        root_id=(msg_root_id if msg_root_id != mid else "") or (parent_id if parent_id != mid else "") or mid,
                        limit=ctx_limit, exclude_message_id=mid,
                    )
                if not ctx_text:
                    ctx_text = self.feishu.fetch_recent_group_context(cid, limit=ctx_limit, exclude_message_id=mid)
            quoted = self.feishu.fetch_quoted_message(parent_id, chat_id=cid) if (parent_id and parent_id != mid) else None
            quoted_block = _format_quoted_block(quoted)
            letter_atts = [*atts, *(quoted.get("attachments") or ())] if quoted else list(atts)
            if (not quoted
                    and not any(isinstance(a, dict) and a.get("type") == "image" for a in letter_atts)
                    and "http" not in clean_body.lower()
                    and re.search(r"图|截图|照片", clean_body)):
                recent_imgs = self.feishu.find_recent_chat_images(cid, exclude_message_id=mid, limit=5)
                if recent_imgs:
                    letter_atts.append(recent_imgs[0])
            meme_mode = _normalize_meme_mode(scfg)
            fun_guide_cfg = str(scfg.get("fun_guide") or "").strip()
            serious_mode = (not fun_guide_cfg) and (meme_mode == "off")
            user_prof_text = "" if serious_mode else self.social_memory.format_for_prompt(sid)
            allow_meme = (social_trigger != "owner") and (not serious_mode) and self._can_send_social_meme(
                cid, meme_mode=meme_mode, has_inbound_media=bool(atts), inbound_text=clean_body,
            )
            policy = {
                "chat_id": cid, "chat_name": chat_name, "sender_id": sid,
                "social_trigger": social_trigger,
                "sender_is_bot": sender_is_bot,
                "sender_name": resolved_sender,
                "sender_display": sender_display,
                "meme_mode": meme_mode,
                "serious_mode": serious_mode,
                "has_inbound_media": bool(atts),
                "inbound_text_raw": clean_body,
                "allow_meme": allow_meme,
                "read_only": bool(scfg.get("read_only", True)),
                "read_paths": [str(x).strip() for x in (scfg.get("read_paths") or ()) if str(x).strip()],
                "allowed_tools": [str(x).strip() for x in (scfg.get("allowed_tools") or ()) if str(x).strip()],
                "web_read_domains": [str(d).strip() for d in (scfg.get("web_read_domains") or ()) if str(d).strip()],
                "allowed_mcp_servers": [str(s).strip() for s in (scfg.get("allowed_mcp_servers") or ()) if str(s).strip()],
                "allowed_wiki_spaces": [str(s).strip() for s in (scfg.get("allowed_wiki_spaces") or ()) if str(s).strip()],
                "allow_all_feishu_docs": bool(scfg.get("allow_all_feishu_docs", False)),
                "fun_guide": fun_guide_cfg,
                "slow_backend": str(scfg.get("slow_backend") or "").strip().lower(),
                "slow_model": str(scfg.get("slow_model") or "").strip(),
                "slow_effort": str(scfg.get("slow_effort") or "").strip().lower(),
                "reply_in_thread": in_thread,
                "reply_target": reply_target,
            }
            if bool(scfg.get("fast_reply", False)):
                self._spawn_social_fast(role_obj=role_obj, mid=mid, cid=cid, sid=sid, clean_body=clean_body,
                                        atts=atts, ctx_text=ctx_text, user_prof_text=user_prof_text, policy=policy,
                                        scfg=scfg, cfg=cfg, quoted_text=quoted_block, letter_atts=letter_atts)
                return
            letter_atts = self._enrich_inbound_images(letter_atts, default_mid=mid, cfg=cfg)
            self._enqueue_social_letter(role_obj=role_obj, mid=mid, cid=cid, sid=sid, clean_body=clean_body,
                                        atts=letter_atts, ctx_text=ctx_text, user_prof_text=user_prof_text,
                                        policy=policy, scfg=scfg, quoted_text=quoted_block)
            return
        else:
            if not is_paired(cfg):
                self._handle_bind(mid, body, sid, cid, rebind=False) if is_bind else self.feishu.send_to_chat(f"unpaired-{mid}", cid, "未配对")
                return
            if is_bind and self.pairing.has_active_code():
                self._handle_bind(mid, body, sid, cid, rebind=True)
                return
            owner_id = str((cfg.get("owner") or {}).get("open_id") or "").strip()
            if sid and owner_id and sid != owner_id:
                return

        if body == "/状态":
            reply_text(f"cmd-{mid}", self.format_status())
            return
        if _match_cmd(body, "/名册"):
            self._handle_roster_cmd(mid, body, is_team=is_team, reply_text=reply_text)
            return
        if _match_cmd(body, "/看板"):
            arg = body[len("/看板"):].strip()
            if arg and self.projects.get_project(arg) is None and self.roles.get_role(arg) is not None:
                ag = next((a for a in self.board_builder.snapshot()["agents"] if a["profile"]["name"] == arg), None)
                reply_text(f"board-detail-{mid}", format_agent_detail(ag) if ag is not None else f"未找到角色「{arg}」的员工卡。")
            else:
                reply_card(f"board-{mid}", build_board_card(self.board_builder.snapshot(project_filter=arg or None)))
            return
        for pref, tname in (("/mr", "mr-dashboard"), ("/meego", "meego-dashboard")):
            if _match_cmd(body.lower(), pref):
                self._run_view_tool(mid, tname, body[len(pref):].strip().split(), allow_days=(pref == "/mr"), reply_text=reply_text, reply_card=reply_card)
                return

        if not is_team:
            if _match_cmd(body, "/授权"):
                self.feishu.send(f"cmd-{mid}", self.approvals.format_list(include_revoked=body[len("/授权"):].strip() in ("全部", "all", "--all")))
                return
            if _match_cmd(body, "/盯"):
                w_rest = body[len("/盯"):].strip()
                w_parts = w_rest.split() if w_rest else []
                if not w_parts or w_parts[0] in ("列表", "list"):
                    self.feishu.send(f"cmd-{mid}", self.routines.format_watches(include_all=False, now=float(self.wall_clock())))
                elif w_parts[0].lower() in ("全部", "all", "--all"):
                    self.feishu.send(f"cmd-{mid}", self.routines.format_watches(include_all=True, now=float(self.wall_clock())))
                elif w_parts[0].lower() in ("停", "暂停", "disable") and len(w_parts) == 2:
                    if w_parts[1].lower() == "all":
                        self.feishu.send(f"cmd-{mid}", "为防误停全部常驻例行，`/盯 停` 不支持 `all`，请填写具体盯办 id。")
                    else:
                        try:
                            res_w = self.routines.set_enabled(w_parts[1], False)
                            cnt = len(res_w.get("changed") or ())
                            self.feishu.send(f"cmd-{mid}", f"已停用盯办 `{w_parts[1]}`。" if cnt else f"盯办 `{w_parts[1]}` 本来就已停用。")
                        except RoutineError as exc:
                            self.feishu.send(f"cmd-{mid}", str(exc))
                elif w_parts[0].lower() in ("删", "撤", "remove", "rm") and len(w_parts) == 2:
                    if w_parts[1].lower() == "all":
                        self.feishu.send(f"cmd-{mid}", "为防误删全部常驻例行，`/盯 删` 不支持 `all`，请填写具体盯办 id。")
                    else:
                        try:
                            self.routines.remove_row(w_parts[1])
                            self.feishu.send(f"cmd-{mid}", f"已删除盯办 `{w_parts[1]}`。")
                        except RoutineError as exc:
                            self.feishu.send(f"cmd-{mid}", str(exc))
                else:
                    self.feishu.send(f"cmd-{mid}", "用法：`/盯`（看临时盯办）、`/盯 全部`（看全部例行）、`/盯 停 <id>`、`/盯 删 <id>`")
                return
            if (m_rev := _REVOKE_RULE_RE.match(body)) is not None:
                try:
                    rule, changed = self.approvals.revoke(int(m_rev.group(1)), reason="本人私聊撤销")
                    self.feishu.send(f"cmd-{mid}", f"已撤销第 {rule['id']} 条长期授权：{rule['scope']}" if changed else f"第 {rule['id']} 条长期授权此前已撤销。")
                except ApprovalError as exc:
                    self.feishu.send(f"cmd-{mid}", str(exc))
                return
            for pref in ("/同意目录", "/同意并按目录放行"):
                if _match_cmd(body, pref):
                    rest = body[len(pref):].strip()
                    if not rest:
                        raw_id, custom_dir = "", None
                    elif rest.startswith("/") or rest.startswith("~/"):
                        raw_id, custom_dir = "", rest
                    else:
                        toks = rest.split(maxsplit=1)
                        raw_id, custom_dir = toks[0], (toks[1].strip() if len(toks) > 1 and toks[1].strip() else None)
                    if aid := self._resolve_pending_id(raw_id, msg_id=mid, hint="用法：/同意目录 [<申请编号>] [<可选上层目录>]"):
                        self._handle_outward_decision(
                            aid, approve=True, always=True, directory_scope=True, custom_dir=custom_dir,
                            evidence_id=mid, evidence_text=body, sender_id=sid, chat_id=cid, reply_key=f"outward-{mid}",
                        )
                    return
            if body.rstrip("。！!.") in _DIR_APPROVE_EXACT and self.tools.list_approvals(statuses=("pending",)):
                if aid := self._resolve_pending_id("", msg_id=mid, hint="用法：/同意目录 [<申请编号>] [<可选上层目录>]"):
                    self._handle_outward_decision(
                        aid, approve=True, always=True, directory_scope=True,
                        evidence_id=mid, evidence_text=body, sender_id=sid, chat_id=cid, reply_key=f"outward-{mid}",
                    )
                return
            for pref in ("/同意并以后不再问", "/同意并以后这类不再问", "/长期同意"):
                if _match_cmd(body, pref):
                    if aid := self._resolve_pending_id(body[len(pref):].strip(), msg_id=mid, hint="用法：/同意并以后不再问 <申请编号>"):
                        self._handle_outward_decision(aid, approve=True, always=True, evidence_id=mid, evidence_text=body, sender_id=sid, chat_id=cid, reply_key=f"outward-{mid}")
                    return
            if body.rstrip("。！!.") in _ALWAYS_APPROVE_EXACT and self.tools.list_approvals(statuses=("pending",)):
                if aid := self._resolve_pending_id("", msg_id=mid, hint="用法：/同意并以后不再问 <申请编号>"):
                    self._handle_outward_decision(aid, approve=True, always=True, evidence_id=mid, evidence_text=body, sender_id=sid, chat_id=cid, reply_key=f"outward-{mid}")
                return
            if _is_bulk_reject_cmd(body):
                self._handle_reject_all_pending(reply_key=f"outward-clear-{mid}")
                return
            for pref, approve in (("/同意", True), ("/拒绝", False)):
                if _match_cmd(body, pref):
                    if aid := self._resolve_pending_id(body[len(pref):].strip(), msg_id=mid, hint=f"用法：{pref} <申请编号>"):
                        self._handle_outward_decision(aid, approve=approve, sender_id=sid, chat_id=cid, reply_key=f"outward-{mid}")
                    return
            if _match_cmd(body, "/切换"):
                parts = body.split()
                if len(parts) != 2:
                    self.feishu.send(f"cmd-{mid}", "用法：/切换 <claude|gemini|codex>")
                else:
                    try:
                        self.feishu.send(f"cmd-{mid}", f"主理底座已切换为 {self.roles.switch_lead_backend(parts[1])['backend']}，下一轮生效。")
                    except RoleError as exc:
                        self.feishu.send(f"cmd-{mid}", str(exc))
                return
            for name_cmd in ("/助手名", "/改名"):
                if _match_cmd(body, name_cmd):
                    new_name = body[len(name_cmd):].strip()
                    if not new_name:
                        self.feishu.send(f"cmd-{mid}", f"当前助手名称：{assistant_name(cfg)}\n用法：{name_cmd} <新名称>")
                    else:
                        try:
                            set_config_value("assistant.name", new_name, path=self.config_override, clock=self.wall_clock)
                            if bool(get_setting("feishu.auto_pin_roster", True, config=cfg)):
                                self._maybe_refresh_roster_async()
                            self.feishu.send(f"cmd-{mid}", f"助手名称已改为「{new_name}」（名册、看板与默认代发署名已同步生效；飞书机器人头像与昵称需在开放平台手动同步）。")
                        except ConfigError as exc:
                            self.feishu.send(f"cmd-{mid}", str(exc))
                    return

        topic_ctx = ""
        if is_team and (msg.get("thread_id") or msg.get("root_id") or msg.get("parent_id")):
            topic_ctx = self.feishu.fetch_thread_context(
                cid, thread_id=msg.get("thread_id") or "",
                root_id=msg.get("root_id") or msg.get("parent_id") or "",
                limit=5, exclude_message_id=mid,
            )
        parent_id = str(msg.get("parent_id") or "").strip()
        quoted_private = self.feishu.fetch_quoted_message(parent_id, chat_id=cid) if (parent_id and parent_id != mid) else None
        quoted_block_private = _format_quoted_block(quoted_private)
        if quoted_private and quoted_private.get("attachments"):
            atts = [*atts, *quoted_private["attachments"]]
        atts = self._enrich_inbound_images(atts, default_mid=mid, cfg=cfg)

        def with_topic(t):
            chunks = []
            if topic_ctx:
                chunks.append(f"【当前话题近期上文（最近 5 条）】\n{topic_ctx}")
            if quoted_block_private:
                chunks.append(quoted_block_private)
            if chunks:
                chunks.append(f"【当前消息】\n{t}")
                return "\n\n".join(chunks)
            return t

        if is_team:
            anchor = {"reply_chat_id": cid, "reply_to": rtarget, "reply_in_thread": True, "is_team": True}
        elif mid and bool(get_setting("feishu.dm_quote_reply", True, config=cfg)):
            anchor = {"reply_chat_id": cid or self.feishu._dm_chat(), "reply_to": mid, "reply_in_thread": False, "is_team": False}
        else:
            anchor = {}
        if _match_cmd(body, "/派"):
            parts = body[len("/派"):].strip().split(maxsplit=1)
            if len(parts) < 2 or not parts[1].strip():
                reply_text(f"cmd-{mid}", "用法：/派 <角色名> <任务>")
            elif (tgt := self.roles.get_role(parts[0].strip())) is None:
                reply_text(f"cmd-{mid}", f"未找到角色：{parts[0].strip()}")
            else:
                task_txt = parts[1].strip()
                self.mailbox.enqueue(tgt["name"], with_topic(task_txt), sender="user", title=_derive_short_topic(task_txt), attachments=atts, source_message_id=mid, **anchor)
                self.wake()
            return

        dept_name, task_body = _parse_team_mention(body, self.roles.list_roles())
        if dept_name:
            dt_txt = task_body or ("请查看收到的附件。" if atts else body)
            self.mailbox.enqueue(dept_name, with_topic(dt_txt),
                                 sender="user", title=_derive_short_topic(dt_txt), attachments=atts, source_message_id=mid, **anchor)
            self.wake()
            return

        lead_txt = body or ("请查看收到的附件。" if atts else "（空消息）")
        self.mailbox.enqueue(self.roles.get_lead()["name"], with_topic(lead_txt),
                             sender="user", title=_derive_short_topic(lead_txt), attachments=atts, source_message_id=mid, **anchor)
        self.wake()

    def _run_view_tool(self, mid, tool_name, toks, *, allow_days=False, reply_text=None, reply_card=None):
        send_text, send_card = reply_text or self.feishu.send, reply_card or self.feishu.send_card
        if self.tools.get_tool(tool_name) is None:
            return send_text(f"cmd-{mid}", f"尚未启用该总览插件，请先在 tools.json 中登记 `{tool_name}`（mr-dashboard / meego-dashboard）。")
        want_text, days = any(t in ("--text", "纯文字") for t in toks), next((t for t in toks if allow_days and t.isdecimal()), None)
        try:
            plan = self.tools.plan_call(tool_name, [*([ "--text"] if want_text else ()), *(["--days", days] if days else ())], caller_role="user")
        except Exception as exc:
            return send_text(f"cmd-{mid}", f"总览插件「{tool_name}」调用失败：{exc}")
        out, err, rc = (plan.get("stdout") or "").strip(), (plan.get("stderr") or "").strip(), int(plan.get("returncode", 0))
        if plan.get("mode") != "proxied" or rc != 0 or not out:
            return send_text(f"cmd-{mid}", plan.get("text") or f"总览插件「{tool_name}」执行失败（退出码 {rc}）：{(err or out or '无输出')[:1000]}")
        card = None
        if not want_text and out.startswith("{"):
            try:
                cand = json.loads(out)
                card = cand if isinstance(cand, dict) and "header" in cand and ("elements" in cand or "body" in cand) else None
            except ValueError:
                pass
        return send_card(f"view-{mid}", card) if card is not None else send_text(f"view-{mid}", out)

    def _approval_dir_options(self, apr):
        cfg = load_config(self.config_override)
        proj_cwd = None
        if apr.get("project") and self.projects is not None:
            proj = self.projects.get_project(apr["project"])
            if isinstance(proj, dict) and proj.get("cwd"):
                proj_cwd = str(proj["cwd"]).strip()
        pdir, kdir = projects_dir(cfg), knowledge_dir(cfg)
        return {
            "project_cwd": proj_cwd,
            "disallowed_broad_dirs": (pdir,),
            "auto_exclude_dirs": (kdir, pdir),
        }

    def _handle_reject_all_pending(self, *, reply_key, return_result=False):
        rejected, expired_cnt = self.tools.reject_all_pending()
        if not rejected:
            msg = (
                f"当前没有有效的待确认申请，已顺带清理 {expired_cnt} 条超期旧单。"
                if expired_cnt
                else "当前没有待确认的对外工具申请，审批队列已为空。"
            )
            self.feishu.send(reply_key, msg)
            return {"ok": True, "rejected": 0, "expired": expired_cnt, "message": msg} if return_result else None
        by_role = {}
        for apr in rejected:
            self.tools.log_call(self.tools._rec(
                call_id=apr.get("call_id"), tool=apr["tool"], mode="outward", status="rejected",
                role=apr.get("caller_role") or "user", task_id=apr.get("task_id"), run_id=apr.get("run_id"),
                letter_id=apr.get("letter_id"), project=apr.get("project"), command=apr.get("command"),
                cwd=apr.get("cwd") or "", approval_id=apr["id"],
            ))
            caller = apr.get("caller_role")
            if caller and caller != "user" and self.roles.get_role(caller):
                by_role.setdefault(caller, []).append(apr)
        for caller, grp in by_role.items():
            projs = {it.get("project") for it in grp}
            letter_proj = next(iter(projs)) if len(projs) == 1 else None
            if len(grp) == 1:
                one = grp[0]
                text = f"【对外工具审批结果】本人已拒绝执行工具「{one['tool']}」（申请：{one['id']}）。"
            else:
                lines = "\n".join(
                    f"- {it['id']}｜{it['tool']}" + (f"｜项目：{it['project']}" if (len(projs) > 1 and it.get("project")) else "")
                    for it in grp
                )
                text = f"【对外工具审批结果】本人已批量拒绝 {len(grp)} 条待确认申请：\n{lines}"
            ev_dig = hashlib.sha256(",".join(it["id"] for it in grp).encode("utf-8")).hexdigest()[:16]
            self.mailbox.enqueue(
                caller, text, sender="system", project=letter_proj,
                kind="tool_result", event_key=f"outward-reject-bulk:{ev_dig}",
            )
        summary_lines = []
        for apr in rejected[:10]:
            raw_args = apr.get("args")
            if isinstance(raw_args, list):
                safe_args = " ".join(redact_receipt_value([str(x) for x in raw_args]))[:80] if raw_args else "（无额外参数）"
            else:
                safe_args = redact_receipt_value(str(apr.get("args_summary") or ""))[:80]
            summary_lines.append(f"- {apr['id']}｜{apr['tool']}（发起方：{apr.get('caller_role') or '未知'}｜{safe_args}）")
        if len(rejected) > 10:
            summary_lines.append(f"- …其余 {len(rejected) - 10} 条已一并拒绝")
        exp_note = f"（另有 {expired_cnt} 条超期旧单已自动过期清理）" if expired_cnt else ""
        msg = f"已清空待审批队列：批量拒绝 {len(rejected)} 条待确认申请{exp_note}：\n" + "\n".join(summary_lines)
        self.feishu.send(reply_key, msg)
        if by_role:
            self.wake()
        return {"ok": True, "rejected": len(rejected), "expired": expired_cnt, "message": msg} if return_result else None

    def _handle_outward_decision(self, apr_id, *, approve, reply_key, always=False, directory_scope=False, custom_dir=None, evidence_id="", evidence_text="", evidence_kind="message", sender_id="", chat_id="", return_result=False):
        apr, changed = self.tools.decide_approval(apr_id, approve=approve)
        if apr is None:
            msg = f"未找到对外工具申请：{apr_id}"
            self.feishu.send(reply_key, msg)
            return {"ok": False, "status": 404, "message": msg} if return_result else None
        if not changed:
            msg = f"申请 {apr['id']} 已处理（当前状态：{apr['status']}），未重复执行。"
            self.feishu.send(reply_key, msg)
            return {"ok": False, "status": 409, "message": msg} if return_result else None
        if not approve:
            self.tools.log_call(self.tools._rec(
                call_id=apr.get("call_id"), tool=apr["tool"], mode="outward", status="rejected",
                role=apr.get("caller_role") or "user", task_id=apr.get("task_id"), run_id=apr.get("run_id"),
                letter_id=apr.get("letter_id"), project=apr.get("project"), command=apr.get("command"), cwd=apr.get("cwd") or "", approval_id=apr["id"],
            ))
            msg = f"已拒绝对外工具「{apr['tool']}」执行申请（{apr['id']}）。"
            self.feishu.send(reply_key, msg)
            if (caller := apr.get("caller_role")) and caller != "user" and self.roles.get_role(caller):
                from .envelope import make_safe_envelope
                c_ro = self.roles.get_role(caller)
                rej_env = make_safe_envelope(
                    status="blocked", needs_lead=True, needs_owner=False,
                    summary=f"本人已拒绝执行对外工具「{apr['tool']}」（{apr['id']}）",
                    refs=[str(apr["id"]), str(apr["tool"])],
                )
                self.mailbox.enqueue(
                    caller, f"【对外工具审批结果】本人已拒绝执行工具「{apr['tool']}」（申请：{apr['id']}）。",
                    sender="system", project=apr.get("project"), kind="tool_result", event_key=f"outward-reject:{apr['id']}",
                    lane=("bg" if (c_ro and c_ro.get("lead")) else None), envelope=rej_env,
                )
                self.wake()
            return {"ok": True, "decision": "rejected", "id": apr["id"], "message": msg} if return_result else None

        rule_note = ""
        rule_created = False
        rule_error = ""
        if always or directory_scope:
            oid = str((load_config(self.config_override).get("owner") or {}).get("open_id") or "").strip()
            ev_id = str(evidence_id or f"apr-ev-{apr['id']}")
            te = self.tools.get_tool(apr["tool"]) or {}
            if is_authz_managed_tool(te, config_override=self.config_override) or apr.get("authz_managed"):
                if directory_scope:
                    rule_error = "受控授权工具不支持按目录长期放行，请在看板权限矩阵中按仓库/空间配置"
                    rule_note = f"；但未建立长期授权（{rule_error}）。"
                else:
                    try:
                        caller_r = str(apr.get("caller_role") or "").strip()
                        if not caller_r or caller_r == "user":
                            raise AuthzError("缺少调用角色，无法写入长期授权策略")
                        ctx = extract_call_context(te, apr.get("args") or ())
                        if ctx.get("has_double_dash") or ctx.get("glued_short_flag") or ctx.get("action_conflict") or ctx.get("duplicate_resource"):
                            raise AuthzError("申请参数含歧义、黏连短参数、重复资源或 --，拒绝转为长期授权")
                        cat_entry = TOOL_CATALOG_DEFAULTS.get(apr["tool"]) or {}
                        if (cat_entry.get("subcommands") or te.get("allowed_subcommands")) and not ctx.get("subcommand"):
                            raise AuthzError("缺少明确子命令，拒绝生成全动作长期放行策略")
                        res_obj = {}
                        if ctx.get("repo"):
                            res_obj["repos"] = [ctx["repo"]]
                        if ctx.get("meego_space"):
                            res_obj["meego_spaces"] = [ctx["meego_space"]]
                        if ctx.get("feishu_space"):
                            res_obj["feishu_space"] = ctx["feishu_space"]
                        cat_kind = cat_entry.get("resource_kind")
                        if cat_kind in ("repo", "meego_space", "feishu_space") and not res_obj:
                            raise AuthzError("缺少必填资源范围（仓库/空间），拒绝生成无范围长期放行策略")
                        self.feishu.record_approval_evidence(
                            ev_id, tool=apr["tool"], sender_id=sender_id or oid,
                            excerpt=evidence_text or "同意并以后这类不再问",
                            kind=evidence_kind, chat_id=chat_id, approval_id=apr["id"],
                        )
                        if self.feishu.verify_owner_evidence(ev_id, tool=apr["tool"], consume=True) is None:
                            raise AuthzError("本人同意依据核验失败")
                        pol = self.authz.upsert_policy(
                            {
                                "roles": [caller_r],
                                "tools": [apr["tool"]],
                                "subcommands": [ctx["subcommand"]] if ctx.get("subcommand") else [],
                                "resources": res_obj,
                                "mode": "auto",
                                "note": f"来自审批 {apr['id']} 长期放行",
                            },
                            cfg=load_config(self.config_override),
                            roles_store=self.roles,
                            tools_store=self.tools,
                            config_override=self.config_override,
                        )
                        rule_created = True
                        rule_note = f"；已新增长期授权策略 {pol['id']}（{format_policy_brief(pol)}）。"
                    except AuthzError as exc:
                        rule_error = str(exc)
                        rule_note = f"；但未建立长期授权（{exc}）。"
            else:
                apr_bools = set(apr.get("bool_params") or ())
                te_bools = set(te.get("bool_params") or ())
                bool_mismatch = bool(te) and (te_bools != apr_bools)
                free_expanded = bool(te) and bool(set(te.get("free_params") or ()) - set(apr.get("free_params") or ()))
                declared = list(dict.fromkeys([*(apr.get("declared_params") or ()), *(te.get("params") or ())]))
                path_p = list(dict.fromkeys([*(apr.get("path_params") or ()), *(te.get("path_params") or ())]))
                bool_p = list(dict.fromkeys([*(apr.get("bool_params") or ()), *(te.get("bool_params") or ())]))
                free_p = list(apr.get("free_params") or ())
                dir_opts = self._approval_dir_options(apr) if directory_scope else {}
                try:
                    if bool_mismatch:
                        raise ApprovalError("工具布尔开关定义已更新，请重新触发审批或使用 approvals add 显式写入")
                    if free_expanded:
                        raise ApprovalError("工具自由参数定义已更新，请重新触发审批或使用 approvals add 显式写入")
                    draft = build_rule_from_approval(
                        apr, declared_params=declared, path_params=path_p, free_params=free_p, bool_params=bool_p,
                        directory_scope=bool(directory_scope), custom_dir=custom_dir, **dir_opts,
                    )
                    self.feishu.record_approval_evidence(ev_id, tool=apr["tool"], sender_id=sender_id or oid, excerpt=evidence_text or ("同意并按目录长期放行" if directory_scope else "同意并以后这类不再问"),
                                                         kind=evidence_kind, chat_id=chat_id, approval_id=apr["id"])
                    verified = self.feishu.verify_owner_evidence(ev_id, tool=apr["tool"], consume=True)
                    if verified is None:
                        raise ApprovalError("本人同意依据核验失败")
                    rule = self.approvals.add(draft["scope"], draft["match"], evidence=verified, irreversible_notify=draft["irreversible_notify"])
                    rule_created = True
                    rule_note = f"；已记下第 {rule['id']} 条长期授权：{rule['scope']}｜条件：{format_match_brief(rule['match'])}｜不可逆每次告知：{'是' if rule['irreversible_notify'] else '否'}。如不同意可回复「撤销第 {rule['id']} 条」。"
                except ApprovalError as exc:
                    rule_error = str(exc)
                    rule_note = f"；但未建立长期授权（{exc}）。"
            logging.info("审批长期授权处理结果：apr=%s，tool=%s，created=%s，error=%s", apr["id"], apr["tool"], rule_created, rule_error or "-")

        if isinstance(apr.get("job_spec"), dict):
            try:
                job_env = None
                te_job = self.tools.get_tool(apr["tool"]) or {"name": apr["tool"], "write_tool": bool(apr.get("write_tool")), "outward": True, "authz_managed": bool(apr.get("authz_managed"))}
                if apr.get("authz_managed") or is_authz_managed_tool(te_job, config_override=self.config_override):
                    caller_job = apr.get("caller_role") or "user"
                    az_rechk = evaluate_authz(
                        te_job, list(apr.get("args") or ()), caller_role=caller_job, is_owner=(caller_job == "user"),
                        authz_store=self.authz, roles_store=self.roles,
                        state_base=self.base, config_override=self.config_override,
                    )
                    if az_rechk["decision"] == "deny" and az_rechk.get("hard_guard"):
                        self.tools.mark_approval_launched(apr["id"], error=az_rechk["reason"])
                        msg = f"已拦截后台作业「{apr['tool']}」（{apr['id']}）：{az_rechk['reason']}{rule_note}"
                        self.feishu.send(reply_key, msg)
                        return {"ok": False, "status": 403, "decision": "denied", "id": apr["id"], "message": msg, "rule_created": rule_created, "rule_error": rule_error} if return_result else None
                    job_env = {"DUDU_KERNEL_PROXIED": "1", "DUDU_CALLER_ROLE": str(caller_job), "DUDU_STATE": str(self.base)}
                    if self.config_override is not None:
                        job_env["DUDU_CONFIG"] = str(self.config_override)
                    if apr.get("task_id"):
                        job_env["DUDU_CALLER_TASK_ID"] = str(apr["task_id"])
                job = self.jobs.submit_from_approval(apr, extra_env=job_env)
                self.tools.mark_approval_launched(apr["id"], job_id=job["id"])
                msg = f"已同意对外工具「{apr['tool']}」（{apr['id']}），已启动后台托管作业 {job['id']}（状态：{job.get('status')}，退出后自动回调结果）{rule_note}"
                self.feishu.send(reply_key, msg)
            except (JobError, OSError, ValueError) as exc:
                self.tools.mark_approval_launched(apr["id"], error=str(exc))
                msg = f"已同意对外工具「{apr['tool']}」（{apr['id']}），但启动后台托管作业失败：{exc}{rule_note}"
                self.feishu.send(reply_key, msg)
            self.wake()
            return {"ok": True, "decision": "approved", "id": apr["id"], "message": msg, "rule_created": rule_created, "rule_error": rule_error} if return_result else None

        if rule_note:
            msg = f"已同意对外工具「{apr['tool']}」（{apr['id']}），开始执行{rule_note}"
            self.feishu.send(reply_key, msg)
        else:
            msg = f"已同意对外工具「{apr['tool']}」（{apr['id']}），开始执行…"
            self.feishu.send(reply_key, msg)

        def _exec():
            res = self.tools.execute_approved(apr)
            plabel = self._project_label(apr.get("project")) or apr["tool"]
            caller_lbl = apr.get("caller_role") or "系统"
            if res.get("outcome_status") == "unknown":
                summary = (
                    f"【结果不明｜需先对账｜{plabel}｜{caller_lbl}】\n"
                    f"【对外工具执行超时】{apr['tool']}（{apr['id']}）｜退出码：{res['returncode']}｜状态：unknown\n"
                    f"外部动作可能已实际生效，请先核对外部状态再决定是否补发，切勿盲目重跑。"
                )
            else:
                summary = f"【已交付｜{plabel}｜{caller_lbl}】\n【对外工具执行完成】{apr['tool']}（{apr['id']}）｜退出码：{res['returncode']}"
            if op := (res.get("stdout") or "").strip()[:1500]:
                summary += f"\n输出：\n{op}"
            if ep := (res.get("stderr") or "").strip()[:800]:
                summary += f"\n错误输出：\n{ep}"
            if (caller := apr.get("caller_role")) and caller != "user" and self.roles.get_role(caller):
                from .envelope import append_daily_event, classify_envelope_route, make_safe_envelope
                caller_obj = self.roles.get_role(caller)
                if res.get("outcome_status") == "unknown":
                    env_st, needs_lead = "timeout", True
                elif res.get("returncode") == 0:
                    env_st, needs_lead = "ok", False
                else:
                    env_st, needs_lead = "failed", True
                t_env = make_safe_envelope(
                    status=env_st, needs_lead=needs_lead, needs_owner=False,
                    summary=f"对外工具 {apr['tool']}（{apr['id']}）退出码 {res['returncode']}",
                    refs=[str(apr["id"])],
                )
                if caller_obj is not None and caller_obj.get("lead") and classify_envelope_route(t_env) == "digest_only":
                    lead_dir = self.roles.role_files(caller_obj)[0].parent
                    append_daily_event(
                        self.base, lead_dir,
                        source=f"tool:{apr['tool']}", status=env_st, summary=t_env["summary"], todo="无", refs=t_env["refs"],
                        ts=float(self.wall_clock()),
                    )
                    logging.info("对外工具完成静默记账（未唤醒主理）：tool=%s，apr=%s", apr["tool"], apr["id"])
                else:
                    self.mailbox.enqueue(
                        caller, summary, sender="system", project=apr.get("project"), kind="tool_result",
                        lane=("bg" if (caller_obj and caller_obj.get("lead")) else None),
                        envelope=t_env, event_key=f"outward-done:{apr['id']}",
                    )
            self.feishu.send(f"outward-done-{apr['id']}", summary)
            self.wake()

        t = threading.Thread(target=_exec, name=f"dudu-outward-{apr['id']}", daemon=True)
        with self._active_lock:
            self._outward_threads.append(t)
        t.start()
        return {"ok": True, "decision": "approved", "id": apr["id"], "message": msg, "rule_created": rule_created, "rule_error": rule_error} if return_result else None

    def route_card_action(self, action):
        if not isinstance(action, dict):
            logging.info("card.action.trigger 丢弃：原因=动作体不是对象")
            return None
        cfg = load_config(self.config_override)
        owner_oid = str((cfg.get("owner") or {}).get("open_id") or "").strip()
        dm_chat = str((cfg.get("feishu") or {}).get("dm_chat_id") or "").strip()
        if not is_paired(cfg) or not owner_oid or not dm_chat:
            logging.info("card.action.trigger 丢弃：原因=尚未完成本人私聊配对")
            return None
        if str(action.get("operator_id") or "").strip() != owner_oid or str(action.get("chat_id") or "").strip() != dm_chat:
            logging.info("card.action.trigger 丢弃：原因=非本人或非配对私聊")
            return None
        if str(action.get("dudu_action") or "").strip() != "approval_decide":
            logging.info("card.action.trigger 丢弃：原因=非审批卡片动作（%s）", action.get("dudu_action"))
            return None
        apr_id = str(action.get("approval_id") or "").strip()
        dec = str(action.get("decision") or "").strip().lower()
        eid = str(action.get("event_id") or "").strip()
        tok = str(action.get("token") or "").strip()
        mid = str(action.get("message_id") or "").strip()
        if not apr_id or not eid:
            logging.info("card.action.trigger 丢弃：原因=缺少审批编号或 event_id（apr=%s，eid=%s）", apr_id, eid)
            return None
        apr_before = self.tools.get_approval(apr_id)
        if dec == "approve_once":
            res = self._handle_outward_decision(apr_id, approve=True, reply_key=f"card-apr-{eid}", return_result=True)
        elif dec == "approve_always":
            res = self._handle_outward_decision(
                apr_id, approve=True, always=True, evidence_id=f"card-ev-{eid}",
                evidence_text="飞书卡片点击同意并长期放行", evidence_kind="card_action",
                sender_id=owner_oid, chat_id=dm_chat, reply_key=f"card-apr-{eid}", return_result=True,
            )
        elif dec == "approve_dir":
            res = self._handle_outward_decision(
                apr_id, approve=True, always=True, directory_scope=True, evidence_id=f"card-ev-{eid}",
                evidence_text="飞书卡片点击按目录长期放行", evidence_kind="card_action",
                sender_id=owner_oid, chat_id=dm_chat, reply_key=f"card-apr-{eid}", return_result=True,
            )
        elif dec == "reject":
            res = self._handle_outward_decision(apr_id, approve=False, reply_key=f"card-apr-{eid}", return_result=True)
        else:
            logging.info("card.action.trigger 丢弃：原因=未知决策（apr=%s，decision=%s）", apr_id, dec)
            return None
        logging.info(
            "card.action.trigger 执行结果：event_id=%s，apr=%s，decision=%s，ok=%s，status=%s，rule_created=%s，rule_error=%s",
            eid, apr_id, dec, (res or {}).get("ok"), (res or {}).get("decision") or (res or {}).get("status"),
            (res or {}).get("rule_created", False), (res or {}).get("rule_error") or "-",
        )

        apr_cur = self.tools.get_approval(apr_id) or apr_before
        if apr_cur is not None and (tok or mid):
            d_val = (res or {}).get("decision")
            if d_val == "approved":
                r_status = "approved"
            elif d_val == "rejected":
                r_status = "rejected"
            else:
                cur_st = str(apr_cur.get("status") or "").strip().lower()
                r_status = cur_st if cur_st in ("approved", "rejected") else "already_handled"
            resolved_card = build_outward_approval_card(
                apr_cur,
                project_label=self._project_label(apr_cur.get("project")),
                interactive=False,
                resolved_status=r_status,
                resolved_note=(res or {}).get("message") or "",
            )
            t = threading.Thread(
                target=self.feishu.refresh_card_after_action,
                kwargs={"token": tok, "message_id": mid, "card": resolved_card},
                name=f"dudu-card-refresh-{apr_id}",
                daemon=True,
            )
            with self._active_lock:
                self._outward_threads = [x for x in self._outward_threads if x.is_alive()]
                self._outward_threads.append(t)
            t.start()
        return res

    def _handle_board_http_action(self, path, payload):
        body = payload if isinstance(payload, dict) else {}
        cfg = load_config(self.config_override)
        owner_oid = str((cfg.get("owner") or {}).get("open_id") or "").strip()
        if path == "/api/board/approvals/decide":
            dec = str(body.get("decision") or "").strip().lower()
            now_tag = int(float(self.wall_clock()) * 1000)
            if dec == "reject_all":
                return self._handle_reject_all_pending(reply_key=f"board-reject-all-{now_tag}", return_result=True)
            apr_id = str(body.get("id") or "").strip()
            if not apr_id:
                raise ValueError("缺少审批申请编号（id）")
            if dec == "approve_once":
                return self._handle_outward_decision(apr_id, approve=True, reply_key=f"board-apr-{apr_id}-{now_tag}", return_result=True)
            if dec == "approve_always":
                return self._handle_outward_decision(
                    apr_id, approve=True, always=True, evidence_id=f"board-ev-{apr_id}-{now_tag}",
                    evidence_text="管理看板一键同意并长期放行", sender_id=owner_oid or "board_owner",
                    reply_key=f"board-apr-{apr_id}-{now_tag}", return_result=True,
                )
            if dec == "approve_dir":
                custom_dir = str(body.get("custom_dir") or "").strip() or None
                return self._handle_outward_decision(
                    apr_id, approve=True, always=True, directory_scope=True, custom_dir=custom_dir,
                    evidence_id=f"board-ev-{apr_id}-{now_tag}",
                    evidence_text="管理看板一键按目录长期放行", sender_id=owner_oid or "board_owner",
                    reply_key=f"board-apr-{apr_id}-{now_tag}", return_result=True,
                )
            if dec == "reject":
                return self._handle_outward_decision(apr_id, approve=False, reply_key=f"board-apr-{apr_id}-{now_tag}", return_result=True)
            raise ValueError(f"不支持的审批操作：{dec}")

        if path == "/api/board/authz/upsert":
            pol = self.authz.upsert_policy(body, cfg=cfg, roles_store=self.roles, tools_store=self.tools, config_override=self.config_override)
            msg = f"已保存并立即生效：{format_policy_brief(pol)}"
            if is_paired(cfg):
                self.feishu.send(f"authz-upsert-{pol['id']}-{int(pol['updated_at'] * 1000)}", f"【纯告知｜权限变更｜看板】\n{msg}")
            return {"ok": True, "policy": pol, "message": msg}

        if path == "/api/board/authz/revoke":
            kind = str(body.get("kind") or "policy").strip().lower()
            reason = str(body.get("reason") or "管理看板一键撤权").strip()[:120]
            if kind == "standing":
                raw_id = body.get("id")
                if isinstance(raw_id, bool) or not (isinstance(raw_id, int) or (isinstance(raw_id, str) and raw_id.strip().isdigit())):
                    raise ValueError("无效的长期授权编号")
                rid = int(raw_id) if isinstance(raw_id, int) else int(raw_id.strip())
                rule, changed = self.approvals.revoke(rid, reason=reason)
                msg = f"已撤销第 {rule['id']} 条长期授权：{rule['scope']}" if changed else f"第 {rule['id']} 条长期授权此前已撤销。"
                if changed and is_paired(cfg):
                    self.feishu.send(f"approval-revoked-{rule['id']}", f"【纯告知｜权限变更｜看板】\n{msg}")
                return {"ok": True, "rule": rule, "changed": changed, "message": msg}
            res = self.authz.revoke_policy(body.get("id"), reason=reason, cfg=cfg)
            msg = f"已撤销授权策略 {res['id']}（立即生效，无授权调用将被拒绝）。"
            if is_paired(cfg):
                self.feishu.send(f"authz-revoked-{res['id']}-{int(res['revoked_at'] * 1000)}", f"【纯告知｜权限变更｜看板】\n{msg}")
            return {"ok": True, "revoked": res, "message": msg}

        raise ValueError(f"未知的看板操作路径：{path}")

    def _authenticate_ipc(self, body, peer_pid):
        """S1：令牌绑定 pgid；本机写操作须带 owner.key；无令牌连接仅允许只读操作。"""
        base = {"letter_id": None, "run_id": None, "origin_from": None, "is_task": False, "is_social": False, "social_policy": None, "role_read_only": False, "no_local_tools": False, "task_id": None, "project": None, "lane": "fg"}
        if tok := str(body.get("token") or "").strip():
            info = self.tokens.verify(tok)
            if info is None:
                raise PermissionError("会话令牌无效或已过期")
            if info.get("bind_later") and info.get("pgid") is None:
                for _ in range(20):
                    time.sleep(0.005)
                    info = self.tokens.verify(tok)
                    if info is None or info.get("pgid") is not None:
                        break
                if info is None or info.get("pgid") is None:
                    raise PermissionError("会话令牌未绑定进程组")
            if peer_pid is not None and info.get("pgid") is not None and not pid_belongs_to_pgid(peer_pid, info["pgid"]):
                raise PermissionError("会话令牌与调用进程组不匹配，已拒绝")
            return {**base, "role": info["role"], "lead": bool(info["lead"]), "is_owner": False, "readonly_only": False,
                    **{k: info.get(k) for k in ("letter_id", "run_id", "origin_from", "task_id", "project")},
                    "is_task": bool(info.get("is_task")), "is_social": bool(info.get("is_social")),
                    "social_policy": copy.deepcopy(info.get("social_policy")),
                    "role_read_only": bool(info.get("role_read_only")),
                    "no_local_tools": bool(info.get("no_local_tools")),
                    "lane": "bg" if info.get("lane") == "bg" else "fg"}
        if str(body.get("caller_role") or "").strip():
            raise PermissionError("缺少有效的会话令牌")
        if peer_pid and (meta := active_role_for_pid(peer_pid)) is not None:
            is_t = bool(meta.get("task_id"))
            return {**base, "role": (meta.get("owner_role") if is_t else meta.get("role")) or "unknown",
                    "lead": (False if is_t else bool(meta.get("lead"))), "is_owner": False, "readonly_only": False, "is_task": is_t,
                    "is_social": bool(meta.get("is_social")), "social_policy": copy.deepcopy(meta.get("social_policy")),
                    "role_read_only": bool(meta.get("role_read_only")),
                    "no_local_tools": bool(meta.get("no_local_tools")),
                    "lane": "bg" if meta.get("lane") == "bg" else "fg",
                    "letter_id": meta.get("task_id") if is_t else meta.get("letter_id"), "run_id": meta.get("run_id"), "task_id": meta.get("task_id") if is_t else None}
        if okey := str(body.get("owner_key") or "").strip():
            exp = read_owner_key(self.config_override) or ensure_owner_key(self.config_override)
            if not exp or not hmac.compare_digest(okey, exp):
                raise PermissionError("本机 owner.key 校验失败")
            return {**base, "role": "user", "lead": True, "is_owner": True, "readonly_only": False, "origin_from": "user"}
        return {**base, "role": "local", "lead": False, "is_owner": False, "readonly_only": True}

    def _sync_role_projects(self, role_name, old_p, new_p):
        old_ids = {self.projects.resolve_project_id(p) or p for p in (old_p or ())}
        new_ids = {self.projects.resolve_project_id(p) or p for p in (new_p or ())}
        for pid in sorted(new_ids - old_ids):
            if self.projects.get_project(pid) is not None:
                self.projects.link_department(pid, role_name)
        for pid in sorted(old_ids - new_ids):
            if self.projects.get_project(pid) is not None:
                self.projects.unlink_department(pid, role_name)

    def _ipc_run(self, body, auth):
        to_name, text = str(body.get("to") or "").strip(), str(body.get("text") or "").strip()
        if not to_name or not text:
            raise RoleError("需要指定目标（--to）与非空任务内容")
        repo, title = body.get("repo"), body.get("title")
        proj = self.projects.resolve_project_id(body.get("project")) if body.get("project") else auth.get("project")
        if to_name.lower() in TASK_BACKENDS and self.roles.get_role(to_name) is None:
            lead = self.roles.get_lead()
            owner_obj = self.roles.get_role(lead["name"] if auth["role"] == "user" else auth["role"]) or lead
            rt = None if owner_obj.get("lead") else (auth.get("origin_from") or lead["name"])
            parent_lt = self.mailbox.get_letter(auth["role"], auth["letter_id"]) if (auth.get("letter_id") and auth["role"] != "user") else None
            eff_title = title or (parent_lt.get("title") if isinstance(parent_lt, dict) else None)
            t = self.tasks.create(owner_role=owner_obj["name"], backend=to_name.lower(), text=text, batch_id=auth.get("letter_id"),
                                  parent_letter_id=auth.get("letter_id"), report_to=rt, repo=repo, read_dirs=body.get("read_dirs"), project=proj, title=eff_title,
                                  tier=body.get("tier") or "", model=body.get("model") or "", effort=body.get("effort") or "",
                                  mutex_groups=body.get("mutex_groups"), mutex_mode=body.get("mutex_mode") or "exclusive",
                                  gate=body.get("gate"),
                                  notify_each=(True if body.get("notify_each") else None))
            self.wake()
            bp = f"｜分支：{t['branch']}" if t.get("branch") else ""
            cfg = load_config(self.config_override)
            eff_tier = t.get("effective_tier") or t.get("tier") or ""
            tier_note = f"｜档位：{eff_tier}" if eff_tier else ""
            model_note = f"｜模型：{t['model']}{'/' + t['effort'] if t.get('effort') else ''}" if t.get("model") else ""
            if auth["role"] != "user" and is_paired(cfg) and bool(get_setting("feishu.notify_dispatch", False, config=cfg)):
                spec = format_backend_spec(t["backend"], t.get("model") or "", t.get("effort") or "", cfg=cfg)
                pname = self._project_label(proj)
                proj_part = f"｜项目：{pname}" if pname else ""
                brief = t.get("title") or letter_title(t, 40)
                self._send_anchored(f"dispatch-task-{t['id']}", _reply_anchor(parent_lt),
                                    f"【派活】{owner_obj['name']} → 任务会话 {t['id']}（{spec}{tier_note}）{proj_part}{bp}：{brief}")
            return {"task": t, "text": f"已派任务会话 {t['id']}（底座：{t['backend']}{tier_note}{model_note}{bp}）"}
        if str(body.get("tier") or "").strip():
            raise RoleError("--tier 仅用于一次性任务会话（--to codex|gemini|claude|deepseek）")
        if repo:
            raise RoleError("--repo 仅用于一次性任务会话（--to codex|gemini|claude）")
        if body.get("mutex_groups") or body.get("gate"):
            raise RoleError("--mutex 仅用于一次性任务会话（--to codex|gemini|claude）")
        if "read_dirs" in body and body["read_dirs"] is not None:
            raise RoleError("--read-dir 仅用于一次性任务会话（--to codex|gemini|claude|deepseek）")
        if body.get("notify_each"):
            raise RoleError("--notify-each 仅用于一次性任务会话（--to codex|gemini|claude|deepseek）")
        if (target := self.roles.get_role(to_name)) is None:
            raise RoleError(f"未找到角色「{to_name}」")
        rt = None if auth["lead"] else (auth.get("origin_from") or self.roles.get_lead()["name"])
        parent_lt = self.mailbox.get_letter(auth["role"], auth["letter_id"]) if (auth.get("letter_id") and auth.get("role") != "user") else None
        eff_title = title or (parent_lt.get("title") if isinstance(parent_lt, dict) else None)
        anchor = dict(_reply_anchor(parent_lt))
        if auth.get("is_owner") or auth.get("role") == "user":
            if body.get("channel_tag") and not anchor.get("channel_tag"):
                anchor["channel_tag"] = str(body["channel_tag"]).strip()[:24]
            if body.get("origin_query") and not anchor.get("origin_query"):
                anchor["origin_query"] = str(body["origin_query"]).strip()[:300]
        raw_skey = str(body.get("supersede_key") or "")
        if raw_skey and (has_forbidden_char(raw_skey) or "\0" in raw_skey):
            raise ValueError("supersede_key 不能包含控制字符")
        clean_skey = raw_skey.strip()
        if clean_skey.lower().startswith(("routine:", "routine-breaker:")):
            raise PermissionError("禁止占用内核保留的 supersede_key 前缀（routine:/routine-breaker:）")
        lt = self.mailbox.enqueue(
            target["name"], text, sender=auth["role"], project=proj, title=eff_title, report_to=rt,
            priority=body.get("priority") or None, supersede_key=clean_skey or None,
            from_lead=bool(auth.get("lead")), **anchor,
        )
        if auth.get("letter_id"):
            with self._active_lock:
                self._explicit_deliveries.add((auth["letter_id"], target["name"]))
        self.wake()
        cfg = load_config(self.config_override)
        if auth["role"] != "user" and is_paired(cfg) and bool(get_setting("feishu.notify_dispatch", False, config=cfg)):
            spec = format_backend_spec(target["backend"], target.get("model") or "", target.get("effort") or "", cfg=cfg)
            pname = self._project_label(proj)
            proj_part = f"｜项目：{pname}" if pname else ""
            brief = eff_title or letter_title(lt, 40)
            self._send_anchored(f"dispatch-letter-{lt['id']}", anchor,
                                f"【派活】{auth['role']} → {target['name']}（{spec}）{proj_part}：{brief}")
        return {"letter": lt, "text": f"已投信至「{target['name']}」（{lt['id']}）"}

    def _ipc_approvals_add(self, body, auth):
        ev_id = str(body.get("evidence_message_id") or "").strip()
        if not ev_id:
            raise ApprovalError("新增长期授权必须提供本人针对该工具同意的依据编号（--evidence）")
        scope = str(body.get("scope") or "").strip()
        if not scope or has_forbidden_char(scope):
            raise ApprovalError("长期授权范围（--scope）必须为非空字符串且不含控制字符")
        m_obj = validate_match(body.get("match"))
        tname = m_obj["tool"]
        verified = self.feishu.verify_owner_evidence(ev_id, tool=tname, consume=True)
        if verified is None:
            if auth.get("is_owner"):
                if has_forbidden_char(ev_id):
                    raise ApprovalError("依据编号包含非法控制字符")
                owner_oid = str((load_config(self.config_override).get("owner") or {}).get("open_id") or "host_owner").strip() or "host_owner"
                verified = {
                    "message_id": ev_id,
                    "sender_id": owner_oid,
                    "excerpt": str(body.get("evidence_excerpt") or "宿主机本人 owner.key 直接写入长期授权").strip()[:500],
                    "kind": "host_owner_cli",
                    "tool": tname,
                }
            else:
                raise PermissionError(f"依据核对失败：编号「{ev_id}」并非本人 24 小时内针对「{tname}」未消费的同意依据")
        irrev = bool(body.get("irreversible_notify", False)) or bool((self.tools.get_tool(tname) or {}).get("irreversible"))
        rule = self.approvals.add(scope, m_obj, evidence={
            "message_id": verified["message_id"], "sender_id": verified["sender_id"],
            "excerpt": verified.get("excerpt") or str(body.get("evidence_excerpt") or "").strip(),
            "kind": verified.get("kind") or "approve_always", "tool": tname,
        }, irreversible_notify=irrev)
        summary = f"已记下第 {rule['id']} 条长期授权：{rule['scope']}｜条件：{format_match_brief(rule['match'])}｜不可逆每次告知：{'是' if rule['irreversible_notify'] else '否'}。如不同意可回复「撤销第 {rule['id']} 条」。"
        self.feishu.send(f"approval-added-{rule['id']}", summary)
        return {"rule": rule, "text": summary}

    def _ipc_tool_plan(self, body, auth):
        call_args = list(body.get("args") or ())
        if auth.get("is_social"):
            tname = str(body.get("name") or "").strip()
            if tname == "lark-auth":
                raise PermissionError("当前只读/外部群会话禁止触发飞书 OAuth 扫码授权")
            tool = self.tools.get_tool(tname)
            if tool is None:
                raise PermissionError(f"外部普通群未登记工具：{tname}")
            if tool.get("outward") or (tool.get("host_internal") and not tool.get("host_readonly")):
                raise PermissionError("外部普通群禁止调用对外写操作或宿主机状态修改工具")
            policy = auth.get("social_policy") or {}
            allowed = {str(x).strip() for x in (policy.get("allowed_tools") or ()) if str(x).strip()}
            if tool["name"] not in allowed:
                raise PermissionError(f"外部普通群未授权调用工具：{tool['name']}")
            _validate_social_tool_args(tool, call_args)
            if tool["name"] == "web-read":
                domains = [str(d).strip().lower() for d in (policy.get("web_read_domains") or ()) if str(d).strip()]
                if not domains:
                    raise PermissionError("外部普通群未配置 web_read_domains 白名单，禁止读取网页")
                target_url = _extract_web_read_url(call_args)
                host = (urlsplit(target_url).hostname or "").strip().lower()
                if not _host_matches_allowlist(host, domains):
                    raise PermissionError(f"外部普通群禁止读取白名单外域名：{host or target_url}")
                call_args.extend(["--allowed-domains", ",".join(domains)])
            if tool["name"] == "mcp-bridge":
                allowed_servers = {str(s).strip() for s in (policy.get("allowed_mcp_servers") or ()) if str(s).strip()}
                if not allowed_servers:
                    raise PermissionError("外部普通群未配置 allowed_mcp_servers 白名单，禁止调用 MCP")
                try:
                    srv = _extract_flag_value(call_args, ("--server", "-s"))
                except PermissionError:
                    srv = ""
                if srv not in allowed_servers:
                    raise PermissionError(f"外部普通群禁止调用白名单外 MCP 服务：{srv or '（未指定）'}")
            if tool["name"] == "feishu-doc-read":
                _extract_flag_value(call_args, ("--url", "--doc", "-u"))
                wiki_wl = [str(s).strip() for s in (policy.get("allowed_wiki_spaces") or ()) if str(s).strip() and str(s).strip() != "*"]
                if wiki_wl:
                    call_args.extend(["--allowed-wiki-spaces", ",".join(wiki_wl)])
                elif not bool(policy.get("allow_all_feishu_docs", False)):
                    raise PermissionError("外部普通群未配置 allowed_wiki_spaces 白名单（且未显式开启 allow_all_feishu_docs），拒绝读取飞书文档")
        role_obj_chk = self.roles.get_role(auth["role"]) if (auth.get("role") and auth["role"] != "user") else None
        eff_ro = bool(auth.get("role_read_only") or (role_obj_chk and role_obj_chk.get("read_only")))
        req_tool_obj = self.tools.get_tool(str(body.get("name") or "").strip())
        if not auth.get("is_owner") and req_tool_obj is not None and is_authz_managed_tool(req_tool_obj, config_override=self.config_override):
            _reject_privileged_tool_flags(call_args, "受控授权工具调用")
        if eff_ro:
            tname = str(body.get("name") or "").strip()
            if tname == "lark-auth":
                raise PermissionError("当前只读/外部群会话禁止触发飞书 OAuth 扫码授权")
            tool = self.tools.get_tool(tname)
            if tool is None:
                raise PermissionError(f"只读角色未登记工具：{tname}")
            if tool.get("write_tool"):
                raise PermissionError(f"内核硬红线拦截：只读角色禁止调用写工具「{tname}」")
            if tool.get("outward") and not is_readonly_tool_call(tool, call_args):
                raise PermissionError("只读角色禁止调用对外写操作工具")
            if tool.get("host_internal") and not (tool.get("host_readonly") or is_readonly_tool_call(tool, call_args)):
                raise PermissionError("只读角色禁止调用宿主机状态修改工具")
            _reject_privileged_tool_flags(call_args, "只读角色")
        elif auth.get("is_task"):
            tname = str(body.get("name") or "").strip()
            tool = self.tools.get_tool(tname)
            if tool is not None and tool.get("host_internal") and not (tool.get("host_readonly") or is_readonly_tool_call(tool, call_args)):
                raise PermissionError("一次性任务会话禁止调用宿主机状态修改工具")
            _reject_privileged_tool_flags(call_args, "一次性任务会话")
        if auth.get("no_local_tools") and req_tool_obj is not None and req_tool_obj.get("sandbox_ok") and not (req_tool_obj.get("outward") or req_tool_obj.get("host_internal") or req_tool_obj.get("needs_credentials")):
            raise PermissionError(f"工具「{req_tool_obj['name']}」为 sandbox_ok 本地工具，不允许在 agy 沙箱任务中经 dudu tool 本地执行（防绕过沙箱）")
        plan = self.tools.plan_call(body.get("name"), call_args, caller_role=auth["role"],
                                    role_read_only=eff_ro, is_owner=bool(auth.get("is_owner")),
                                    allow_local=(not auth.get("no_local_tools")),
                                    task_id=auth.get("task_id"), run_id=auth.get("run_id"), letter_id=auth.get("letter_id"), project=auth.get("project"))
        if auth.get("no_local_tools") and plan.get("mode") == "local":
            raise PermissionError(f"工具「{plan.get('tool') or body.get('name')}」为 sandbox_ok 本地工具，不允许在 agy 沙箱任务中经 dudu tool 本地执行（防绕过沙箱）")
        if plan.get("mode") == "pending_approval":
            apr = plan["approval"]
            dir_targets = extract_approval_dir_targets(
                apr,
                declared_params=apr.get("declared_params") or (),
                path_params=apr.get("path_params") or (),
                free_params=apr.get("free_params") or (),
                bool_params=apr.get("bool_params") or (),
                **self._approval_dir_options(apr),
            )
            self.feishu.send_card(
                f"outward-ask-{apr['id']}",
                build_outward_approval_card(
                    apr, project_label=self._project_label(apr.get("project")), dir_targets=dir_targets,
                    interactive=bool(getattr(self.feishu, "card_actions_enabled", (load_config(self.config_override).get("feishu") or {}).get("card_actions", True))),
                ),
            )
        elif plan.get("matched_approval_id") and plan.get("should_notify"):
            rule = plan.get("matched_approval") or {}
            self.feishu.send(f"standing-notify-{plan['call_id']}", f"【纯告知｜长期授权｜{auth['role']}】已按第 {plan['matched_approval_id']} 条授权执行：{plan['tool']} （参数：{plan.get('args_summary') or '无'}｜范围：{rule.get('scope') or ''}｜调用方：{auth['role']}｜退出码：{plan.get('returncode', 0)}）")
        return plan

    def _bot_loop_blocked(self, cid, sid):
        now, key = float(self.clock()), (str(cid or ""), str(sid or ""))
        with self._active_lock:
            hist = [t for t in (self._bot_reply_history.get(key) or ()) if now - t < 180.0]
            self._bot_reply_history[key] = hist
            return len(hist) >= 2

    def _note_bot_reply_sent(self, cid, sid):
        now, key = float(self.clock()), (str(cid or ""), str(sid or ""))
        with self._active_lock:
            hist = [t for t in (self._bot_reply_history.get(key) or ()) if now - t < 180.0]
            hist.append(now)
            self._bot_reply_history[key] = hist

    def _allow_bot_circuit_dm(self, cid, sid):
        now, key = float(self.clock()), (str(cid or ""), str(sid or ""))
        with self._active_lock:
            last = self._bot_circuit_dm.get(key)
            if last is not None and (now - last) < 180.0:
                return False
            self._bot_circuit_dm[key] = now
            return True

    def _meme_quota_allowed_locked(self, cid, *, meme_mode="low", has_inbound_media=False, inbound_text=""):
        mode = _normalize_meme_mode({"meme_mode": meme_mode})
        if mode == "off":
            return False
        if mode == "normal" or _is_direct_meme_battle(has_inbound_media, inbound_text):
            return True
        st = self._social_meme_state.get(str(cid or ""))
        if not st:
            return True
        return (
            int(st.get("replies_since", 0)) >= SOCIAL_MEME_LOW_MIN_REPLIES
            and (float(self.clock()) - float(st.get("last_ts", 0.0))) >= SOCIAL_MEME_LOW_COOLDOWN_SEC
        )

    def _can_send_social_meme(self, cid, *, meme_mode="low", has_inbound_media=False, inbound_text=""):
        with self._active_lock:
            return self._meme_quota_allowed_locked(
                cid, meme_mode=meme_mode, has_inbound_media=has_inbound_media, inbound_text=inbound_text,
            )

    def _consume_social_meme_quota(self, cid, *, meme_mode="low", has_inbound_media=False, inbound_text=""):
        with self._active_lock:
            if not self._meme_quota_allowed_locked(
                cid, meme_mode=meme_mode, has_inbound_media=has_inbound_media, inbound_text=inbound_text,
            ):
                return False
            self._social_meme_state[str(cid or "")] = {"last_ts": float(self.clock()), "replies_since": 0}
            return True

    def _note_social_text_reply(self, cid):
        key = str(cid or "")
        with self._active_lock:
            st = self._social_meme_state.get(key)
            if st is not None:
                st["replies_since"] = int(st.get("replies_since", 0)) + 1

    def _enqueue_social_letter(self, *, role_obj, mid, cid, sid, clean_body, atts, ctx_text, user_prof_text,
                               policy, scfg, fast_ack_text="", chosen_persona="", quoted_text=""):
        trig = str(policy.get("social_trigger") or "bot")
        is_bot_sender = bool(policy.get("sender_is_bot", False))
        sname = str(policy.get("sender_name") or "").strip()
        chat_label = str(policy.get("chat_name") or "").strip() or self.feishu.resolve_chat_name(cid)
        who_label = str(policy.get("sender_display") or "").strip() or (
            f"{sname or sid}（同事机器人）" if is_bot_sender else (sname or sid)
        )
        sections = [
            f"来源群聊：{chat_label}",
            f"提问人：{who_label}",
            f"触发方式：{'旁听模式（对方仅 @ 了老板本人，并未 @ 你）' if trig == 'owner' else '直接 @ 了你'}",
        ]
        if members_txt := self.feishu.format_chat_members_for_prompt(cid):
            sections.append(f"【当前群内可 @ 名册（输出 [@姓名] 自动转为真实飞书 @）】\n{members_txt}")
        if user_prof_text and trig != "owner":
            sections.append(f"【该群友偏好记忆】\n{user_prof_text}")
        if ctx_text:
            sections.append(f"【群内近期上下文】\n{ctx_text}")
        if fast_ack_text:
            sections.append(f"【你已发出的快速首回复（人设：{chosen_persona or '默认'}，二段直接接着说查到的干货，禁止写「查回来了」「哟」「好的」等二次开场白）】\n{fast_ack_text}")
        if quoted_text:
            sections.append(quoted_text)
        if img_block := format_enriched_images_block(atts, include_local_path=False):
            sections.append(img_block)
        msg_hdr = "【当前 @ 老板的消息（请严格按模式 A 决定是否代贴客观资料或静默转私聊）】" if trig == "owner" else "【当前 @ 你的消息】"
        sections.append(f"{msg_hdr}\n{clean_body or ('请查看收到的附件。' if atts else '（对方只 @ 了对象，未写文字）')}")
        r_to = str(policy.get("reply_target") or mid).strip() or mid
        in_thread = bool(policy.get("reply_in_thread", False))
        self.mailbox.enqueue(
            role_obj["name"], "\n\n".join(sections), sender="user", attachments=atts, source_message_id=mid,
            kind="social", reply_chat_id=cid, reply_to=r_to, reply_in_thread=in_thread, is_team=False,
            is_social=True, hide_signature=bool(scfg.get("hide_signature", True)), social_policy=policy,
        )
        self.wake()

    def _spawn_social_fast(self, *, role_obj, mid, cid, sid, clean_body, atts, ctx_text, user_prof_text, policy, scfg, cfg,
                           quoted_text="", letter_atts=None):
        eff_atts = letter_atts if letter_atts is not None else atts

        def _worker():
            if self.stop_event.is_set():
                return
            fun_excerpt = ""
            if fg := policy.get("fun_guide"):
                try:
                    fg_path = os.path.expanduser(fg)
                    if os.path.isfile(fg_path):
                        with open(fg_path, "r", encoding="utf-8", errors="replace") as fh:
                            fun_excerpt = fh.read(1400)
                except OSError:
                    pass
            trig = str(policy.get("social_trigger") or "bot")
            is_serious = (
                bool(policy["serious_mode"]) if "serious_mode" in policy
                else ((not str(policy.get("fun_guide") or "").strip()) and (str(policy.get("meme_mode") or "").strip().lower() == "off"))
            )
            is_bot_sender = bool(policy.get("sender_is_bot", False))
            fast_model = (role_obj.get("model") or "") if str(role_obj.get("backend") or "").strip().lower() == "deepseek" else ""
            res = fast_social_triage(
                cfg=cfg, model=fast_model, role_name=role_obj["name"],
                message=clean_body or ("请结合我引用的原消息处理" if quoted_text else ("请查看附件" if eff_atts else "@了对象")),
                context_text=ctx_text, user_profile_text=("" if is_serious else user_prof_text), fun_guide_excerpt=fun_excerpt,
                has_tools=bool(policy.get("read_paths") or policy.get("allowed_tools")),
                has_location=("life-lbs" in (policy.get("allowed_tools") or ())),
                has_images=any(isinstance(a, dict) and str(a.get("type") or "").strip().lower() == "image" for a in (eff_atts or ())),
                trigger_mode=trig, sender_is_bot=is_bot_sender,
                allow_meme=bool(policy.get("allow_meme", True)),
                meme_mode=str(policy.get("meme_mode") or "low"),
                serious_mode=is_serious,
                quoted_text=quoted_text,
            )
            if self.stop_event.is_set():
                return
            want_react = bool(scfg.get("react_ok", False)) and (trig != "owner")
            if res is None:
                if want_react:
                    self.feishu.lark.react_ok(mid)
                enriched = self._enrich_inbound_images(eff_atts, default_mid=mid, cfg=cfg)
                self._enqueue_social_letter(role_obj=role_obj, mid=mid, cid=cid, sid=sid, clean_body=clean_body,
                                            atts=enriched, ctx_text=ctx_text, user_prof_text=user_prof_text,
                                            policy=policy, scfg=scfg, quoted_text=quoted_text)
                return
            if trig != "owner" and (not is_serious) and (res.get("memo_note") or (res.get("switch_persona") and res.get("persona"))):
                want_persona = res["persona"] if (res.get("switch_persona") and res.get("persona")) else None
                try:
                    self.social_memory.update_profile(
                        sid, preferred_persona=want_persona, add_note=res.get("memo_note") or None,
                    )
                except ValueError:
                    pass
            act, txt = res.get("action"), (res.get("text") or "").strip()
            if act == "no_reply":
                logging.info("普通群快速分流决定静默（群=%s，消息=%s）", cid, mid)
                return
            if want_react:
                self.feishu.lark.react_ok(mid)
            if act == "reply_now" and txt and trig != "owner":
                if is_bot_sender and self._bot_loop_blocked(cid, sid):
                    logging.info("普通群一阶回复因外部机器人熔断跳过（群=%s，发送者=%s）", cid, sid)
                    return
                clean_txt, meme_q = _extract_social_meme(txt)
                allow_img = bool(meme_q) and self._consume_social_meme_quota(
                    cid, meme_mode=policy.get("meme_mode", "low"),
                    has_inbound_media=bool(atts), inbound_text=clean_body,
                )
                if meme_q and not allow_img and not clean_txt:
                    next_policy = dict(policy, allow_meme=False)
                    enriched = self._enrich_inbound_images(eff_atts, default_mid=mid, cfg=cfg)
                    self._enqueue_social_letter(
                        role_obj=role_obj, mid=mid, cid=cid, sid=sid, clean_body=clean_body, atts=enriched,
                        ctx_text=ctx_text, user_prof_text=("" if is_serious else (self.social_memory.format_for_prompt(sid) or user_prof_text)),
                        policy=next_policy, scfg=scfg, quoted_text=quoted_text,
                    )
                    return
                sent_any = False
                r_to = str(policy.get("reply_target") or mid).strip() or mid
                in_thread = bool(policy.get("reply_in_thread", False))
                if clean_txt:
                    out_txt = clean_txt if bool(scfg.get("hide_signature", True)) else f"{clean_txt}\n\n— {role_obj['name']}"
                    out_txt = render_feishu_mentions(out_txt, self.feishu.get_chat_member_map(cid))
                    self.feishu.send_reply_md(f"social-fast-{mid}", cid, r_to, out_txt, reply_in_thread=in_thread)
                    sent_any = True
                    if not allow_img:
                        self._note_social_text_reply(cid)
                if allow_img:
                    self._dispatch_social_meme(key=f"social-fast-{mid}", cid=cid, mid=r_to, meme_query=meme_q, role_name=role_obj["name"], cfg=cfg, reply_in_thread=in_thread)
                    sent_any = True
                if is_bot_sender and sent_any:
                    self._note_bot_reply_sent(cid, sid)
                return
            ack_sent = ""
            if act == "ack_and_think" and txt and trig != "owner":
                if not (is_bot_sender and self._bot_loop_blocked(cid, sid)):
                    r_to = str(policy.get("reply_target") or mid).strip() or mid
                    in_thread = bool(policy.get("reply_in_thread", False))
                    ack_clean, _ = _extract_social_meme(txt)
                    if ack_clean:
                        ack_out = render_feishu_mentions(ack_clean, self.feishu.get_chat_member_map(cid))
                        self.feishu.send_reply_md(f"social-ack-{mid}", cid, r_to, ack_out, reply_in_thread=in_thread)
                        ack_sent = ack_clean
                        if is_bot_sender:
                            self._note_bot_reply_sent(cid, sid)
            next_policy = dict(
                policy,
                allow_meme=(trig != "owner") and self._can_send_social_meme(
                    cid, meme_mode=policy.get("meme_mode", "low"),
                    has_inbound_media=bool(atts), inbound_text=clean_body,
                ),
            )
            enriched = self._enrich_inbound_images(eff_atts, default_mid=mid, cfg=cfg)
            self._enqueue_social_letter(
                role_obj=role_obj, mid=mid, cid=cid, sid=sid, clean_body=clean_body, atts=enriched,
                ctx_text=ctx_text, user_prof_text=("" if is_serious else (self.social_memory.format_for_prompt(sid) or user_prof_text)),
                policy=next_policy, scfg=scfg, fast_ack_text=ack_sent, chosen_persona=res.get("persona") or "",
                quoted_text=quoted_text,
            )

        t = threading.Thread(target=_worker, name=f"dudu-social-fast-{mid[:16]}", daemon=True)
        with self._active_lock:
            self._outward_threads = [x for x in self._outward_threads if x.is_alive()]
            self._outward_threads.append(t)
        t.start()

    def _dispatch_social_meme(self, *, key, cid, mid, meme_query, role_name="交际花", cfg=None, reply_in_thread=False):
        def _send_meme():
            try:
                raw_q = str(meme_query or "").strip()
                if not raw_q:
                    return
                mhost = ""
                if raw_q.lower().startswith("https://") and "\\" not in raw_q:
                    mp = urlsplit(raw_q)
                    if mp.username is None and mp.password is None:
                        mhost = (mp.hostname or "").strip().lower().rstrip(".")
                if mhost and any(mhost == h or mhost.endswith("." + h) for h in ("memecub.com", "gpic.code-nav.cn")):
                    img_url = raw_q
                else:
                    if self.tools.get_tool("meme-search") is None:
                        return
                    plan = self.tools.plan_call("meme-search", ["--query", raw_q, "--limit", "5", "--json"], caller_role=role_name)
                    if plan.get("returncode", 1) != 0:
                        return
                    data = json.loads((plan.get("stdout") or "{}").strip() or "{}")
                    items = [r for r in (data.get("results") or ()) if isinstance(r, dict) and str(r.get("url") or "").startswith("https://")]
                    if not items:
                        return
                    import random
                    img_url = random.choice(items[:3])["url"]
                if not img_url or self.stop_event.is_set():
                    return
                self.feishu.send_reply_image(f"{key}-meme", cid, mid, img_url, reply_in_thread=bool(reply_in_thread))
            except Exception as exc:
                logging.warning("普通群表情包发送跳过（%s）：%s", meme_query, exc)

        t = threading.Thread(target=_send_meme, name=f"dudu-meme-{mid[:12]}", daemon=True)
        with self._active_lock:
            self._outward_threads = [x for x in self._outward_threads if x.is_alive()]
            self._outward_threads.append(t)
        t.start()

    def _ipc_social_memo(self, body, auth):
        sender_id = str(((auth.get("social_policy") or {}).get("sender_id")) or body.get("open_id") or "").strip()
        if auth.get("is_social"):
            sp = auth.get("social_policy") or {}
            sp_serious = (
                bool(sp["serious_mode"]) if "serious_mode" in sp
                else ((not str(sp.get("fun_guide") or "").strip()) and (str(sp.get("meme_mode") or "").strip().lower() == "off"))
            )
            if sp_serious or str(sp.get("social_trigger") or "bot") == "owner":
                raise PermissionError("当前群聊为严肃模式或旁听模式，禁止写入群友偏好记忆")
            sender_id = str(sp.get("sender_id") or "").strip()
            if not sender_id:
                raise PermissionError("当前会话未绑定提问者 open_id，拒绝修改偏好记忆")
            rkey = str(auth.get("run_id") or auth.get("letter_id") or auth.get("role") or "unknown")
            with self._active_lock:
                cnt = int(self._social_memo_counts.get(rkey) or 0) + 1
                if cnt > MAX_SOCIAL_MEMO_PER_RUN:
                    raise PermissionError(f"本轮更新群友偏好记忆已达上限（{MAX_SOCIAL_MEMO_PER_RUN} 次）")
                self._social_memo_counts[rkey] = cnt
        elif not sender_id:
            raise ValueError("请提供群友 open_id")
        prof = self.social_memory.update_profile(
            sender_id,
            nickname=body.get("nickname"),
            preferred_persona=body.get("persona"),
            add_note=body.get("note"),
        )
        return {"profile": prof, "text": "已更新当前群友偏好记忆。"}

    def _ipc_ask_owner(self, body, auth):
        msg = str(body.get("message") or "").strip()
        if not msg:
            raise ValueError("请提供需要老板确认的问题内容")
        cfg = load_config(self.config_override)
        if not is_paired(cfg):
            raise RuntimeError("尚未配对本人私聊，无法转达老板")
        rkey = str(auth.get("run_id") or auth.get("letter_id") or auth.get("role") or "unknown")
        with self._active_lock:
            cnt = int(self._ask_owner_counts.get(rkey) or 0) + 1
            if cnt > MAX_ASK_OWNER_PER_RUN:
                raise PermissionError(f"本轮向老板转达次数已达上限（{MAX_ASK_OWNER_PER_RUN} 次）")
            self._ask_owner_counts[rkey] = cnt
        title = str(body.get("title") or "").strip()
        spol = auth.get("social_policy") if isinstance(auth.get("social_policy"), dict) else {}
        chat_id = str(spol.get("chat_id") or "").strip()
        chat_label = (str(spol.get("chat_name") or "").strip() or self.feishu.resolve_chat_name(chat_id, cfg=cfg)) if chat_id else ""
        sender_label = str(spol.get("sender_display") or spol.get("sender_name") or "").strip()
        header = f"【需决策｜{chat_label or '普通群转达'}｜{auth.get('role') or '未知'}】\n【来自普通群转达｜角色：{auth.get('role') or '未知'}】"
        if chat_label:
            header += f"\n来源群聊：{chat_label}"
        if sender_label:
            header += f"\n触发成员：{sender_label}"
        if title:
            header += f"\n主题：{title[:80]}"
        clean_msg = self.feishu.replace_known_ids(msg[:2000], chat_id=chat_id, cfg=cfg)
        dm_text = f"{header}\n\n{clean_msg}"
        self.feishu.send(f"ask-owner-{auth.get('letter_id') or 'cli'}-{cnt}-{uuid.uuid4().hex[:6]}", dm_text)
        return {"sent": True, "count": cnt, "text": "已转达给老板私聊确认。"}

    def _ipc_config_write(self, op, body):
        is_set = op == "config_set"
        res = set_config_value(body.get("key"), body.get("value"), path=self.config_override, clock=self.wall_clock) if is_set else rollback_config(body.get("version"), path=self.config_override, clock=self.wall_clock)
        hint = f"（需重启生效：{', '.join(res['restart_keys'])}，内核将在空闲时自动重启）" if res["needs_restart"] else ""
        if res["needs_restart"]:
            self._schedule_idle_restart(res["restart_keys"])
        if is_set:
            bak = f"｜备份：{res['backup']}" if res.get("backup") else ""
            notice = f"【纯告知｜系统配置｜主理】\n【配置已修改】{res['key']}：{_fmt_cfg_val(res['old_value'])} → {_fmt_cfg_val(res['new_value'])}{bak}{hint}"
            key = f"cfg-set-{int(float(self.wall_clock()) * 1000)}-{res['key']}"
        else:
            dlines = [f"- {d['key']}：{_fmt_cfg_val(d['old'])} → {_fmt_cfg_val(d['new'])}" for d in res["diffs"]]
            notice = f"【纯告知｜系统配置｜主理】\n【配置已回滚】目标版本：{res['version']}{hint}" + ("\n" + "\n".join(dlines) if dlines else "（配置内容与当前一致）")
            key = f"cfg-rb-{int(float(self.wall_clock()) * 1000)}-{res['version']}"
        self.feishu.send(key, notice)
        return {**res, "text": notice}

    def _build_ipc_handlers(self):
        def _board_url(_b, _a):
            if not (u := self.board.url() if self.board else ""):
                raise ValueError("本机看板服务未启用")
            return {"url": u, "port": self.board.port, "text": u}

        def _proj_show(b, _a):
            if (p := self.projects.get_project(b.get("project"))) is None:
                raise ProjectError(f"未找到项目「{b.get('project')}」")
            return {"project": p, "text": self.projects.format_show(b.get("project"))}

        def _proj_add(b, _a):
            if (dept := b.get("department")) and self.roles.get_role(dept) is None:
                raise RoleError(f"未找到角色「{dept}」")
            p = self.projects.add_project(b.get("id"), name=b.get("name"), paths=b.get("paths"), cwd=b.get("cwd") or "",
                                          doc_entry=b.get("doc_entry") or "", test_command=b.get("test_command"), department=dept)
            if dept:
                self.roles.set_role(dept, ops=[{"field": "projects", "op": "add", "value": p["id"]}])
            return {"project": p, "text": f"已新建项目「{p['name']}」（{p['id']}），项目卡：{p['card_path']}"}

        def _proj_link(b, _a, *, link=True):
            rname = str(b.get("department") or "").strip()
            if link:
                if (ro := self.roles.get_role(rname)) is None:
                    raise RoleError(f"未找到角色「{rname}」")
                rname = ro["name"]
                p = self.projects.link_department(b.get("project"), rname)
                self.roles.set_role(rname, ops=[{"field": "projects", "op": "add", "value": p["id"]}])
                return {"project": p, "text": f"已将部门「{rname}」挂靠到项目「{p['name']}」（{p['id']}）"}
            p = self.projects.unlink_department(b.get("project"), rname)
            if self.roles.get_role(rname) is not None:
                self.roles.set_role(rname, ops=[{"field": "projects", "op": "remove", "value": p["id"]}])
            return {"project": p, "text": f"已将部门「{rname}」从项目「{p['name']}」（{p['id']}）移除"}

        def _roles_add(b, _a):
            rp = b.get("projects")
            projs = [self.projects.resolve_project_id(p) or p for p in (rp if isinstance(rp, list) else ([rp] if rp else []))]
            r = self.roles.add_role(b.get("name"), backend=b.get("backend"), duty=b.get("duty"), model=b.get("model") or "",
                                    effort=b.get("effort") or "", fallback=b.get("fallback"), projects=projs,
                                    skills=b.get("skills"), files=b.get("files"), aliases=b.get("aliases"), read_only=bool(b.get("read_only", False)))
            self._sync_role_projects(r["name"], [], r.get("projects") or [])
            self._maybe_refresh_roster_async()
            return {"role": r, "text": f"已新增角色「{r['name']}」（底座：{r['backend']}）"}

        def _roles_set(b, a):
            ch, ops = b.get("changes") or {}, b.get("ops") or []
            if (not isinstance(ch, dict) or not ch) and (not isinstance(ops, list) or not ops):
                raise RoleError("未提供需要修改的字段")
            cur_role = self.roles.get_role(b.get("name")) or {}
            if not a.get("is_owner") and cur_role.get("read_only"):
                touching_ro = ("read_only" in ch) or any(
                    isinstance(op, dict) and op.get("field") == "read_only" for op in ops
                )
                if touching_ro:
                    raise PermissionError("修改或解除只读角色（read_only=true）仅允许本人在宿主机终端操作")
            old_p = list(cur_role.get("projects") or [])
            r = self.roles.set_role(b.get("name"), ops=ops, **ch)
            self._sync_role_projects(r["name"], old_p, r.get("projects") or [])
            self._maybe_refresh_roster_async()
            return {"role": r, "text": f"已更新角色「{r['name']}」（底座：{r['backend']}）"}

        def _roles_remove(b, a):
            cur_role = self.roles.get_role(b.get("name")) or {}
            if not a.get("is_owner") and cur_role.get("read_only"):
                raise PermissionError("移除只读角色（read_only=true）仅允许本人在宿主机终端操作")
            victim, tr = self.roles.remove_role(b.get("name"), mailbox=self.mailbox)
            self.projects.unlink_role_everywhere(victim["name"])
            if tr:
                self.wake()
            self._maybe_refresh_roster_async()
            return {"role": victim, "transferred": len(tr), "text": f"已移除角色「{victim['name']}」，转交未处理信件 {len(tr)} 封。"}

        def _pair_gen(b, _a):
            if is_paired(load_config(self.config_override)):
                if not bool(b.get("force", False)):
                    raise PairingError("当前配置已完成配对（已有 owner.open_id 与 feishu.dm_chat_id）；如需重新配对请加 --force")
                clear_pairing_identity(path=self.config_override, clock=self.wall_clock)
            rec = self.pairing.generate()
            return {"pairing": rec, "text": f"一次性配对码：{rec['code']}\n有效期：10 分钟（截止 {rec['expires_text']}，仅可使用一次）\n请在飞书私聊机器人发送：/绑定 {rec['code']}"}

        def _apr_revoke(b, a):
            rule, ch = self.approvals.revoke(b.get("id"), reason=b.get("reason") or f"{a['role']} 撤销")
            txt = f"已撤销第 {rule['id']} 条长期授权：{rule['scope']}" if ch else f"第 {rule['id']} 条长期授权此前已撤销。"
            if ch:
                self.feishu.send(f"approval-revoked-{rule['id']}", txt)
            return {"rule": rule, "changed": ch, "text": txt}

        def _apr_tighten(b, _a):
            cur = self.approvals.get(b.get("id"))
            te = self.tools.get_tool(((cur or {}).get("match") or {}).get("tool")) if cur else None
            rule, before = self.approvals.tighten(
                b.get("id"), new_match=b.get("new_match"), patch=b.get("patch"),
                scope=b.get("scope"), irreversible_notify=b.get("irreversible_notify"),
                allowed_bool_params=(te or {}).get("bool_params") or (),
                path_params=(te or {}).get("path_params") or (),
            )
            txt = f"已收紧第 {rule['id']} 条长期授权：{rule['scope']}｜新条件：{format_match_brief(rule['match'])}（原条件：{format_match_brief(before['match'])}）"
            self.feishu.send(f"approval-tightened-{rule['id']}-{int(rule['updated'] * 1000)}", txt)
            return {"rule": rule, "before": before, "text": txt}

        def _rt_toggle(b, enabled):
            res = self.routines.set_enabled(b.get("id"), enabled)
            if enabled:
                self.wake()
            note = f"，已回显命令 {len(res['echoed'])} 条" if res["echoed"] else ""
            return {**res, "text": f"已{'启用' if enabled else '停用'}例行任务 {len(res['changed'])} 条{note}。"}

        def _rt_install(b, _a):
            res = self.routines.install_file(b.get("file"))
            note = f"，已回显命令 {len(res['echoed'])} 条" if res["echoed"] else ""
            return {**res, "text": f"已安装例行配置 {res['count']} 条（默认全部停用{note}）。"}

        def _rt_upsert(b, _a):
            reset_state = bool(b.get("reset_state", False))
            if "row" in b and b["row"] is not None:
                res = self.routines.upsert_row(b["row"], enable=b.get("enable"), reset_state=reset_state)
            else:
                res = self.routines.upsert_file(b.get("file"), enable=b.get("enable"), reset_state=reset_state)
            if res["routine"].get("enabled"):
                self.wake()
            note = f"，已回显命令 {len(res['echoed'])} 条" if res["echoed"] else ""
            if reset_state:
                note += "，已重置熔断与去重状态"
            act = "新增" if res["created"] else "更新"
            return {**res, "text": f"已{act}例行任务「{res['routine']['id']}」（{'启用' if res['routine']['enabled'] else '停用'}{note}）。"}

        def _rt_remove(b, _a):
            res = self.routines.remove_row(b.get("id"), missing_ok=bool(b.get("missing_ok", False)))
            return {**res, "text": f"已移除例行任务「{res['id']}」" if res["removed"] else f"例行任务「{res['id']}」不存在，未改动。"}

        def _tool_meta(b, a):
            tname = str(b.get("name") or "").strip()
            if a.get("is_social"):
                allowed = {str(x).strip() for x in ((a.get("social_policy") or {}).get("allowed_tools") or ()) if str(x).strip()}
                if tname not in allowed:
                    return {"exists": False, "timeout_seconds": None}
            t = self.tools.get_tool(tname)
            return {"exists": t is not None, "timeout_seconds": t["timeout_seconds"] if t else None}

        def _job_submit(b, a):
            tname = str(b.get("tool") or "").strip()
            if not tname:
                raise JobError("必须通过 --tool 指定已登记工具名")
            tool = self.tools.get_tool(tname)
            if tool is None:
                raise JobError(f"未登记的工具「{tname}」")
            mode = _execution_mode(tool)
            if mode is None:
                raise JobError(f"工具「{tname}」未声明执行属性，默认拒绝执行")
            if mode == "local" and not a.get("is_owner"):
                raise PermissionError(f"工具「{tname}」为 sandbox_ok 本地工具，不允许非宿主机调用方提权为后台宿主作业")
            call_args = _validate_extra_args(b.get("args") or [])
            from .tools_reg import format_tool_local_help, is_help_tool_args
            if is_help_tool_args(tool, call_args):
                raise JobError("检测到 --help/-h，请改用 `dudu tool <工具> --help` 查看本地用法，无需提交后台作业：\n" + format_tool_local_help(tool))
            if (allowed_subs := list(tool.get("allowed_subcommands") or ())) and (not call_args or call_args[0] not in allowed_subs):
                raise JobError(f"工具「{tname}」仅允许子命令：{', '.join(allowed_subs)}")
            role_obj_chk = self.roles.get_role(a["role"]) if (a.get("role") and a["role"] != "user") else None
            eff_ro = bool(a.get("role_read_only") or (role_obj_chk and role_obj_chk.get("read_only")))
            if not a.get("is_owner") and (eff_ro or a.get("is_task") or is_authz_managed_tool(tool, config_override=self.config_override)):
                _reject_privileged_tool_flags(call_args, "后台作业提交")
            az_res = evaluate_authz(
                tool, call_args, caller_role=a["role"], role_read_only=eff_ro, is_owner=bool(a.get("is_owner")),
                authz_store=self.authz, roles_store=self.roles,
                state_base=self.base, config_override=self.config_override,
            )
            if az_res["decision"] == "deny":
                raise PermissionError(az_res["reason"])
            if mode == "host_internal":
                validate_host_internal_call(tool, call_args, state_base=self.base, config_override=self.config_override)
            mg, mm, norm_gate, sd_at, ss = validate_job_options(
                mutex_groups=b.get("mutex_groups") or (), mutex_mode=b.get("mutex_mode") or "exclusive",
                gate=b.get("gate") or None, soft_deadline=b.get("soft_deadline"),
                soft_signal=b.get("soft_signal") or "none",
                hard_drain_timeout_seconds=b.get("hard_drain_timeout_seconds"),
                timeout_seconds=b.get("timeout_seconds"), now_ts=float(self.wall_clock()),
            )
            is_rel_sd = isinstance(b.get("soft_deadline"), str) and b["soft_deadline"].strip().startswith("+")
            lead = self.roles.get_lead()
            owner_obj = self.roles.get_role(lead["name"] if a["role"] == "user" else a["role"]) or lead
            rt = None if owner_obj.get("lead") else (a.get("origin_from") or lead["name"])
            parent_lt = self.mailbox.get_letter(a["role"], a["letter_id"]) if (a.get("letter_id") and a["role"] != "user") else None
            anchor = _reply_anchor(parent_lt)
            proj = self.projects.resolve_project_id(b.get("project")) if b.get("project") else a.get("project")
            title = str(b.get("title") or (parent_lt.get("title") if isinstance(parent_lt, dict) else "") or tname).strip()
            strip_proxy = bool(tool.get("strip_proxy")) or tname.startswith("perception-")
            strip_secrets = not tool.get("needs_credentials") and not tool.get("outward")
            job_env = dict(tool.get("env") or {})
            if is_authz_managed_tool(tool, config_override=self.config_override):
                job_env["DUDU_KERNEL_PROXIED"] = "1"
                job_env["DUDU_CALLER_ROLE"] = str(a["role"] or "")
                job_env["DUDU_STATE"] = str(self.base)
                if self.config_override is not None:
                    job_env["DUDU_CONFIG"] = str(self.config_override)
                if a.get("task_id"):
                    job_env["DUDU_CALLER_TASK_ID"] = str(a["task_id"])
            common_kw = dict(
                owner_role=owner_obj["name"], callback_role=owner_obj["name"], report_to=rt,
                tool_name=tname, command=list(tool["command"]), args=call_args,
                cwd=tool.get("cwd") or "", env=job_env,
                strip_proxy=strip_proxy, strip_secrets=strip_secrets, title=title, project=proj,
                mutex_groups=mg, mutex_mode=mm,
                gate=norm_gate or None, soft_deadline=(b.get("soft_deadline") if is_rel_sd else sd_at),
                soft_signal=ss,
                hard_drain_timeout_seconds=b.get("hard_drain_timeout_seconds"),
                timeout_seconds=b.get("timeout_seconds"),
                reply_anchor=anchor,
            )
            call_id = self.tools.next_call_id()
            matched_apr = None
            need_job_approval = (az_res["decision"] == "approve") or (
                az_res["decision"] == "fallback" and mode == "outward" and not is_readonly_tool_call(tool, call_args)
            )
            if az_res["decision"] == "fallback" and mode == "outward" and not is_readonly_tool_call(tool, call_args):
                matched_apr = self.approvals.find_match(
                    tname, call_args, caller_role=a["role"],
                    declared_params=[*(tool.get("params") or ()), *(tool.get("free_params") or ())],
                    bool_params=tool.get("bool_params") or (), path_params=tool.get("path_params") or (),
                )
            if need_job_approval and matched_apr is None:
                    job_spec = {
                        "callback_role": owner_obj["name"], "report_to": rt, "title": title,
                        "mutex_groups": mg, "mutex_mode": mm,
                        "gate": norm_gate or None,
                        "soft_deadline": (b.get("soft_deadline") if is_rel_sd else None),
                        "soft_deadline_at": (None if is_rel_sd else sd_at),
                        "soft_signal": ss,
                        "hard_drain_timeout_seconds": b.get("hard_drain_timeout_seconds"),
                        "timeout_seconds": b.get("timeout_seconds"), "reply_anchor": anchor,
                    }
                    apr = self.tools._create_approval(
                        tool, [*tool["command"], *call_args], args=call_args, call_id=call_id,
                        caller_role=a["role"], task_id=a.get("task_id"), run_id=a.get("run_id"),
                        letter_id=a.get("letter_id"), project=proj, job_spec=job_spec,
                        policy_id=az_res.get("rule_id"),
                    )
                    self.tools.log_call(self.tools._rec(
                        call_id=call_id, tool=tname, mode="job_outward", status="pending_approval",
                        role=a["role"], task_id=a.get("task_id"), run_id=a.get("run_id"),
                        letter_id=a.get("letter_id"), project=proj, command=redact_receipt_value([*tool["command"], *call_args]),
                        cwd=tool.get("cwd") or "", approval_id=apr["id"],
                    ))
                    dir_targets = extract_approval_dir_targets(
                        apr, declared_params=apr.get("declared_params") or (), path_params=apr.get("path_params") or (),
                        free_params=apr.get("free_params") or (), bool_params=apr.get("bool_params") or (),
                        **self._approval_dir_options(apr),
                    )
                    self.feishu.send_card(
                        f"outward-ask-{apr['id']}",
                        build_outward_approval_card(
                            apr, project_label=self._project_label(proj), dir_targets=dir_targets,
                            interactive=bool(getattr(self.feishu, "card_actions_enabled", (load_config(self.config_override).get("feishu") or {}).get("card_actions", True))),
                        ),
                    )
                    safe_apr = {k: v for k, v in apr.items() if k != "env"}
                    safe_apr["command"] = redact_receipt_value(list(apr.get("command") or ()))
                    safe_args = redact_receipt_value(list(apr.get("args") or ()))
                    safe_apr["args"] = safe_args
                    safe_apr["args_summary"] = (" ".join(str(x) for x in safe_args)[:239] + "…") if len(" ".join(str(x) for x in safe_args)) > 240 else (" ".join(str(x) for x in safe_args) if safe_args else "（无额外参数）")
                    return {"mode": "pending_approval", "approval": safe_apr, "text": f"后台作业「{tname}」需本人确认后启动（申请编号：{apr['id']}）。"}
            if matched_apr is not None:
                updated = self.approvals.record_use(matched_apr["id"]) or matched_apr
                common_kw["approval_id"] = f"rule-{matched_apr['id']}"
                if bool(updated.get("irreversible_notify") or tool.get("irreversible")):
                    red_args = " ".join(str(x) for x in redact_receipt_value(list(call_args)))[:200]
                    self.feishu.send(
                        f"standing-job-{call_id}",
                        f"【纯告知｜长期授权｜{a['role']}】已按第 {matched_apr['id']} 条授权提交后台托管作业：{tname}（参数：{red_args or '无'}｜范围：{updated.get('scope') or ''}）",
                    )
            job = self.jobs.submit(**common_kw, call_id=call_id)
            self.tools.log_call(self.tools._rec(
                call_id=call_id, tool=tname,
                mode=("job_outward_standing" if matched_apr else f"job_{mode}"),
                status=job.get("status") or "queued", role=a["role"],
                task_id=a.get("task_id"), run_id=a.get("run_id"),
                letter_id=a.get("letter_id"), project=proj, command=redact_receipt_value([*tool["command"], *call_args]),
                cwd=tool.get("cwd") or "", job_id=job["id"],
                **({"approval_id": f"rule-{matched_apr['id']}"} if matched_apr else {}),
            ))
            return {"mode": "job_submitted", "job": public_job_view(job, include_command=False), "text": f"已提交后台托管作业 {job['id']}（状态：{job.get('status')}｜PID：{job.get('pid') or '排队中'}）"}

        def _job_adopt(b, a):
            lead = self.roles.get_lead()
            owner_obj = self.roles.get_role(lead["name"] if a["role"] == "user" else a["role"]) or lead
            cb_role = str(b.get("callback_role") or owner_obj["name"]).strip()
            cb_obj = self.roles.get_role(cb_role) if self.roles is not None else None
            cb_rt = None if (cb_obj and cb_obj.get("lead")) else lead["name"]
            proj = self.projects.resolve_project_id(b.get("project")) if b.get("project") else a.get("project")
            job = self.jobs.adopt(
                pid=b.get("pid"), owner_role=owner_obj["name"], callback_role=cb_role,
                report_to=cb_rt, title=b.get("title") or "", project=proj,
                mutex_groups=b.get("mutex_groups") or (), mutex_mode=b.get("mutex_mode") or "exclusive",
                soft_deadline=b.get("soft_deadline"), soft_signal=b.get("soft_signal") or "none",
                hard_drain_timeout_seconds=b.get("hard_drain_timeout_seconds"),
            )
            return {"job": public_job_view(job, include_command=False), "text": f"已纳管进程 PID={job['pid']} 为后台作业 {job['id']}（状态：{job['status']}）"}

        def _job_list(b, a):
            inc = bool(b.get("include_done", False))
            owner_f = None if (a.get("lead") or a.get("is_owner") or a.get("readonly_only")) else a["role"]
            rows = self.jobs.list_jobs(include_done=inc, owner_role=owner_f)
            return {"jobs": [public_job_view(r, include_command=False) for r in rows], "text": self.jobs.format_list(include_done=inc, owner_role=owner_f)}

        def _job_show(b, a):
            cur = self.jobs.get(b.get("id"))
            if cur is None:
                raise JobError(f"未找到后台作业：{b.get('id')}")
            if not (a.get("lead") or a.get("is_owner") or a.get("readonly_only") or cur.get("owner_role") == a["role"]):
                raise PermissionError("只能查看本角色名下的后台作业详情")
            can_see_cmd = bool(a.get("lead") or a.get("is_owner") or cur.get("owner_role") == a["role"])
            return {"job": public_job_view(cur, include_command=can_see_cmd), "text": self.jobs.format_show(b.get("id"), job=cur)}

        def _job_drain(b, a):
            jid = str(b.get("id") or "").strip()
            cur = self.jobs.get(jid)
            if cur is None:
                raise JobError(f"未找到后台作业：{jid}")
            if not a.get("lead") and cur.get("owner_role") != a["role"]:
                raise PermissionError("只能对本人/本角色名下的后台作业发起软止损")
            job, changed = self.jobs.drain(jid, reason=b.get("reason") or f"{a['role']} 手动软止损")
            return {"job": public_job_view(job, include_command=False), "changed": changed, "text": f"已向后台作业 {jid} 发出协作式软止损信号（状态：{job.get('status')}）。" if changed else f"后台作业 {jid} 当前状态为 {job.get('status')}，未重复触发。"}

        def _tools_add_guarded(b, a):
            tn = str(b.get("name") or "").strip()
            existing = self.tools.get_tool(tn) if tn else None
            if not a.get("is_owner") and (
                tn in ("git-readonly", "git-branch-mr", "feishu-doc-write", "meego-write")
                or is_authz_managed_tool(existing or {"name": tn}, config_override=self.config_override)
                or (existing and (existing.get("write_tool") or existing.get("outward")))
            ):
                raise PermissionError("修改内核受控授权工具或写/外发工具定义仅允许本人在宿主机终端操作")
            r = self.tools.add_tool(
                b.get("name"), command=b.get("command"), cwd=b.get("cwd") or "", description=b.get("description") or "",
                sandbox_ok=b.get("sandbox_ok", False), host_internal=b.get("host_internal", False),
                host_readonly=b.get("host_readonly", False), needs_credentials=b.get("needs_credentials", False),
                outward=b.get("outward", False), irreversible=b.get("irreversible", False),
                params=b.get("params") or [], path_params=b.get("path_params") or [],
                bool_params=b.get("bool_params") or [], free_params=b.get("free_params") or [],
                readonly_actions=b.get("readonly_actions") or [], readonly_params=b.get("readonly_params") or [],
                allowed_subcommands=b.get("allowed_subcommands") or [],
                int_ranges=b.get("int_ranges"), allowed_path_roots=b.get("allowed_path_roots") or [],
                strip_proxy=b.get("strip_proxy", False),
                write_tool=bool(b.get("write_tool", False)),
                authz_managed=bool(b.get("authz_managed", False)),
                tool_dirs=b.get("tool_dirs") or [], state_dirs=b.get("state_dirs") or [], env=b.get("env") or {},
                timeout_seconds=b.get("timeout_seconds"),
            )
            return {"tool": r, "text": f"已登记工具「{r['name']}」"}

        def _tools_remove_guarded(b, a):
            tn = str(b.get("name") or "").strip()
            existing = self.tools.get_tool(tn) if tn else None
            if not a.get("is_owner") and (
                tn in ("git-readonly", "git-branch-mr", "feishu-doc-write", "meego-write")
                or is_authz_managed_tool(existing or {"name": tn}, config_override=self.config_override)
                or (existing and (existing.get("write_tool") or existing.get("outward")))
            ):
                raise PermissionError("移除内核受控授权工具或写/外发工具仅允许本人在宿主机终端操作")
            r = self.tools.remove_tool(b.get("name"))
            return {"tool": r, "text": f"已移除工具「{r['name']}」"}

        def _job_cancel(b, a):
            jid = str(b.get("id") or "").strip()
            cur = self.jobs.get(jid)
            if cur is None:
                raise JobError(f"未找到后台作业：{jid}")
            if not a.get("lead") and cur.get("owner_role") != a["role"]:
                raise PermissionError("只能取消本人/本角色名下的后台作业")
            job, prev = self.jobs.cancel(jid, reason=b.get("reason") or f"{a['role']} 取消")
            return {"job": public_job_view(job, include_command=False), "cancelled": prev in ("queued", "running", "draining"), "text": f"已取消后台作业 {jid}（原状态：{prev}）。"}

        return {
            "status": lambda _b, _a: {"text": self.format_status()},
            "board_url": _board_url,
            "board_snapshot": lambda b, _a: (lambda s, u: {"snapshot": s, "url": u, "text": format_board_text(s, url=u)})(
                self.board_builder.snapshot(project_filter=b.get("project")), self.board.url() if self.board else ""),
            "project_list": lambda _b, _a: {"projects": self.projects.list_projects(), "text": self.projects.format_list()},
            "project_show": _proj_show, "project_add": _proj_add,
            "project_link": lambda b, a: _proj_link(b, a, link=True), "project_unlink": lambda b, a: _proj_link(b, a, link=False),
            "skills_list": lambda _b, _a: {"skills": self.skills.list_skills(), "text": self.skills.format_list()},
            "skills_add": lambda b, _a: (lambda r: {"skill": r, "text": f"已登记技能「{r['name']}」→ {r['path']}"})(self.skills.add_skill(b.get("name"), b.get("path"))),
            "skills_remove": lambda b, _a: (lambda r: {"skill": r, "text": f"已移除技能「{r['name']}」"})(self.skills.remove_skill(b.get("name"))),
            "tools_list": lambda _b, _a: {"tools": self.tools.list_tools(), "text": self.tools.format_list()},
            "tool_meta": _tool_meta,
            "tools_add": _tools_add_guarded,
            "tools_remove": _tools_remove_guarded,
            "tool_plan": self._ipc_tool_plan,
            "tool_record": lambda b, a: {"recorded": True, "call_id": self.tools.record_local_result(
                call_id=b.get("call_id"), tool=b.get("tool"), returncode=b.get("returncode", 0), duration_ms=b.get("duration_ms", 0),
                stdout_preview=b.get("stdout_preview") or "", stderr_preview=b.get("stderr_preview") or "",
                caller_role=a["role"], task_id=a.get("task_id"), run_id=a.get("run_id"), letter_id=a.get("letter_id"),
                project=a.get("project"), command=b.get("command"), cwd=b.get("cwd") or "",
            )["call_id"]},
            "approvals_list": lambda b, _a: (lambda inc: {"rules": self.approvals.list_rules(include_revoked=inc), "text": self.approvals.format_list(include_revoked=inc)})(bool(b.get("include_revoked", False))),
            "approvals_show": lambda b, _a: {"rule": self.approvals.get(b.get("id")) or (_ for _ in ()).throw(ApprovalError(f"未找到第 {b.get('id')} 条长期授权")), "text": self.approvals.format_show(b.get("id"))},
            "approvals_add": self._ipc_approvals_add, "approvals_revoke": _apr_revoke, "approvals_tighten": _apr_tighten,
            "authz_list": lambda b, _a: (lambda cfg_e, inc: {
                "text": format_authz_list(cfg_e, self.authz, include_revoked=inc),
                "policies": merge_effective_policies(cfg_e, self.authz, include_revoked=inc),
            })(load_config(self.config_override), bool(b.get("include_revoked", False))),
            "authz_check": lambda b, _a: (lambda tname, role, args_l: (
                (lambda tool_e: (
                    (lambda res: {**res, "text": f"决策：{res['decision']}｜规则：{res.get('rule_id') or '无'}｜说明：{res.get('reason') or ''}"})(
                        evaluate_authz(tool_e, args_l, caller_role=role, is_owner=False, authz_store=self.authz, roles_store=self.roles, state_base=self.base, config_override=self.config_override)
                    )
                ))(self.tools.get_tool(tname) or (_ for _ in ()).throw(ValueError(f"未登记的工具：{tname}")))
            ))(str(b.get("tool") or "").strip(), str(b.get("role") or "").strip(), list(b.get("args") or ())),
            "authz_upsert": lambda b, _a: (lambda pol: {"policy": pol, "text": f"已保存并生效：{format_policy_brief(pol)}"})(
                self.authz.upsert_policy(b.get("policy") or {}, cfg=load_config(self.config_override), roles_store=self.roles, tools_store=self.tools, config_override=self.config_override)
            ),
            "authz_revoke": lambda b, _a: (lambda r: {"revoked": r, "text": f"已撤销授权策略：{r['id']}"})(
                self.authz.revoke_policy(b.get("id"), reason=str(b.get("reason") or "CLI 撤权"), cfg=load_config(self.config_override))
            ),
            "config_get": lambda b, _a: (lambda r: {**r, "text": f"{r['key']} = {_fmt_cfg_val(r['value'])}" if r["key"] else json.dumps(r["value"], ensure_ascii=False, indent=2)})(get_config_value(b.get("key"), path=self.config_override)),
            "config_set": lambda b, _a: self._ipc_config_write("config_set", b),
            "config_rollback": lambda b, _a: self._ipc_config_write("config_rollback", b),
            "pair_generate": _pair_gen, "run": self._ipc_run, "ask_owner": self._ipc_ask_owner, "social_memo": self._ipc_social_memo,
            "task_finish": self._ipc_task_finish,
            "lead_log": self._ipc_lead_log,
            "lead_escalate": self._ipc_lead_escalate,
            "cancel": lambda b, a: self._cancel_item(str(b.get("id") or "").strip(), caller_name=a["role"], caller_is_lead=a["lead"]),
            "roles_list": lambda _b, _a: {"roles": self.roles.list_roles()},
            "roles_add": _roles_add, "roles_set": _roles_set, "roles_remove": _roles_remove,
            "routines_list": lambda _b, _a: {"text": self.routines.list_text()}, "routines_install": _rt_install,
            "routines_upsert": _rt_upsert, "routines_remove": _rt_remove,
            "routines_enable": lambda b, _a: _rt_toggle(b, True), "routines_disable": lambda b, _a: _rt_toggle(b, False),
            "job_submit": _job_submit, "job_adopt": _job_adopt,
            "job_list": _job_list, "job_show": _job_show,
            "job_drain": _job_drain, "job_cancel": _job_cancel,
        }

    def handle_ipc(self, body, peer_pid=None):
        auth, op = self._authenticate_ipc(body, peer_pid), body.get("op")
        if auth.get("is_task") and op not in TASK_ALLOWED_OPS:
            raise PermissionError("任务会话仅可调用 dudu tool")
        if auth.get("is_social") and op not in SOCIAL_ALLOWED_OPS:
            raise PermissionError("外部普通群只读模式仅可调用白名单只读工具与 dudu ask-owner")
        live_role = self.roles.get_role(auth["role"]) if (auth.get("role") and auth["role"] != "user") else None
        if (auth.get("role_read_only") or (live_role and live_role.get("read_only"))) and op not in ROLE_RO_ALLOWED_OPS:
            raise PermissionError("只读角色仅可查看状态及调用非对外受控工具")
        if auth.get("readonly_only"):
            if op not in READ_ONLY_OPS:
                raise PermissionError(f"未携带有效会话令牌或本机 owner.key，拒绝写操作：{op}")
        else:
            if op in OWNER_ONLY_OPS and not auth.get("is_owner"):
                raise PermissionError(_OWNER_DENY_MSG.get(op, "仅允许本人在宿主机终端直接调用"))
            if op in _LEAD_DENY_MSG and not auth.get("lead"):
                raise PermissionError(_LEAD_DENY_MSG[op])
        if (handler := self._ipc_handlers.get(op)) is None:
            raise ValueError(f"不支持的命令操作：{op}")
        return handler(body, auth)

    def _cancel_item(self, ident, *, caller_name, caller_is_lead):
        if not ident:
            raise ValueError("请提供要取消的信件、任务会话或后台作业编号")
        if ident.startswith("j-") and (job := self.jobs.get(ident)) is not None:
            if not caller_is_lead and job.get("owner_role") != caller_name:
                raise PermissionError("只能取消自己提交的后台作业")
            updated, prev = self.jobs.cancel(ident, reason=f"{caller_name} 取消")
            if prev not in ("queued", "running", "draining"):
                return {"job": public_job_view(updated, include_command=False), "cancelled": False, "text": f"后台作业 {ident} 已处于终态（{prev}），无需取消。"}
            self.wake()
            return {"job": public_job_view(updated, include_command=False), "cancelled": True, "text": f"已取消后台作业 {ident}（原状态：{prev}）。"}
        if (task := self.tasks.get(ident)) is not None:
            if not caller_is_lead and task.get("owner_role") != caller_name:
                raise PermissionError("只能取消自己派出的任务会话")
            updated, prev = self.tasks.cancel(ident)
            if prev not in ("queued", "running"):
                return {"task": updated, "cancelled": False, "text": f"任务会话 {ident} 已处于终态（{prev}），无需取消。"}
            if prev == "running":
                with self._active_lock:
                    if entry := self._active_tasks.get(ident):
                        entry["cancel_event"].set()
                kill_active_matching(task_id=ident)
            self.resources.release(f"task:{ident}")
            self.flush_task_batches()
            self.wake()
            return {"task": updated, "cancelled": True, "text": f"已取消任务会话 {ident}（原状态：{prev}）。"}
        rn, lt = self.mailbox.find_any(ident)
        if lt is not None:
            if not caller_is_lead and lt.get("from") != caller_name and lt.get("to") != caller_name:
                raise PermissionError("只能取消自己发出或收到的信件")
            _, updated, prev = self.mailbox.cancel(ident)
            if prev not in ("queued", "running"):
                return {"letter": updated, "cancelled": False, "text": f"信件 {ident} 已处于终态（{prev}），无需取消。"}
            if prev == "running":
                with self._active_lock:
                    for akey in (rn, f"{rn}:bg"):
                        if (entry := self._active_roles.get(akey)) and entry.get("letter_id") == ident:
                            entry["cancel_event"].set()
                    if (sentry := self._active_social.get(ident)):
                        sentry["cancel_event"].set()
                kill_active_matching(letter_id=ident)
            self.wake()
            return {"letter": updated, "cancelled": True, "text": f"已取消信件 {ident}（原状态：{prev}）。"}
        raise ValueError(f"未找到编号为「{ident}」的信件或任务会话")

    def _spawn_worker(self, kind, obj, *, role_name=None, takeover_meta=None, lane=None):
        cancel = threading.Event()
        is_bg_lead = bool(kind == "letter" and lane == "bg" and (ro_chk := self.roles.get_role(role_name)) and ro_chk.get("lead"))
        eff_lane = "bg" if is_bg_lead else "fg"
        active_key = f"{role_name}:bg" if is_bg_lead else role_name

        def worker():
            try:
                outcome = (
                    self.runner.run_letter(role_name, obj, cancel_event=cancel, takeover_meta=takeover_meta, lane=eff_lane)
                    if kind == "letter"
                    else self.runner.run_task(obj, cancel_event=cancel, takeover_meta=takeover_meta)
                )
            except Exception as exc:
                logging.exception("运行 %s %s 异常", kind, obj.get("id"))
                if kind == "letter":
                    ro = self.roles.get_role(role_name)
                    failed = self.mailbox.fail(
                        role_name, obj["id"], f"运行器异常：{exc}",
                        executed_lane=(eff_lane if (ro and ro.get("lead")) else None),
                    )
                    outcome = {"ok": False, "kind": "letter", "role": role_name, "lead": bool(ro and ro.get("lead")), "lane": eff_lane, "letter": failed or obj, "error": f"运行器异常：{exc}"}
                else:
                    outcome = {"ok": False, "kind": "task", "task": self.tasks.fail(obj["id"], f"运行器异常：{exc}") or obj, "error": f"运行器异常：{exc}"}
            self.completed_queue.put(outcome)
            self.wake()

        is_soc = kind == "letter" and bool(obj.get("is_social"))
        tname = f"dudu-social-{obj['id']}" if is_soc else (f"dudu-run-{role_name}-bg" if is_bg_lead else f"dudu-{'run-' + role_name if kind == 'letter' else 'task-' + obj['id']}")
        t = threading.Thread(target=worker, name=tname, daemon=True)
        with self._active_lock:
            if is_soc:
                self._active_social[obj["id"]] = {"thread": t, "role": role_name, "letter_id": obj["id"], "cancel_event": cancel}
            elif kind == "letter":
                self._active_roles[active_key] = {"thread": t, "letter_id": obj["id"], "cancel_event": cancel}
            else:
                self._active_tasks[obj["id"]] = {"thread": t, "cancel_event": cancel}
        try:
            t.start()
        except Exception:
            with self._active_lock:
                if is_soc:
                    self._active_social.pop(obj["id"], None)
                elif kind == "letter":
                    if (cur := self._active_roles.get(active_key)) and cur.get("letter_id") == obj["id"]:
                        self._active_roles.pop(active_key, None)
                else:
                    self._active_tasks.pop(obj["id"], None)
            raise

    def _next_mailbox_coalesce_timeout(self, default=5.0):
        cfg = load_config(self.config_override)
        coalesce_s = float(get_setting("mailbox.coalesce_seconds", 15, config=cfg) or 0)
        if coalesce_s <= 0:
            return default
        batch_n = int(get_setting("mailbox.batch_max_letters", 6, config=cfg) or 6)
        aging_s = int(get_setting("mailbox.aging_promote_seconds", 60, config=cfg) or 0)
        dual_lane = bool(get_setting("lead.dual_lane", False, config=cfg))
        lead_name = self.roles.get_lead()["name"]
        now_ts = float(self.wall_clock())
        best = float(default)
        for role in self.roles.list_roles():
            slots = ((role["name"], "fg"), (f"{role['name']}:bg", "bg")) if (role.get("lead") and dual_lane) else ((role["name"], None),)
            for akey, ln in slots:
                with self._active_lock:
                    if akey in self._active_roles:
                        continue
                rem = self.mailbox.peek_batch_wait(
                    role["name"], lead_name=lead_name, now=now_ts,
                    aging_promote_seconds=aging_s, coalesce_seconds=coalesce_s, max_letters=batch_n,
                    lane=ln,
                )
                if rem is not None and 0.0 < rem < best:
                    best = max(0.05, rem)
        return best

    def schedule_mailboxes(self):
        with self._active_lock:
            if self._pending_restart_keys:
                return
        cfg = load_config(self.config_override)
        limit = max_parallel(cfg)
        batch_n = int(get_setting("mailbox.batch_max_letters", 6, config=cfg) or 6)
        batch_c = int(get_setting("mailbox.batch_max_chars", 15000, config=cfg) or 15000)
        aging_s = int(get_setting("mailbox.aging_promote_seconds", 60, config=cfg) or 0)
        coalesce_s = float(get_setting("mailbox.coalesce_seconds", 15, config=cfg) or 0)
        relaxed = bool(get_setting("mailbox.relaxed_internal_batch", True, config=cfg))
        dual_lane = bool(get_setting("lead.dual_lane", False, config=cfg))
        lead_name = self.roles.get_lead()["name"]
        now_ts = float(self.wall_clock())
        for role in self.roles.list_roles():
            is_lead_r = bool(role.get("lead"))
            slots = ((role["name"], "fg"), (f"{role['name']}:bg", "bg")) if (is_lead_r and dual_lane) else ((role["name"], None),)
            for akey, ln in slots:
                is_fg_lead = bool(is_lead_r and ln != "bg")
                while not self.stop_event.is_set():
                    with self._active_lock:
                        total_busy = len(self._active_roles) + len(self._active_social) + len(self._active_tasks)
                        if akey in self._active_roles or (is_lead_r and not dual_lane and f"{role['name']}:bg" in self._active_roles) or (not is_fg_lead and total_busy >= limit):
                            break
                    if coalesce_s > 0 and batch_n > 1:
                        wait_rem = self.mailbox.peek_batch_wait(
                            role["name"], lead_name=lead_name, now=now_ts,
                            aging_promote_seconds=aging_s, coalesce_seconds=coalesce_s, max_letters=batch_n,
                            lane=ln,
                        )
                        if wait_rem is not None and wait_rem > 0:
                            break
                    spawn_lane = "bg" if (is_lead_r and dual_lane and ln == "bg") else "fg"
                    lt = self.mailbox.claim_next_batch(
                        role["name"], run_id=self.runner.next_run_id(),
                        max_letters=batch_n, max_chars=batch_c,
                        lead_name=lead_name, is_lead=is_lead_r,
                        allow_parallel_social=True,
                        aging_promote_seconds=aging_s,
                        relaxed_internal=relaxed,
                        lane=ln,
                        claimed_lane=(spawn_lane if is_lead_r else None),
                    )
                    if lt is None:
                        break
                    self._spawn_worker("letter", lt, role_name=role["name"], lane=spawn_lane)
                    if not lt.get("is_social"):
                        break

    def schedule_tasks(self):
        with self._active_lock:
            if self._pending_restart_keys:
                return
        limit = max_parallel(load_config(self.config_override))
        def _acq_task(t):
            return self.resources.try_acquire(
                f"task:{t['id']}", t.get("mutex_groups") or (), mode=t.get("mutex_mode", "exclusive"),
                owner_kind="task", label=t.get("title") or t["id"],
                gate=t.get("gate") or None, now=float(self.wall_clock()), track_wait=True,
            )
        def _rel_task(t):
            self.resources.release(f"task:{t['id']}")
        while not self.stop_event.is_set():
            with self._active_lock:
                if len(self._active_roles) + len(self._active_social) + len(self._active_tasks) >= limit:
                    break
            if (task := self.tasks.claim_next(run_id=self.runner.next_run_id(), acquire_fn=_acq_task, release_fn=_rel_task)) is None:
                break
            try:
                self._spawn_worker("task", task)
            except Exception:
                self.resources.release(f"task:{task['id']}")
                raise

    def _task_coalesce_groups(self):
        with self._active_lock:
            active_parents = {
                *(e["letter_id"] for e in self._active_roles.values() if e.get("letter_id")),
                *(e["letter_id"] for e in self._active_social.values() if e.get("letter_id")),
            }
        groups = {}
        for bid, owner_role, rt, proj, tasks in self.tasks.ready_batches(active_parent_letters=active_parents, mailbox=self.mailbox):
            tgt = self.roles.get_role(owner_role) or self.roles.get_lead()
            pid = next((t.get("parent_letter_id") for t in tasks if t.get("parent_letter_id")), None)
            parent_lt = self.mailbox.find_any(pid)[1] if pid else None
            eff_rt = None if tgt.get("lead") else rt
            anchor = _reply_anchor(parent_lt)
            akey = (anchor.get("reply_chat_id", ""), anchor.get("reply_to", ""), bool(anchor.get("reply_in_thread", False)), anchor.get("channel_tag", ""))
            gkey = (tgt["name"], eff_rt, akey)
            groups.setdefault(gkey, {"tgt": tgt, "eff_rt": eff_rt, "anchor": anchor, "items": []})["items"].append(
                {"bid": bid, "owner_role": owner_role, "proj": proj, "parent_lt": parent_lt, "tasks": tasks}
            )
        return groups

    def _next_task_coalesce_timeout(self, default=5.0):
        window_s = float(get_setting("tasks.batch_coalesce_seconds", 20, path=self.config_override) or 0)
        if window_s <= 0:
            return default
        if not self._flush_lock.acquire(blocking=False):
            return min(float(default), 0.5)
        try:
            from .envelope import classify_envelope_route
            now_ts = float(self.wall_clock())
            groups = self._task_coalesce_groups()
            if not groups:
                return default
            best = float(default)
            active_roles = {t.get("owner_role") for t in self.tasks.list_tasks(statuses=("queued", "running"))}
            for gkey, grp in groups.items():
                if grp["tgt"].get("lead"):
                    routes = [classify_envelope_route(t.get("envelope")) for it in grp["items"] for t in it["tasks"]]
                    if any(r == "fg" for r in routes) or all(r == "digest_only" for r in routes):
                        return 0.05
                if any(t.get("notify_each") or t.get("_streaming_batch") for it in grp["items"] for t in it["tasks"]):
                    return 0.05
                first_at = min(float(t.get("finished_at") or t.get("created") or now_ts) for it in grp["items"] for t in it["tasks"])
                last_flush = self._last_task_flush_at.get(gkey)
                recently = last_flush is not None and (now_ts - last_flush) < window_s
                busy = grp["tgt"]["name"] in active_roles or any(it["owner_role"] in active_roles for it in grp["items"])
                if (busy or (recently and grp["eff_rt"] != "user")) and (now_ts - first_at) < window_s:
                    rem = max(0.05, window_s - (now_ts - first_at))
                    if rem < best:
                        best = rem
            return best
        finally:
            self._flush_lock.release()

    def _ipc_lead_log(self, body, auth):
        if not auth.get("lead"):
            raise PermissionError("dudu lead log 仅允许主理或宿主机本人调用")
        from .envelope import append_daily_event
        raw_sum = body.get("summary")
        if not isinstance(raw_sum, str):
            raise ValueError("summary 须为字符串")
        summary = raw_sum.strip()
        if not summary or has_forbidden_char(summary, allow_cc=("\t", "\n", "\r")):
            raise ValueError("summary 须为不含控制字符的非空字符串")
        lead = self.roles.get_lead()
        lead_dir = self.roles.role_files(lead)[0].parent
        raw_src = body.get("source")
        if raw_src is not None and not isinstance(raw_src, str):
            raise ValueError("source 须为字符串")
        raw_todo = body.get("todo")
        if raw_todo is not None and not isinstance(raw_todo, str):
            raise ValueError("todo 须为字符串")
        source = (raw_src or "").strip() or (f"lead:{auth.get('lane') or 'fg'}" if not auth.get("is_owner") else "owner")
        todo = (raw_todo or "无").strip() or "无"
        raw_refs = body.get("refs")
        if raw_refs is None:
            raw_refs = ()
        elif not isinstance(raw_refs, (list, tuple)) or len(raw_refs) > 20:
            raise ValueError("refs 须为不超过 20 项的字符串数组")
        refs = []
        for rv in raw_refs:
            if not isinstance(rv, str):
                raise ValueError("refs 项须为字符串")
            s = rv.strip()
            if not s:
                continue
            if len(s) > 300 or "\0" in s or has_forbidden_char(s):
                raise ValueError(f"refs 项超长或含非法控制字符：{s[:40]!r}")
            refs.append(s)
        if auth.get("letter_id") and auth["letter_id"] not in refs and len(refs) < 20:
            refs.append(str(auth["letter_id"]))
        dst = append_daily_event(
            self.base, lead_dir,
            source=source, status="ok", summary=summary, todo=todo, refs=refs,
            ts=float(self.wall_clock()),
        )
        if auth.get("letter_id"):
            with self._active_lock:
                self._bg_logged_letters.add(str(auth["letter_id"]))
        return {"ok": True, "path": str(dst), "text": f"已记入当日事件摘要：{dst.name}"}

    def _ipc_lead_escalate(self, body, auth):
        if not auth.get("lead"):
            raise PermissionError("dudu lead escalate 仅允许主理后台道或宿主机本人调用")
        if not auth.get("is_owner") and auth.get("lane") != "bg":
            raise PermissionError("dudu lead escalate 仅允许主理后台道（lane=bg）调用；前台道请直接回复老板")
        from .envelope import append_daily_event, make_safe_envelope
        raw_sum = body.get("summary")
        raw_msg = body.get("message")
        raw_title_in = body.get("title")
        if not isinstance(raw_sum, str) or not isinstance(raw_msg, str):
            raise ValueError("summary 与 message 须为字符串")
        if raw_title_in is not None and not isinstance(raw_title_in, str):
            raise ValueError("title 须为字符串")
        summary = raw_sum.strip()
        message = raw_msg.strip()
        if not summary or has_forbidden_char(summary, allow_cc=("\t", "\n", "\r")):
            raise ValueError("summary 须为不含控制字符的非空字符串")
        if not message or len(message) > 8000 or has_forbidden_char(message, allow_cc=("\t", "\n", "\r")):
            raise ValueError("升级详情 message 须为 1–8000 字符且不含非法控制字符")
        raw_title = (raw_title_in or "").strip()
        if raw_title and (len(raw_title) > 80 or has_forbidden_char(raw_title)):
            raise ValueError("title 须为不超过 80 字且不含控制字符的字符串")
        raw_refs = body.get("refs")
        if raw_refs is None:
            raw_refs = ()
        elif not isinstance(raw_refs, (list, tuple)) or len(raw_refs) > 20:
            raise ValueError("refs 须为不超过 20 项的数组")
        refs = []
        for rv in raw_refs:
            if not isinstance(rv, str):
                raise ValueError("refs 项须为字符串")
            s = rv.strip()
            if not s:
                continue
            if len(s) > 300 or "\0" in s or has_forbidden_char(s):
                raise ValueError(f"refs 项超长或含非法控制字符：{s[:40]!r}")
            refs.append(s)
        if not auth.get("is_owner"):
            rkey = str(auth.get("letter_id") or auth.get("run_id") or "bg")
            with self._active_lock:
                if len(self._lead_escalate_counts) > 2048:
                    for old_k in list(self._lead_escalate_counts)[:512]:
                        self._lead_escalate_counts.pop(old_k, None)
                cnt = int(self._lead_escalate_counts.get(rkey) or 0) + 1
                if cnt > MAX_LEAD_ESCALATE_PER_RUN:
                    raise PermissionError(f"本轮后台道升级前台次数已达上限（{MAX_LEAD_ESCALATE_PER_RUN} 次）")
                self._lead_escalate_counts[rkey] = cnt
        lead = self.roles.get_lead()
        lead_dir = self.roles.role_files(lead)[0].parent
        if auth.get("letter_id") and auth["letter_id"] not in refs and len(refs) < 20:
            refs.append(str(auth["letter_id"]))
        env = make_safe_envelope(status="ok", needs_lead=False, needs_owner=True, summary=summary, refs=refs)
        proj = self.projects.resolve_project_id(body.get("project")) if body.get("project") else auth.get("project")
        title = (raw_title or summary[:40]).strip()[:80]
        src = f"{lead['name']}:bg" if auth.get("lane") == "bg" else str(auth.get("role") or lead["name"])
        lt = self.mailbox.enqueue(
            lead["name"], message, sender=src, project=proj, title=title,
            kind="escalation", priority="high", report_to="user", lane="fg",
            envelope=env, from_lead=True,
        )
        append_daily_event(
            self.base, lead_dir,
            source=f"{src}:escalate", status="ok", summary=f"已升级前台：{summary}",
            todo="前台通知老板", refs=[*refs, lt["id"]], ts=float(self.wall_clock()),
        )
        if auth.get("letter_id"):
            with self._active_lock:
                self._bg_logged_letters.add(str(auth["letter_id"]))
        self.wake()
        return {"ok": True, "letter": lt, "text": f"已升级至前台道（{lt['id']}）"}

    def _ipc_task_finish(self, body, auth):
        if not auth.get("is_task") or not auth.get("task_id"):
            raise PermissionError("dudu task finish 仅允许一次性任务会话调用")
        from .envelope import validate_envelope
        env, err = validate_envelope(body.get("envelope"))
        if env is None:
            raise ValueError(f"回执信封无效：{err}")
        updated = self.tasks.set_envelope(auth["task_id"], env, source="task_finish")
        if updated is None:
            raise ValueError(f"未找到任务：{auth['task_id']}")
        logging.info(
            "任务登记结构化回执信封：task=%s，status=%s，needs_lead=%s，needs_owner=%s",
            auth["task_id"], env["status"], env["needs_lead"], env["needs_owner"],
        )
        return {"task_id": auth["task_id"], "envelope": env, "text": f"已记录任务 {auth['task_id']} 收尾信封（status={env['status']}，needs_lead={env['needs_lead']}，needs_owner={env['needs_owner']}）。"}

    def flush_task_batches(self, *, force=False):
        with self._flush_lock:
            from .envelope import append_daily_event, classify_envelope_route, make_safe_envelope, validate_envelope
            window_s = 0.0 if force else float(get_setting("tasks.batch_coalesce_seconds", 20, path=self.config_override) or 0)
            now_ts = float(self.wall_clock())
            stale_cut = now_ts - max(window_s * 4.0, 300.0)
            self._last_task_flush_at = {k: ts for k, ts in self._last_task_flush_at.items() if ts >= stale_cut}
            groups = self._task_coalesce_groups()
            if not groups:
                return
            active_roles = {t.get("owner_role") for t in self.tasks.list_tasks(statuses=("queued", "running"))}

            def _cleanup_flushed_items(items_list):
                task_tmp_root = Path(f"/private/tmp/dudu-task-{os.getuid()}")
                troot_safe = _is_safe_owned_dir(task_tmp_root)
                for it in items_list:
                    self.tasks.mark_batch_notified(it["bid"], task_ids=[t["id"] for t in it["tasks"] if t.get("id")])
                    for t in it["tasks"]:
                        if t.get("worktree"):
                            if not t.get("commit") and not t.get("commits"):
                                remove_worktree(t.get("repo"), t["worktree"], branch=t.get("branch"))
                        if not troot_safe:
                            continue
                        tid = str(t.get("id") or "").strip()
                        if re.fullmatch(r"t-[A-Za-z0-9-]+", tid):
                            expected = task_tmp_root / tid
                            for td in {str(t.get("scratch_dir") or ""), str(t.get("work_dir") or "")}:
                                if not td or has_forbidden_char(td):
                                    continue
                                try:
                                    cand = Path(td)
                                    if not cand.is_absolute() or ".." in cand.parts:
                                        continue
                                    if cand.parent != task_tmp_root or cand.name != tid:
                                        continue
                                    if not _is_safe_owned_dir(cand):
                                        continue
                                    if resolved(cand) != resolved(expected):
                                        continue
                                except (OSError, ValueError):
                                    continue
                                shutil.rmtree(cand, ignore_errors=True)

            def _agg_env(items_list, *, route):
                envs = []
                refs = []
                for it in items_list:
                    for t in it["tasks"]:
                        v, _ = validate_envelope(t.get("envelope"))
                        if v is not None:
                            envs.append(v)
                            refs.extend(v.get("refs") or ())
                        else:
                            refs.append(str(t.get("id") or ""))
                if len(envs) == 1 and sum(len(it["tasks"]) for it in items_list) == 1:
                    return envs[0]
                non_ok = next((e["status"] for e in envs if e["status"] != "ok"), "ok")
                cnt = sum(len(it["tasks"]) for it in items_list)
                return make_safe_envelope(
                    status=non_ok,
                    needs_lead=(route == "bg"),
                    needs_owner=(route == "fg"),
                    summary=f"合并 {cnt} 项任务回执（去向：{route}）",
                    refs=list(dict.fromkeys(r for r in refs if r))[:20],
                )

            def _enqueue_group_items(tgt, eff_rt, anchor, items_list, *, route_label, lane=None, prio=None, env=None):
                body = format_multi_batch_summary([(it["bid"], it["tasks"]) for it in items_list])
                proj = next((it["proj"] for it in items_list if it.get("proj")), None)
                title = next((it["parent_lt"].get("title") for it in items_list if isinstance(it.get("parent_lt"), dict) and it["parent_lt"].get("title")), None)
                all_tids = sorted(t["id"] for it in items_list for t in it["tasks"] if t.get("id"))
                is_stream = any(t.get("notify_each") or t.get("_streaming_batch") for it in items_list for t in it["tasks"])
                tid_dig = hashlib.sha256(json.dumps(all_tids, ensure_ascii=False).encode("utf-8")).hexdigest()[:16]
                if is_stream or route_label:
                    sfx = f":{route_label}" if route_label else ""
                    ek = f"task-batch-part{sfx}:{items_list[0]['bid']}:{tid_dig}" if len(items_list) == 1 else f"task-batches-part{sfx}:{tid_dig}"
                else:
                    ek = (
                        f"task-batch:{items_list[0]['bid']}" if len(items_list) == 1
                        else "task-batches:" + hashlib.sha256(json.dumps(sorted(it["bid"] for it in items_list), ensure_ascii=False).encode("utf-8")).hexdigest()[:16]
                    )
                self.mailbox.enqueue(
                    tgt["name"], body, sender="system", project=proj, title=title,
                    kind="task_summary", report_to=eff_rt, priority=prio, lane=lane, envelope=env,
                    event_key=ek, **anchor,
                )

            for gkey, grp in groups.items():
                items = grp["items"]
                tgt, eff_rt, anchor = grp["tgt"], grp["eff_rt"], grp["anchor"]
                if tgt.get("lead"):
                    lead_dir = self.roles.role_files(tgt)[0].parent
                    digest_items, fg_items, bg_items = [], [], []
                    for it in items:
                        d_ts, f_ts, b_ts = [], [], []
                        for t in it["tasks"]:
                            r = classify_envelope_route(t.get("envelope"))
                            if r == "digest_only":
                                d_ts.append(t)
                            elif r == "fg":
                                f_ts.append(t)
                            else:
                                b_ts.append(t)
                        if d_ts:
                            digest_items.append({**it, "tasks": d_ts})
                        if f_ts:
                            fg_items.append({**it, "tasks": f_ts})
                        if b_ts:
                            bg_items.append({**it, "tasks": b_ts})
                    if digest_items:
                        d_ids = []
                        for it in digest_items:
                            for t in it["tasks"]:
                                v_env, _ = validate_envelope(t.get("envelope"))
                                append_daily_event(
                                    self.base, lead_dir,
                                    source=f"task:{t.get('routine_id') or t['id']}",
                                    status=(v_env or {}).get("status", "ok"),
                                    summary=(v_env or {}).get("summary", f"任务 {t['id']} 静默完成"),
                                    todo="无",
                                    refs=(v_env or {}).get("refs") or (t["id"],),
                                    ts=now_ts,
                                )
                                d_ids.append(t["id"])
                        logging.info("任务按回执信封静默记账（未唤醒 %s）：%s", tgt["name"], ",".join(d_ids))
                        _cleanup_flushed_items(digest_items)
                    if fg_items:
                        _enqueue_group_items(
                            tgt, eff_rt, anchor, fg_items, route_label="fg",
                            lane="fg", prio="high", env=_agg_env(fg_items, route="fg"),
                        )
                        _cleanup_flushed_items(fg_items)
                        self.wake()
                    if bg_items:
                        is_stream = any(t.get("notify_each") or t.get("_streaming_batch") for it in bg_items for t in it["tasks"])
                        first_at = min(float(t.get("finished_at") or t.get("created") or now_ts) for it in bg_items for t in it["tasks"])
                        last_flush = self._last_task_flush_at.get(gkey)
                        recently = last_flush is not None and (now_ts - last_flush) < window_s
                        busy = tgt["name"] in active_roles or any(it["owner_role"] in active_roles for it in bg_items)
                        if is_stream or window_s <= 0 or not (busy or (recently and eff_rt != "user")) or (now_ts - first_at) >= window_s:
                            _enqueue_group_items(
                                tgt, eff_rt, anchor, bg_items, route_label="bg" if (digest_items or fg_items) else "",
                                lane="bg", prio=None, env=_agg_env(bg_items, route="bg"),
                            )
                            _cleanup_flushed_items(bg_items)
                            self._last_task_flush_at[gkey] = now_ts
                            self.wake()
                    continue
                is_stream = any(t.get("notify_each") or t.get("_streaming_batch") for it in items for t in it["tasks"])
                first_at = min(float(t.get("finished_at") or t.get("created") or now_ts) for it in items for t in it["tasks"])
                last_flush = self._last_task_flush_at.get(gkey)
                recently = last_flush is not None and (now_ts - last_flush) < window_s
                busy = tgt["name"] in active_roles or any(it["owner_role"] in active_roles for it in items)
                if not is_stream and window_s > 0 and (busy or (recently and eff_rt != "user")) and (now_ts - first_at) < window_s:
                    continue
                _enqueue_group_items(tgt, eff_rt, anchor, items, route_label="")
                _cleanup_flushed_items(items)
                self._last_task_flush_at[gkey] = now_ts
                self.wake()

    def _project_label(self, proj_id):
        pid = str(proj_id or "").strip()
        if not pid:
            return ""
        p = self.projects.get_project(pid)
        return p["name"] if (p and p.get("name")) else pid

    def _send_anchored(self, key, anchor, text):
        if anchor and anchor.get("reply_to"):
            return self.feishu.send_reply(key, anchor.get("reply_chat_id") or "", anchor["reply_to"], text, reply_in_thread=bool(anchor.get("reply_in_thread", True)))
        return self.feishu.send(key, text)

    def _send_letter_reply(self, lt, text):
        key = f"reply-{lt['id']}"
        if lt.get("reply_to"):
            return self.feishu.send_reply_md(key, lt.get("reply_chat_id") or "", lt["reply_to"], text, reply_in_thread=bool(lt.get("reply_in_thread", True)))
        return self.feishu.send_md(key, text)

    def _letter_has_pending_tasks(self, letter_id, owner_role):
        if not letter_id:
            return False
        return any(
            t.get("parent_letter_id") == letter_id
            for t in self.tasks.list_tasks(statuses=("queued", "running"), owner_role=owner_role)
        )

    def _sign_reply(self, rn, lt, outcome, text, *, action_tag="", meta_topic="", include_spoken_preview=True, has_pending_children=False):
        cfg = load_config(self.config_override)
        ro = self.roles.get_role(rn) or {}
        if not action_tag:
            action_tag, parsed_topic, body_clean = _parse_meta_and_classify(text)
            if not meta_topic:
                meta_topic = parsed_topic
        else:
            body_clean = str(text or "").strip()
        raw_eff = outcome.get("effort") if outcome.get("effort") not in (None, "") else (ro.get("effort") or "")
        tail = format_model_tail(
            outcome.get("backend") or ro.get("backend") or "",
            outcome.get("model") or ro.get("model") or "",
            raw_eff,
            cfg=cfg,
        )
        src = str(lt.get("from") or "").strip() if isinstance(lt, dict) else ""
        role_label = (
            f"{rn}←{src}"
            if (outcome.get("lead") and lt.get("kind") == "result" and src and src not in (rn, "user", "system"))
            else rn
        )
        topic_label = (
            self._project_label(lt.get("project"))
            or str(meta_topic or "").strip()
            or _derive_short_topic((lt.get("title") if isinstance(lt, dict) else None) or (lt.get("text") if isinstance(lt, dict) else None) or body_clean)
        )
        ch_tag, orig_q = "", ""
        if isinstance(lt, dict) and not lt.get("is_social"):
            ch_tag = sanitize_line(lt.get("channel_tag") or "", 24).replace("】", "").replace("【", "").replace("｜", "").replace("|", "").strip()
            orig_q = sanitize_line(lt.get("origin_query") or "", 200)
        head_action = f"{ch_tag}·{action_tag}" if ch_tag else action_tag
        header = f"【{head_action}｜{topic_label}｜{role_label}】"
        body_part = body_clean or "已处理完毕。"
        quote_lines = []
        if ch_tag and orig_q:
            quote_lines.append(f"> 语音原话：{orig_q}")
        if ch_tag and include_spoken_preview and outcome.get("ok", True):
            ref_ts = (_safe_pos_ts(lt.get("origin_created")) or _safe_pos_ts(lt.get("created")) or 0.0) if isinstance(lt, dict) else 0.0
            pending_aprs = [
                apr for apr in self.tools.list_approvals(statuses=("pending",))
                if (ts := _safe_created_ts(apr)) is not None and ts >= ref_ts - 1.0
            ]
            if not (has_pending_children and action_tag not in ("需决策", "待审批") and not pending_aprs):
                spoken = humanize_for_voice(body_part, pending_approvals=pending_aprs, action_tag=action_tag)["spoken"]
                if should_include_spoken_preview(body_part, spoken, has_pending_approvals=bool(pending_aprs)):
                    quote_lines.append(f"> 耳机播报：{spoken}")
        content = ("\n".join(quote_lines) + "\n\n" + body_part) if quote_lines else body_part
        return f"{header}\n{content}\n\n— {tail}" if tail else f"{header}\n{content}"

    def _deliver_outcome(self, outcome):
        if outcome.get("kind") == "task":
            tid = outcome["task"]["id"]
            with self._active_lock:
                self._active_tasks.pop(tid, None)
            self.resources.release(f"task:{tid}")
            return
        rn = outcome["role"]
        lt = outcome["letter"]
        is_bg_lead = bool(outcome.get("lead") and outcome.get("lane") == "bg")
        active_key = f"{rn}:bg" if is_bg_lead else rn
        with self._active_lock:
            if lt.get("is_social"):
                self._active_social.pop(lt["id"], None)
            elif (cur := self._active_roles.get(active_key)) and cur.get("letter_id") == lt["id"]:
                self._active_roles.pop(active_key, None)
            explicit_targets = {t for lid, t in self._explicit_deliveries if lid == lt["id"]}
            if explicit_targets:
                self._explicit_deliveries = {pair for pair in self._explicit_deliveries if pair[0] != lt["id"]}
            was_bg_logged = lt["id"] in self._bg_logged_letters
            self._bg_logged_letters.discard(lt["id"])
            self._lead_escalate_counts.pop(str(lt["id"]), None)
            for _rid in (lt.get("runs") or ()):
                self._lead_escalate_counts.pop(str(_rid), None)
        if outcome.get("aborted") or outcome.get("cancelled"):
            return
        if is_bg_lead:
            from .envelope import append_daily_event
            if (not was_bg_logged) or (not outcome.get("ok")):
                raw_bg = outcome.get("text") if outcome.get("ok") else (outcome.get("error") or "后台道执行失败")
                clean_bg = clean_protocol_residue(raw_bg) or raw_bg.strip()
                first_ln = next((x.strip() for x in clean_bg.splitlines() if x.strip()), "") or ("后台处理完成" if outcome.get("ok") else "后台道执行失败")
                lead_obj = self.roles.get_role(rn) or self.roles.get_lead()
                lead_dir = self.roles.role_files(lead_obj)[0].parent
                append_daily_event(
                    self.base, lead_dir,
                    source=f"lead:bg:{lt.get('kind') or 'task'}",
                    status=("ok" if outcome.get("ok") else "failed"),
                    summary=first_ln[:200],
                    todo=("需核查后台道失败" if not outcome.get("ok") else "无"),
                    refs=[lt["id"]],
                    ts=float(self.wall_clock()),
                )
            logging.info("后台道完成（不自动发飞书）：角色=%s，信件=%s，ok=%s，已显式记账=%s", rn, lt["id"], outcome.get("ok"), was_bg_logged)
            return
        raw = outcome.get("text") if outcome.get("ok") else (outcome.get("error") or "执行失败")
        cleaned = clean_protocol_residue(raw) or raw.strip()
        if lt.get("is_social"):
            if not outcome.get("ok"):
                err_cid = str(lt.get("reply_chat_id") or "").strip()
                err_chat = str((lt.get("social_policy") or {}).get("chat_name") or "").strip() or (self.feishu.resolve_chat_name(err_cid) if err_cid else "")
                self.feishu.send(
                    f"social-err-{lt['id']}",
                    f"【纯告知｜{err_chat or '普通群'}｜{rn}】\n【普通群未回复】群「{err_chat}」中「{rn}」处理失败，已拦截不外发：{outcome.get('error') or '未知错误'}",
                )
                return
            if _is_no_reply(cleaned):
                logging.info("普通群消息决定静默不回复（角色=%s，信件=%s）", rn, lt["id"])
                return
            spol = lt.get("social_policy") if isinstance(lt.get("social_policy"), dict) else {}
            cid = str(lt.get("reply_chat_id") or spol.get("chat_id") or "").strip()
            sid = str(spol.get("sender_id") or "").strip()
            is_bot_sender = bool(spol.get("sender_is_bot", False))
            if is_bot_sender and cid and sid and self._bot_loop_blocked(cid, sid):
                logging.info("普通群二阶外发因外部机器人熔断跳过（群=%s，发送者=%s）", cid, sid)
                return
            clean_txt, meme_q = _extract_social_meme(cleaned)
            allow_img = bool(
                meme_q and cid and lt.get("reply_to") and spol.get("social_trigger") != "owner" and not spol.get("serious_mode")
            ) and self._consume_social_meme_quota(
                cid, meme_mode=spol.get("meme_mode", "low"),
                has_inbound_media=bool(spol.get("has_inbound_media")),
                inbound_text=spol.get("inbound_text_raw", ""),
            )
            sent_any = False
            if clean_txt:
                out_txt = clean_txt if lt.get("hide_signature") else self._sign_reply(rn, lt, outcome, clean_txt)
                out_txt = render_feishu_mentions(out_txt, self.feishu.get_chat_member_map(cid))
                self._send_letter_reply(lt, out_txt)
                sent_any = True
                if not allow_img and cid:
                    self._note_social_text_reply(cid)
            if allow_img:
                self._dispatch_social_meme(
                    key=f"social-{lt['id']}", cid=cid, mid=lt["reply_to"],
                    meme_query=meme_q, role_name=rn, cfg=load_config(self.config_override),
                    reply_in_thread=bool(lt.get("reply_in_thread", False)),
                )
                sent_any = True
            if is_bot_sender and cid and sid and sent_any:
                self._note_bot_reply_sent(cid, sid)
            return
        batched = list(lt.get("batched_letters") or ())
        is_batched = len(batched) > 1
        is_result_lt = (lt.get("kind") == "result") or (is_batched and any(x.get("kind") == "result" for x in batched))
        pending_children = self._letter_has_pending_tasks(lt["id"], rn)
        has_children = pending_children or (bool(explicit_targets) and bool(outcome.get("lead")))
        action_tag, meta_topic, body_clean = _parse_meta_and_classify(
            cleaned,
            has_pending_children=has_children,
            is_result_letter=is_result_lt,
        )
        if _is_no_reply(body_clean):
            if lt.get("from") != "user":
                logging.info("角色内部信件决定静默消化（角色=%s，信件=%s，来源=%s）", rn, lt["id"], lt.get("from"))
                return
            body_clean = "已收到并处理完毕。"
            action_tag = "纯告知" if pending_children else "已交付"
        any_children = pending_children or bool(explicit_targets)
        batched_chats = {str(it.get("reply_chat_id") or "").strip() for it in batched}
        is_user_dm_batch = is_batched and (
            bool(lt.get("user_dm_batch"))
            or (
                len(batched_chats) == 1
                and "" not in batched_chats
                and all(
                    it.get("from") == "user"
                    and not it.get("is_team")
                    and not it.get("reply_in_thread")
                    and not it.get("channel_tag")
                    and not it.get("is_social")
                    and it.get("kind") != "social"
                    for it in batched
                )
            )
        )
        if is_user_dm_batch:
            unique_anchors = {
                (str(it.get("reply_chat_id") or "").strip(), str(it.get("reply_to") or "").strip(), bool(it.get("reply_in_thread", False)))
                for it in batched
            }
            if len(unique_anchors) == 1 and lt.get("reply_to"):
                self._send_letter_reply(lt, self._sign_reply(rn, lt, outcome, body_clean, action_tag=action_tag, meta_topic=meta_topic, has_pending_children=any_children))
            else:
                unquoted_lt = dict(lt, reply_to="", reply_chat_id="", reply_in_thread=False, is_team=False)
                self.feishu.send_md(
                    f"reply-{lt['id']}",
                    self._sign_reply(rn, unquoted_lt, outcome, body_clean, action_tag=action_tag, meta_topic=meta_topic, has_pending_children=any_children),
                )
            return
        if outcome.get("lead"):
            if is_batched:
                valid_ids = [str(it.get("id") or "") for it in batched if it.get("id")]
                seg_replies = _extract_batch_letter_replies(cleaned, valid_ids) if outcome.get("ok") else {}
                if seg_replies:
                    for it in batched:
                        it_id = str(it.get("id") or "")
                        if it_id not in seg_replies:
                            logging.warning("主理合并批次分段回传遗漏信件 %s（主信=%s），按原归属发兜底通知", it_id, lt["id"])
                            fb_body = f"本批合并处理结果未单独包含信件 {it_id} 的分段结论，为防跨事项串话题，请核查主信件 {lt['id']} 或按需重试。"
                            self._send_letter_reply(
                                it,
                                self._sign_reply(rn, it, outcome, fb_body, action_tag="纯告知", meta_topic=it.get("title") or "", has_pending_children=any_children),
                            )
                            continue
                        it_act, it_topic, it_body = _parse_meta_and_classify(
                            seg_replies[it_id],
                            has_pending_children=(pending_children and it_id == lt["id"]),
                            is_result_letter=(it.get("kind") == "result"),
                        )
                        if _is_no_reply(it_body):
                            continue
                        self._send_letter_reply(
                            it,
                            self._sign_reply(rn, it, outcome, it_body, action_tag=it_act, meta_topic=it_topic, has_pending_children=(any_children and it_id == lt["id"])),
                        )
                    return
                lead_anchors = {
                    (
                        str(it.get("reply_chat_id") or "").strip(),
                        str(it.get("reply_to") or "").strip(),
                        bool(it.get("reply_in_thread", False)),
                        bool(it.get("is_team", False)),
                    )
                    for it in batched
                }
                if len(lead_anchors) > 1:
                    if any(bool(it.get("is_team")) for it in batched):
                        for anc_it in batched:
                            warn_body = f"本批合并处理结果未按信件编号分段，为防跨群话题串台，已暂缓自动回传混合正文，请核查主信件 {lt['id']}。"
                            self._send_letter_reply(
                                anc_it,
                                self._sign_reply(rn, anc_it, outcome, warn_body, action_tag="纯告知", meta_topic=anc_it.get("title") or "", has_pending_children=any_children),
                            )
                        return
                    unquoted_lt = dict(lt, reply_to="", reply_chat_id="", reply_in_thread=False, is_team=False)
                    self.feishu.send_md(
                        f"reply-{lt['id']}",
                        self._sign_reply(rn, unquoted_lt, outcome, body_clean, action_tag=action_tag, meta_topic=meta_topic, has_pending_children=any_children),
                    )
                    return
            self._send_letter_reply(lt, self._sign_reply(rn, lt, outcome, body_clean, action_tag=action_tag, meta_topic=meta_topic, has_pending_children=any_children))
            return
        if is_batched:
            valid_ids = [str(it.get("id") or "") for it in batched if it.get("id")]
            seg_replies = _extract_batch_letter_replies(cleaned, valid_ids) if outcome.get("ok") else {}
            if seg_replies:
                for it in batched:
                    it_id = str(it.get("id") or "")
                    it_rt = str(it.get("reply_target") or "").strip()
                    if not it_rt:
                        continue
                    if it_id not in seg_replies:
                        logging.warning("合并批次分段回传遗漏信件 %s，按原归属 %s 发兜底通知（角色=%s，主信=%s）", it_id, it_rt, rn, lt["id"])
                        fb_body = f"本批合并处理结果未单独包含信件 {it_id} 的分段结论，为防跨事项串话题，请核查主信件 {lt['id']} 或按需重试。"
                        if it_rt == "user":
                            self._send_letter_reply(it, self._sign_reply(rn, it, outcome, fb_body, action_tag="纯告知", meta_topic=it.get("title") or "", has_pending_children=any_children))
                        else:
                            tgt = self.roles.get_role(it_rt) or self.roles.get_lead()
                            self.mailbox.enqueue(
                                tgt["name"], f"【{rn} 批次待核对】（原信件：{it_id}）\n\n{fb_body}", sender=rn,
                                project=it.get("project"),
                                title=it.get("title"),
                                kind="result",
                                report_to=None if tgt.get("lead") else self.roles.get_lead()["name"],
                                **_reply_anchor(it),
                            )
                        continue
                    it_act, it_topic, it_body = _parse_meta_and_classify(
                        seg_replies[it_id], has_pending_children=(pending_children and it_id == lt["id"]), is_result_letter=(it.get("kind") == "result")
                    )
                    if _is_no_reply(it_body):
                        continue
                    if it_rt == "user":
                        if it.get("kind") == "task_summary" and pending_children and it_id == lt["id"] and outcome.get("ok") and it_act != "需决策":
                            continue
                        self._send_letter_reply(it, self._sign_reply(rn, it, outcome, it_body, action_tag=it_act, meta_topic=it_topic, has_pending_children=(any_children and it_id == lt["id"])))
                        continue
                    tgt = self.roles.get_role(it_rt) or self.roles.get_lead()
                    if tgt["name"] in explicit_targets and it_id == lt["id"]:
                        continue
                    if pending_children and it_id == lt["id"] and outcome.get("ok") and it_act != "需决策":
                        continue
                    self.mailbox.enqueue(
                        tgt["name"], f"【{rn} 交付结果】（原信件：{it_id}）\n\n{it_body}", sender=rn,
                        project=it.get("project"),
                        title=it_topic or it.get("title"),
                        kind="result",
                        report_to=None if tgt.get("lead") else self.roles.get_lead()["name"],
                        **_reply_anchor(it),
                    )
                return
            routed_items = [it for it in batched if str(it.get("reply_target") or "").strip()]
            if not routed_items:
                return
            route_groups = {}
            for it in routed_items:
                rkey = (
                    str(it["reply_target"]).strip(),
                    str(it.get("reply_chat_id") or "").strip(),
                    str(it.get("reply_to") or "").strip(),
                    bool(it.get("reply_in_thread", False)),
                    bool(it.get("is_team", False)),
                )
                route_groups.setdefault(rkey, []).append(it)
            if len(route_groups) > 1:
                if not outcome.get("ok"):
                    for rkey, grp_items in route_groups.items():
                        it_rt = rkey[0]
                        anc_it = grp_items[0]
                        c_ids = ", ".join(str(x.get("id") or "") for x in grp_items if x.get("id")) or lt["id"]
                        if it_rt == "user":
                            self._send_letter_reply(anc_it, self._sign_reply(rn, anc_it, outcome, body_clean, action_tag=action_tag, meta_topic=meta_topic, has_pending_children=any_children))
                        else:
                            tgt = self.roles.get_role(it_rt) or self.roles.get_lead()
                            self.mailbox.enqueue(
                                tgt["name"], f"【{rn} 交付结果】（原信件：{c_ids}）\n\n{body_clean}", sender=rn,
                                project=anc_it.get("project"),
                                title=meta_topic or anc_it.get("title"),
                                kind="result",
                                report_to=None if tgt.get("lead") else self.roles.get_lead()["name"],
                                **_reply_anchor(anc_it),
                            )
                    return
                logging.warning(
                    "合并批次含 %d 个不同回传归属且模型未分段，逐归属发中性待核对通知防串话题（角色=%s，主信=%s）",
                    len(route_groups), rn, lt["id"],
                )
                for rkey, grp_items in route_groups.items():
                    it_rt = rkey[0]
                    anc_it = grp_items[0]
                    c_ids = ", ".join(str(x.get("id") or "") for x in grp_items if x.get("id")) or lt["id"]
                    warn_body = f"本批合并处理结果未按信件编号分段，为防跨事项串话题，已暂缓自动回传混合正文，请核查原信件 {lt['id']}。"
                    if it_rt == "user":
                        self._send_letter_reply(anc_it, self._sign_reply(rn, anc_it, outcome, warn_body, action_tag="纯告知", meta_topic=anc_it.get("title") or "", has_pending_children=any_children))
                    else:
                        tgt = self.roles.get_role(it_rt) or self.roles.get_lead()
                        self.mailbox.enqueue(
                            tgt["name"], f"【{rn} 批次待核对】（原信件：{c_ids}）\n\n{warn_body}", sender=rn,
                            project=anc_it.get("project"),
                            title=anc_it.get("title"),
                            kind="result",
                            report_to=None if tgt.get("lead") else self.roles.get_lead()["name"],
                            **_reply_anchor(anc_it),
                        )
                return
            chosen_items = routed_items
            anchor_item = chosen_items[0]
            reply_target = str(anchor_item["reply_target"]).strip()
            anchor_src = anchor_item
            covered_ids = ", ".join(str(it.get("id") or "") for it in chosen_items if it.get("id")) or lt["id"]
        else:
            if lt.get("kind") == "routine" and not lt.get("report_to"):
                return
            reply_target = lt.get("report_to") if lt.get("kind") in ("result", "task_summary", "job_result") else lt.get("from")
            anchor_src = lt
            covered_ids = lt["id"]
        if not reply_target:
            return
        if reply_target == "user":
            if lt.get("kind") == "task_summary" and pending_children and outcome.get("ok") and action_tag != "需决策":
                logging.info("直呼部门内部自审中间轮次静默续跑（角色=%s，信件=%s）", rn, lt["id"])
                return
            self._send_letter_reply(anchor_src, self._sign_reply(rn, anchor_src, outcome, body_clean, action_tag=action_tag, meta_topic=meta_topic, has_pending_children=any_children))
            return
        tgt = self.roles.get_role(reply_target) or self.roles.get_lead()
        if tgt["name"] in explicit_targets:
            logging.info("角色已显式投递至 %s，跳过退出自动二次交付（角色=%s，信件=%s）", tgt["name"], rn, lt["id"])
            return
        if pending_children and outcome.get("ok") and action_tag != "需决策":
            logging.info("部门子任务会话尚未全部结束，等待汇总后统一交回 %s（角色=%s，信件=%s）", tgt["name"], rn, lt["id"])
            return
        eff_title = meta_topic or anchor_src.get("title") or lt.get("title")
        self.mailbox.enqueue(tgt["name"], f"【{rn} 交付结果】（原信件：{covered_ids}）\n\n{body_clean}", sender=rn,
                             project=anchor_src.get("project") or lt.get("project"), title=eff_title, kind="result",
                             report_to=None if tgt.get("lead") else self.roles.get_lead()["name"], **_reply_anchor(anchor_src))

    def drain_completions(self):
        while True:
            try:
                self._deliver_outcome(self.completed_queue.get_nowait())
            except queue.Empty:
                return

    def _schedule_idle_restart(self, keys):
        with self._active_lock:
            for k in keys or ():
                if k not in self._pending_restart_keys:
                    self._pending_restart_keys.append(k)
        self.wake()

    def _maybe_restart_when_idle(self):
        with self._active_lock:
            if not self._pending_restart_keys:
                return False
            self._outward_threads = [t for t in self._outward_threads if t.is_alive()]
            busy, keys = bool(self._active_roles or self._active_social or self._active_tasks or self._outward_threads), list(self._pending_restart_keys)
        if busy or self.routines.has_active_commands() or self.tools.has_active_calls():
            return False
        self.feishu.wait_outbox(timeout=2.0)
        logging.info("配置项（%s）需重启生效，内核当前空闲，准备优雅退出以由 launchd 自动拉起", ", ".join(keys))
        self.restart_requested = True
        self.stop_event.set()
        self.wake()
        return True

    def step(self):
        self._start_takeovers()
        for msg in self.feishu.step_receive():
            self.route_inbound(msg)
        if hasattr(self.feishu, "step_receive_card_actions"):
            for act in self.feishu.step_receive_card_actions():
                self.route_card_action(act)
        with self._active_lock:
            restarting = bool(self._pending_restart_keys)
        if not restarting:
            self.jobs.step(now=float(self.wall_clock()))
            self.routines.step(now=float(self.wall_clock()))
        self.drain_completions()
        self.flush_task_batches()
        self.schedule_mailboxes()
        self.schedule_tasks()
        self.feishu.flush_outbox()
        if (now_ts := float(self.wall_clock())) - self._last_artifact_prune_at >= 3600.0:
            self.prune_runtime_artifacts(now=now_ts)
        self._maybe_restart_when_idle()

    def serve_forever(self):
        prior = {}
        if threading.current_thread() is threading.main_thread():
            def _sig(_s, _f):
                self.stop_event.set()
                self.wake()
            for sig in (signal.SIGINT, signal.SIGTERM):
                prior[sig] = signal.signal(sig, _sig)
        self.start()
        try:
            while not self.stop_event.is_set():
                self.wake_event.clear()
                self.step()
                self.wake_event.wait(timeout=min(
                    self._next_task_coalesce_timeout(5.0),
                    self._next_mailbox_coalesce_timeout(5.0),
                    self.jobs.next_timer_timeout(5.0),
                ))
        finally:
            self.stop()
            for sig, prev in prior.items():
                signal.signal(sig, prev)
