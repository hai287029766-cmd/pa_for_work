#!/usr/bin/env python3
"""以本人身份发飞书消息独立插件：通讯录精准解析、30 天幂等去重、缺权限引导与 R9 授权接入。"""
import argparse
import copy
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dudu_core.config import get_setting  # noqa: E402
from dudu_core.feishu import IM_PATH, Lark, resolve_lark_cli  # noqa: E402
from dudu_core.paths import (  # noqa: E402
    atomic_json, file_lock, fmt_bj, has_forbidden_char, read_json, state_dir,
)
from plugins.common import PluginError, load_plugin_config, plugin_state_dir, scrub_text  # noqa: E402

SEND_SCOPE = "im:message.send_as_user"
CONTACT_SEARCH_SCOPE = "contact:user:search"
IM_MESSAGE_SCOPE = "im:message"
ALL_USER_SEND_SCOPES = (SEND_SCOPE, CONTACT_SEARCH_SCOPE, IM_MESSAGE_SCOPE)

RETENTION_SECONDS = 30 * 86400.0
MAX_TEXT_CHARS = 4000
MAX_TO_CHARS = 80
MAX_CATEGORY_CHARS = 64
MAX_IDEM_KEY_CHARS = 128

OPEN_ID_RE = re.compile(r"^ou_[A-Za-z0-9_-]{6,80}$")
CHAT_ID_RE = re.compile(r"^oc_[A-Za-z0-9_-]{4,80}$")
PROFILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
APP_ID_RE = re.compile(r"\bcli_[A-Za-z0-9_]{4,64}\b")
SCOPE_TOKEN_RE = re.compile(r"\b(?:im|contact|docx|drive|wiki|sheets|bitable|calendar):[A-Za-z0-9_.:-]+\b")
_UUID_NAMESPACE = uuid.UUID("c1b0a94d-7f4e-4b3a-9c52-8874e6c90a15")


class _LarkCLIError(PluginError):
    """封装 lark-cli 调用失败的原始诊断信息（已脱敏）。"""

    def __init__(self, message, *, error=None, code=None, returncode=1, raw=""):
        super().__init__(message)
        self.error = error if isinstance(error, dict) else {}
        self.code = code
        self.returncode = returncode
        self.raw = raw


def send_state_path(state_base=None):
    return plugin_state_dir(state_base) / "send_as_user_state.json"


def _lark_env():
    env = dict(os.environ)
    env.setdefault("LARKSUITE_CLI_NO_UPDATE_NOTIFIER", "1")
    env.setdefault("LARKSUITE_CLI_NO_SKILLS_NOTIFIER", "1")
    return env


def _parse_json_obj(raw):
    text = (raw or "").strip()
    if not text:
        return None
    try:
        val = json.loads(text)
        return val if isinstance(val, dict) else None
    except ValueError:
        pass
    decoder = json.JSONDecoder()
    for idx in reversed([i for i, ch in enumerate(text) if ch == "{"]):
        try:
            val, _ = decoder.raw_decode(text, idx)
            if isinstance(val, dict):
                return val
        except ValueError:
            continue
    return None


def resolve_user_profile(explicit_profile=None, cfg=None):
    """解析本人登录档：显式 --profile > DUDU_USER_PROFILE > feishu.user_profile > 空（走默认档，绝不误用 bot 档）。"""
    raw = explicit_profile
    if raw is None:
        raw = (os.environ.get("DUDU_USER_PROFILE") or "").strip()
    if not raw:
        raw = str(get_setting("feishu.user_profile", "", config=cfg) or "").strip()
    raw = str(raw or "").strip()
    if not raw or raw == "default":
        return ""
    if not PROFILE_RE.fullmatch(raw):
        raise PluginError(f"lark-cli 配置档名称无效：{raw!r}")
    return raw


def _validate_text(raw):
    if not isinstance(raw, str):
        raise PluginError("消息正文（--text）不能为空")
    if "\0" in raw:
        raise PluginError("消息正文包含非法空字节")
    normalized = raw.replace("\r\n", "\n").replace("\r", "\n")
    if has_forbidden_char(normalized, allow_ws=True):
        raise PluginError("消息正文包含非法控制字符")
    if not normalized.strip():
        raise PluginError("消息正文（--text）不能为空")
    if len(normalized) > MAX_TEXT_CHARS:
        raise PluginError(f"消息正文超过上限（最多 {MAX_TEXT_CHARS} 字，当前 {len(normalized)} 字）")
    return normalized


def _validate_target_args(to, chat_id):
    raw_to = str(to or "").strip()
    raw_chat = str(chat_id or "").strip()
    if bool(raw_to) == bool(raw_chat):
        raise PluginError("必须且只能指定 --to 或 --chat-id 之一")
    if raw_chat:
        if "\0" in raw_chat or has_forbidden_char(raw_chat) or not CHAT_ID_RE.fullmatch(raw_chat):
            raise PluginError(f"目标会话号（--chat-id）格式无效（须以 oc_ 开头）：{raw_chat!r}")
        return "chat_id", raw_chat
    if "\0" in raw_to or has_forbidden_char(raw_to) or raw_to.startswith("-") or len(raw_to) > MAX_TO_CHARS:
        raise PluginError(f"收件人（--to）格式无效：{raw_to!r}")
    if raw_to.startswith("ou_") and not OPEN_ID_RE.fullmatch(raw_to):
        raise PluginError(f"收件人 open_id 格式无效：{raw_to!r}")
    return "to", raw_to


def _validate_optional_str(raw, label, max_len):
    if raw is None:
        return ""
    val = str(raw).strip()
    if not val:
        return ""
    if "\0" in val or has_forbidden_char(val):
        raise PluginError(f"{label} 包含非法控制字符")
    if len(val) > max_len:
        raise PluginError(f"{label} 超过长度上限（最多 {max_len} 字符）")
    return val


def build_dedup_identity(target_kind, target_id, text, idempotency_key=""):
    """基于 (target_kind, target_id, text, idempotency_key) 生成确定性去重键与合法飞书 uuid。"""
    payload = json.dumps([target_kind, target_id, text, idempotency_key or ""], ensure_ascii=False)
    dedup_key = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    msg_uuid = str(uuid.uuid5(_UUID_NAMESPACE, payload))
    return dedup_key, msg_uuid


def _to_epoch_sec(val, default):
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        f = float(val)
        return f / 1000.0 if f > 1e11 else f
    return float(default)


class SendStateStore:
    """发送幂等状态库（<state_dir>/plugins/send_as_user_state.json，文件锁 + 原子写入 + 30 天滚动保留）。"""

    def __init__(self, state_base=None, *, clock=time.time, retention_seconds=RETENTION_SECONDS):
        self.base = state_dir(state_base)
        self.path = send_state_path(self.base)
        self.lock_path = self.path.with_suffix(".lock")
        self.clock = clock
        self.retention_seconds = float(retention_seconds)

    def _load_unlocked(self):
        raw = read_json(self.path, None)
        st = copy.deepcopy(raw) if isinstance(raw, dict) else {}
        if not isinstance(st.get("records"), dict):
            st["records"] = {}
        if not isinstance(st.get("by_idempotency_key"), dict):
            st["by_idempotency_key"] = {}
        return st

    def _prune_unlocked(self, st, now):
        cutoff = float(now) - self.retention_seconds
        kept_records = {
            k: v for k, v in st["records"].items()
            if isinstance(v, dict) and _to_epoch_sec(v.get("sent_at") or v.get("created_at"), now) >= cutoff
        }
        st["records"] = kept_records
        st["by_idempotency_key"] = {
            ik: dk for ik, dk in st["by_idempotency_key"].items()
            if isinstance(dk, str) and dk in kept_records
        }
        st["_pruned_at"] = float(now)

    def lookup_unlocked(self, st, dedup_key, idempotency_key=""):
        if idempotency_key:
            prior_dk = st["by_idempotency_key"].get(idempotency_key)
            if prior_dk and isinstance(st["records"].get(prior_dk), dict):
                return copy.deepcopy(st["records"][prior_dk])
        if isinstance(st["records"].get(dedup_key), dict):
            return copy.deepcopy(st["records"][dedup_key])
        return None

    def save_unlocked(self, st, dedup_key, record, *, idempotency_key="", now=None):
        ts = float(self.clock() if now is None else now)
        rec = copy.deepcopy(record)
        rec.setdefault("sent_at", ts)
        rec.setdefault("created_at", ts)
        st["records"][dedup_key] = rec
        if idempotency_key:
            st["by_idempotency_key"][idempotency_key] = dedup_key
        self._prune_unlocked(st, ts)
        atomic_json(self.path, st, mode=0o600)
        return copy.deepcopy(rec)

    def read(self):
        with file_lock(self.lock_path, exclusive=False):
            return copy.deepcopy(self._load_unlocked())

    def prune(self, now=None):
        ts = float(self.clock() if now is None else now)
        with file_lock(self.lock_path, exclusive=True):
            st = self._load_unlocked()
            self._prune_unlocked(st, ts)
            atomic_json(self.path, st, mode=0o600)
            return copy.deepcopy(st)


def _run_lark_cli(binary, profile, args, *, cwd=None, timeout=30, raise_on_error=True):
    cmd = [binary, *(["--profile", profile] if profile else []), *args]
    try:
        res = subprocess.run(
            cmd, cwd=str(cwd) if cwd else None,
            capture_output=True, text=True, timeout=timeout, env=_lark_env(),
        )
    except subprocess.TimeoutExpired:
        raise PluginError("lark-cli 调用超时") from None
    except FileNotFoundError:
        raise PluginError(f"宿主机未找到 lark-cli：{binary}") from None
    stdout = (res.stdout or "").strip()
    stderr = (res.stderr or "").strip()
    parsed = _parse_json_obj(stdout) or _parse_json_obj(stderr)
    ok = res.returncode == 0 and (
        not isinstance(parsed, dict)
        or parsed.get("ok") is True
        or ("ok" not in parsed and parsed.get("code", 0) == 0)
    )
    if raise_on_error and not ok:
        err = (parsed or {}).get("error") if isinstance(parsed, dict) else None
        err_dict = err if isinstance(err, dict) else {}
        msg = (
            err_dict.get("message")
            or err_dict.get("msg")
            or (parsed.get("msg") if isinstance(parsed, dict) else None)
            or (str(err) if err else None)
            or stderr
            or stdout
            or f"lark-cli 调用失败（退出码 {res.returncode}）"
        )
        raw = "\n".join(filter(None, (str(msg), str(err_dict.get("hint") or ""), stderr, stdout)))
        raise _LarkCLIError(
            scrub_text(msg, limit=260),
            error=err_dict,
            code=err_dict.get("code") or (parsed.get("code") if isinstance(parsed, dict) else None),
            returncode=res.returncode,
            raw=scrub_text(raw, limit=1000),
        )
    return res.returncode, parsed, stdout, stderr


def _extract_scopes(err_dict, raw_text):
    scopes = []
    for key in ("missing_scopes", "required_scopes", "scopes"):
        vals = err_dict.get(key)
        if isinstance(vals, str) and vals.strip():
            scopes.extend(p for p in re.split(r"[\s,]+", vals.strip()) if ":" in p)
        elif isinstance(vals, list):
            for it in vals:
                if isinstance(it, str) and ":" in it.strip():
                    scopes.append(it.strip())
    for m in re.finditer(r'--scope\s+["\']?([A-Za-z0-9_:., -]+)["\']?', raw_text or ""):
        for part in re.split(r"[\s,]+", m.group(1).strip()):
            if ":" in part:
                scopes.append(part)
    for tok in SCOPE_TOKEN_RE.findall(raw_text or ""):
        scopes.append(tok)
    return list(dict.fromkeys(scopes))


def _classify_auth_blocker(err, *, action="send"):
    if not isinstance(err, _LarkCLIError):
        return None
    err_dict = err.error if isinstance(err.error, dict) else {}
    err_type = str(err_dict.get("type") or "").lower()
    subtype = str(err_dict.get("subtype") or "").lower()
    code_str = str(err.code) if err.code is not None else ""
    raw = "\n".join(filter(None, (str(err), err.raw, str(err_dict.get("hint") or ""), subtype, err_type)))
    found_scopes = _extract_scopes(err_dict, raw)

    if (
        subtype in ("app_scope_missing", "missing_scope", "insufficient_scope", "scope_missing")
        or found_scopes
        or code_str in ("99991679", "99991672")
        or re.search(r"missing[ _-]?scope|insufficient[ _-]?scope|app_scope_missing|send_as_user|授权范围不足|缺少.*权限|缺少.*scope", raw, re.I)
    ):
        defaults = [CONTACT_SEARCH_SCOPE] if action == "search" else [SEND_SCOPE, IM_MESSAGE_SCOPE]
        scopes = list(dict.fromkeys([*(found_scopes or defaults)]))
        btype = "app_scope_missing" if subtype == "app_scope_missing" else "missing_scope"
        label = "应用或用户缺少权限范围" if btype == "app_scope_missing" else "用户令牌缺少权限范围"
        return btype, label, scopes

    if (
        subtype in ("token_expired", "token_invalid", "refresh_token_expired", "session_expired", "relogin_required")
        or code_str in ("99991663", "99991668", "99991677", "20005", "41050")
        or re.search(r"token[ _-]?(?:expired|invalid)|refresh[ _-]?token|session[ _-]?expired|re-?login|登录已?过期|令牌.*过期|授权已过期", raw, re.I)
    ):
        scopes = list(dict.fromkeys([*found_scopes, *ALL_USER_SEND_SCOPES]))
        return "token_expired", "飞书用户登录已过期", scopes

    if (
        subtype in ("not_logged_in", "no_user_token", "user_not_logged_in", "unauthenticated", "missing_token", "auth_required")
        or code_str in ("99991661", "99991664", "401")
        or re.search(r"not[ _-]?logged[ _-]?in|no[ _-]?user[ _-]?token|user[ _-]?token[ _-]?not[ _-]?found|auth[ _-]?login|unauthenticated|unauthorized|未登录|尚未登录|请先登录", raw, re.I)
    ):
        scopes = list(dict.fromkeys([*found_scopes, *ALL_USER_SEND_SCOPES]))
        return "not_logged_in", "lark-cli 本人身份尚未登录", scopes

    if (
        err_type == "permission"
        or subtype in ("permission_denied", "forbidden", "access_denied", "no_permission")
        or code_str in ("403", "230002", "91403")
        or re.search(r"permission[ _-]?denied|no[ _-]?permission|forbidden|access[ _-]?denied|权限不足|没有权限", raw, re.I)
    ):
        defaults = [CONTACT_SEARCH_SCOPE] if action == "search" else [SEND_SCOPE, IM_MESSAGE_SCOPE]
        return "permission_denied", "飞书权限不足", list(dict.fromkeys([*found_scopes, *defaults]))

    return None


def probe_app_id(binary, profile):
    """从 lark-cli [--profile <p>] auth status 尽量提取 app_id（不泄露任何凭据）。"""
    for extra in (["auth", "status", "--json"], ["auth", "status"]):
        try:
            _, parsed, stdout, stderr = _run_lark_cli(binary, profile, extra, timeout=15, raise_on_error=False)
        except PluginError:
            return ""
        if isinstance(parsed, dict):
            payload = parsed.get("data") if isinstance(parsed.get("data"), dict) else parsed
            for obj in (payload, parsed, payload.get("app") if isinstance(payload, dict) else None):
                if isinstance(obj, dict):
                    for key in ("appId", "app_id", "client_id", "clientId"):
                        val = str(obj.get(key) or "").strip()
                        if APP_ID_RE.fullmatch(val):
                            return val
        for text in (stdout, stderr):
            if m := APP_ID_RE.search(text or ""):
                return m.group(0)
    return ""


def _build_auth_guidance(cfg, state_base, binary, profile, blocker_type, label, scopes, *,
                         config_path=None, notify_auth=False, dry_run=False, lark=None):
    app_id = probe_app_id(binary, profile)
    auth_url = f"https://open.feishu.cn/app/{app_id}/auth" if app_id else ""
    scope_csv = ",".join(scopes)
    prof_flag = f"--profile {profile} " if profile else ""
    login_cmd = f"lark-cli {prof_flag}auth login --scope \"{scope_csv}\"" if scope_csv else f"lark-cli {prof_flag}auth login"

    lines = [
        f"无法以本人身份执行飞书操作：{label}。",
        f"所需权限（scope）：{', '.join(scopes)}",
    ]
    if auth_url:
        lines.append(f"请先确认飞书应用已开通上述权限：{auth_url}")
    lines.append(f"补办本人登录授权命令：{login_cmd}")
    guidance = scrub_text("\n".join(lines), limit=1200)

    auth_notified = False
    auth_notify_error = ""
    if notify_auth and not dry_run:
        chat_id = str(get_setting("feishu.dm_chat_id", "", config=cfg) or "").strip()
        if not chat_id:
            auth_notify_error = "未配置 feishu.dm_chat_id，未能发送私聊补办提醒"
        else:
            try:
                client = lark if lark is not None else Lark(state_base, config_override=config_path)
                notice_body = f"【以本人身份发消息 · 授权补办提醒】\n{guidance}"
                dig = hashlib.sha256(f"{profile}:{blocker_type}:{scope_csv}:{int(time.time() // 60)}".encode("utf-8")).hexdigest()[:20]
                client.send_text(chat_id, notice_body, f"dudu-sau-auth-{dig}")
                auth_notified = True
            except Exception as exc:
                auth_notify_error = scrub_text(exc, limit=200)

    return {
        "ok": False,
        "status": "auth_required",
        "blocker": blocker_type,
        "blocker_label": label,
        "profile": profile or "default",
        "app_id": app_id,
        "auth_url": auth_url,
        "missing_scopes": list(scopes),
        "login_command": login_cmd,
        "auth_notified": auth_notified,
        **({"auth_notify_error": auth_notify_error} if auth_notify_error else {}),
        "message": guidance,
    }


def _extract_department(row):
    for key in ("department", "department_name", "dept_name"):
        val = row.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()[:80]
    depts = row.get("departments")
    if isinstance(depts, list):
        names = []
        for item in depts:
            if isinstance(item, str) and item.strip():
                names.append(item.strip())
            elif isinstance(item, dict):
                nm = str(item.get("name") or item.get("department_name") or "").strip()
                if nm:
                    names.append(nm)
        if names:
            return " / ".join(dict.fromkeys(names))[:80]
    return ""


def _parse_contact_users(parsed):
    data = parsed.get("data") if isinstance(parsed, dict) and isinstance(parsed.get("data"), dict) else (parsed or {})
    raw_users = data.get("users") if isinstance(data.get("users"), list) else (
        data.get("items") if isinstance(data.get("items"), list) else []
    )
    users = []
    seen = set()
    for row in raw_users:
        if not isinstance(row, dict) or row.get("is_cross_tenant"):
            continue
        oid = str(row.get("open_id") or "").strip()
        if not OPEN_ID_RE.fullmatch(oid) or oid in seen:
            continue
        seen.add(oid)
        loc = str(row.get("localized_name") or "").strip()
        raw_name = str(row.get("name") or "").strip()
        en_name = str(row.get("en_name") or "").strip()
        display = (loc or raw_name or en_name or oid)[:60]
        email = str(row.get("enterprise_email") or row.get("email") or "").strip()[:120]
        aliases = [x for x in dict.fromkeys((loc, raw_name, en_name)) if x]
        users.append({
            "name": display,
            "department": _extract_department(row),
            "email": email,
            "open_id": oid,
            "_aliases": aliases,
        })
    return users


def _public_candidate(user):
    return {
        "name": user["name"],
        "department": user.get("department") or "",
        "email": user.get("email") or "",
        "open_id": user["open_id"],
    }


def resolve_recipient(binary, profile, raw_to):
    """解析 --to：ou_ 直接使用，否则调通讯录接口，仅精准唯一命中时放行。"""
    if OPEN_ID_RE.fullmatch(raw_to):
        return {
            "ok": True,
            "status": "resolved",
            "target_kind": "open_id",
            "receive_id_type": "open_id",
            "target_id": raw_to,
            "target_name": raw_to,
            "user": {"name": raw_to, "department": "", "email": "", "open_id": raw_to},
        }

    _, parsed, _, _ = _run_lark_cli(
        binary,
        profile,
        [
            "contact", "+search-user", "--as", "user",
            "--exclude-external-users", "--query", raw_to, "--page-size", "30", "--format", "json",
        ],
        timeout=20,
    )
    users = _parse_contact_users(parsed or {})
    target_cf = raw_to.strip().casefold()
    is_email = "@" in target_cf
    if is_email:
        exact = [u for u in users if u["email"] and u["email"].casefold() == target_cf]
    else:
        exact = [
            u for u in users
            if any(alias.casefold() == target_cf for alias in u.get("_aliases") or ())
            or (u["email"] and u["email"].casefold() == target_cf)
        ]

    if len(exact) == 1:
        chosen = _public_candidate(exact[0])
        return {
            "ok": True,
            "status": "resolved",
            "target_kind": "open_id",
            "receive_id_type": "open_id",
            "target_id": chosen["open_id"],
            "target_name": chosen["name"] or raw_to,
            "user": chosen,
        }

    candidates = [_public_candidate(u) for u in (exact if len(exact) > 1 else users)]
    if candidates:
        lines = [
            f"收件人「{raw_to}」匹配到 {len(candidates)} 位{'同名' if len(exact) > 1 else '相似'}候选，已拦截发送（严禁盲发），请确认后改用 --to <open_id> 重试："
        ]
        for idx, c in enumerate(candidates, 1):
            dept = c["department"] or "未填部门"
            email_part = f"｜{c['email']}" if c.get("email") else ""
            lines.append(f"{idx}. {c['name']}｜{dept}{email_part}｜{c['open_id']}")
        return {
            "ok": False,
            "status": "ambiguous",
            "query": raw_to,
            "candidates": candidates,
            "message": "\n".join(lines),
        }

    return {
        "ok": False,
        "status": "not_found",
        "query": raw_to,
        "candidates": [],
        "message": f"通讯录中未找到收件人「{raw_to}」，请核对姓名、邮箱或直接提供 open_id（ou_ 开头）。",
    }


def _send_im_as_user(binary, profile, state_base, *, receive_id_type, receive_id, text, msg_uuid):
    body = {
        "receive_id": receive_id,
        "msg_type": "text",
        "uuid": msg_uuid,
        "content": json.dumps({"text": text}, ensure_ascii=False),
    }
    base = plugin_state_dir(state_base)
    with tempfile.TemporaryDirectory(dir=str(base)) as td:
        atomic_json(Path(td) / "request.json", body, mode=0o600)
        _, parsed, _, _ = _run_lark_cli(
            binary,
            profile,
            [
                "api", "POST", IM_PATH, "--as", "user",
                "--params", json.dumps({"receive_id_type": receive_id_type}, ensure_ascii=False),
                "--data", "@request.json",
            ],
            cwd=td,
            timeout=30,
        )
    data = parsed.get("data") if isinstance(parsed, dict) and isinstance(parsed.get("data"), dict) else {}
    return str(data.get("message_id") or "")


def run_send_as_user(*, to=None, chat_id=None, text="", category="", profile=None,
                     idempotency_key="", notify_auth=False, dry_run=False,
                     config_path=None, state_base=None, lark_cli=None, lark=None, clock=time.time):
    kind, raw_target = _validate_target_args(to, chat_id)
    clean_text = _validate_text(text)
    clean_category = _validate_optional_str(category, "类别（--category）", MAX_CATEGORY_CHARS)
    clean_idem = _validate_optional_str(idempotency_key, "幂等键（--idempotency-key）", MAX_IDEM_KEY_CHARS)

    cfg = load_plugin_config(config_path)
    st_base = state_dir(state_base)
    resolved_profile = resolve_user_profile(profile, cfg)
    binary = (str(lark_cli).strip() if lark_cli else "") or resolve_lark_cli(cfg)

    if kind == "chat_id":
        target_kind = "chat_id"
        receive_id_type = "chat_id"
        target_id = raw_target
        target_name = raw_target
        user_info = None
    else:
        try:
            resolved = resolve_recipient(binary, resolved_profile, raw_target)
        except _LarkCLIError as err:
            classified = _classify_auth_blocker(err, action="search")
            if classified is not None:
                btype, label, scopes = classified
                return _build_auth_guidance(
                    cfg, st_base, binary, resolved_profile, btype, label, scopes,
                    config_path=config_path, notify_auth=notify_auth, dry_run=dry_run, lark=lark,
                )
            raise
        if not resolved.get("ok"):
            return resolved
        target_kind = resolved["target_kind"]
        receive_id_type = resolved["receive_id_type"]
        target_id = resolved["target_id"]
        target_name = resolved["target_name"]
        user_info = resolved.get("user")

    dedup_key, msg_uuid = build_dedup_identity(target_kind, target_id, clean_text, clean_idem)
    store = SendStateStore(st_base, clock=clock)

    if dry_run:
        with file_lock(store.lock_path, exclusive=False):
            st = store._load_unlocked()
            store._prune_unlocked(st, float(clock()))
            prior = store.lookup_unlocked(st, dedup_key, clean_idem)
        return {
            "ok": True,
            "dry_run": True,
            "status": "dry_run",
            "profile": resolved_profile or "default",
            "target_kind": target_kind,
            "receive_id_type": receive_id_type,
            "target_id": target_id,
            "target_name": target_name,
            **({"user": user_info} if user_info else {}),
            "category": clean_category,
            "text": clean_text,
            "idempotency_key": clean_idem,
            "dedup_key": dedup_key,
            "uuid": msg_uuid,
            "would_dedup": prior is not None,
            **({"prior_message_id": prior.get("message_id") or ""} if prior else {}),
            "message": (
                f"【预演】将以本人身份（配置档：{resolved_profile or 'default'}）发送给 "
                f"{target_name}（{target_id}）"
                + (f"｜类别：{clean_category}" if clean_category else "")
                + ("｜命中 30 天幂等记录，正式执行将跳过重发" if prior else "")
            ),
        }

    with file_lock(store.lock_path, exclusive=True):
        now = float(clock())
        st = store._load_unlocked()
        store._prune_unlocked(st, now)
        prior = store.lookup_unlocked(st, dedup_key, clean_idem)
        if prior is not None:
            return {
                **prior,
                "ok": True,
                "dry_run": False,
                "status": "replayed",
                "replayed": True,
                "duplicate": True,
                "message": (
                    f"命中 30 天内幂等记录，已跳过重复发送（原消息号：{prior.get('message_id') or '—'}，"
                    f"发送时间：{fmt_bj(prior.get('sent_at'))}）。"
                ),
            }

        try:
            message_id = _send_im_as_user(
                binary, resolved_profile, st_base,
                receive_id_type=receive_id_type, receive_id=target_id,
                text=clean_text, msg_uuid=msg_uuid,
            )
        except _LarkCLIError as err:
            classified = _classify_auth_blocker(err, action="send")
            if classified is not None:
                btype, label, scopes = classified
                return _build_auth_guidance(
                    cfg, st_base, binary, resolved_profile, btype, label, scopes,
                    config_path=config_path, notify_auth=notify_auth, dry_run=False, lark=lark,
                )
            raise

        record = {
            "ok": True,
            "dry_run": False,
            "status": "sent",
            "replayed": False,
            "duplicate": False,
            "profile": resolved_profile or "default",
            "target_kind": target_kind,
            "receive_id_type": receive_id_type,
            "target_id": target_id,
            "target_name": target_name,
            **({"user": user_info} if user_info else {}),
            "category": clean_category,
            "text": clean_text,
            "idempotency_key": clean_idem,
            "dedup_key": dedup_key,
            "uuid": msg_uuid,
            "message_id": message_id,
            "sent_at": now,
            "message": f"已以本人身份发送给 {target_name}（{target_id}），消息号：{message_id or '—'}。",
        }
        store.save_unlocked(st, dedup_key, record, idempotency_key=clean_idem, now=now)
        return record


def build_parser():
    parser = argparse.ArgumentParser(description="dudu-core 以本人身份发飞书消息独立插件", allow_abbrev=False)
    parser.add_argument("--to", default=None, help="收件人姓名、邮箱或 open_id（ou_ 开头）；与 --chat-id 二选一")
    parser.add_argument("--chat-id", default=None, dest="chat_id", help="目标飞书群/会话号（oc_ 开头）；与 --to 二选一")
    parser.add_argument("--text", required=True, help="消息正文（必填，最多 4000 字）")
    parser.add_argument("--category", default="", help="消息类别（可选，如 schedule、sync，用于 R9 按类长期授权）")
    parser.add_argument("--profile", default=None, help="lark-cli 本人登录配置档（默认不传，不误用 bot 档）")
    parser.add_argument("--idempotency-key", default="", dest="idempotency_key", help="幂等去重键（可选）")
    parser.add_argument("--notify-auth", action="store_true", dest="notify_auth", help="缺权限时向本人私聊发送授权补办提醒")
    parser.add_argument("--dry-run", action="store_true", dest="dry_run", help="仅解析校验与预览，不调真实发送")
    parser.add_argument("--json", action="store_true", dest="as_json", help="输出结构化 JSON")
    parser.add_argument("--config", default=None, help="配置文件路径（默认读取 DUDU_CONFIG）")
    parser.add_argument("--state-dir", default=None, dest="state_dir", help="状态目录（默认读取 DUDU_STATE）")
    parser.add_argument("--lark-cli", default=None, dest="lark_cli", help="覆盖 lark-cli 可执行路径")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        res = run_send_as_user(
            to=args.to,
            chat_id=args.chat_id,
            text=args.text,
            category=args.category,
            profile=args.profile,
            idempotency_key=args.idempotency_key,
            notify_auth=args.notify_auth,
            dry_run=args.dry_run,
            config_path=args.config,
            state_base=args.state_dir,
            lark_cli=args.lark_cli,
        )
    except Exception as exc:
        err_msg = scrub_text(exc, limit=300)
        if args.as_json:
            print(json.dumps({"ok": False, "status": "error", "message": err_msg}, ensure_ascii=False, indent=2))
        else:
            print(f"以本人身份发消息失败：{err_msg}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        stream = sys.stdout if res.get("ok") else sys.stderr
        print(res.get("message") or json.dumps(res, ensure_ascii=False), file=stream)
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
