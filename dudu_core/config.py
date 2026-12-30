"""配置加载、表驱动校验、备份回滚、受保护键拦截与 owner.key 管理（S1 / G11 / G13）。"""
import copy
import datetime as dt
import json
import logging
import math
import os
import re
import secrets
import time
from pathlib import Path

from .paths import BEIJING, atomic_bytes, file_lock, has_forbidden_char

MAX_CONFIG_BACKUPS = 20
VALID_BACKENDS = frozenset({"claude", "gemini", "codex", "deepseek"})
PROTECTED_EXACT_KEYS = frozenset({
    "owner", "owner.open_id", "feishu.dm_chat_id", "feishu.team_chat_id", "feishu.social_groups", "feishu.bot_open_id",
    "bot_attachment", "authz",
    "dsh.api_key_env", "dsh.api_key_file", "dsh.base_url",
    "amap.api_key_file", "amap.api_key_env", "location", "mcp_servers", "feishu_docs", "memecub",
    "dm_escrow", "dm_escrow.enabled", "dm_escrow.role", "dm_escrow.read_profile", "dm_escrow.send_profile",
    "dm_escrow.send_identity", "dm_escrow.contacts", "dm_escrow.read_paths", "dm_escrow.fun_guide",
    "dm_escrow.default_window_minutes", "dm_escrow.max_window_minutes",
    "gitlab.host", "gitlab.base_url", "gitlab.design_preview_host", "gitlab.design_preview_prefix",
    "gitlab.pat_file", "gitlab.use_proxy", "gitlab.design_repos", "gitlab.review_bots",
    "gitlab.owner_usernames", "gitlab.owner_names",
    "meego.host", "meego.cli", "meego.profile", "meego.use_proxy", "meego.owner_key", "meego.owner_name",
    "meego.overview_url", "meego.space_slug", "meego.watch",
    "web_read", "web_read.allow_private_network",
    "release.kubeconfig", "meego.users_config", "relay.keychain_items", "credentials",
    "paths", "proxy", "agy.sandbox", "agy.sandbox_lead", "agy.sandbox_departments", "routines.echo_commands",
})
_PROTECTED_SEG_PATTERNS = (
    "credential", "secret", "token", "password", "passwd", "keychain", "pat_file",
    "kubeconfig", "api_key", "apikey", "auth_file", "auth_path", "private_key", "master_key",
)
RESTART_REQUIRED_KEYS = frozenset({"feishu.profile", "feishu.reconnect_delay", "feishu.card_actions", "board.port", "board.enabled"})

DEFAULT_CONFIG = {
    "assistant": {"name": "Dudu"},
    "owner": {"open_id": ""},
    "feishu": {"profile": "dudu", "dm_chat_id": "", "team_chat_id": "", "bot_open_id": "", "bot_app_id": "", "social_groups": {}, "auto_pin_roster": True, "notify_dispatch": False, "dm_quote_reply": True, "card_actions": True, "heartbeat_timeout": 60, "poll_interval": 30, "reconnect_delay": 2},
    "paths": {
        "knowledge": "~/dudu-workspace", "projects": "~/Projects",
        "projects_registry": "~/.config/dudu-core/projects",
        "lark_cli": "", "agy": "", "codex": "", "dsh": "",
    },
    "proxy": "", "max_parallel": 12, "stall_seconds": 1200, "first_byte_stall_seconds": 90, "context_limit_ratio": 0.7, "max_session_rounds": 20,
    "max_session_cache_tokens": 3800000,
    "lead": {"name": "主理", "backend": "claude", "duty": "负责所有项目的分派、跟进与向用户汇报。", "fallback": ["gemini", "codex"], "dual_lane": False},
    "agy": {"claude_model": "claude-opus-5-5-high", "gemini_model": "gemini-4-neon-high", "sandbox_departments": False, "sandbox_lead": False},
    "codex": {"model": "gpt-6.3-astra", "effort": "medium", "network": True},
    "dsh": {"model": "deepseek-v4-pro", "base_url": "", "api_key_env": "DEEPSEEK_API_KEY", "api_key_file": ""},
    "amap": {"api_key_env": "AMAP_API_KEY", "api_key_file": ""},
    "location": {"mode": "blurred", "default_city": "", "default_coords": "", "helper_bin": ""},
    "mcp_servers": {},
    "feishu_docs": {"profile": "", "identity": "bot", "max_chars": 8000, "lark_cli": ""},
    "bot_attachment": {
        "allowed_dirs": [],
        "allowed_chat_ids": [],
        "allowed_thread_ids": [],
        "allowed_reply_to_ids": [],
        "allow_dm": True,
        "require_thread_in_group": True,
        "max_txt_bytes": 10 * 1024 * 1024,
        "max_png_bytes": 10 * 1024 * 1024,
        "verify_delivery": True,
    },
    "memecub": {"api_key_env": "MEMECUB_API_KEY", "api_key_file": "", "base_url": "https://memecub.com"},
    "meego": {"notify_mode": "reminder"},
    "gitlab": {"notify_mode": "full"},
    "authz": {
        "excluded_worker_roles": ["交际花", "私聊托管"],
        "kernel_repos": [],
        "managed_tools": [],
        "resource_groups": {
            "repo_groups": {},
            "meego_spaces": {},
            "feishu_spaces": {},
        },
        "policies": [],
    },
    "web_read": {"allow_private_network": False},
    "voice": {
        "mirror_fast_status": False,
        "unread_push_enabled": True,
        "unread_push_minutes": 10,
        "unread_quiet_hours": "01:00-08:00",
        "unread_max_age_minutes": 720,
    },
    "task_fallback": ["codex", "gemini", "claude"],
    "routines": {
        "echo_commands": False,
        "output_backoff_seconds": [300, 900, 3600],
        "max_wakes_per_hour": 15,
        "max_wakes_per_day": 120,
        "breaker_cooldown_seconds": 3600,
    },
    "mailbox": {
        "batch_max_letters": 6,
        "batch_max_chars": 15000,
        "aging_promote_seconds": 60,
        "coalesce_seconds": 15,
        "relaxed_internal_batch": True,
    },
    "tasks": {
        "batch_coalesce_seconds": 20,
        "notify_each": False,
        "max_tool_steps": 0,
        "soft_timeout_seconds": 1800,
        "default_tier": "",
        "defaults": {},
        "tiers": {
            "light": {
                "max_tool_steps": 0,
                "soft_timeout_seconds": 900,
                "codex": {"model": "gpt-6.2-sol", "effort": "medium"},
                "gemini": {"model": "gemini-4-neon-medium", "effort": "medium"},
                "claude": {"model": "claude-opus-5-5-medium", "effort": "medium"},
                "deepseek": {"model": "deepseek-v4.1-flash-1214", "effort": "medium"},
            },
            "standard": {
                "max_tool_steps": 0,
                "soft_timeout_seconds": 1800,
                "codex": {"model": "gpt-6.2-sol", "effort": "high"},
                "gemini": {"model": "gemini-4-neon-high", "effort": "high"},
                "claude": {"model": "claude-opus-5-5-high", "effort": "high"},
                "deepseek": {"model": "deepseek-v4.1-flash-1214", "effort": "high"},
            },
            "heavy": {
                "max_tool_steps": 0,
                "soft_timeout_seconds": 2700,
                "codex": {"model": "gpt-6.2-sol", "effort": "xhigh"},
                "gemini": {"model": "gemini-4-neon-high", "effort": "high"},
                "claude": {"model": "claude-opus-5-5-high", "effort": "high"},
                "deepseek": {"model": "deepseek-v4.1-flash-1214", "effort": "max"},
            },
        },
    },
    "resources": {"default_max_defer_seconds": 21600, "exclusive_aging_seconds": 1800, "default_disk_path": ""},
    "jobs": {"retention_days": 7, "max_concurrent": 8},
    "dm_escrow": {
        "enabled": False,
        "role": "私聊托管",
        "style_mode": "A",
        "fun_guide": "",
        "meme_mode": "off",
        "read_profile": "default",
        "send_profile": "",
        "send_identity": "user",
        "owner_name": "",
        "default_reason": "当前不方便亲自回复",
        "defer_template": "{owner_name}这会儿{reason}，这个问题涉及需要本人确认的部分，方便后第一时间回复你。",
        "signature_colleague": "",
        "signature_vip": "",
        "ignore_chat_ids": [],
        "read_paths": [],
        "default_window_minutes": 120,
        "max_window_minutes": 720,
        "reply_cooldown_seconds": 0,
        "max_auto_replies_per_chat": 0,
        "max_receipts": 20,
        "contacts": {},
    },
    "pricing": {}, "subscription_backends": ["claude", "gemini"], "board": {"port": 61980, "enabled": True},
}

_LOGGED_ERRORS, _LAST_GOOD_MEM = set(), {}
_MISSING = object()


class ConfigError(ValueError):
    """配置校验、受保护键拦截或回滚错误。"""


def _strip_comments(v):
    if isinstance(v, dict):
        return {k: _strip_comments(x) for k, x in v.items() if not (isinstance(k, str) and k.startswith("_"))}
    return [_strip_comments(x) for x in v] if isinstance(v, list) else v


def _deep_merge(base, override):
    res = copy.deepcopy(base)
    if isinstance(override, dict):
        for k, v in override.items():
            res[k] = _deep_merge(res[k], v) if isinstance(v, dict) and isinstance(res.get(k), dict) else copy.deepcopy(v)
    return res


def config_path(override=None):
    if override is not None:
        return Path(override).expanduser()
    raw = (os.environ.get("DUDU_CONFIG") or "").strip()
    return Path(raw).expanduser() if raw else (Path.home() / ".config/dudu-core/config.json")


def owner_key_path(config_override=None):
    return config_path(config_override).parent / "owner.key"


def read_owner_key(config_override=None):
    try:
        return owner_key_path(config_override).read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def ensure_owner_key(config_override=None):
    """首次使用自动生成 0600 随机 owner.key 并返回密钥值（S1）。"""
    target = owner_key_path(config_override)
    if existing := read_owner_key(config_override):
        return existing
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = secrets.token_hex(32)
    try:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(key + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        return key
    except FileExistsError:
        return read_owner_key(config_override) or key


def _remember_good(target, text, parsed):
    _LAST_GOOD_MEM[str(target)] = copy.deepcopy(parsed)
    lg = target.with_name(target.name + ".last-good")
    try:
        if not (lg.is_file() and lg.read_text(encoding="utf-8") == text):
            atomic_bytes(lg, text.encode("utf-8"), mode=0o600)
    except OSError:
        pass


def _fallback_config(target, error):
    if (key := (str(target), str(error))) not in _LOGGED_ERRORS:
        _LOGGED_ERRORS.add(key)
        logging.error("配置文件读取失败（%s）：%s，沿用上一份可用配置", target, error)
    for cand in (target.with_name(target.name + ".last-good"), *list_backups(target)[:1]):
        try:
            data = json.loads(cand.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                cleaned = _strip_comments(data)
                _LAST_GOOD_MEM[str(target)] = copy.deepcopy(cleaned)
                return cleaned
        except (OSError, ValueError):
            continue
    cached = _LAST_GOOD_MEM.get(str(target))
    return copy.deepcopy(cached) if isinstance(cached, dict) else {}


def load_user_config(path=None, *, strict=False):
    target = config_path(path)
    try:
        if not target.is_file():
            return {}
        text = target.read_text(encoding="utf-8")
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError(f"配置文件须为 JSON 对象：{target}")
    except (OSError, ValueError) as exc:
        if strict:
            raise
        return _fallback_config(target, exc)
    cleaned = _strip_comments(data)
    if not strict:
        _remember_good(target, text, cleaned)
    return cleaned


def load_config(path=None, *, strict=False):
    return _deep_merge(DEFAULT_CONFIG, load_user_config(path, strict=strict))


def _walk(mapping, dotted):
    cur = mapping
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return _MISSING
        cur = cur[part]
    return cur


def get_setting(dotted, default=None, *, config=None, path=None):
    val = _walk(config if isinstance(config, dict) else load_config(path), dotted)
    return default if (val is _MISSING or val is None) else val


def _set_nested(mapping, dotted, value):
    parts, cur = dotted.split("."), mapping
    for part in parts[:-1]:
        nxt = cur.get(part)
        if nxt is None:
            nxt = cur[part] = {}
        elif not isinstance(nxt, dict):
            raise ConfigError(f"无法在非对象配置项「{part}」下设置子键：{dotted}")
        cur = nxt
    cur[parts[-1]] = copy.deepcopy(value)


def _flatten_leaves(obj, prefix=""):
    out = {}
    if isinstance(obj, dict):
        if not obj and prefix:
            out[prefix] = {}
        for k, v in obj.items():
            full = f"{prefix}.{k}" if prefix else str(k)
            out.update(_flatten_leaves(v, full) if (isinstance(v, dict) and v) else {full: v})
    elif prefix:
        out[prefix] = obj
    return out


def normalize_config_key(dotted):
    key = str(dotted or "").strip() if isinstance(dotted, str) else ""
    if not key:
        raise ConfigError("配置键名不能为空")
    for part in key.split("."):
        if not part or part.startswith("_") or not re.fullmatch(r"[A-Za-z0-9_.:-]+", part):
            raise ConfigError(f"配置键名无效：{dotted!r}")
    return key


def is_protected_key(dotted):
    low = str(dotted or "").strip().lower()
    if not low:
        return False
    return (
        low in PROTECTED_EXACT_KEYS or low.startswith("agy.sandbox_")
        or any(low.startswith(exact + ".") for exact in PROTECTED_EXACT_KEYS)
        or any(pat in seg for seg in low.split(".") for pat in _PROTECTED_SEG_PATTERNS)
    )


def requires_restart(changed_keys):
    return sorted({
        s for k in (changed_keys or ()) if (s := str(k or "").strip())
        and (s in RESTART_REQUIRED_KEYS or any(r.startswith(s + ".") or s.startswith(r + ".") for r in RESTART_REQUIRED_KEYS))
    })


def parse_config_value(raw_value):
    if not isinstance(raw_value, str) or not raw_value.strip():
        return "" if isinstance(raw_value, str) else raw_value
    try:
        return json.loads(raw_value.strip())
    except ValueError:
        return raw_value


def _check_strings_clean(obj, prefix=""):
    if isinstance(obj, str):
        if "\0" in obj or has_forbidden_char(obj):
            raise ConfigError(f"配置项「{prefix}」包含非法控制字符")
    elif isinstance(obj, list):
        for i, x in enumerate(obj):
            _check_strings_clean(x, f"{prefix}[{i}]")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str) or not k or "\0" in k or has_forbidden_char(k):
                raise ConfigError(f"配置键名包含非法字符：{k!r}")
            _check_strings_clean(v, f"{prefix}.{k}" if prefix else k)


_POS_INT = lambda v: type(v) is int and v >= 1
_POS_NUM = lambda v: not isinstance(v, bool) and isinstance(v, (int, float)) and float(v) > 0
_NONEMPTY = lambda v: isinstance(v, str) and bool(v.strip())
_STR, _BOOL = (lambda v: isinstance(v, str)), (lambda v: isinstance(v, bool))
_BLIST = lambda v: isinstance(v, list) and all(isinstance(x, str) and x in VALID_BACKENDS for x in v)
_QUIET_HOURS_RE = re.compile(r"^(\d{2}):(\d{2})-(\d{2}):(\d{2})$")


def _valid_quiet_hours(v):
    if not isinstance(v, str):
        return False
    s = v.strip()
    if not s:
        return True
    m = _QUIET_HOURS_RE.fullmatch(s)
    if not m:
        return False
    h1, m1, h2, m2 = (int(x) for x in m.groups())
    if not (0 <= h1 <= 23 and 0 <= m1 <= 59 and 0 <= h2 <= 23 and 0 <= m2 <= 59):
        return False
    return (h1, m1) != (h2, m2)

_CRED_PATH = lambda v: isinstance(v, str) and "\0" not in v and (not v.strip() or Path(v.strip()).expanduser().is_absolute())
_OPT_CRED_PATH = lambda v: v is None or _CRED_PATH(v)

def _valid_first_byte_stall_seconds(v):
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return False
    try:
        f = float(v)
    except (TypeError, ValueError, OverflowError):
        return False
    return math.isfinite(f) and 0 <= f <= 86400


_VALIDATION_RULES = (
    ("max_parallel", _POS_INT, "max_parallel 必须为正整数（>= 1）"),
    ("stall_seconds", _POS_NUM, "stall_seconds 必须为正数（> 0）"),
    (
        "first_byte_stall_seconds",
        _valid_first_byte_stall_seconds,
        "first_byte_stall_seconds 必须为 0–86400 之间的有限数字（0 表示关闭独立首包超时）",
    ),
    ("context_limit_ratio", lambda v: not isinstance(v, bool) and isinstance(v, (int, float)) and 0.0 < float(v) <= 1.0, "context_limit_ratio 必须在 (0, 1] 范围内"),
    ("max_session_rounds", _POS_INT, "max_session_rounds 必须为正整数（>= 1）"),
    ("proxy", _STR, "proxy 必须为字符串"),
    ("feishu.profile", _NONEMPTY, "feishu.profile 必须为非空字符串"),
    ("feishu.team_chat_id", _STR, "feishu.team_chat_id 必须为字符串"),
    ("feishu.bot_open_id", _STR, "feishu.bot_open_id 必须为字符串"),
    ("feishu.bot_app_id", _STR, "feishu.bot_app_id 必须为字符串"),
    ("feishu.auto_pin_roster", _BOOL, "feishu.auto_pin_roster 必须为布尔值（true/false）"),
    ("feishu.notify_dispatch", _BOOL, "feishu.notify_dispatch 必须为布尔值（true/false）"),
    ("feishu.dm_quote_reply", _BOOL, "feishu.dm_quote_reply 必须为布尔值（true/false）"),
    ("feishu.card_actions", _BOOL, "feishu.card_actions 必须为布尔值（true/false）"),
    ("feishu.heartbeat_timeout", _POS_NUM, "feishu.heartbeat_timeout 必须为正数"),
    ("feishu.poll_interval", _POS_NUM, "feishu.poll_interval 必须为正数"),
    ("feishu.reconnect_delay", _POS_NUM, "feishu.reconnect_delay 必须为正数"),
    ("paths.knowledge", _NONEMPTY, "paths.knowledge 不能为空"),
    ("assistant.name", _NONEMPTY, "assistant.name 必须为非空字符串"),
    ("lead.name", _NONEMPTY, "lead.name 必须为非空字符串"),
    ("lead.backend", lambda v: v in VALID_BACKENDS, f"lead.backend 无效（可选：{', '.join(sorted(VALID_BACKENDS))}）"),
    ("lead.duty", _NONEMPTY, "lead.duty 必须为非空字符串"),
    ("lead.fallback", _BLIST, f"lead.fallback 必须为合法底座名称数组（可选：{', '.join(sorted(VALID_BACKENDS))}）"),
    ("task_fallback", _BLIST, f"task_fallback 必须为合法底座名称数组（可选：{', '.join(sorted(VALID_BACKENDS))}）"),
    ("routines.echo_commands", _BOOL, "routines.echo_commands 必须为布尔值（true/false）"),
    ("routines.output_backoff_seconds", lambda v: isinstance(v, list) and len(v) <= 10 and all(type(x) is int and 1 <= x <= 86400 for x in v), "routines.output_backoff_seconds 必须为不超过 10 项、每项 1–86400 的整数数组"),
    ("routines.max_wakes_per_hour", lambda v: type(v) is int and 0 <= v <= 500, "routines.max_wakes_per_hour 必须为 0–500 的整数"),
    ("routines.max_wakes_per_day", lambda v: type(v) is int and 0 <= v <= 500, "routines.max_wakes_per_day 必须为 0–500 的整数"),
    ("routines.breaker_cooldown_seconds", lambda v: type(v) is int and 60 <= v <= 86400, "routines.breaker_cooldown_seconds 必须为 60–86400 之间的整数"),
    ("mailbox.batch_max_letters", lambda v: type(v) is int and 1 <= v <= 20, "mailbox.batch_max_letters 必须为 1–20 之间的整数"),
    ("mailbox.batch_max_chars", lambda v: type(v) is int and 1000 <= v <= 100000, "mailbox.batch_max_chars 必须为 1000–100000 之间的整数"),
    ("mailbox.aging_promote_seconds", lambda v: type(v) is int and 0 <= v <= 86400, "mailbox.aging_promote_seconds 必须为 0–86400 之间的整数"),
    ("mailbox.coalesce_seconds", lambda v: type(v) is int and 0 <= v <= 300, "mailbox.coalesce_seconds 必须为 0–300 之间的整数"),
    ("mailbox.relaxed_internal_batch", _BOOL, "mailbox.relaxed_internal_batch 必须为布尔值（true/false）"),
    ("max_session_cache_tokens", lambda v: type(v) is int and 0 <= v <= 100_000_000, "max_session_cache_tokens 必须为 0–100000000 之间的整数"),
    ("lead.dual_lane", _BOOL, "lead.dual_lane 必须为布尔值（true/false）"),
    ("tasks.batch_coalesce_seconds", lambda v: type(v) is int and 0 <= v <= 300, "tasks.batch_coalesce_seconds 必须为 0–300 之间的整数"),
    ("tasks.notify_each", _BOOL, "tasks.notify_each 必须为布尔值（true/false）"),
    ("tasks.max_tool_steps", lambda v: type(v) is int and 0 <= v <= 5000, "tasks.max_tool_steps 必须为 0–5000 之间的整数"),
    ("tasks.soft_timeout_seconds", lambda v: type(v) is int and 0 <= v <= 86400, "tasks.soft_timeout_seconds 必须为 0–86400 之间的整数"),
    ("tasks.default_tier", lambda v: v in ("", "light", "standard", "heavy"), "tasks.default_tier 无效（可选：light、standard、heavy 或空字符串）"),
    ("tasks.defaults", lambda v: isinstance(v, dict), "tasks.defaults 必须为 JSON 对象"),
    ("tasks.tiers", lambda v: isinstance(v, dict), "tasks.tiers 必须为 JSON 对象"),
    ("resources.default_max_defer_seconds", lambda v: type(v) is int and 0 <= v <= 86400, "resources.default_max_defer_seconds 必须为 0–86400 之间的整数"),
    ("resources.exclusive_aging_seconds", lambda v: type(v) is int and 10 <= v <= 86400, "resources.exclusive_aging_seconds 必须为 10–86400 之间的整数"),
    ("resources.default_disk_path", lambda v: isinstance(v, str) and (not v.strip() or Path(v.strip()).expanduser().is_absolute()), "resources.default_disk_path 必须为空字符串或合法绝对路径"),
    ("jobs.retention_days", lambda v: type(v) is int and 1 <= v <= 90, "jobs.retention_days 必须为 1–90 之间的整数"),
    ("jobs.max_concurrent", lambda v: type(v) is int and 1 <= v <= 64, "jobs.max_concurrent 必须为 1–64 之间的整数"),
    ("agy.sandbox_departments", _BOOL, "agy.sandbox_departments 必须为布尔值（true/false）"),
    ("agy.sandbox_lead", _BOOL, "agy.sandbox_lead 必须为布尔值（true/false）"),
    ("agy.claude_model", _STR, "agy.claude_model 必须为字符串"),
    ("agy.gemini_model", _STR, "agy.gemini_model 必须为字符串"),
    ("codex.network", _BOOL, "codex.network 必须为布尔值（true/false）"),
    ("codex.model", _STR, "codex.model 必须为字符串"),
    ("codex.effort", lambda v: v in ("", "low", "medium", "high", "xhigh"), "codex.effort 无效（可选：low、medium、high、xhigh 或空字符串）"),
    ("voice.mirror_fast_status", _BOOL, "voice.mirror_fast_status 必须为布尔值（true/false）"),
    ("voice.unread_push_enabled", _BOOL, "voice.unread_push_enabled 必须为布尔值（true/false）"),
    ("voice.unread_push_minutes", lambda v: type(v) is int and 1 <= v <= 1440, "voice.unread_push_minutes 必须为 1–1440 之间的整数"),
    ("voice.unread_quiet_hours", _valid_quiet_hours, "voice.unread_quiet_hours 格式无效（示例：01:00-08:00，留空关闭免打扰）"),
    ("voice.unread_max_age_minutes", lambda v: type(v) is int and 10 <= v <= 10080, "voice.unread_max_age_minutes 必须为 10–10080 之间的整数"),
    ("dsh.model", _STR, "dsh.model 必须为字符串"),
    ("dsh.base_url", _STR, "dsh.base_url 必须为字符串"),
    ("dsh.api_key_env", _STR, "dsh.api_key_env 必须为字符串"),
    ("dsh.api_key_file", _CRED_PATH, "dsh.api_key_file 必须为空或不含空字符的绝对路径"),
    ("amap.api_key_env", _STR, "amap.api_key_env 必须为字符串"),
    ("amap.api_key_file", _CRED_PATH, "amap.api_key_file 必须为空或不含空字符的绝对路径"),
    ("location.mode", lambda v: v in ("blurred", "exact", "disabled"), "location.mode 无效（可选：blurred、exact、disabled）"),
    ("location.default_city", _STR, "location.default_city 必须为字符串"),
    ("location.default_coords", _STR, "location.default_coords 必须为字符串"),
    ("location.helper_bin", _STR, "location.helper_bin 必须为字符串"),
    ("mcp_servers", lambda v: isinstance(v, dict), "mcp_servers 必须为 JSON 对象"),
    ("feishu_docs.profile", _STR, "feishu_docs.profile 必须为字符串"),
    ("feishu_docs.identity", lambda v: v in ("user", "bot"), "feishu_docs.identity 无效（可选：user、bot）"),
    ("feishu_docs.max_chars", _POS_INT, "feishu_docs.max_chars 必须为正整数（>= 1）"),
    ("feishu_docs.lark_cli", _STR, "feishu_docs.lark_cli 必须为字符串"),
    ("memecub.api_key_env", _STR, "memecub.api_key_env 必须为字符串"),
    ("memecub.api_key_file", _CRED_PATH, "memecub.api_key_file 必须为空或不含空字符的绝对路径"),
    ("gitlab.pat_file", _OPT_CRED_PATH, "gitlab.pat_file 必须为空或不含空字符的绝对路径"),
    ("release.kubeconfig", _OPT_CRED_PATH, "release.kubeconfig 必须为空或不含空字符的绝对路径"),
    ("meego.users_config", _OPT_CRED_PATH, "meego.users_config 必须为空或不含空字符的绝对路径"),
    ("memecub.base_url", _STR, "memecub.base_url 必须为字符串"),
    ("web_read.allow_private_network", _BOOL, "web_read.allow_private_network 必须为布尔值（true/false）"),
    ("meego.notify_mode", lambda v: v in ("reminder", "full"), "meego.notify_mode 无效（可选：reminder、full）"),
    ("meego.reminder_only", lambda v: v is None or isinstance(v, bool), "meego.reminder_only 必须为布尔值（true/false）"),
    ("gitlab.notify_mode", lambda v: v in ("reminder", "full"), "gitlab.notify_mode 无效（可选：reminder、full）"),
    ("gitlab.reminder_only", lambda v: v is None or isinstance(v, bool), "gitlab.reminder_only 必须为布尔值（true/false）"),
    ("board.enabled", _BOOL, "board.enabled 必须为布尔值（true/false）"),
    ("board.port", lambda v: type(v) is int and 0 <= v <= 65535, "board.port 必须为 0–65535 之间的整数"),
    ("authz", lambda v: isinstance(v, dict), "authz 必须为 JSON 对象"),
    ("authz.excluded_worker_roles", lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v), "authz.excluded_worker_roles 必须为字符串数组"),
    ("authz.kernel_repos", lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v), "authz.kernel_repos 必须为字符串数组"),
    ("authz.managed_tools", lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v), "authz.managed_tools 必须为字符串数组"),
    ("authz.resource_groups", lambda v: isinstance(v, dict), "authz.resource_groups 必须为 JSON 对象"),
    ("authz.policies", lambda v: isinstance(v, list), "authz.policies 必须为数组"),
    ("subscription_backends", lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v), "subscription_backends 必须为字符串数组"),
    ("pricing", lambda v: isinstance(v, dict), "pricing 必须为 JSON 对象"),
    ("dm_escrow.enabled", _BOOL, "dm_escrow.enabled 必须为布尔值（true/false）"),
    ("dm_escrow.role", _STR, "dm_escrow.role 必须为字符串"),
    ("dm_escrow.style_mode", lambda v: v in ("A", "B"), "dm_escrow.style_mode 无效（可选：A、B）"),
    ("dm_escrow.fun_guide", _STR, "dm_escrow.fun_guide 必须为字符串"),
    ("dm_escrow.meme_mode", lambda v: v in ("off", "low", "normal"), "dm_escrow.meme_mode 无效（可选：off、low、normal）"),
    ("dm_escrow.read_profile", _STR, "dm_escrow.read_profile 必须为字符串"),
    ("dm_escrow.send_profile", _STR, "dm_escrow.send_profile 必须为字符串"),
    ("dm_escrow.send_identity", lambda v: v in ("user", "bot"), "dm_escrow.send_identity 无效（可选：user、bot）"),
    ("dm_escrow.owner_name", _STR, "dm_escrow.owner_name 必须为字符串"),
    ("dm_escrow.default_reason", _STR, "dm_escrow.default_reason 必须为字符串"),
    ("dm_escrow.defer_template", _STR, "dm_escrow.defer_template 必须为字符串"),
    ("dm_escrow.signature_colleague", _STR, "dm_escrow.signature_colleague 必须为字符串"),
    ("dm_escrow.signature_vip", _STR, "dm_escrow.signature_vip 必须为字符串"),
    ("dm_escrow.ignore_chat_ids", lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v), "dm_escrow.ignore_chat_ids 必须为字符串数组"),
    ("dm_escrow.read_paths", lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v), "dm_escrow.read_paths 必须为字符串数组"),
    ("dm_escrow.default_window_minutes", _POS_INT, "dm_escrow.default_window_minutes 必须为正整数（>= 1）"),
    ("dm_escrow.max_window_minutes", _POS_INT, "dm_escrow.max_window_minutes 必须为正整数（>= 1）"),
    ("dm_escrow.reply_cooldown_seconds", lambda v: type(v) is int and v >= 0, "dm_escrow.reply_cooldown_seconds 必须为非负整数"),
    ("dm_escrow.max_auto_replies_per_chat", lambda v: type(v) is int and v >= 0, "dm_escrow.max_auto_replies_per_chat 必须为非负整数"),
    ("dm_escrow.max_receipts", _POS_INT, "dm_escrow.max_receipts 必须为正整数（>= 1）"),
    ("dm_escrow.contacts", lambda v: isinstance(v, dict), "dm_escrow.contacts 必须为 JSON 对象"),
    ("bot_attachment.allowed_dirs", lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v), "bot_attachment.allowed_dirs 必须为字符串数组"),
    ("bot_attachment.allowed_chat_ids", lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v), "bot_attachment.allowed_chat_ids 必须为字符串数组"),
    ("bot_attachment.allowed_thread_ids", lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v), "bot_attachment.allowed_thread_ids 必须为字符串数组"),
    ("bot_attachment.allowed_reply_to_ids", lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v), "bot_attachment.allowed_reply_to_ids 必须为字符串数组"),
    ("bot_attachment.allow_dm", _BOOL, "bot_attachment.allow_dm 必须为布尔值（true/false）"),
    ("bot_attachment.require_thread_in_group", _BOOL, "bot_attachment.require_thread_in_group 必须为布尔值（true/false）"),
    ("bot_attachment.max_txt_bytes", _POS_INT, "bot_attachment.max_txt_bytes 必须为正整数（>= 1）"),
    ("bot_attachment.max_png_bytes", _POS_INT, "bot_attachment.max_png_bytes 必须为正整数（>= 1）"),
    ("bot_attachment.verify_delivery", _BOOL, "bot_attachment.verify_delivery 必须为布尔值（true/false）"),
)


def validate_config(cfg):
    if not isinstance(cfg, dict):
        raise ConfigError("配置必须为 JSON 对象")
    _check_strings_clean(cfg)
    for k, dv in DEFAULT_CONFIG.items():
        if k in cfg and ((isinstance(dv, dict) and not isinstance(cfg[k], dict)) or (isinstance(dv, list) and not isinstance(cfg[k], list))):
            raise ConfigError(f"配置项「{k}」类型无效")
    for dotted, check, msg in _VALIDATION_RULES:
        val = _walk(cfg, dotted)
        if not check(None if val is _MISSING else val):
            raise ConfigError(msg)
    v_cfg = cfg.get("voice") if isinstance(cfg.get("voice"), dict) else {}
    up_m = v_cfg.get("unread_push_minutes", DEFAULT_CONFIG["voice"]["unread_push_minutes"])
    ma_m = v_cfg.get("unread_max_age_minutes", DEFAULT_CONFIG["voice"]["unread_max_age_minutes"])
    if type(up_m) is int and type(ma_m) is int and ma_m < up_m + 10:
        raise ConfigError("voice.unread_max_age_minutes 须比 voice.unread_push_minutes 至少大 10 分钟")
    for pk, pv in (cfg.get("paths") or {}).items():
        if not isinstance(pv, str):
            raise ConfigError(f"paths.{pk} 必须为字符串路径")
    if (sg := cfg.get("feishu", {}).get("social_groups")) is not None:
        if not isinstance(sg, dict):
            raise ConfigError("feishu.social_groups 必须为 JSON 对象")
        for gcid, gentry in sg.items():
            if not _NONEMPTY(gcid) or not isinstance(gentry, dict):
                raise ConfigError(f"feishu.social_groups 条目「{gcid}」须为非空群 ID 对应的配置对象")
            if not _NONEMPTY(gentry.get("role")):
                raise ConfigError(f"feishu.social_groups[{gcid}].role 必须为非空字符串")
            if (cm := gentry.get("context_messages")) is not None and (type(cm) is not int or cm < 0 or cm > 50):
                raise ConfigError(f"feishu.social_groups[{gcid}].context_messages 必须为 0–50 的整数")
            for bk in ("hide_signature", "react_ok", "read_only", "fast_reply", "watch_owner_mentions", "allow_bot_senders", "allow_all_feishu_docs", "reply_in_thread"):
                if bk in gentry and gentry[bk] is not None and not isinstance(gentry[bk], bool):
                    raise ConfigError(f"feishu.social_groups[{gcid}].{bk} 必须为布尔值（true/false）")
            sb_low = ""
            if "slow_backend" in gentry and gentry["slow_backend"] is not None:
                sb = gentry["slow_backend"]
                if not isinstance(sb, str):
                    raise ConfigError(f"feishu.social_groups[{gcid}].slow_backend 必须为字符串")
                if sb != "":
                    sb_low = sb.strip().lower()
                    if sb_low not in ("deepseek", "gemini"):
                        raise ConfigError(f"feishu.social_groups[{gcid}].slow_backend 无效（可选：deepseek、gemini）")
            sm_low = ""
            if "slow_model" in gentry and gentry["slow_model"] is not None:
                if not isinstance(gentry["slow_model"], str):
                    raise ConfigError(f"feishu.social_groups[{gcid}].slow_model 必须为字符串")
                if gentry["slow_model"] != "" and not gentry["slow_model"].strip():
                    raise ConfigError(f"feishu.social_groups[{gcid}].slow_model 不可为空白字符串")
                sm_low = gentry["slow_model"].strip().lower()
            sm_tail = sm_low.rsplit("/", 1)[-1]
            if sb_low == "gemini" and sm_tail.startswith(("deepseek-", "claude-", "gpt-", "o1-", "o3-", "o4-", "codex-")):
                raise ConfigError(f"feishu.social_groups[{gcid}].slow_model 与 slow_backend=gemini 不兼容")
            if sb_low == "deepseek" and sm_tail.startswith(("gemini-", "claude-", "gpt-", "o1-", "o3-", "o4-", "codex-")):
                raise ConfigError(f"feishu.social_groups[{gcid}].slow_model 与 slow_backend=deepseek 不兼容")
            se_low = ""
            if "slow_effort" in gentry and gentry["slow_effort"] is not None and gentry["slow_effort"] != "":
                se = gentry["slow_effort"]
                if not isinstance(se, str) or se.strip().lower() not in ("low", "medium", "high", "xhigh", "max"):
                    raise ConfigError(f"feishu.social_groups[{gcid}].slow_effort 无效（可选：low、medium、high、xhigh、max）")
                se_low = se.strip().lower()
                if sb_low == "gemini" and se_low == "max":
                    raise ConfigError(f"feishu.social_groups[{gcid}].slow_effort=max 不适用于 slow_backend=gemini")
                if sb_low == "deepseek" and se_low == "xhigh":
                    raise ConfigError(f"feishu.social_groups[{gcid}].slow_effort=xhigh 不适用于 slow_backend=deepseek")
                if sb_low == "gemini" and sm_tail:
                    if sm_tail.startswith("gemini-pro-orchestrator"):
                        raise ConfigError(f"feishu.social_groups[{gcid}].slow_model 为无强度模型，不可同时配置 slow_effort")
                    for suf in ("-low", "-medium", "-high", "-xhigh"):
                        if sm_tail.endswith(suf) and suf[1:] != se_low:
                            raise ConfigError(f"feishu.social_groups[{gcid}].slow_model 末尾档位与 slow_effort={se_low} 不一致")
            if not sb_low and (sm_low or se_low):
                raise ConfigError(f"feishu.social_groups[{gcid}] 设置 slow_model 或 slow_effort 时必须同时指定 slow_backend")
            for lk in ("read_paths", "allowed_tools", "web_read_domains", "allowed_mcp_servers", "allowed_wiki_spaces"):
                if lk in gentry and gentry[lk] is not None and not (isinstance(gentry[lk], list) and all(isinstance(x, str) for x in gentry[lk])):
                    raise ConfigError(f"feishu.social_groups[{gcid}].{lk} 必须为字符串数组")
            if "fun_guide" in gentry and gentry["fun_guide"] is not None and not isinstance(gentry["fun_guide"], str):
                raise ConfigError(f"feishu.social_groups[{gcid}].fun_guide 必须为字符串")
            if "meme_mode" in gentry and gentry["meme_mode"] is not None and gentry["meme_mode"] not in ("off", "low", "normal"):
                raise ConfigError(f"feishu.social_groups[{gcid}].meme_mode 无效（可选：off、low、normal）")
            if "name" in gentry and gentry["name"] is not None and not isinstance(gentry["name"], str):
                raise ConfigError(f"feishu.social_groups[{gcid}].name 必须为字符串")
    if (ms := cfg.get("mcp_servers")) is not None:
        if not isinstance(ms, dict):
            raise ConfigError("mcp_servers 必须为 JSON 对象")
        for sname, sentry in ms.items():
            if not _NONEMPTY(sname) or not isinstance(sentry, dict):
                raise ConfigError(f"mcp_servers 条目「{sname}」须为非空服务名对应的配置对象")
            tr = str(sentry.get("transport") or "").strip().lower()
            if tr not in ("stdio", "http"):
                raise ConfigError(f"mcp_servers[{sname}].transport 无效（可选：stdio、http）")
            if tr == "stdio":
                cmd = sentry.get("command")
                if not (isinstance(cmd, list) and cmd and all(_NONEMPTY(x) for x in cmd)):
                    raise ConfigError(f"mcp_servers[{sname}].command 必须为非空字符串数组")
            elif not _NONEMPTY(sentry.get("url")):
                raise ConfigError(f"mcp_servers[{sname}].url 必须为非空字符串")
            if (at := sentry.get("allowed_tools")) is not None and not (isinstance(at, list) and all(isinstance(x, str) for x in at)):
                raise ConfigError(f"mcp_servers[{sname}].allowed_tools 必须为字符串数组")
            for dk in ("headers", "env"):
                if (dv := sentry.get(dk)) is not None and not (isinstance(dv, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in dv.items())):
                    raise ConfigError(f"mcp_servers[{sname}].{dk} 必须为字符串键值对象")
            if (ts := sentry.get("timeout_seconds")) is not None and not _POS_NUM(ts):
                raise ConfigError(f"mcp_servers[{sname}].timeout_seconds 必须为正数")
    if (dm := cfg.get("dm_escrow")) is not None:
        for cid, centry in (dm.get("contacts") or {}).items():
            if not _NONEMPTY(cid) or not isinstance(centry, dict):
                raise ConfigError(f"dm_escrow.contacts 条目「{cid}」须为非空会话 ID 对应的配置对象")
            if centry.get("tier") not in ("VIP", "L3_AUTO", "IGNORE"):
                raise ConfigError(f"dm_escrow.contacts[{cid}].tier 无效（可选：VIP、L3_AUTO、IGNORE）")
            for sk in ("name", "open_id", "role_hint", "note", "report_template"):
                if sk in centry and centry[sk] is not None and not isinstance(centry[sk], str):
                    raise ConfigError(f"dm_escrow.contacts[{cid}].{sk} 必须为字符串")
            if "aliases" in centry and centry["aliases"] is not None and not (isinstance(centry["aliases"], list) and all(isinstance(x, str) for x in centry["aliases"])):
                raise ConfigError(f"dm_escrow.contacts[{cid}].aliases 必须为字符串数组")
    _validate_tasks_tier_config(cfg)
    _validate_authz_config(cfg)
    return True


def _validate_authz_config(cfg):
    acfg = cfg.get("authz")
    if not isinstance(acfg, dict):
        return
    rg = acfg.get("resource_groups")
    if rg is not None:
        if not isinstance(rg, dict):
            raise ConfigError("authz.resource_groups 必须为 JSON 对象")
        for gk in ("repo_groups", "meego_spaces", "feishu_spaces"):
            gv = rg.get(gk)
            if gv is not None and not isinstance(gv, dict):
                raise ConfigError(f"authz.resource_groups.{gk} 必须为 JSON 对象")
        for rname, rdef in (rg.get("repo_groups") or {}).items():
            if not _NONEMPTY(rname) or not isinstance(rdef, dict):
                raise ConfigError(f"authz.resource_groups.repo_groups.{rname} 须为配置对象")
            for lk in ("manifest_workspaces", "include_repos", "include_remotes", "exclude_repos", "exclude_remotes"):
                if lk in rdef and rdef[lk] is not None and not (isinstance(rdef[lk], list) and all(isinstance(x, str) for x in rdef[lk])):
                    raise ConfigError(f"authz.resource_groups.repo_groups.{rname}.{lk} 必须为字符串数组")
            if "remote_prefix" in rdef and rdef["remote_prefix"] is not None and not isinstance(rdef["remote_prefix"], str):
                raise ConfigError(f"authz.resource_groups.repo_groups.{rname}.remote_prefix 必须为字符串")
        for mname, mvals in (rg.get("meego_spaces") or {}).items():
            if not _NONEMPTY(mname) or not (isinstance(mvals, list) and all(isinstance(x, str) for x in mvals)):
                raise ConfigError(f"authz.resource_groups.meego_spaces.{mname} 必须为字符串数组")
    for idx, pol in enumerate(acfg.get("policies") or ()):
        if not isinstance(pol, dict):
            raise ConfigError(f"authz.policies[{idx}] 必须为 JSON 对象")
        if pol.get("mode") not in ("auto", "approve", "deny"):
            raise ConfigError(f"authz.policies[{idx}].mode 无效（可选：auto、approve、deny）")
        for lk in ("roles", "tools", "subcommands"):
            if lk in pol and pol[lk] is not None and not (isinstance(pol[lk], list) and all(isinstance(x, str) for x in pol[lk])):
                raise ConfigError(f"authz.policies[{idx}].{lk} 必须为字符串数组")
        if "resources" in pol and pol["resources"] is not None and not isinstance(pol["resources"], dict):
            raise ConfigError(f"authz.policies[{idx}].resources 必须为 JSON 对象")


def _validate_task_spec_entry(label, spec, backend):
    if not isinstance(spec, dict):
        raise ConfigError(f"{label} 必须为 JSON 对象")
    unknown = set(spec) - {"model", "effort"}
    if unknown:
        raise ConfigError(f"{label} 包含不支持的字段：{', '.join(sorted(str(x) for x in unknown))}")
    if "model" in spec and not isinstance(spec["model"], str):
        raise ConfigError(f"{label}.model 必须为字符串")
    if "effort" in spec:
        if not isinstance(spec["effort"], str):
            raise ConfigError(f"{label}.effort 必须为字符串")
        eff = spec["effort"].strip().lower()
        allowed = (
            ("", "low", "medium", "high", "xhigh") if backend == "codex"
            else (("", "low", "medium", "high", "max") if backend == "deepseek" else (("", "low", "medium", "high") if backend == "claude" else ("", "low", "medium", "high", "xhigh")))
        )
        if eff not in allowed:
            raise ConfigError(f"{label}.effort 无效（{backend} 可选：{', '.join(x for x in allowed if x)} 或空字符串）")


def _validate_tasks_tier_config(cfg):
    tcfg = cfg.get("tasks") if isinstance(cfg.get("tasks"), dict) else {}
    unknown_top = set(tcfg) - {"batch_coalesce_seconds", "notify_each", "max_tool_steps", "soft_timeout_seconds", "default_tier", "defaults", "tiers"}
    if unknown_top:
        raise ConfigError(f"tasks 包含不支持的配置项：{', '.join(sorted(str(x) for x in unknown_top))}")
    defaults_map = tcfg.get("defaults")
    if defaults_map is not None:
        for bk, spec in defaults_map.items():
            if bk not in VALID_BACKENDS:
                raise ConfigError(f"tasks.defaults.{bk} 底座无效（可选：{', '.join(sorted(VALID_BACKENDS))}）")
            _validate_task_spec_entry(f"tasks.defaults.{bk}", spec, bk)
    tiers_map = tcfg.get("tiers")
    if tiers_map is not None:
        for tier_name, bmap in tiers_map.items():
            if tier_name not in ("light", "standard", "heavy"):
                raise ConfigError(f"tasks.tiers.{tier_name} 档位无效（可选：light、standard、heavy）")
            if not isinstance(bmap, dict):
                raise ConfigError(f"tasks.tiers.{tier_name} 必须为 JSON 对象")
            for bk, spec in bmap.items():
                if bk == "max_tool_steps":
                    if type(spec) is not int or not (0 <= spec <= 5000):
                        raise ConfigError(f"tasks.tiers.{tier_name}.max_tool_steps 必须为 0–5000 之间的整数")
                    continue
                if bk == "soft_timeout_seconds":
                    if type(spec) is not int or not (0 <= spec <= 86400):
                        raise ConfigError(f"tasks.tiers.{tier_name}.soft_timeout_seconds 必须为 0–86400 之间的整数")
                    continue
                if bk not in VALID_BACKENDS:
                    raise ConfigError(f"tasks.tiers.{tier_name}.{bk} 底座无效（可选：{', '.join(sorted(VALID_BACKENDS))}）")
                _validate_task_spec_entry(f"tasks.tiers.{tier_name}.{bk}", spec, bk)


def _write_config_atomic(target, data):
    text = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    atomic_bytes(target, text.encode("utf-8"), mode=0o600)
    _remember_good(target, text, _strip_comments(data))


def list_backups(path=None):
    target = config_path(path)
    if not target.parent.is_dir():
        return []
    pref = f"{target.name}.bak-"
    return sorted((p for p in target.parent.iterdir() if p.is_file() and p.name.startswith(pref)), key=lambda p: p.name, reverse=True)


def _create_backup_unlocked(target, *, max_backups=MAX_CONFIG_BACKUPS, clock=time.time):
    if not target.is_file():
        return None
    stamp = dt.datetime.fromtimestamp(float(clock()), BEIJING).strftime("%Y%m%d-%H%M%S-%f")
    base = f"{target.name}.bak-{stamp}"
    cand, seq = target.with_name(base), 1
    while cand.exists():
        cand, seq = target.with_name(f"{base}-{seq:03d}"), seq + 1
    atomic_bytes(cand, target.read_bytes(), mode=0o600)
    for stale in list_backups(target)[max(1, int(max_backups)) :]:
        stale.unlink(missing_ok=True)
    return cand


def _diff_configs(before, after):
    bf, af = _flatten_leaves(before), _flatten_leaves(after)
    return [{"key": k, "old": bf.get(k), "new": af.get(k)} for k in sorted(set(bf) | set(af)) if bf.get(k) != af.get(k)]


def get_config_value(dotted=None, *, path=None):
    merged = load_config(path)
    if not dotted or not str(dotted).strip():
        return {"key": "", "value": merged, "backups": [p.name for p in list_backups(path)]}
    key = normalize_config_key(dotted)
    val = _walk(merged, key)
    if val is _MISSING:
        raise ConfigError(f"未找到配置项：{key}")
    return {"key": key, "value": copy.deepcopy(val)}


def set_config_value(dotted, value, *, path=None, allow_protected=False, max_backups=MAX_CONFIG_BACKUPS, clock=time.time):
    key = normalize_config_key(dotted)
    if not allow_protected and is_protected_key(key):
        raise ConfigError(f"配置项「{key}」受安全策略保护，不允许经 config set 修改，请本人手工编辑配置文件")
    if (top := key.split(".", 1)[0]) not in DEFAULT_CONFIG and not allow_protected:
        raise ConfigError(f"未知的顶层配置项：{top}（允许范围：{', '.join(sorted(DEFAULT_CONFIG))}）")

    target = config_path(path)
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with file_lock(target.with_name(target.name + ".lock"), exclusive=True):
        raw = load_user_config(target, strict=True) if target.is_file() else {}
        before = _deep_merge(DEFAULT_CONFIG, raw)
        old_val = _walk(before, key)
        updated = copy.deepcopy(raw)
        _set_nested(updated, key, value)
        after = _deep_merge(DEFAULT_CONFIG, updated)
        diffs = _diff_configs(before, after)
        if not allow_protected:
            for item in diffs:
                if is_protected_key(item["key"]):
                    raise ConfigError(f"配置项「{item['key']}」受安全策略保护，不允许经 config set 修改，请本人手工编辑配置文件")
        validate_config(after)
        bak = _create_backup_unlocked(target, max_backups=max_backups, clock=clock)
        _write_config_atomic(target, updated)

    changed = [d["key"] for d in diffs] or [key]
    rkeys = requires_restart(changed)
    return {
        "key": key, "old_value": None if old_val is _MISSING else copy.deepcopy(old_val),
        "new_value": copy.deepcopy(_walk(after, key)), "backup": bak.name if bak else None,
        "diffs": diffs, "changed_keys": changed, "needs_restart": bool(rkeys), "restart_keys": rkeys,
    }


def _update_pairing(open_id, chat_id, *, path=None, max_backups=MAX_CONFIG_BACKUPS, clock=time.time):
    target = config_path(path)
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with file_lock(target.with_name(target.name + ".lock"), exclusive=True):
        updated = copy.deepcopy(load_user_config(target, strict=True) if target.is_file() else {})
        _set_nested(updated, "owner.open_id", open_id)
        _set_nested(updated, "feishu.dm_chat_id", chat_id)
        validate_config(_deep_merge(DEFAULT_CONFIG, updated))
        bak = _create_backup_unlocked(target, max_backups=max_backups, clock=clock)
        _write_config_atomic(target, updated)
    return bak.name if bak else None


def set_pairing_identity(open_id, chat_id, *, path=None, max_backups=MAX_CONFIG_BACKUPS, clock=time.time):
    oid, cid = str(open_id or "").strip(), str(chat_id or "").strip()
    if not oid or not cid or has_forbidden_char(oid) or has_forbidden_char(cid):
        raise ConfigError("配对写入需要合法且非空的 open_id 与 dm_chat_id")
    return {"open_id": oid, "dm_chat_id": cid, "backup": _update_pairing(oid, cid, path=path, max_backups=max_backups, clock=clock)}


def clear_pairing_identity(*, path=None, max_backups=MAX_CONFIG_BACKUPS, clock=time.time):
    return {"backup": _update_pairing("", "", path=path, max_backups=max_backups, clock=clock)}


def rollback_config(version=None, *, path=None, max_backups=MAX_CONFIG_BACKUPS, clock=time.time):
    target = config_path(path)
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with file_lock(target.with_name(target.name + ".lock"), exclusive=True):
        backups = list_backups(target)
        if not backups:
            raise ConfigError("没有可回滚的配置备份（尚无 config.json.bak-* 文件）")
        if not version or not str(version).strip():
            chosen = backups[0]
        else:
            ver = str(version).strip()
            if "/" in ver or "\\" in ver or ".." in ver:
                raise ConfigError(f"备份版本名无效：{ver!r}")
            exp = ver if ver.startswith(f"{target.name}.bak-") else f"{target.name}.bak-{ver}"
            chosen = next((p for p in backups if p.name == exp), None)
            if chosen is None:
                raise ConfigError(f"未找到指定的配置备份：{ver}")
        try:
            raw_bak = json.loads(chosen.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ConfigError(f"备份文件损坏无法读取（{chosen.name}）：{exc}") from exc
        if not isinstance(raw_bak, dict):
            raise ConfigError(f"备份文件格式无效（须为 JSON 对象）：{chosen.name}")

        cleaned = _strip_comments(raw_bak)
        raw_cur = load_user_config(target, strict=True) if target.is_file() else {}
        before, cur_flat = _deep_merge(DEFAULT_CONFIG, raw_cur), _flatten_leaves(raw_cur)
        for pk, pv in cur_flat.items():
            if is_protected_key(pk):
                _set_nested(cleaned, pk, pv)
        for pk in list(_flatten_leaves(cleaned)):
            if is_protected_key(pk) and pk not in cur_flat:
                parts, node = pk.split("."), cleaned
                for p in parts[:-1]:
                    node = node.get(p) if isinstance(node, dict) else None
                if isinstance(node, dict):
                    node.pop(parts[-1], None)
        after = _deep_merge(DEFAULT_CONFIG, cleaned)
        validate_config(after)
        bak_created = _create_backup_unlocked(target, max_backups=max_backups, clock=clock)
        _write_config_atomic(target, cleaned)

    diffs = _diff_configs(before, after)
    changed = [d["key"] for d in diffs]
    rkeys = requires_restart(changed)
    return {
        "version": chosen.name, "backup_created": bak_created.name if bak_created else None,
        "diffs": diffs, "changed_keys": changed, "needs_restart": bool(rkeys), "restart_keys": rkeys,
    }


def _path_setting(key, default, config=None, path=None):
    raw = str(get_setting(key, default, config=config, path=path) or default).strip()
    return Path(raw).expanduser().absolute() if raw else None


def knowledge_dir(config=None, *, path=None):
    return _path_setting("paths.knowledge", "~/dudu-workspace", config, path)


def projects_dir(config=None, *, path=None):
    return _path_setting("paths.projects", "~/Projects", config, path)


def projects_registry_dir(config=None, *, path=None):
    raw = str(get_setting("paths.projects_registry", "~/.config/dudu-core/projects", config=config, path=path) or "").strip()
    return Path(raw).expanduser().absolute() if raw else None


def board_port(config=None, *, path=None):
    try:
        p = int(get_setting("board.port", 61980, config=config, path=path))
        return p if 0 <= p <= 65535 else 61980
    except (TypeError, ValueError):
        return 61980


def max_parallel(config=None, *, path=None):
    try:
        return max(1, int(get_setting("max_parallel", 12, config=config, path=path)))
    except (TypeError, ValueError):
        return 12


def assistant_name(config=None, *, path=None):
    for key in ("assistant.name", "feishu.bot_name"):
        val = str(get_setting(key, "", config=config, path=path) or "").strip()
        if val:
            return val
    return "Dudu"


def stall_seconds(config=None, *, path=None):
    try:
        n = float(get_setting("stall_seconds", 1200, config=config, path=path))
        return n if n > 0 else 1200.0
    except (TypeError, ValueError):
        return 1200.0


def first_byte_stall_seconds(config=None, *, path=None):
    raw = get_setting("first_byte_stall_seconds", 90, config=config, path=path)
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return 90.0
    try:
        n = float(raw)
    except (TypeError, ValueError, OverflowError):
        return 90.0
    if not math.isfinite(n) or n < 0 or n > 86400:
        return 90.0
    return None if n == 0 else n
