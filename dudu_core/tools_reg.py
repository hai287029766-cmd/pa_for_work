"""工具登记表 tools.json、dudu tool 路由与代跑、对外工具审批及运行记录（G2 / 默认拒绝）。"""
import copy
import itertools
import logging
import math
import os
import re
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

from .approvals import _STRICT_INT_RE, _has_dotdot, norm_param_key, normalize_path_value, parse_call_params
from .paths import (
    append_jsonl, atomic_json, file_lock, has_forbidden_char, outward_pending_path,
    read_json, read_jsonl, runs_root, state_dir, tool_calls_path, tools_path,
)
from .permissions import READ_REL, is_under, protected_paths

TOOL_NAME_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
_SUBCMD_RE = re.compile(r"[A-Za-z0-9_.:-]{1,48}")
_PROXY_ENV_KEYS = frozenset({
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
    "http_proxy", "https_proxy", "all_proxy",
})
_CALL_SEQ, _APR_SEQ = itertools.count(1), itertools.count(1)
MAX_IPC_OUTPUT, DEFAULT_TOOL_TIMEOUT = 120000, 180
PENDING_APPROVAL_TTL_SECONDS = 86400.0


class ToolError(ValueError):
    """工具登记或调用错误。"""


def normalize_tool_name(value):
    name = value.strip() if isinstance(value, str) else ""
    if not name or not TOOL_NAME_RE.fullmatch(name):
        raise ToolError("工具名须为 1–64 位英文、数字及 _ . : -")
    return name


def _expand_path(raw):
    text = str(raw or "").strip()
    if not text or "\0" in text or has_forbidden_char(text) or not (p := Path(text).expanduser()).is_absolute():
        raise ToolError(f"工具目录/状态目录须为合法绝对路径：{raw!r}")
    return str(p.absolute())


def _norm_param_list(raw):
    return list(dict.fromkeys(
        nk for item in (raw or ()) if (nk := norm_param_key(item)) and re.fullmatch(r"[a-z0-9_]{1,64}", nk)
    ))


def _is_under_folded(path_obj, roots):
    cand = str(Path(path_obj).resolve(strict=False))
    if sys.platform == "darwin":
        cand_cmp = cand.casefold()
        for r in roots:
            rc = str(Path(r).resolve(strict=False)).casefold().rstrip("/")
            if rc and (cand_cmp == rc or cand_cmp.startswith(rc + "/")):
                return True
        return False
    return is_under(Path(cand), [Path(r).resolve(strict=False) for r in roots])


def _sensitive_host_roots(state_base=None, config_override=None):
    h = Path.home()
    write_protected, read_denied = protected_paths(state_base=state_base, config_override=config_override)
    items = [
        "/etc", "/private/etc",
        *(str(h / rel) for rel in READ_REL),
        *write_protected,
        *read_denied,
    ]
    return sorted({str(Path(x).resolve(strict=False)) for x in items if x})


def _norm_host_roots(raw, *, state_base=None, config_override=None):
    if raw is None:
        return []
    if not isinstance(raw, (list, tuple)):
        raise ToolError("allowed_path_roots 须为字符串数组")
    if not raw:
        return []
    home_p = Path.home().resolve(strict=False)
    broad = {str(home_p), str(home_p / ".config"), str(home_p / ".local")}
    broad_cmp = {x.casefold() for x in broad} if sys.platform == "darwin" else broad
    sens = _sensitive_host_roots(state_base=state_base, config_override=config_override)
    out = []
    for item in raw:
        txt = str(item or "").strip()
        if not txt or "\0" in txt or has_forbidden_char(txt):
            raise ToolError(f"allowed_path_roots 包含非法路径：{item!r}")
        p = Path(txt).expanduser()
        if not p.is_absolute():
            raise ToolError(f"allowed_path_roots 须为绝对路径：{item!r}")
        rp = str(p.resolve(strict=False))
        segs = [s for s in rp.split("/") if s]
        rp_cmp = rp.casefold() if sys.platform == "darwin" else rp
        if len(segs) < 3 or rp_cmp in broad_cmp:
            raise ToolError(f"allowed_path_roots 过于宽泛，拒绝：{item!r}")
        if _is_under_folded(rp, sens):
            raise ToolError(f"allowed_path_roots 禁止设为敏感系统或内核目录：{item!r}")
        if rp not in out:
            out.append(rp)
    return out


def _normalize_tool_entry(name, raw, *, state_base=None, config_override=None):
    clean = normalize_tool_name(name)
    if not isinstance(raw, dict):
        raise ToolError(f"工具「{clean}」配置须为对象")
    cmd = raw.get("command")
    if not isinstance(cmd, list) or not cmd or not all(isinstance(x, str) for x in cmd) or not cmd[0].strip():
        raise ToolError(f"工具「{clean}」的 command 须为非空字符串数组")
    norm_cmd = []
    for i, x in enumerate(cmd):
        if "\0" in x or has_forbidden_char(x, allow_ws=True):
            raise ToolError("工具命令参数包含非法字符")
        norm_cmd.append(str(Path(x).expanduser().absolute()) if i == 0 and (x.startswith("~/") or x == "~") else x)

    cwd = _expand_path(raw["cwd"]) if (isinstance(raw.get("cwd"), str) and raw["cwd"].strip()) else ""
    desc = str(raw.get("description") or "").strip()
    if has_forbidden_char(desc, allow_ws=True):
        raise ToolError(f"工具「{clean}」说明含非法控制字符")

    env_clean = {}
    for k, v in (raw.get("env") if isinstance(raw.get("env"), dict) else {}).items():
        if not isinstance(k, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k) or has_forbidden_char(str(v)):
            raise ToolError(f"工具「{clean}」环境变量无效：{k!r}")
        env_clean[k] = str(v)

    timeout = raw.get("timeout_seconds")
    if timeout is None:
        timeout = DEFAULT_TOOL_TIMEOUT
    elif type(timeout) is not int or timeout < 1:
        raise ToolError(f"工具「{clean}」timeout_seconds 须为正整数")

    path_params = _norm_param_list(raw.get("path_params"))
    params = list(dict.fromkeys([*_norm_param_list(raw.get("params")), *path_params]))
    bool_params = [p for p in _norm_param_list(raw.get("bool_params")) if p not in params]
    free_params = [p for p in _norm_param_list(raw.get("free_params")) if p not in params and p not in bool_params]
    readonly_actions = []
    for item in (raw.get("readonly_actions") or ()):
        sa = str(item or "").strip()
        if not sa or sa.startswith("-") or sa in (".", "..") or not _SUBCMD_RE.fullmatch(sa):
            raise ToolError(f"工具「{clean}」readonly_actions 包含无效子命令：{item!r}")
        if sa not in readonly_actions:
            readonly_actions.append(sa)
    readonly_params = _norm_param_list(raw.get("readonly_params"))
    for bk in ("sandbox_ok", "host_internal", "host_readonly", "needs_credentials", "outward", "irreversible", "strip_proxy", "write_tool", "authz_managed"):
        if bk in raw and type(raw[bk]) is not bool:
            raise ToolError(f"工具「{clean}」{bk} 须为布尔值")
    strip_proxy = bool(raw.get("strip_proxy", False))
    host_internal = bool(raw.get("host_internal", False))
    host_readonly = bool(raw.get("host_readonly", False))
    write_tool = bool(raw.get("write_tool", False))
    authz_managed = bool(raw.get("authz_managed", False))
    allowed_path_roots = _norm_host_roots(raw.get("allowed_path_roots"), state_base=state_base, config_override=config_override)
    if host_internal and path_params and not allowed_path_roots:
        raise ToolError(f"工具「{clean}」为 host_internal 且声明了 path_params，必须显式配置 allowed_path_roots")
    raw_subs = raw.get("allowed_subcommands")
    if raw_subs is not None and not isinstance(raw_subs, (list, tuple)):
        raise ToolError(f"工具「{clean}」allowed_subcommands 须为字符串数组")
    allowed_subcommands = []
    for item in (raw_subs or ()):
        sa = str(item or "").strip()
        if not sa or sa.startswith("-") or sa in (".", "..") or not _SUBCMD_RE.fullmatch(sa):
            raise ToolError(f"工具「{clean}」allowed_subcommands 包含无效子命令：{item!r}")
        if sa not in allowed_subcommands:
            allowed_subcommands.append(sa)
    int_ranges = {}
    if raw.get("int_ranges") is not None:
        if not isinstance(raw["int_ranges"], dict):
            raise ToolError(f"工具「{clean}」int_ranges 须为键值对象")
        for rk, rv in raw["int_ranges"].items():
            nk = norm_param_key(rk)
            if not re.fullmatch(r"[a-z0-9_]{1,64}", nk):
                raise ToolError(f"工具「{clean}」int_ranges 键名无效：{rk!r}")
            if nk in int_ranges:
                raise ToolError(f"工具「{clean}」int_ranges 存在重复归一化键名：{nk}")
            if not (isinstance(rv, (list, tuple)) and len(rv) == 2 and type(rv[0]) is int and type(rv[1]) is int and rv[0] <= rv[1]):
                raise ToolError(f"工具「{clean}」int_ranges.{nk} 须为 [min_int, max_int] 且 min <= max")
            int_ranges[nk] = [rv[0], rv[1]]
    return {
        "name": clean, "command": norm_cmd, "cwd": cwd, "description": desc,
        "sandbox_ok": bool(raw.get("sandbox_ok", False)),
        "host_internal": host_internal, "host_readonly": host_readonly,
        "needs_credentials": bool(raw.get("needs_credentials", False)),
        "outward": bool(raw.get("outward", False)), "irreversible": bool(raw.get("irreversible", False)),
        "params": params, "path_params": path_params, "bool_params": bool_params, "free_params": free_params,
        "readonly_actions": readonly_actions, "readonly_params": readonly_params, "allowed_subcommands": allowed_subcommands,
        "int_ranges": int_ranges, "allowed_path_roots": allowed_path_roots, "strip_proxy": strip_proxy,
        "write_tool": write_tool, "authz_managed": authz_managed,
        "tool_dirs": list(dict.fromkeys(_expand_path(p) for p in (raw.get("tool_dirs") or ()) if str(p or "").strip())),
        "state_dirs": list(dict.fromkeys(_expand_path(p) for p in (raw.get("state_dirs") or ()) if str(p or "").strip())),
        "env": env_clean, "timeout_seconds": timeout,
    }


_DEFAULT_SAFE_READONLY_PARAMS = frozenset({
    "pool", "dry_run", "json", "text", "days", "status", "keyword",
    "space", "type", "assignee", "priority", "id", "name",
    "offset", "page", "format",
})


def is_help_tool_args(tool, extra_args):
    """判定工具参数是否包含独立的 --help / -h（支持可选合法首子命令，仅在 -- 之前且前置参数已声明）。"""
    if not isinstance(extra_args, (list, tuple)) or not extra_args:
        return False
    bool_set = {norm_param_key(p) for p in ((tool or {}).get("bool_params") or ()) if str(p or "").strip()}
    val_set = {
        norm_param_key(p)
        for p in (*((tool or {}).get("params") or ()), *((tool or {}).get("path_params") or ()), *((tool or {}).get("free_params") or ()))
        if str(p or "").strip()
    }
    idx = 0
    s0 = str(extra_args[0])
    if s0 and not s0.startswith("-") and s0 != "--":
        allowed_subs = {str(x).strip() for x in ((tool or {}).get("allowed_subcommands") or ()) if str(x or "").strip()}
        ro_acts = {str(x).strip() for x in ((tool or {}).get("readonly_actions") or ()) if str(x or "").strip()}
        if allowed_subs:
            valid_sub = s0 in allowed_subs
        elif ro_acts:
            valid_sub = (s0 in ro_acts) or bool(_SUBCMD_RE.fullmatch(s0))
        else:
            valid_sub = bool(_SUBCMD_RE.fullmatch(s0))
        if not valid_sub:
            return False
        idx = 1
    skip_next = False
    for tok in extra_args[idx:]:
        s = str(tok)
        if skip_next:
            skip_next = False
            continue
        if s == "--":
            return False
        if s in ("-h", "--help"):
            return True
        if s.startswith("--"):
            if "=" in s:
                fn = norm_param_key(s.split("=", 1)[0])
                if fn not in val_set and fn not in bool_set:
                    return False
                continue
            fn = norm_param_key(s)
            if fn in bool_set:
                continue
            if fn in val_set:
                skip_next = True
                continue
            return False
        return False
    return False


def format_tool_local_help(tool):
    """生成工具的本地用法说明（不触发宿主命令执行，也不弹审批卡）。"""
    lines = [f"工具：{tool.get('name', '')}"]
    if tool.get("description"):
        lines.append(f"说明：{tool['description']}")
    if subs := list(tool.get("allowed_subcommands") or ()):
        lines.append("允许子命令：" + "、".join(subs))
    if ro_acts := list(tool.get("readonly_actions") or ()):
        lines.append("免审只读子命令：" + "、".join(ro_acts))
    if ro_ps := list(tool.get("readonly_params") or ()):
        lines.append("只读参数白名单：" + "、".join(f"--{p.replace('_', '-')}" for p in ro_ps))
    pparams = list(tool.get("path_params") or ())
    pp_set = set(pparams)
    if params := [p for p in (tool.get("params") or ()) if p not in pp_set]:
        lines.append("值参数：" + "、".join(f"--{p.replace('_', '-')}" for p in params))
    if bparams := list(tool.get("bool_params") or ()):
        lines.append("布尔开关：" + "、".join(f"--{p.replace('_', '-')}" for p in bparams))
    if pparams:
        lines.append("路径参数：" + "、".join(f"--{p.replace('_', '-')}" for p in pparams))
    if fparams := list(tool.get("free_params") or ()):
        lines.append("自由文本参数：" + "、".join(f"--{p.replace('_', '-')}" for p in fparams))
    if isinstance(ranges := tool.get("int_ranges"), dict) and ranges:
        lines.append("整数区间：" + "、".join(f"{k}=[{v[0]}..{v[1]}]" for k, v in ranges.items() if isinstance(v, (list, tuple)) and len(v) == 2))
    lines.append("提示：此帮助由 dudu-core 本地直接返回，未执行宿主命令、未触发审批。")
    return "\n".join(lines) + "\n"


def is_readonly_tool_call(tool, extra_args):
    """判定对外混合工具的本次调用是否严格命中免审只读子命令及安全参数白名单。"""
    if not isinstance(tool, dict) or not (tool.get("readonly_actions") or ()):
        return False
    try:
        args = _validate_extra_args(extra_args)
    except ToolError:
        return False
    if not args or args[0] not in tool["readonly_actions"]:
        return False
    if "--" in args[1:]:
        return False
    parsed, ok = parse_call_params(
        args[1:],
        declared_params=[*(tool.get("params") or ()), *(tool.get("free_params") or ())],
        bool_params=tool.get("bool_params") or (),
        allow_positional=False,
    )
    if not ok:
        return False
    keys = set(parsed.keys())
    ro_wl = {norm_param_key(p) for p in (tool.get("readonly_params") or ()) if str(p or "").strip()}
    if ro_wl:
        return keys.issubset(ro_wl)
    fp_pp = {norm_param_key(p) for p in (*(tool.get("free_params") or ()), *(tool.get("path_params") or ())) if str(p or "").strip()}
    if keys & fp_pp:
        return False
    return keys.issubset(_DEFAULT_SAFE_READONLY_PARAMS)


def validate_host_internal_call(tool, extra_args, *, state_base=None, config_override=None):
    """严格校验宿主机内部受控工具（host_internal）的子命令、声明参数、整数区间与路径防穿越。"""
    args = _validate_extra_args(extra_args)
    allowed_subs = list(tool.get("allowed_subcommands") or ())
    if allowed_subs:
        if not args or args[0] not in allowed_subs:
            raise ToolError(f"宿主机受控工具「{tool['name']}」仅允许子命令：{', '.join(allowed_subs)}")
        rest = args[1:]
    else:
        rest = args
    parsed, ok = parse_call_params(
        rest,
        declared_params=[*(tool.get("params") or ()), *(tool.get("free_params") or ())],
        bool_params=tool.get("bool_params") or (),
        allow_positional=False,
    )
    if not ok:
        raise ToolError(f"宿主机受控工具「{tool['name']}」拒绝未声明参数、短参数、-- 或位置参数")
    path_set = {norm_param_key(p) for p in (tool.get("path_params") or ()) if str(p or "").strip()}
    ranges = tool.get("int_ranges") if isinstance(tool.get("int_ranges"), dict) else {}
    sens_roots = _sensitive_host_roots(state_base=state_base, config_override=config_override) if path_set else ()
    for k, vals in parsed.items():
        for raw_v in vals:
            sv = str(raw_v)
            if k in path_set or _has_dotdot(sv):
                if normalize_path_value(sv, label=f"参数 {k}", strict=False) is None:
                    raise ToolError(f"宿主机受控工具「{tool['name']}」参数 {k} 路径非法或含穿越")
                if k in path_set:
                    if not (sv.startswith("/") or sv.startswith("~/")):
                        raise ToolError(f"宿主机受控工具「{tool['name']}」参数 {k} 必须为绝对路径（/ 或 ~/ 开头）")
                    real_p = Path(sv).expanduser().resolve(strict=False)
                    if _is_under_folded(real_p, sens_roots):
                        raise ToolError(f"宿主机受控工具「{tool['name']}」参数 {k} 禁止指向敏感系统或内核目录")
                    roots = tool.get("allowed_path_roots") or ()
                    if not roots or not _is_under_folded(real_p, roots):
                        raise ToolError(f"宿主机受控工具「{tool['name']}」参数 {k} 越出 allowed_path_roots 白名单")
            if k in ranges:
                lo, hi = int(ranges[k][0]), int(ranges[k][1])
                if not _STRICT_INT_RE.fullmatch(sv) or not (lo <= int(sv) <= hi):
                    raise ToolError(f"宿主机受控工具「{tool['name']}」参数 {k}={sv!r} 越界，允许区间 [{lo}, {hi}]")
    return args


def _execution_mode(tool):
    """outward > host_internal > needs_credentials > sandbox_ok；未声明任何执行属性默认拒绝（None）。"""
    for flag, mode in (
        ("outward", "outward"),
        ("host_internal", "host_internal"),
        ("needs_credentials", "proxied"),
        ("sandbox_ok", "local"),
    ):
        if tool.get(flag):
            return mode
    return None


def _expand_env_map(mapping):
    return {k: (str(Path(v).expanduser().absolute()) if str(v).startswith("~/") else str(v)) for k, v in (mapping or {}).items()}


def _tool_kernel_env(tool, *, strip_secrets=False):
    blocked = {"DUDU_ROLE", "DUDU_TOKEN", "DUDU_TASK_ID", "DUDU_TASK_LEAF"}
    drop_proxy = bool(tool.get("strip_proxy")) or str(tool.get("name") or "").startswith("perception-")
    env = {
        k: v for k, v in os.environ.items()
        if k not in blocked
        and (not drop_proxy or k not in _PROXY_ENV_KEYS)
        and (not strip_secrets or not any(s in k.upper() for s in ("KEY", "PASSWORD", "SECRET", "TOKEN")))
    }
    env.update(_expand_env_map(tool.get("env")))
    return env


def _clip(text, limit=4000):
    s = str(text or "")
    return s if len(s) <= limit else (s[: limit - 1] + "…")


def _validate_extra_args(args):
    if args is None:
        return []
    if not isinstance(args, list):
        raise ToolError("工具参数须为字符串数组")
    cleaned = [str(x) for x in args]
    if any("\0" in s or has_forbidden_char(s, allow_ws=True) for s in cleaned):
        raise ToolError("工具调用参数含非法控制字符")
    return cleaned


def _safe_ts(value):
    if isinstance(value, bool):
        return None
    try:
        ts = float(value)
    except (TypeError, ValueError):
        return None
    return ts if math.isfinite(ts) else None


def _is_stale_pending(rec, now, ttl_seconds):
    if not isinstance(rec, dict) or rec.get("status") != "pending":
        return False
    ts = _safe_ts(rec.get("created_at"))
    return ts is None or (now - ts) >= ttl_seconds


class ToolStore:
    def __init__(self, state_base=None, *, approvals=None, authz=None, roles=None, config_override=None, clock=time.time):
        self.base, self.approvals, self.authz, self.roles = state_dir(state_base), approvals, authz, roles
        self.config_override, self.clock = config_override, clock
        self.path, self.lock_path = tools_path(self.base), self.base / "tools.lock"
        self.calls_path, self.pending_path = tool_calls_path(self.base), outward_pending_path(self.base)
        self.pending_lock = self.base / "outward_pending.lock"
        self._active_lock = threading.Lock()
        self._active_calls = 0

    def has_active_calls(self):
        with self._active_lock:
            return bool(self._active_calls > 0)

    def _load_unlocked(self):
        raw = read_json(self.path, {})
        if isinstance(raw, dict) and isinstance(raw.get("tools"), (dict, list)):
            raw = raw["tools"]
        pairs = raw.items() if isinstance(raw, dict) else (
            ((it["name"], it) for it in raw if isinstance(it, dict) and isinstance(it.get("name"), str)) if isinstance(raw, list) else ()
        )
        out = {}
        for name, val in pairs:
            try:
                entry = _normalize_tool_entry(name, val, state_base=self.base, config_override=self.config_override)
                out[entry["name"]] = entry
            except ToolError:
                continue
        return out

    def list_tools(self):
        with file_lock(self.lock_path, exclusive=False):
            m = self._load_unlocked()
        return [copy.deepcopy(m[k]) for k in sorted(m)]

    def get_tool(self, name):
        if not isinstance(name, str) or not name.strip():
            return None
        with file_lock(self.lock_path, exclusive=False):
            item = self._load_unlocked().get(name.strip())
        return copy.deepcopy(item) if item else None

    def add_tool(self, name, *, command, cwd="", description="", sandbox_ok=False,
                 host_internal=False, host_readonly=False, needs_credentials=False, outward=False,
                 irreversible=False, params=None, path_params=None, bool_params=None, free_params=None,
                 readonly_actions=None, readonly_params=None, allowed_subcommands=None, int_ranges=None, allowed_path_roots=None,
                 strip_proxy=False, write_tool=False, authz_managed=False, tool_dirs=None, state_dirs=None, env=None, timeout_seconds=None):
        entry = _normalize_tool_entry(name, {
            "command": command, "cwd": cwd, "description": description, "sandbox_ok": sandbox_ok,
            "host_internal": host_internal, "host_readonly": host_readonly,
            "needs_credentials": needs_credentials, "outward": outward, "irreversible": irreversible,
            "params": params or [], "path_params": path_params or [], "bool_params": bool_params or [], "free_params": free_params or [],
            "readonly_actions": readonly_actions or [], "readonly_params": readonly_params or [],
            "allowed_subcommands": allowed_subcommands or [],
            "int_ranges": {} if int_ranges is None else int_ranges,
            "allowed_path_roots": allowed_path_roots or [], "strip_proxy": strip_proxy,
            "write_tool": bool(write_tool), "authz_managed": bool(authz_managed),
            "tool_dirs": tool_dirs or [], "state_dirs": state_dirs or [], "env": env or {},
            **({"timeout_seconds": timeout_seconds} if timeout_seconds is not None else {}),
        }, state_base=self.base, config_override=self.config_override)
        with file_lock(self.lock_path, exclusive=True):
            m = self._load_unlocked()
            m[entry["name"]] = entry
            atomic_json(self.path, dict(sorted(m.items())))
        return copy.deepcopy(entry)

    def remove_tool(self, name):
        clean = normalize_tool_name(name)
        with file_lock(self.lock_path, exclusive=True):
            m = self._load_unlocked()
            if clean not in m:
                raise ToolError(f"未找到工具「{clean}」")
            removed = m.pop(clean)
            atomic_json(self.path, dict(sorted(m.items())))
        return copy.deepcopy(removed)

    def sandbox_allowed_paths(self):
        read_dirs, state_dirs = [], []
        for t in self.list_tools():
            if _execution_mode(t) != "local":
                continue
            read_dirs.extend([*( [t["cwd"]] if t.get("cwd") else ()), *(t.get("tool_dirs") or ())])
            if "/" in (cmd0 := t["command"][0]):
                p0 = Path(cmd0)
                if p0.parent.exists():
                    read_dirs.append(str(p0.parent))
                if p0.parent.name == "bin" and p0.parent.parent.name == ".venv":
                    read_dirs.append(str(p0.parent.parent))
            state_dirs.extend(t.get("state_dirs") or ())
        return list(dict.fromkeys(read_dirs)), list(dict.fromkeys(state_dirs))

    def next_call_id(self):
        return f"tc-{int(float(self.clock()) * 1000)}-{next(_CALL_SEQ):04d}-{uuid.uuid4().hex[:6]}"

    def log_call(self, record):
        append_jsonl(self.calls_path, record)
        rid = record.get("run_id")
        if isinstance(rid, str) and rid.strip() and "/" not in rid and ".." not in rid and (rdir := runs_root(self.base) / rid.strip()).is_dir():
            append_jsonl(rdir / "tools.jsonl", record)
        return record

    def _rec(self, *, call_id, tool, mode, status, role, task_id=None, run_id=None, letter_id=None, project=None, command=None, cwd="", **extra):
        return {
            "call_id": str(call_id or self.next_call_id()), "time": float(self.clock()),
            "tool": str(tool or ""), "mode": mode, "status": status, "role": role,
            "task_id": task_id, "run_id": run_id, "letter_id": letter_id, "project": project,
            "command": list(command) if isinstance(command, list) else [], "cwd": str(cwd or ""), **extra,
        }

    def list_calls(self, *, role=None, limit=50):
        rows = sorted((r for r in read_jsonl(self.calls_path) if not role or r.get("role") == role), key=lambda r: float(r.get("time") or 0.0), reverse=True)
        return rows[:limit] if limit else rows

    def plan_call(self, name, extra_args=None, *, caller_role="user", role_read_only=False, is_owner=False, allow_local=True, task_id=None, run_id=None, letter_id=None, project=None):
        tool = self.get_tool(name)
        if tool is None:
            raise ToolError(f"未登记的工具「{name}」（可用 dudu tools list 查看）")
        if (mode := _execution_mode(tool)) is None:
            raise ToolError(f"工具「{tool['name']}」未声明执行属性（sandbox_ok / host_internal / needs_credentials / outward），默认拒绝执行")
        args = _validate_extra_args(extra_args)
        full_argv, call_id = [*tool["command"], *args], self.next_call_id()
        ctx = dict(caller_role=caller_role, task_id=task_id, run_id=run_id, letter_id=letter_id, project=project)

        from .authz import evaluate_authz
        az = evaluate_authz(
            tool, args, caller_role=caller_role, role_read_only=role_read_only, is_owner=is_owner,
            authz_store=self.authz, roles_store=self.roles,
            state_base=self.base, config_override=self.config_override,
        )
        if az["decision"] == "deny" and (az.get("hard_guard") or az.get("rule_id")):
            self.log_call(self._rec(call_id=call_id, tool=tool["name"], mode="authz_deny", status="denied",
                                    role=caller_role, task_id=task_id, run_id=run_id, letter_id=letter_id,
                                    project=project, command=full_argv, cwd=tool.get("cwd") or "",
                                    policy_id=az.get("rule_id")))
            logging.info("沙箱或权限拦截（authz_deny）：tool=%s，role=%s，rule=%s，reason=%s", tool["name"], caller_role, az.get("rule_id") or "-", az["reason"])
            raise PermissionError(az["reason"])

        if is_help_tool_args(tool, args):
            help_text = format_tool_local_help(tool)
            self.log_call(self._rec(call_id=call_id, tool=tool["name"], mode="local_help", status="ok",
                                    role=caller_role, task_id=task_id, run_id=run_id, letter_id=letter_id,
                                    project=project, command=full_argv, cwd=tool.get("cwd") or "",
                                    returncode=0, duration_ms=0, stdout_preview=_clip(help_text, 400)))
            logging.info("工具帮助本地直返（免审）：tool=%s，role=%s", tool["name"], caller_role)
            return {"mode": "proxied", "call_id": call_id, "tool": tool["name"], "returncode": 0,
                    "status": "ok", "outcome_status": "ok", "stdout": help_text, "stderr": "", "duration_ms": 0}

        if (allowed_subs := list(tool.get("allowed_subcommands") or ())) and (not args or args[0] not in allowed_subs):
            msg = f"工具「{tool['name']}」仅允许子命令：{', '.join(allowed_subs)}"
            logging.info("沙箱或权限拦截（子命令越界）：tool=%s，role=%s，args=%s", tool["name"], caller_role, args[:3])
            raise ToolError(msg)

        if az["decision"] == "deny":
            self.log_call(self._rec(call_id=call_id, tool=tool["name"], mode="authz_deny", status="denied",
                                    role=caller_role, task_id=task_id, run_id=run_id, letter_id=letter_id,
                                    project=project, command=full_argv, cwd=tool.get("cwd") or "",
                                    policy_id=az.get("rule_id")))
            logging.info("沙箱或权限拦截（authz_deny）：tool=%s，role=%s，rule=%s，reason=%s", tool["name"], caller_role, az.get("rule_id") or "-", az["reason"])
            raise PermissionError(az["reason"])
        if mode == "local" and not allow_local:
            logging.info("沙箱或权限拦截（禁止沙箱任务调本地工具）：tool=%s，role=%s，task=%s", tool["name"], caller_role, task_id or "-")
            raise PermissionError(f"工具「{tool['name']}」为 sandbox_ok 本地工具，不允许在 agy 沙箱任务中经 dudu tool 本地执行（防绕过沙箱）")
        if az["decision"] == "auto":
            if mode == "local":
                self.log_call(self._rec(call_id=call_id, tool=tool["name"], mode="authz_auto_local", status="started",
                                        role=caller_role, task_id=task_id, run_id=run_id, letter_id=letter_id,
                                        project=project, command=full_argv, cwd=tool.get("cwd") or "",
                                        policy_id=az.get("rule_id")))
                return {"mode": "local", "call_id": call_id, "tool": tool["name"], "command": full_argv,
                        "cwd": tool.get("cwd") or "", "env": _expand_env_map(tool.get("env")), "timeout_seconds": tool["timeout_seconds"]}
            if mode == "host_internal":
                validate_host_internal_call(tool, args, state_base=self.base, config_override=self.config_override)
            return self._execute_proxied(
                tool, full_argv, call_id=call_id, mode_label="authz_auto",
                approval_id=(f"policy:{az['rule_id']}" if az.get("rule_id") else None),
                inject_ctx=True, **ctx,
            )
        if az["decision"] == "approve":
            if mode == "host_internal":
                validate_host_internal_call(tool, args, state_base=self.base, config_override=self.config_override)
            apr = self._create_approval(tool, full_argv, args=args, call_id=call_id, policy_id=az.get("rule_id"), **ctx)
            self.log_call(self._rec(call_id=call_id, tool=tool["name"], mode="authz_approve", status="pending_approval",
                                    role=caller_role, task_id=task_id, run_id=run_id, letter_id=letter_id,
                                    project=project, command=full_argv, cwd=tool.get("cwd") or "", approval_id=apr["id"],
                                    policy_id=az.get("rule_id")))
            return {
                "mode": "pending_approval", "call_id": call_id, "approval": apr,
                "text": f"受控工具「{tool['name']}」需本人确认后执行（申请编号：{apr['id']}）。已推送确认请求，可在看板或私聊一键处理。",
            }

        if mode == "local":
            self.log_call(self._rec(call_id=call_id, tool=tool["name"], mode="sandbox_local", status="started",
                                    role=caller_role, task_id=task_id, run_id=run_id, letter_id=letter_id,
                                    project=project, command=full_argv, cwd=tool.get("cwd") or ""))
            return {"mode": "local", "call_id": call_id, "tool": tool["name"], "command": full_argv,
                    "cwd": tool.get("cwd") or "", "env": _expand_env_map(tool.get("env")), "timeout_seconds": tool["timeout_seconds"]}
        if mode == "host_internal":
            validate_host_internal_call(tool, args, state_base=self.base, config_override=self.config_override)
            return self._execute_proxied(tool, full_argv, call_id=call_id, mode_label="host_internal_proxied", **ctx)
        if mode == "proxied":
            return self._execute_proxied(tool, full_argv, call_id=call_id, **ctx)

        if is_readonly_tool_call(tool, args):
            return self._execute_proxied(tool, full_argv, call_id=call_id, mode_label="kernel_proxied_readonly", **ctx)

        if self.approvals is not None and (matched := self.approvals.find_match(
            tool["name"], args, caller_role=caller_role,
            declared_params=[*(tool.get("params") or ()), *(tool.get("free_params") or ())],
            bool_params=tool.get("bool_params") or (),
            path_params=tool.get("path_params") or (),
        )) is not None:
            res = self._execute_proxied(tool, full_argv, call_id=call_id, mode_label="outward_standing", approval_id=f"rule-{matched['id']}", **ctx)
            updated = self.approvals.record_use(matched["id"]) or matched
            res.update(
                matched_approval_id=matched["id"], matched_approval=updated,
                args_summary=_clip(" ".join(args), 240) if args else "（无额外参数）",
                should_notify=bool(updated.get("irreversible_notify") or tool.get("irreversible")),
            )
            return res

        apr = self._create_approval(tool, full_argv, args=args, call_id=call_id, **ctx)
        self.log_call(self._rec(call_id=call_id, tool=tool["name"], mode="outward", status="pending_approval",
                                role=caller_role, task_id=task_id, run_id=run_id, letter_id=letter_id,
                                project=project, command=full_argv, cwd=tool.get("cwd") or "", approval_id=apr["id"]))
        return {
            "mode": "pending_approval", "call_id": call_id, "approval": apr,
            "text": f"对外工具「{tool['name']}」需本人确认后执行（申请编号：{apr['id']}）。已发送确认请求至本人私聊，同意后内核会自动执行并回传结果。",
        }

    def _execute_proxied(self, tool, full_argv, *, call_id, caller_role, task_id, run_id, letter_id, project, mode_label="kernel_proxied", approval_id=None, inject_ctx=False):
        started = float(self.clock())
        env = _tool_kernel_env(tool, strip_secrets=not tool.get("needs_credentials") and not tool.get("outward"))
        if inject_ctx:
            env["DUDU_KERNEL_PROXIED"] = "1"
            env["DUDU_CALLER_ROLE"] = str(caller_role or "")
            env["DUDU_STATE"] = str(self.base)
            if self.config_override is not None:
                env["DUDU_CONFIG"] = str(self.config_override)
            if task_id:
                env["DUDU_CALLER_TASK_ID"] = str(task_id)
        with self._active_lock:
            self._active_calls += 1
        try:
            try:
                r = subprocess.run(full_argv, cwd=tool.get("cwd") or None, env=env, capture_output=True, text=True, timeout=tool.get("timeout_seconds") or DEFAULT_TOOL_TIMEOUT)
                rc, out, err, status = int(r.returncode), r.stdout or "", r.stderr or "", ("ok" if r.returncode == 0 else f"exit_{r.returncode}")
            except subprocess.TimeoutExpired as exc:
                rc, status = 124, "timeout"
                out = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
                err = (exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")) + "\n工具执行超时"
            except FileNotFoundError:
                rc, out, err, status = 127, "", f"找不到可执行文件：{full_argv[0]}", "not_found"
            except OSError as exc:
                rc, out, err, status = 126, "", f"启动工具失败：{exc}", "os_error"

            dur = max(0, int((float(self.clock()) - started) * 1000))
            is_unknown = (status == "timeout") and bool(approval_id or tool.get("outward"))
            log_status = "unknown" if is_unknown else status
            extra = {"returncode": rc, "duration_ms": dur, "stdout_preview": _clip(out, 1000), "stderr_preview": _clip(err, 1000),
                     **({"approval_id": approval_id} if approval_id else {})}
            self.log_call(self._rec(call_id=call_id, tool=tool["name"], mode=mode_label, status=log_status, role=caller_role,
                                    task_id=task_id, run_id=run_id, letter_id=letter_id, project=project, command=full_argv, cwd=tool.get("cwd") or "", **extra))
            return {"mode": "proxied", "call_id": call_id, "tool": tool["name"], "returncode": rc,
                    "status": status, "outcome_status": log_status,
                    "stdout": out[:MAX_IPC_OUTPUT], "stderr": err[:MAX_IPC_OUTPUT], "duration_ms": dur}
        finally:
            with self._active_lock:
                self._active_calls = max(0, self._active_calls - 1)

    def record_local_result(self, *, call_id, tool, returncode, duration_ms=0, stdout_preview="", stderr_preview="",
                            caller_role="user", task_id=None, run_id=None, letter_id=None, project=None, command=None, cwd=""):
        rc = int(returncode)
        return self.log_call(self._rec(
            call_id=call_id, tool=tool, mode="sandbox_local", status="ok" if rc == 0 else f"exit_{rc}",
            role=caller_role, task_id=task_id, run_id=run_id, letter_id=letter_id, project=project, command=command, cwd=cwd,
            returncode=rc, duration_ms=max(0, int(duration_ms or 0)), stdout_preview=_clip(stdout_preview, 1000), stderr_preview=_clip(stderr_preview, 1000),
        ))

    def _load_pending_unlocked(self):
        return dict(raw) if isinstance(raw := read_json(self.pending_path, {}), dict) else {}

    def _create_approval(self, tool, full_argv, *, args, call_id, caller_role, task_id, run_id, letter_id, project, job_spec=None, policy_id=None):
        from .authz import is_authz_managed_tool
        apr_id = f"apr-{next(_APR_SEQ):03d}-{uuid.uuid4().hex[:6]}"
        rec = {
            "id": apr_id, "call_id": call_id, "tool": tool["name"], "description": tool.get("description") or "",
            "command": full_argv, "args": list(args), "args_summary": _clip(" ".join(args), 240) if args else "（无额外参数）",
            "cwd": tool.get("cwd") or "", "env": dict(tool.get("env") or {}),
            "timeout_seconds": tool.get("timeout_seconds") or DEFAULT_TOOL_TIMEOUT,
            "needs_credentials": bool(tool.get("needs_credentials")), "outward": True, "irreversible": bool(tool.get("irreversible")),
            "authz_managed": is_authz_managed_tool(tool, config_override=self.config_override), "write_tool": bool(tool.get("write_tool")),
            "declared_params": list(tool.get("params") or ()), "path_params": list(tool.get("path_params") or ()),
            "bool_params": list(tool.get("bool_params") or ()), "free_params": list(tool.get("free_params") or ()),
            "allowed_subcommands": list(tool.get("allowed_subcommands") or ()),
            "strip_proxy": bool(tool.get("strip_proxy")),
            "caller_role": caller_role, "task_id": task_id, "run_id": run_id, "letter_id": letter_id,
            "project": project, "status": "pending", "created_at": float(self.clock()), "decided_at": None, "result": None,
            **({"job_spec": copy.deepcopy(job_spec)} if isinstance(job_spec, dict) else {}),
            **({"policy_id": str(policy_id)} if policy_id else {}),
        }
        with file_lock(self.pending_lock, exclusive=True):
            data = self._load_pending_unlocked()
            data[apr_id] = rec
            atomic_json(self.pending_path, data)
        return copy.deepcopy(rec)

    def _expire_stale_unlocked(self, data, now, ttl_seconds):
        expired = 0
        for rec in data.values():
            if _is_stale_pending(rec, now, ttl_seconds):
                rec.update(status="expired", decided_at=now)
                expired += 1
        return expired

    def expire_stale_approvals(self, *, ttl_seconds=PENDING_APPROVAL_TTL_SECONDS):
        now = float(self.clock())
        with file_lock(self.pending_lock, exclusive=False):
            peek = self._load_pending_unlocked()
            has_stale = any(_is_stale_pending(v, now, ttl_seconds) for v in peek.values())
        if not has_stale:
            return 0
        with file_lock(self.pending_lock, exclusive=True):
            data = self._load_pending_unlocked()
            now_locked = float(self.clock())
            expired = self._expire_stale_unlocked(data, now_locked, ttl_seconds)
            if expired:
                atomic_json(self.pending_path, data)
        return expired

    def get_approval(self, apr_id):
        if not isinstance(apr_id, str) or not apr_id.strip():
            return None
        self.expire_stale_approvals()
        with file_lock(self.pending_lock, exclusive=False):
            item = self._load_pending_unlocked().get(apr_id.strip())
            now = float(self.clock())
        if not isinstance(item, dict):
            return None
        if _is_stale_pending(item, now, PENDING_APPROVAL_TTL_SECONDS):
            item = dict(item, status="expired", decided_at=now)
        return copy.deepcopy(item)

    def list_approvals(self, *, statuses=None):
        self.expire_stale_approvals()
        allowed = set(statuses) if statuses is not None else None
        with file_lock(self.pending_lock, exclusive=False):
            now = float(self.clock())
            items = []
            for v in self._load_pending_unlocked().values():
                if not isinstance(v, dict):
                    continue
                if _is_stale_pending(v, now, PENDING_APPROVAL_TTL_SECONDS):
                    v = dict(v, status="expired", decided_at=now)
                if allowed is None or v.get("status") in allowed:
                    items.append(copy.deepcopy(v))
        return sorted(items, key=lambda it: (_safe_ts(it.get("created_at")) or 0.0), reverse=True)

    def decide_approval(self, apr_id, *, approve):
        target = str(apr_id or "").strip()
        with file_lock(self.pending_lock, exclusive=True):
            data = self._load_pending_unlocked()
            now = float(self.clock())
            expired = self._expire_stale_unlocked(data, now, PENDING_APPROVAL_TTL_SECONDS)
            if not isinstance(rec := data.get(target), dict):
                if expired:
                    atomic_json(self.pending_path, data)
                return None, False
            if rec.get("status") != "pending":
                if expired:
                    atomic_json(self.pending_path, data)
                return copy.deepcopy(rec), False
            rec.update(status="approved" if approve else "rejected", decided_at=now)
            atomic_json(self.pending_path, data)
            return copy.deepcopy(rec), True

    def reject_all_pending(self):
        with file_lock(self.pending_lock, exclusive=True):
            data = self._load_pending_unlocked()
            now = float(self.clock())
            expired = self._expire_stale_unlocked(data, now, PENDING_APPROVAL_TTL_SECONDS)
            rejected = []
            for rec in data.values():
                if isinstance(rec, dict) and rec.get("status") == "pending":
                    rec.update(status="rejected", decided_at=now)
                    rejected.append(copy.deepcopy(rec))
            if rejected or expired:
                atomic_json(self.pending_path, data)
        rejected.sort(key=lambda it: (_safe_ts(it.get("created_at")) or 0.0))
        return rejected, expired

    def execute_approved(self, apr):
        from .authz import evaluate_authz, is_authz_managed_tool
        caller = apr.get("caller_role") or "user"
        cur_tool = self.get_tool(apr["tool"]) or {
            "name": apr["tool"], "write_tool": bool(apr.get("write_tool")),
            "outward": True, "authz_managed": bool(apr.get("authz_managed")),
        }
        is_managed = bool(apr.get("authz_managed") or is_authz_managed_tool(cur_tool, config_override=self.config_override))
        if is_managed:
            az = evaluate_authz(
                cur_tool, list(apr.get("args") or ()), caller_role=caller, is_owner=(caller == "user"),
                authz_store=self.authz, roles_store=self.roles,
                state_base=self.base, config_override=self.config_override,
            )
            if az["decision"] == "deny" and az.get("hard_guard"):
                res = {"mode": "proxied", "call_id": apr.get("call_id") or self.next_call_id(), "tool": apr["tool"],
                       "returncode": 1, "stdout": "", "stderr": az["reason"], "duration_ms": 0}
                with file_lock(self.pending_lock, exclusive=True):
                    data = self._load_pending_unlocked()
                    if isinstance(rec := data.get(apr["id"]), dict):
                        rec["status"] = "failed"
                        rec["result"] = {"returncode": 1, "stdout_preview": "", "stderr_preview": _clip(az["reason"], 2000), "duration_ms": 0}
                        atomic_json(self.pending_path, data)
                return res
        spec = {"name": apr["tool"], "cwd": apr.get("cwd") or "", "env": apr.get("env") or {},
                "timeout_seconds": apr.get("timeout_seconds") or DEFAULT_TOOL_TIMEOUT,
                "needs_credentials": bool(apr.get("needs_credentials")), "outward": True,
                "strip_proxy": bool(apr.get("strip_proxy"))}
        with file_lock(self.pending_lock, exclusive=True):
            data = self._load_pending_unlocked()
            if isinstance(rec := data.get(apr["id"]), dict):
                rec["status"] = "executing"
                rec["started_at"] = float(self.clock())
                atomic_json(self.pending_path, data)
        try:
            res = self._execute_proxied(
                spec, list(apr["command"]), call_id=apr.get("call_id") or self.next_call_id(),
                caller_role=caller, task_id=apr.get("task_id"), run_id=apr.get("run_id"),
                letter_id=apr.get("letter_id"), project=apr.get("project"), mode_label="outward_approved",
                approval_id=apr["id"], inject_ctx=is_managed,
            )
        except Exception as exc:
            err_msg = f"执行异常（{type(exc).__name__}：{exc}），外部结果不明，请先对账后再决定是否补发"
            res = {
                "mode": "proxied", "call_id": apr.get("call_id") or self.next_call_id(),
                "tool": apr["tool"], "returncode": 125, "status": "error", "outcome_status": "unknown",
                "stdout": "", "stderr": err_msg, "duration_ms": 0,
            }
        now_done = float(self.clock())
        with file_lock(self.pending_lock, exclusive=True):
            data = self._load_pending_unlocked()
            if isinstance(rec := data.get(apr["id"]), dict):
                if res.get("outcome_status") == "unknown":
                    rec["status"] = "unknown"
                    rec["unknown_reason"] = (
                        "对外工具执行超时（退出码 124），外部动作可能已实际生效，请先核对外部状态再决定是否补发，切勿盲目重跑"
                        if res.get("returncode") == 124
                        else (res.get("stderr") or "对外工具执行异常，外部结果不明，请先对账")[:500]
                    )
                    rec["reconciled_at"] = now_done
                else:
                    rec["status"] = "done" if res["returncode"] == 0 else "failed"
                rec["result"] = {"returncode": res["returncode"], "stdout_preview": _clip(res["stdout"], 2000),
                                 "stderr_preview": _clip(res["stderr"], 2000), "duration_ms": res["duration_ms"]}
                atomic_json(self.pending_path, data)
        return res

    def reconcile_interrupted_approvals(self, *, now=None, include_approved=False, active_job_aprs=None, done_job_aprs=None):
        """启动恢复或异常对账：默认仅回收 executing；启动期传 include_approved=True 且排除已重挂/已完成作业。"""
        ts = float(self.clock() if now is None else now)
        reason = "执行中途服务重启或进程中断，外部结果不明，请先对账确认后再决定是否补发"
        target_statuses = ("executing", "approved") if include_approved else ("executing",)
        act_map = active_job_aprs if isinstance(active_job_aprs, dict) else {}
        done_map = done_job_aprs if isinstance(done_job_aprs, dict) else {}
        marked = []
        changed = False
        with file_lock(self.pending_lock, exclusive=True):
            data = self._load_pending_unlocked()
            for rec in data.values():
                if not isinstance(rec, dict) or rec.get("status") not in target_statuses:
                    continue
                aid = rec.get("id")
                if aid in act_map:
                    rec["status"] = "launched"
                    rec["job_id"] = str(act_map[aid])
                    changed = True
                    continue
                if aid in done_map:
                    rec["status"] = "done"
                    rec["job_id"] = str(done_map[aid])
                    changed = True
                    continue
                rec["status"] = "unknown"
                rec["unknown_reason"] = reason
                rec["reconciled_at"] = ts
                marked.append(copy.deepcopy(rec))
                changed = True
            if changed:
                atomic_json(self.pending_path, data)
        for rec in marked:
            self.log_call(self._rec(
                call_id=rec.get("call_id") or self.next_call_id(),
                tool=rec["tool"], mode="outward_reconcile", status="unknown",
                role=rec.get("caller_role") or "user", task_id=rec.get("task_id"), run_id=rec.get("run_id"),
                letter_id=rec.get("letter_id"), project=rec.get("project"), command=rec.get("command"),
                cwd=rec.get("cwd") or "", stderr_preview=reason, approval_id=rec["id"],
            ))
        return marked

    def mark_approval_unknown(self, apr_id, *, reason="", job_id=None):
        """仅允许从活跃过渡态（approved/executing/launched）转入 unknown，严禁覆写已结案终态。"""
        msg = str(reason or "后台托管作业脱离期间退出或超时中止，外部结果不明，请先对账后再决定是否补发").strip()[:500]
        ts = float(self.clock())
        with file_lock(self.pending_lock, exclusive=True):
            data = self._load_pending_unlocked()
            if isinstance(rec := data.get(str(apr_id or "").strip()), dict):
                cur_st = rec.get("status")
                if cur_st == "unknown":
                    if job_id and not rec.get("job_id"):
                        rec["job_id"] = str(job_id)
                        atomic_json(self.pending_path, data)
                    return copy.deepcopy(rec)
                if cur_st not in ("approved", "executing", "launched"):
                    return copy.deepcopy(rec)
                rec["status"] = "unknown"
                rec["unknown_reason"] = msg
                rec["reconciled_at"] = ts
                if job_id:
                    rec["job_id"] = str(job_id)
                atomic_json(self.pending_path, data)
                return copy.deepcopy(rec)
        return None

    def resolve_unknown_approval(self, apr_id, *, resolution, note=""):
        res_s = str(resolution or "").strip().lower()
        if res_s not in ("done", "failed"):
            raise ValueError("对账结案状态仅支持 done 或 failed")
        target = str(apr_id or "").strip()
        resolved_rec = None
        with file_lock(self.pending_lock, exclusive=True):
            data = self._load_pending_unlocked()
            rec = data.get(target)
            if not isinstance(rec, dict):
                return None, False
            if rec.get("status") != "unknown":
                return copy.deepcopy(rec), False
            rec["status"] = res_s
            rec["reconciled_resolution"] = res_s
            rec["reconciled_note"] = _clip(str(note or ""), 500)
            rec["resolved_at"] = float(self.clock())
            atomic_json(self.pending_path, data)
            resolved_rec = copy.deepcopy(rec)
        self.log_call(self._rec(
            call_id=resolved_rec.get("call_id") or self.next_call_id(),
            tool=resolved_rec["tool"], mode="outward_reconcile_resolved", status=res_s,
            role=resolved_rec.get("caller_role") or "user", task_id=resolved_rec.get("task_id"), run_id=resolved_rec.get("run_id"),
            letter_id=resolved_rec.get("letter_id"), project=resolved_rec.get("project"), command=resolved_rec.get("command"),
            cwd=resolved_rec.get("cwd") or "", stdout_preview=resolved_rec.get("reconciled_note") or "", approval_id=resolved_rec["id"],
        ))
        return resolved_rec, True

    def mark_approval_launched(self, apr_id, *, job_id=None, error=None):
        with file_lock(self.pending_lock, exclusive=True):
            data = self._load_pending_unlocked()
            if isinstance(rec := data.get(apr_id), dict):
                rec["status"] = "launched" if job_id else "failed"
                if job_id:
                    rec["job_id"] = str(job_id)
                if error:
                    rec["result"] = {"error": _clip(error, 1000)}
                atomic_json(self.pending_path, data)

    def format_list(self):
        rows = self.list_tools()
        if not rows:
            return "当前没有已登记工具。"
        return "\n".join(
            f"- {t['name']}｜[{','.join(f for f in ('sandbox_ok', 'host_internal', 'host_readonly', 'needs_credentials', 'outward', 'write_tool', 'authz_managed', 'strip_proxy') if t.get(f)) or '未声明(拒绝)'}]"
            f"｜命令：{' '.join(t['command'])}"
            + (f"｜子命令：{','.join(t['allowed_subcommands'])}" if t.get("allowed_subcommands") else "")
            + (f"｜参数：{','.join(t['params'])}" if t.get("params") else "")
            + (f"｜开关：{','.join(t['bool_params'])}" if t.get("bool_params") else "")
            + (f"｜区间：{','.join(f'{k}∈[{v[0]},{v[1]}]' for k, v in (t.get('int_ranges') or {}).items())}" if t.get("int_ranges") else "")
            + (f"｜免审子命令：{','.join(t['readonly_actions'])}" if t.get("readonly_actions") else "")
            + (f"｜{t['description']}" if t.get("description") else "")
            for t in rows
        )
