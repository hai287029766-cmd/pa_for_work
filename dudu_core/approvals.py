"""按类长期授权（R9 / G1 / G2）：结构化匹配（工具 + 子命令 + 目标参数）、路径防绕过与单调收紧。"""
import copy
import json
import os
import posixpath
import re
import time
from pathlib import Path

from .paths import approvals_path, atomic_json, file_lock, fmt_bj, has_forbidden_char, read_json, state_dir

_TOOL_NAME_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
_WILDCARD_VALUES = frozenset({"*", "**", "all", "any", ".*", "全部", "所有"})
_ALLOWED_MATCH_KEYS = frozenset({
    "tool", "args_prefix", "subcommands", "params", "prefixes", "int_ranges", "forbid_positional", "roles",
})
_SUBCMD_RE = re.compile(r"[A-Za-z0-9_.:-]{1,48}")
_STRICT_INT_RE = re.compile(r"-?[0-9]{1,18}")
_PATH_LIKE_KEYS = frozenset({"repo", "repo_path", "project_path", "path", "dir", "cwd"})
_IRREVERSIBLE_HINTS = frozenset({
    "merge", "delete", "remove", "rm", "drop", "destroy", "purge", "force", "push", "reset", "合并", "删除", "清空", "销毁",
})


class ApprovalError(ValueError):
    """长期授权校验或操作错误。"""


def norm_param_key(raw):
    return str(raw or "").strip().lstrip("-").replace("-", "_").lower()


def _check_clean_str(val, label, *, reject_wildcard=True):
    if not isinstance(val, str) or not (s := val.strip()):
        raise ApprovalError(f"{label} 必须为非空字符串")
    if "\0" in s or has_forbidden_char(s):
        raise ApprovalError(f"{label} 包含非法控制字符")
    if reject_wildcard and s.lower() in _WILDCARD_VALUES:
        raise ApprovalError(f"{label} 不允许使用通配符或全部放行值：{s!r}")
    return s


def _has_dotdot(value):
    return ".." in str(value or "").replace("\\", "/").split("/")


def normalize_path_value(value, *, label="路径", strict=True):
    """G2：规范化路径参数，直接拒绝包含 .. 的路径穿越或根通配。"""
    s = str(value or "").strip()
    if not s or "\0" in s or has_forbidden_char(s) or _has_dotdot(s):
        if strict:
            raise ApprovalError(f"{label} 非法或包含路径穿越（..）：{value!r}")
        return None
    norm = posixpath.normpath(s.replace("\\", "/"))
    if norm in ("", ".", "/") or _has_dotdot(norm):
        if strict:
            raise ApprovalError(f"{label} 过于宽泛或包含非法路径：{value!r}")
        return None
    return norm


def _is_path_key(key, value="", path_params=()):
    nk = norm_param_key(key)
    return nk in _PATH_LIKE_KEYS or nk in {norm_param_key(p) for p in (path_params or ())} or "/" in str(value) or "\\" in str(value)


def _expand_if_tilde(value):
    s = str(value or "").strip()
    return os.path.expanduser(s) if s.startswith("~/") else s


def _prefix_matches(key, candidate, prefix, *, path_params=()):
    cand, pref = str(candidate or ""), str(prefix or "")
    if not pref or _has_dotdot(cand) or _has_dotdot(pref):
        return False
    if _is_path_key(key, pref, path_params) or _is_path_key(key, cand, path_params):
        nc = normalize_path_value(_expand_if_tilde(cand), strict=False)
        np = normalize_path_value(_expand_if_tilde(pref), strict=False)
        return bool(nc and np and (nc == np or nc.startswith(np + "/")))
    return cand.startswith(pref)


def validate_match(match, *, path_params=()):
    """校验并规范化简化版 match（拒绝 ..、通配与冲突约束）。"""
    if not isinstance(match, dict) or not match:
        raise ApprovalError("授权匹配条件不能为空，不允许「全部放行」")
    if unknown := sorted(set(match) - _ALLOWED_MATCH_KEYS):
        raise ApprovalError(f"授权匹配条件包含不支持的字段：{', '.join(unknown)}")
    tool = _check_clean_str(match.get("tool"), "match.tool")
    if not _TOOL_NAME_RE.fullmatch(tool):
        raise ApprovalError(f"match.tool 不是合法的工具名：{tool!r}")
    out = {"tool": tool}

    if match.get("args_prefix") is not None and match.get("subcommands") is not None:
        raise ApprovalError("match.args_prefix 与 match.subcommands 不能同时设置")

    for list_key, label in (("args_prefix", "match.args_prefix"), ("roles", "match.roles")):
        if (raw := match.get(list_key)) is not None:
            if not isinstance(raw, list) or not raw:
                raise ApprovalError(f"{label} 必须为非空字符串列表")
            vals = [_check_clean_str(x, f"{label}[]") for x in raw]
            if list_key == "args_prefix":
                fp_enabled = match.get("forbid_positional") is True
                for s in vals:
                    if s in (".", "..") or _has_dotdot(s):
                        raise ApprovalError(f"match.args_prefix 不能包含路径导航符：{s!r}")
                    if fp_enabled and (s.startswith("-") or "=" in s or not _SUBCMD_RE.fullmatch(s)):
                        raise ApprovalError(f"开启 forbid_positional 时 match.args_prefix 仅允许干净子命令：{s!r}")
            out[list_key] = list(dict.fromkeys(vals)) if list_key == "roles" else vals

    if (raw_subs := match.get("subcommands")) is not None:
        if not isinstance(raw_subs, list) or not raw_subs:
            raise ApprovalError("match.subcommands 必须为非空字符串列表")
        subs = []
        for x in raw_subs:
            sx = _check_clean_str(x, "match.subcommands[]")
            if sx.startswith("-") or sx in (".", "..") or not _SUBCMD_RE.fullmatch(sx):
                raise ApprovalError(f"match.subcommands 包含无效子命令：{sx!r}")
            subs.append(sx)
        out["subcommands"] = list(dict.fromkeys(subs))

    for field in ("params", "prefixes"):
        if (raw_map := match.get(field)) is not None:
            if not isinstance(raw_map, dict) or not raw_map:
                raise ApprovalError(f"match.{field} 必须为非空键值对象")
            cleaned = {}
            for k, v in raw_map.items():
                nk = norm_param_key(_check_clean_str(k, f"match.{field} 键名"))
                if not re.fullmatch(r"[a-z0-9_]{1,64}", nk):
                    raise ApprovalError(f"match.{field} 键名无效：{k!r}")
                if nk in cleaned:
                    raise ApprovalError(f"match.{field} 存在重复归一化键名：{nk}")
                sv = _check_clean_str(str(v), f"match.{field}.{nk}")
                if _has_dotdot(sv) or _is_path_key(nk, sv, path_params):
                    sv = normalize_path_value(sv, label=f"match.{field}.{nk}", strict=True)
                cleaned[nk] = sv
            out[field] = dict(sorted(cleaned.items()))

    if (raw_ranges := match.get("int_ranges")) is not None:
        if not isinstance(raw_ranges, dict) or not raw_ranges:
            raise ApprovalError("match.int_ranges 必须为非空键值对象")
        cleaned_ranges = {}
        for k, v in raw_ranges.items():
            nk = norm_param_key(_check_clean_str(k, "match.int_ranges 键名"))
            if not re.fullmatch(r"[a-z0-9_]{1,64}", nk):
                raise ApprovalError(f"match.int_ranges 键名无效：{k!r}")
            if nk in cleaned_ranges:
                raise ApprovalError(f"match.int_ranges 存在重复归一化键名：{nk}")
            if not (isinstance(v, (list, tuple)) and len(v) == 2 and type(v[0]) is int and type(v[1]) is int and v[0] <= v[1]):
                raise ApprovalError(f"match.int_ranges.{nk} 须为 [min_int, max_int] 且 min <= max")
            cleaned_ranges[nk] = [v[0], v[1]]
        out["int_ranges"] = dict(sorted(cleaned_ranges.items()))

    if (raw_fp := match.get("forbid_positional")) is not None:
        if type(raw_fp) is not bool:
            raise ApprovalError("match.forbid_positional 必须为布尔值")
        if raw_fp:
            out["forbid_positional"] = True
    return out


def validate_tightening(old_match, new_match, *, old_notify=False, new_notify=False, allowed_bool_params=(), path_params=()):
    old_m, new_m = validate_match(old_match, path_params=path_params), validate_match(new_match, path_params=path_params)
    if new_m["tool"] != old_m["tool"]:
        raise ApprovalError(f"收紧授权不能更改工具名（原：{old_m['tool']}，新：{new_m['tool']}）")
    if bool(old_notify) and not bool(new_notify):
        raise ApprovalError("收紧授权不能关闭不可逆动作的每次告知")
    allowed_bools = {norm_param_key(p) for p in (allowed_bool_params or ()) if str(p or "").strip()}
    old_ap, new_ap = old_m.get("args_prefix"), new_m.get("args_prefix")
    if old_ap is None and "subcommands" not in old_m:
        if new_ap is not None or "subcommands" in new_m:
            raise ApprovalError("原规则未声明子命令约束，收紧授权不允许新增 args_prefix 或 subcommands")
    if old_ap is not None:
        if "subcommands" in new_m:
            raise ApprovalError("收紧授权不能将 args_prefix 改写为 subcommands")
        if new_ap is None or len(new_ap) < len(old_ap) or new_ap[: len(old_ap)] != old_ap:
            raise ApprovalError("收紧授权不能缩短或移除已有的 args_prefix 约束")
        appended = new_ap[len(old_ap) :]
        if appended:
            if old_m.get("forbid_positional") or new_m.get("forbid_positional"):
                raise ApprovalError("开启 forbid_positional 的规则不允许在收紧时向 args_prefix 追加参数")
            constrained_keys_chk = (
                set(old_m.get("params") or ()) | set(old_m.get("prefixes") or ()) | set(old_m.get("int_ranges") or ())
                | set(new_m.get("params") or ()) | set(new_m.get("prefixes") or ()) | set(new_m.get("int_ranges") or ())
            )
            seen_opt = any(t.startswith("-") for t in old_ap)
            for tok in appended:
                if (tok.startswith("-") and not tok.startswith("--")) or "=" in tok or tok == "--" or _has_dotdot(tok) or tok in (".", ".."):
                    raise ApprovalError(f"收紧授权向 args_prefix 追加了非法参数片段：{tok!r}")
                if tok.startswith("--"):
                    if not re.fullmatch(r"--[A-Za-z0-9][A-Za-z0-9_-]{0,61}", tok):
                        raise ApprovalError(f"收紧授权向 args_prefix 追加了无效长选项：{tok!r}")
                    nk_tok = norm_param_key(tok)
                    if nk_tok not in allowed_bools or nk_tok in constrained_keys_chk:
                        raise ApprovalError(f"收紧授权仅允许向 args_prefix 追加工具已声明的布尔开关参数，拒绝：{tok!r}")
                    seen_opt = True
                elif seen_opt or not _SUBCMD_RE.fullmatch(tok):
                    raise ApprovalError(f"收紧授权向 args_prefix 追加了非法参数或选项值：{tok!r}")
    if new_ap is not None:
        constrained_keys = (
            set(old_m.get("params") or ()) | set(old_m.get("prefixes") or ()) | set(old_m.get("int_ranges") or ())
            | set(new_m.get("params") or ()) | set(new_m.get("prefixes") or ()) | set(new_m.get("int_ranges") or ())
        )
        for tok in new_ap:
            if tok.startswith("-") and norm_param_key(tok.split("=", 1)[0]) in constrained_keys:
                raise ApprovalError(f"args_prefix 中的选项 {tok!r} 与受限参数约束冲突")
    if "subcommands" in old_m:
        old_subs = set(old_m["subcommands"])
        if "subcommands" in new_m:
            if not set(new_m["subcommands"]).issubset(old_subs):
                raise ApprovalError("收紧授权不能扩大已有的 subcommands 集合")
        elif new_ap is not None and len(new_ap) == 1 and new_ap[0] in old_subs:
            pass
        else:
            raise ApprovalError("收紧授权仅允许将 subcommands 缩小为其子集或锁定单个子命令")
    new_params, new_prefs, new_ranges = new_m.get("params") or {}, new_m.get("prefixes") or {}, new_m.get("int_ranges") or {}
    for k, v in (old_m.get("params") or {}).items():
        if new_params.get(k) != v:
            raise ApprovalError(f"收紧授权不能放宽、删除或改写已有参数约束 params.{k}")
    for k, old_p in (old_m.get("prefixes") or {}).items():
        if k in new_params:
            if not _prefix_matches(k, new_params[k], old_p, path_params=path_params):
                raise ApprovalError(f"收紧授权的新精确约束 params.{k}={new_params[k]!r} 不落在原前缀 {old_p!r} 范围内")
        elif k in new_prefs:
            if not _prefix_matches(k, new_prefs[k], old_p, path_params=path_params):
                raise ApprovalError(f"收紧授权的新前缀 prefixes.{k}={new_prefs[k]!r} 比原前缀 {old_p!r} 更宽或不兼容")
        else:
            raise ApprovalError(f"收紧授权不能移除已有的前缀约束 prefixes.{k}")
    for k, (olo, ohi) in (old_m.get("int_ranges") or {}).items():
        if k in new_params:
            sv = str(new_params[k])
            if not _STRICT_INT_RE.fullmatch(sv) or not (olo <= int(sv) <= ohi):
                raise ApprovalError(f"收紧授权的新精确约束 params.{k}={new_params[k]!r} 不落在原区间 [{olo}, {ohi}] 内")
        elif k in new_ranges:
            nlo, nhi = new_ranges[k]
            if nlo < olo or nhi > ohi:
                raise ApprovalError(f"收紧授权的新区间 int_ranges.{k}=[{nlo}, {nhi}] 比原区间 [{olo}, {ohi}] 更宽")
        else:
            raise ApprovalError(f"收紧授权不能移除已有的整数区间约束 int_ranges.{k}")
    if old_m.get("forbid_positional") and not new_m.get("forbid_positional"):
        raise ApprovalError("收紧授权不能放开位置参数限制")
    if "roles" in old_m and ("roles" not in new_m or not set(new_m["roles"]).issubset(set(old_m["roles"]))):
        raise ApprovalError("收紧授权不能扩大或移除已有的 roles 约束")
    return new_m


def merge_tighten_match(old_match, patch, *, allowed_bool_params=(), path_params=()):
    if not isinstance(patch, dict) or not patch:
        raise ApprovalError("未提供需要收紧的条件")
    if unknown := sorted(set(patch) - _ALLOWED_MATCH_KEYS):
        raise ApprovalError(f"不支持的收紧字段：{', '.join(unknown)}")
    merged = copy.deepcopy(validate_match(old_match, path_params=path_params))
    if patch.get("args_prefix") is not None and patch.get("subcommands") is not None:
        raise ApprovalError("收紧授权不能同时设置 args_prefix 与 subcommands")
    for k in ("tool", "args_prefix", "subcommands", "roles"):
        if patch.get(k) is not None:
            merged[k] = list(patch[k]) if isinstance(patch[k], list) else patch[k]
            if k == "args_prefix":
                merged.pop("subcommands", None)
    if patch.get("forbid_positional") is not None:
        merged["forbid_positional"] = patch["forbid_positional"]
    for field in ("params", "prefixes", "int_ranges"):
        if patch.get(field) is not None:
            if not isinstance(patch[field], dict):
                raise ApprovalError(f"收紧字段 {field} 须为对象")
            cur = dict(merged.get(field) or {})
            seen_patch = set()
            for k, v in patch[field].items():
                nk = norm_param_key(_check_clean_str(k, f"收紧字段 {field} 键名"))
                if nk in seen_patch:
                    raise ApprovalError(f"收紧字段 {field} 存在重复归一化键名：{nk}")
                seen_patch.add(nk)
                if field == "params" and nk in cur and cur[nk] != str(v).strip():
                    raise ApprovalError(f"收紧授权不能改写已有精确参数约束 params.{nk}")
                cur[nk] = list(v) if (field == "int_ranges" and isinstance(v, (list, tuple))) else (v if field == "int_ranges" else str(v))
            merged[field] = cur
    return validate_tightening(old_match, merged, allowed_bool_params=allowed_bool_params, path_params=path_params)


def parse_call_params(args, *, declared_params, bool_params=(), allow_positional=True):
    """G2 严格参数解析：仅识别 tools.json 声明的参数名；拒绝未声明参数、短参数别名与 -- 后参数绕过。"""
    bool_set = {norm_param_key(p) for p in (bool_params or ()) if str(p or "").strip()}
    val_set = {norm_param_key(p) for p in (declared_params or ()) if str(p or "").strip()} - bool_set
    extracted, items, i, after_dd = {}, [str(a) for a in (args or ())], 0, False
    while i < len(items):
        tok = items[i]
        if tok == "--":
            if not allow_positional:
                return {}, False
            after_dd, i = True, i + 1
            continue
        if after_dd:
            if not allow_positional or (tok.startswith("-") and len(tok) > 1) or ("=" in tok and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,63}", tok.split("=", 1)[0])):
                return {}, False
            i += 1
            continue
        if tok.startswith("--") and len(tok) > 2:
            body = tok[2:]
            if "=" in body:
                k, v = body.split("=", 1)
                nk, step = norm_param_key(k), 1
                if nk not in val_set:
                    return {}, False
                if not allow_positional and v.startswith("-") and not _STRICT_INT_RE.fullmatch(v):
                    return {}, False
            else:
                nk = norm_param_key(body)
                if nk in bool_set:
                    extracted.setdefault(nk, []).append("true")
                    i += 1
                    continue
                if nk not in val_set or i + 1 >= len(items) or items[i + 1].startswith("-"):
                    return {}, False
                v, step = items[i + 1], 2
            extracted.setdefault(nk, []).append(v)
            i += step
            continue
        if tok.startswith("-") and len(tok) > 1:
            return {}, False
        if "=" in tok and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,63}", tok.split("=", 1)[0]):
            if not allow_positional:
                return {}, False
            k, v = tok.split("=", 1)
            nk = norm_param_key(k)
            if nk not in val_set:
                return {}, False
            extracted.setdefault(nk, []).append(v)
        elif not allow_positional:
            return {}, False
        i += 1
    return extracted, True


def match_applies(rule, *, tool_name, args=(), caller_role=None, declared_params=None, bool_params=(), path_params=()):
    if not isinstance(rule, dict) or rule.get("revoked"):
        return False
    m = rule.get("match")
    if not isinstance(m, dict) or str(tool_name or "").strip() != m.get("tool"):
        return False
    argv = [str(a) for a in (args or ())]
    if "args_prefix" in m:
        pref = m["args_prefix"]
        if len(argv) < len(pref) or argv[: len(pref)] != pref:
            return False
        argv = argv[len(pref) :]
    if "subcommands" in m:
        if not argv or argv[0] not in m["subcommands"]:
            return False
        argv = argv[1:]
    if "roles" in m and str(caller_role or "").strip() not in m["roles"]:
        return False
    eff = (
        declared_params
        if declared_params is not None
        else list(set(m.get("params") or ()) | set(m.get("prefixes") or ()) | set(m.get("int_ranges") or ()))
    )
    parsed, ok = parse_call_params(
        argv,
        declared_params=eff,
        bool_params=bool_params,
        allow_positional=not bool(m.get("forbid_positional", False)),
    )
    if not ok:
        return False
    for k, exp in (m.get("params") or {}).items():
        vals = parsed.get(k) or []
        if not vals:
            return False
        if _is_path_key(k, exp, path_params):
            ne = normalize_path_value(_expand_if_tilde(exp), strict=False)
            if not ne or not all(normalize_path_value(_expand_if_tilde(v), strict=False) == ne for v in vals):
                return False
        elif not all(v == exp for v in vals):
            return False
    for k, pref in (m.get("prefixes") or {}).items():
        vals = parsed.get(k) or []
        if not vals or not all(_prefix_matches(k, v, pref, path_params=path_params) for v in vals):
            return False
    for k, bounds in (m.get("int_ranges") or {}).items():
        vals = parsed.get(k) or []
        if not vals:
            return False
        lo, hi = int(bounds[0]), int(bounds[1])
        for raw_v in vals:
            sv = str(raw_v)
            if not _STRICT_INT_RE.fullmatch(sv) or not (lo <= int(sv) <= hi):
                return False
    return True


def is_likely_irreversible(tool_name, args=(), *, tool_irreversible=False, description=""):
    if tool_irreversible:
        return True
    joined = " ".join([str(tool_name or ""), str(description or ""), *[str(a) for a in (args or ())]]).lower()
    return any(
        (re.search(rf"(?<![a-z0-9]){re.escape(h)}(?![a-z0-9])", joined) if h.isascii() else (h in joined))
        for h in _IRREVERSIBLE_HINTS
    )


def format_match_brief(match):
    if not isinstance(match, dict):
        return "（无效条件）"
    parts = [f"工具={match.get('tool', '')}"]
    if match.get("args_prefix"):
        parts.append("子命令=" + " ".join(match["args_prefix"]))
    if match.get("subcommands"):
        parts.append("子命令∈{" + ",".join(match["subcommands"]) + "}")
    parts.extend(f"{k}={v}" for k, v in (match.get("params") or {}).items())
    parts.extend(f"{k}^={v}" for k, v in (match.get("prefixes") or {}).items())
    parts.extend(f"{k}∈[{rng[0]},{rng[1]}]" for k, rng in (match.get("int_ranges") or {}).items())
    if match.get("forbid_positional"):
        parts.append("禁位置参数")
    if match.get("roles"):
        parts.append("角色=" + ",".join(match["roles"]))
    return "；".join(parts)


def _is_broad_dir(dir_norm, disallowed_broad_dirs=()):
    if not dir_norm or not dir_norm.startswith("/"):
        return True
    segs = [s for s in dir_norm.split("/") if s]
    if len(segs) < 3:
        return True
    cand_res = Path(dir_norm).resolve(strict=False)
    if cand_res == Path.home().resolve(strict=False):
        return True
    for bd in (disallowed_broad_dirs or ()):
        if bd and cand_res == Path(_expand_if_tilde(bd)).resolve(strict=False):
            return True
    return False


def _resolve_safe_dir_prefix(file_val, *, custom_dir=None, project_cwd=None, disallowed_broad_dirs=(), auto_exclude_dirs=()):
    raw = str(file_val or "").strip()
    if not (raw.startswith("/") or raw.startswith("~/")):
        raise ApprovalError(f"参数值不是本地绝对文件路径，不支持按目录放行：{file_val!r}")
    norm_abs = normalize_path_value(_expand_if_tilde(raw), label="文件路径", strict=True)
    if not norm_abs.startswith("/"):
        raise ApprovalError(f"文件路径必须为绝对路径：{file_val!r}")
    if custom_dir is not None and str(custom_dir).strip():
        c_raw = str(custom_dir).strip()
        if not (c_raw.startswith("/") or c_raw.startswith("~/")):
            raise ApprovalError(f"指定目录必须为本地绝对路径（/ 或 ~/ 开头）：{custom_dir!r}")
        cand_dir = normalize_path_value(_expand_if_tilde(c_raw), label="指定目录", strict=True)
        if cand_dir == norm_abs or not _prefix_matches("file", norm_abs, cand_dir, path_params=("file",)):
            raise ApprovalError(f"指定目录 {cand_dir} 必须包含本次申请的文件 {norm_abs} 且不能等于文件本身")
        if _is_broad_dir(cand_dir, disallowed_broad_dirs):
            raise ApprovalError(f"指定目录过于宽泛，拒绝按目录放行：{cand_dir}")
        return cand_dir
    if project_cwd is not None and str(project_cwd).strip():
        pc_raw = str(project_cwd).strip()
        if pc_raw.startswith("/") or pc_raw.startswith("~/"):
            pcwd = normalize_path_value(_expand_if_tilde(pc_raw), strict=False)
            auto_bad = (*tuple(disallowed_broad_dirs or ()), *tuple(auto_exclude_dirs or ()))
            if pcwd and pcwd.startswith("/") and pcwd != norm_abs and _prefix_matches("file", norm_abs, pcwd, path_params=("file",)) and not _is_broad_dir(pcwd, auto_bad):
                return pcwd
    parent = posixpath.dirname(norm_abs)
    if _is_broad_dir(parent, disallowed_broad_dirs):
        raise ApprovalError(f"文件所在目录过于宽泛，拒绝按目录放行：{parent}")
    return parent


def extract_approval_dir_targets(apr, *, declared_params=(), path_params=(), free_params=(), bool_params=(), project_cwd=None, disallowed_broad_dirs=(), auto_exclude_dirs=()):
    """提取待审批申请中支持「按目录长期放行」的本地文件路径参数及其默认目标目录。"""
    args = [str(a) for a in (apr.get("args") or ())]
    if not path_params:
        return {}
    subcmds = []
    if args:
        t0 = args[0].strip()
        if t0 and not t0.startswith("-") and t0 not in (".", "..") and _SUBCMD_RE.fullmatch(t0) and t0.lower() not in _WILDCARD_VALUES:
            subcmds.append(t0)
    parsed, ok = parse_call_params(args[len(subcmds) :], declared_params=[*(declared_params or ()), *(free_params or ())], bool_params=bool_params)
    if not ok:
        return {}
    explicit_path_keys = {norm_param_key(p) for p in (path_params or ()) if str(p or "").strip()}
    targets = {}
    for k in sorted(explicit_path_keys):
        vals = list(dict.fromkeys(v.strip() for v in (parsed.get(k) or ()) if v.strip()))
        if len(vals) != 1 or vals[0].lower() in _WILDCARD_VALUES:
            continue
        try:
            targets[k] = _resolve_safe_dir_prefix(
                vals[0], project_cwd=project_cwd,
                disallowed_broad_dirs=disallowed_broad_dirs, auto_exclude_dirs=auto_exclude_dirs,
            )
        except ApprovalError:
            continue
    return targets


def build_rule_from_approval(apr, *, declared_params=(), path_params=(), free_params=(), bool_params=(),
                             directory_scope=False, custom_dir=None, project_cwd=None,
                             disallowed_broad_dirs=(), auto_exclude_dirs=()):
    """G1/G2：由内核直接按原待审批申请生成结构化长期授权（默认精确收敛到单文件；directory_scope=True 时放行安全目录前缀）。"""
    tool_name, args, desc = str(apr.get("tool") or "").strip(), [str(a) for a in (apr.get("args") or ())], str(apr.get("description") or "").strip()
    subcmds = []
    if args:
        t0 = args[0].strip()
        if t0 and not t0.startswith("-") and t0 not in (".", "..") and _SUBCMD_RE.fullmatch(t0) and t0.lower() not in _WILDCARD_VALUES:
            subcmds.append(t0)
    bool_set = {norm_param_key(p) for p in (bool_params or ()) if str(p or "").strip()}
    parsed, ok = parse_call_params(
        args[len(subcmds) :],
        declared_params=[*(declared_params or ()), *(free_params or ())],
        bool_params=bool_params,
        allow_positional=not bool(bool_set),
    )
    if not ok:
        raise ApprovalError("本次调用包含未声明参数、短参数、位置参数或非法参数，无法自动建立长期授权")

    match = {"tool": tool_name, **({"args_prefix": subcmds} if subcmds else {})}
    explicit_path_set = {norm_param_key(p) for p in (path_params or ()) if str(p or "").strip()}
    free_set = {norm_param_key(p) for p in (free_params or ()) if str(p or "").strip()} - explicit_path_set
    params, prefixes, dir_keys = {}, {}, set()
    for k, vals in sorted(parsed.items()):
        if k in free_set or k in bool_set:
            continue
        uniq = list(dict.fromkeys(v.strip() for v in vals if v.strip()))
        if len(uniq) != 1 or uniq[0].lower() in _WILDCARD_VALUES:
            raise ApprovalError(f"参数 {k} 存在冲突或通配值，无法建立长期授权")
        if directory_scope and k in explicit_path_set and (uniq[0].startswith("/") or uniq[0].startswith("~/")):
            prefixes[k] = _resolve_safe_dir_prefix(
                uniq[0], custom_dir=custom_dir, project_cwd=project_cwd,
                disallowed_broad_dirs=disallowed_broad_dirs, auto_exclude_dirs=auto_exclude_dirs,
            )
            dir_keys.add(k)
        elif _is_path_key(k, uniq[0], path_params):
            prefixes[k] = normalize_path_value(_expand_if_tilde(uniq[0]) if directory_scope else uniq[0], label=f"参数 {k}", strict=True)
        else:
            params[k] = uniq[0]
    if directory_scope:
        if not dir_keys:
            raise ApprovalError("本次申请不包含可按目录放行的本地文件路径参数")
        params.pop("kind", None)
        if "reply_to" in params:
            params.pop("chat_id", None)
    if bool_set:
        if "dry_run" in parsed:
            raise ApprovalError("演练调用（--dry-run）不能自动建立长期授权")
        if bool_set - set(parsed):
            raise ApprovalError("该工具还声明了本次未传入的开关参数，不能自动建立长期授权（请由本人显式写入规则）")
        for bk in sorted(bool_set & set(parsed)):
            params[bk] = "true"
        match["forbid_positional"] = True
    if params:
        match["params"] = params
    if prefixes:
        match["prefixes"] = prefixes

    clean_match = validate_match(match, path_params=path_params)
    irrev = is_likely_irreversible(tool_name, args, tool_irreversible=bool(apr.get("irreversible")), description=desc)
    extra = (
        ([f"子命令 {' '.join(subcmds)}"] if subcmds else [])
        + [f"{k}={v}" for k, v in params.items()]
        + [f"{k} {'目录前缀' if k in dir_keys else '前缀'} {v}" for k, v in prefixes.items()]
    )
    base = f"允许调用工具「{tool_name}」" + (f"（{desc}）" if desc else "")
    return {"scope": f"{base}（限定：{'，'.join(extra)}）" if extra else base, "match": clean_match, "irreversible_notify": irrev}


def _parse_id(rule_id, *, strict=True):
    try:
        return int(rule_id)
    except (TypeError, ValueError) as exc:
        if strict:
            raise ApprovalError(f"授权编号须为正整数：{rule_id!r}") from exc
        return None


class ApprovalsStore:
    def __init__(self, state_base=None, *, clock=time.time):
        self.base, self.clock = state_dir(state_base), clock
        self.path, self.lock_path = approvals_path(self.base), self.base / "approvals.lock"

    def _load_unlocked(self):
        raw = read_json(self.path, None)
        if not isinstance(raw, dict):
            return {"next_id": 1, "rules": []}
        rules = [r for r in (raw.get("rules") or []) if isinstance(r, dict) and isinstance(r.get("id"), int)]
        return {"next_id": max(int(raw.get("next_id") or 1), max((r["id"] for r in rules), default=0) + 1), "rules": rules}

    def add(self, scope, match, *, evidence, irreversible_notify=False):
        clean_scope, clean_match = _check_clean_str(scope, "scope", reject_wildcard=False), validate_match(match)
        if not isinstance(evidence, dict) or not str(evidence.get("message_id") or "").strip():
            raise ApprovalError("新增长期授权必须附带经核对的本人同意依据（evidence.message_id）")
        now = float(self.clock())
        with file_lock(self.lock_path, exclusive=True):
            data = self._load_unlocked()
            rule_id = data["next_id"]
            data["next_id"] = rule_id + 1
            rule = {
                "id": rule_id, "scope": clean_scope, "match": clean_match, "irreversible_notify": bool(irreversible_notify),
                "evidence": {
                    "message_id": str(evidence["message_id"]).strip(), "sender_id": str(evidence.get("sender_id") or "").strip(),
                    "excerpt": str(evidence.get("excerpt") or "").strip()[:500],
                    "kind": str(evidence.get("kind") or "approve_always").strip(),
                    "tool": str(evidence.get("tool") or clean_match["tool"]).strip(),
                },
                "created": now, "created_text": fmt_bj(now), "updated": now,
                "used_count": 0, "last_used_at": None, "revoked": False, "revoked_at": None, "revoked_reason": "",
            }
            data["rules"].append(rule)
            atomic_json(self.path, data)
        return copy.deepcopy(rule)

    def list_rules(self, *, include_revoked=False):
        with file_lock(self.lock_path, exclusive=False):
            rules = [copy.deepcopy(r) for r in self._load_unlocked()["rules"] if include_revoked or not r.get("revoked")]
        return sorted(rules, key=lambda r: int(r["id"]))

    def get(self, rule_id):
        if (num := _parse_id(rule_id, strict=False)) is None:
            return None
        with file_lock(self.lock_path, exclusive=False):
            return next((copy.deepcopy(r) for r in self._load_unlocked()["rules"] if r["id"] == num), None)

    def revoke(self, rule_id, *, reason=""):
        num, now = _parse_id(rule_id), float(self.clock())
        with file_lock(self.lock_path, exclusive=True):
            data = self._load_unlocked()
            target = next((r for r in data["rules"] if r["id"] == num), None)
            if target is None:
                raise ApprovalError(f"未找到第 {num} 条长期授权")
            if target.get("revoked"):
                return copy.deepcopy(target), False
            target.update(revoked=True, revoked_at=now, revoked_reason=str(reason or "").strip(), updated=now)
            atomic_json(self.path, data)
            return copy.deepcopy(target), True

    def tighten(self, rule_id, *, new_match=None, patch=None, scope=None, irreversible_notify=None, allowed_bool_params=(), path_params=()):
        num, now = _parse_id(rule_id), float(self.clock())
        if new_match is None and patch is None and scope is None and irreversible_notify is None:
            raise ApprovalError("请提供要收紧的条件（match 约束、scope 或 irreversible_notify）")
        with file_lock(self.lock_path, exclusive=True):
            data = self._load_unlocked()
            target = next((r for r in data["rules"] if r["id"] == num), None)
            if target is None:
                raise ApprovalError(f"未找到第 {num} 条长期授权")
            if target.get("revoked"):
                raise ApprovalError(f"第 {num} 条长期授权已撤销，无法收紧")
            old_m, old_n = copy.deepcopy(target["match"]), bool(target.get("irreversible_notify"))
            next_n = old_n if irreversible_notify is None else bool(irreversible_notify)
            cand = new_match if new_match is not None else (
                merge_tighten_match(old_m, patch, allowed_bool_params=allowed_bool_params, path_params=path_params) if patch is not None else old_m
            )
            validated = validate_tightening(old_m, cand, old_notify=old_n, new_notify=next_n, allowed_bool_params=allowed_bool_params, path_params=path_params)
            before = copy.deepcopy(target)
            target.update(match=validated, irreversible_notify=next_n, updated=now)
            if scope is not None:
                target["scope"] = _check_clean_str(scope, "scope", reject_wildcard=False)
            atomic_json(self.path, data)
            return copy.deepcopy(target), before

    def find_match(self, tool_name, args=(), *, caller_role=None, declared_params=None, bool_params=(), path_params=()):
        return next((
            r for r in self.list_rules(include_revoked=False)
            if match_applies(r, tool_name=tool_name, args=args, caller_role=caller_role,
                             declared_params=declared_params, bool_params=bool_params, path_params=path_params)
        ), None)

    def record_use(self, rule_id):
        if (num := _parse_id(rule_id, strict=False)) is None:
            return None
        with file_lock(self.lock_path, exclusive=True):
            data = self._load_unlocked()
            target = next((r for r in data["rules"] if r["id"] == num), None)
            if target is None:
                return None
            target.update(used_count=int(target.get("used_count") or 0) + 1, last_used_at=float(self.clock()))
            atomic_json(self.path, data)
            return copy.deepcopy(target)

    def format_list(self, *, include_revoked=False):
        rules = self.list_rules(include_revoked=include_revoked)
        if not rules:
            return "当前没有有效的长期授权。" if not include_revoked else "当前没有任何长期授权记录。"
        return "\n".join(
            f"#{r['id']} [{'已撤销' if r.get('revoked') else '有效'}] {r['scope']}｜条件：{format_match_brief(r['match'])}"
            f"｜已用 {r.get('used_count', 0)} 次｜创建：{r.get('created_text') or fmt_bj(r.get('created'))}"
            + ("｜每次告知" if r.get("irreversible_notify") else "")
            for r in rules
        )

    def format_show(self, rule_id):
        rule = self.get(rule_id)
        if rule is None:
            raise ApprovalError(f"未找到第 {rule_id} 条长期授权")
        ev = rule.get("evidence") or {}
        lines = [
            f"长期授权 #{rule['id']}（{'已撤销' if rule.get('revoked') else '有效'}）",
            f"范围：{rule['scope']}",
            f"匹配条件：{json.dumps(rule['match'], ensure_ascii=False)}",
            f"不可逆每次告知：{'是' if rule.get('irreversible_notify') else '否'}",
            f"创建时间：{rule.get('created_text') or fmt_bj(rule.get('created'))}",
            f"已用次数：{rule.get('used_count', 0)}" + (f"（最近使用：{fmt_bj(rule['last_used_at'])}）" if rule.get("last_used_at") else ""),
            f"依据消息号：{ev.get('message_id') or '—'}（发送者：{ev.get('sender_id') or '—'}｜类型：{ev.get('kind') or '—'}）",
            f"原话摘录：{ev.get('excerpt') or '—'}",
        ]
        if rule.get("revoked"):
            lines.append(f"撤销时间：{fmt_bj(rule.get('revoked_at'))}" + (f"（原因：{rule['revoked_reason']}）" if rule.get("revoked_reason") else ""))
        return "\n".join(lines)
