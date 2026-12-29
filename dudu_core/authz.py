"""统一可配置授权引擎：角色 × 工具/子命令 × 资源范围 × 审批模式（auto / approve / deny）。

安全不变量：
1. read_only=true 角色在内核层硬拦截一切写工具与状态修改动作，不可被配置覆盖。
2. 内核自身仓库（ROOT / dudu-core / pa_for_work / authz.kernel_repos）在 git-branch-mr 入口硬排除。
3. authz_managed 工具未命中任何有效授权规则时默认拒绝（撤权即拒、越界即拒）。
4. 配置文件 authz 段变更与运行时 authz_policies.json 变更均热生效、即时可读回。
"""
import copy
import fnmatch
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import threading
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlsplit

from .approvals import _has_dotdot, norm_param_key, normalize_path_value, parse_call_params
from .config import config_path, get_setting, load_config
from .paths import ROOT, atomic_json, authz_policies_path, file_lock, fmt_bj, has_forbidden_char, read_json, state_dir
from .permissions import is_under, resolved

VALID_MODES = ("auto", "approve", "deny")
DEFAULT_EXCLUDED_WORKER_ROLES = ("交际花", "私聊托管")
KERNEL_REPO_BASENAMES = frozenset({"dudu-core", "pa_for_work"})
_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_GROUP_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_SKIP_SCAN_DIRS = frozenset({".git", ".repo", ".worktrees", ".dudu-worktrees", ".super-dev", "node_modules", ".venv", "__pycache__"})

TOOL_CATALOG_DEFAULTS = {
    "git-readonly": {
        "label": "代码仓只读查仓",
        "resource_kind": "repo",
        "write_tool": False,
        "subcommands": ["status", "log", "diff", "show", "rev-parse", "branch-list", "worktree-list"],
    },
    "git-branch-mr": {
        "label": "代码提交/推特性分支/开MR",
        "resource_kind": "repo",
        "write_tool": True,
        "subcommands": ["commit", "push", "mr-create", "mr-update"],
    },
    "feishu-doc-write": {
        "label": "私人飞书云文档写",
        "resource_kind": "feishu_space",
        "write_tool": True,
        "subcommands": ["create", "update", "insert-image", "readback"],
    },
    "meego-write": {
        "label": "Meego 建单/改派/字段/视图",
        "resource_kind": "meego_space",
        "write_tool": True,
        "subcommands": ["create", "reassign", "update-fields", "view-add", "view-remove"],
    },
    "feishu-doc-read": {
        "label": "飞书云文档只读",
        "resource_kind": "none",
        "write_tool": False,
        "subcommands": ["fetch", "inspect"],
    },
    "gitlab-read": {
        "label": "GitLab MR/文件只读",
        "resource_kind": "repo",
        "write_tool": False,
        "subcommands": [],
    },
    "gitlab-reply": {
        "label": "GitLab MR 外发回帖",
        "resource_kind": "repo",
        "write_tool": True,
        "subcommands": [],
    },
    "meego-query": {
        "label": "Meego 实时只读查询",
        "resource_kind": "meego_space",
        "write_tool": False,
        "subcommands": ["query", "detail"],
    },
    "meego-reply": {
        "label": "Meego 工单外发回帖",
        "resource_kind": "meego_space",
        "write_tool": True,
        "subcommands": [],
    },
    "send-bot-attachment": {
        "label": "机器人发送原话题附件",
        "resource_kind": "none",
        "write_tool": True,
        "subcommands": [],
    },
    "send-as-user": {
        "label": "以本人身份代发飞书消息",
        "resource_kind": "none",
        "write_tool": True,
        "subcommands": [],
    },
    "dm-escrow-submit": {
        "label": "私聊托管受控回执",
        "resource_kind": "none",
        "write_tool": False,
        "subcommands": [],
    },
}

_CACHE_LOCK = threading.Lock()
_REPO_GROUP_CACHE = {}


class AuthzError(ValueError):
    """统一授权引擎校验或操作错误。"""


def _authz_cfg(cfg):
    raw = cfg.get("authz") if isinstance(cfg, dict) else None
    return raw if isinstance(raw, dict) else {}


def _excluded_worker_roles(cfg):
    raw = _authz_cfg(cfg).get("excluded_worker_roles")
    if isinstance(raw, list):
        return {str(x).strip() for x in raw if isinstance(x, str) and x.strip()}
    return set(DEFAULT_EXCLUDED_WORKER_ROLES)


def _configured_kernel_repos(cfg):
    raw = _authz_cfg(cfg).get("kernel_repos")
    out = set()
    if isinstance(raw, list):
        for x in raw:
            if isinstance(x, str) and x.strip():
                out.add(x.strip().strip("/").casefold())
    return out


def _managed_tool_names(cfg):
    raw = _authz_cfg(cfg).get("managed_tools")
    if isinstance(raw, list):
        return {str(x).strip() for x in raw if isinstance(x, str) and x.strip()}
    return set()


def is_authz_managed_tool(tool, cfg=None, *, config_override=None):
    if not isinstance(tool, dict):
        return False
    if tool.get("authz_managed"):
        return True
    cfg_eff = cfg if isinstance(cfg, dict) else load_config(config_override)
    return str(tool.get("name") or "") in _managed_tool_names(cfg_eff)


def _configured_kernel_paths(cfg):
    raw = _authz_cfg(cfg).get("kernel_repos")
    out = []
    if isinstance(raw, list):
        for x in raw:
            if isinstance(x, str) and (s := x.strip()) and s.startswith(("/", "~/")):
                out.append(resolved(Path(s).expanduser()))
    return out


def _parse_remote_slug(url):
    raw = str(url or "").strip()
    if not raw:
        return ""
    path = ""
    if "://" in raw:
        try:
            path = urlsplit(raw).path or ""
        except ValueError:
            return ""
    elif ":" in raw and "@" in raw.split(":", 1)[0]:
        path = raw.split(":", 1)[1]
    elif raw.startswith(("/", "~/")):
        path = str(Path(raw).expanduser())
    else:
        return ""
    slug = path.strip().strip("/")
    if slug.lower().endswith(".git"):
        slug = slug[:-4]
    return slug.strip("/")


def _run_git_readonly(cwd, *args):
    git = "/usr/bin/git" if Path("/usr/bin/git").is_file() else (shutil.which("git") or "git")
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    cmd = [git, "-c", "core.hooksPath=" + os.devnull, "-c", "core.fsmonitor=false", *args]
    try:
        return subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True, timeout=8)
    except (OSError, subprocess.SubprocessError):
        return None


def _is_kernel_path(path_obj, *, cfg=None, state_base=None, config_override=None):
    if not path_obj:
        return False
    rp = resolved(path_obj)
    if is_under(rp, [resolved(ROOT)]):
        return True
    sdir = resolved(state_dir(state_base))
    cdir = resolved(config_path(config_override).parent)
    if is_under(rp, [sdir, cdir]):
        return True
    cfg_paths = _configured_kernel_paths(cfg)
    return bool(cfg_paths and is_under(rp, cfg_paths))


def _is_kernel_slug(slug, cfg=None):
    s = str(slug or "").strip().strip("/").casefold()
    if not s:
        return False
    cfg_kernels = _configured_kernel_repos(cfg)
    if s in cfg_kernels:
        return True
    base = s.rsplit("/", 1)[-1]
    return base in KERNEL_REPO_BASENAMES or base in cfg_kernels


def resolve_git_repo_identity(repo_arg, *, cfg=None, state_base=None, config_override=None):
    """解析本地仓库路径（含 linked worktree）或远端 slug 的规范身份与内核仓标记。"""
    raw = str(repo_arg or "").strip()
    if not raw or "\0" in raw or has_forbidden_char(raw):
        return {
            "raw": raw, "is_local": False, "worktree_root": "", "canonical_repo_root": "",
            "remote_slug": "", "aliases": set(), "is_kernel_repo": False,
        }
    aliases = {raw.strip("/").casefold()}
    expanded = Path(raw).expanduser()
    looks_local = raw.startswith(("/", "~/", "./", "../")) or expanded.exists()
    if looks_local and expanded.exists():
        cand = resolved(expanded)
        wt_root = cand
        canon = cand
        remote_slug = ""
        top = _run_git_readonly(cand, "rev-parse", "--show-toplevel")
        if top and top.returncode == 0 and top.stdout.strip():
            wt_root = resolved(top.stdout.strip())
            canon = wt_root
            gd = _run_git_readonly(wt_root, "rev-parse", "--git-common-dir")
            gd_extra = None
            if gd and gd.returncode == 0 and gd.stdout.strip():
                gd_path = Path(gd.stdout.strip())
                if not gd_path.is_absolute():
                    gd_path = wt_root / gd_path
                gd_real = resolved(gd_path)
                gd_extra = gd_real
                if gd_real.name == ".git":
                    canon = gd_real.parent
            rem = _run_git_readonly(wt_root, "config", "--get", "remote.origin.url")
            if rem and rem.returncode == 0 and rem.stdout.strip():
                remote_slug = _parse_remote_slug(rem.stdout.strip())
        for p in (cand, wt_root, canon):
            aliases.add(str(p).casefold())
        if remote_slug:
            aliases.add(remote_slug.casefold())
        is_kern = (
            _is_kernel_path(cand, cfg=cfg, state_base=state_base, config_override=config_override)
            or _is_kernel_path(wt_root, cfg=cfg, state_base=state_base, config_override=config_override)
            or _is_kernel_path(canon, cfg=cfg, state_base=state_base, config_override=config_override)
            or (gd_extra is not None and _is_kernel_path(gd_extra, cfg=cfg, state_base=state_base, config_override=config_override))
            or _is_kernel_slug(remote_slug, cfg)
        )
        return {
            "raw": raw, "is_local": True,
            "worktree_root": str(wt_root), "canonical_repo_root": str(canon),
            "remote_slug": remote_slug, "aliases": aliases, "is_kernel_repo": is_kern,
        }
    slug = _parse_remote_slug(raw) or raw.strip("/")
    if slug.lower().endswith(".git"):
        slug = slug[:-4]
    aliases.add(slug.casefold())
    return {
        "raw": raw, "is_local": False,
        "worktree_root": "", "canonical_repo_root": "",
        "remote_slug": slug, "aliases": aliases,
        "is_kernel_repo": _is_kernel_slug(slug, cfg),
    }


def _scan_manifest_files(ws_path):
    xmls = []
    dot_manifest = ws_path / ".repo" / "manifest.xml"
    if dot_manifest.is_file():
        xmls.append(dot_manifest)
    mdir = ws_path / "manifest"
    if mdir.is_dir():
        xmls.extend(sorted(mdir.glob("*.xml")))
    return xmls


def _scan_workspace_git_dirs(ws_path, *, max_depth=3):
    found = []
    if not ws_path.is_dir():
        return found
    base_parts = len(ws_path.parts)
    for cur_root, dirs, files in os.walk(ws_path):
        cur_p = Path(cur_root)
        depth = len(cur_p.parts) - base_parts
        if ".git" in dirs or ".git" in files:
            found.append(cur_p)
            dirs[:] = []
            continue
        if depth >= max_depth:
            dirs[:] = []
            continue
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_SCAN_DIRS and not d.startswith("."))
    return found


def resolve_repo_group(group_name, cfg, *, state_base=None, config_override=None):
    """展开命名仓库组，强制排除内核仓、状态目录与配置目录。"""
    rg_map = (_authz_cfg(cfg).get("resource_groups") or {}).get("repo_groups") or {}
    gdef = rg_map.get(group_name)
    if not isinstance(gdef, dict):
        return {"name": group_name, "exists": False, "local_paths": set(), "rel_paths": set(), "remote_slugs": set(), "remote_patterns": [], "excluded_paths": set(), "excluded_remotes": [], "sample": []}

    manifest_ws = [str(x).strip() for x in (gdef.get("manifest_workspaces") or ()) if isinstance(x, str) and x.strip()]
    mtimes = []
    for ws in manifest_ws:
        wsp = Path(ws).expanduser()
        if wsp.is_dir():
            for xf in _scan_manifest_files(wsp):
                try:
                    mtimes.append((str(xf), xf.stat().st_mtime_ns))
                except OSError:
                    pass
    inc_globs = tuple(sorted(
        h for raw_inc in (gdef.get("include_repos") or ())
        if isinstance(raw_inc, str) and raw_inc.strip()
        for h in glob.glob(str(Path(raw_inc.strip()).expanduser()))
    ))
    cache_key = (
        group_name,
        hashlib.sha256(json.dumps(gdef, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest(),
        tuple(sorted(_configured_kernel_repos(cfg))),
        tuple(mtimes),
        inc_globs,
        str(resolved(state_dir(state_base))),
        str(resolved(config_path(config_override).parent)),
    )
    with _CACHE_LOCK:
        cached = _REPO_GROUP_CACHE.get(cache_key)
        if cached is not None:
            return cached

    local_paths = set()
    rel_paths = set()
    remote_slugs = set()
    remote_patterns = []
    excluded_paths = {str(resolved(ROOT)).casefold(), str(resolved(state_dir(state_base))).casefold(), str(resolved(config_path(config_override).parent)).casefold()}
    excluded_remotes = [str(x).strip().strip("/").casefold() for x in (gdef.get("exclude_remotes") or ()) if isinstance(x, str) and x.strip()]
    sample = []
    rprefix = str(gdef.get("remote_prefix") or "").strip().strip("/")

    for raw_ex in gdef.get("exclude_repos") or ():
        if not isinstance(raw_ex, str) or not raw_ex.strip():
            continue
        p_str = str(Path(raw_ex.strip()).expanduser())
        hits = glob.glob(p_str) or [p_str]
        for h in hits:
            hp = Path(h)
            if hp.exists():
                excluded_paths.add(str(resolved(hp)).casefold())
            else:
                excluded_paths.add(str(hp.absolute()).casefold())

    def _add_path(p, *, rel="", rname=""):
        if not p.exists():
            return
        rp = resolved(p)
        rp_cf = str(rp).casefold()
        if any(rp_cf == ex or rp_cf.startswith(ex.rstrip("/") + "/") for ex in excluded_paths):
            return
        if _is_kernel_path(rp, cfg=cfg, state_base=state_base, config_override=config_override):
            return
        local_paths.add(rp_cf)
        if rel:
            rc = rel.strip("/").casefold()
            rel_paths.add(rc)
        if rname:
            rn = rname.strip("/").casefold()
            if not _is_kernel_slug(rn, cfg):
                remote_slugs.add(rn)
                if rprefix and "/" not in rn:
                    remote_slugs.add(f"{rprefix.casefold()}/{rn}")
                elif rprefix and not rn.startswith(rprefix.casefold() + "/"):
                    remote_slugs.add(f"{rprefix.casefold()}/{rn}")
        if len(sample) < 12:
            disp = rel or rp.name
            if disp and disp not in sample:
                sample.append(disp)

    for ws in manifest_ws:
        wsp = Path(ws).expanduser()
        if not wsp.is_dir():
            continue
        wsp_real = resolved(wsp)
        for xf in _scan_manifest_files(wsp_real):
            try:
                root_el = ET.parse(xf).getroot()
            except (ET.ParseError, OSError):
                continue
            for el in root_el.findall(".//project"):
                nm = str(el.attrib.get("name") or "").strip().strip("/")
                rel = str(el.attrib.get("path") or nm).strip().strip("/")
                if not rel or _has_dotdot(rel):
                    continue
                if nm and _is_kernel_slug(nm, cfg):
                    continue
                cand = wsp_real / rel
                if cand.exists():
                    _add_path(cand, rel=rel, rname=nm)
                else:
                    cand_cf = str(cand.resolve(strict=False)).casefold()
                    if any(cand_cf == ex or cand_cf.startswith(ex.rstrip("/") + "/") for ex in excluded_paths):
                        continue
                    if _is_kernel_path(cand, cfg=cfg, state_base=state_base, config_override=config_override):
                        continue
                    rel_paths.add(rel.casefold())
                    if nm:
                        remote_slugs.add(nm.casefold())
                        if rprefix and not nm.casefold().startswith(rprefix.casefold() + "/"):
                            remote_slugs.add(f"{rprefix.casefold()}/{nm.casefold()}")
                    if len(sample) < 12 and rel not in sample:
                        sample.append(rel)
        for gd in _scan_workspace_git_dirs(wsp_real, max_depth=3):
            try:
                rel = str(gd.relative_to(wsp_real))
            except ValueError:
                rel = gd.name
            _add_path(gd, rel=rel)

    for raw_inc in gdef.get("include_repos") or ():
        if not isinstance(raw_inc, str) or not raw_inc.strip():
            continue
        p_str = str(Path(raw_inc.strip()).expanduser())
        hits = sorted(glob.glob(p_str))
        if not hits and Path(p_str).exists():
            hits = [p_str]
        for h in hits:
            hp = Path(h)
            if hp.is_dir() and ((hp / ".git").exists() or not raw_inc.endswith("*")):
                _add_path(hp, rel=hp.name)

    for raw_rem in gdef.get("include_remotes") or ():
        if not isinstance(raw_rem, str) or not raw_rem.strip():
            continue
        pat = raw_rem.strip().strip("/").casefold()
        if _is_kernel_slug(pat, cfg):
            continue
        if any(ch in pat for ch in ("*", "?", "[")):
            remote_patterns.append(pat)
        else:
            remote_slugs.add(pat)
            if len(sample) < 12 and raw_rem.strip() not in sample:
                sample.append(raw_rem.strip())

    result = {
        "name": group_name, "exists": True,
        "local_paths": local_paths, "rel_paths": rel_paths,
        "remote_slugs": remote_slugs, "remote_patterns": remote_patterns,
        "excluded_paths": excluded_paths, "excluded_remotes": excluded_remotes,
        "count": len(local_paths) or len(rel_paths) or len(remote_slugs),
        "sample": sample,
    }
    with _CACHE_LOCK:
        if len(_REPO_GROUP_CACHE) > 32:
            _REPO_GROUP_CACHE.clear()
        _REPO_GROUP_CACHE[cache_key] = result
    return result


def clear_authz_cache():
    with _CACHE_LOCK:
        _REPO_GROUP_CACHE.clear()


def _repo_matches_token(ident, token, cfg, *, state_base=None, config_override=None):
    tok = str(token or "").strip()
    if not tok:
        return False
    if tok == "*":
        return not ident["is_kernel_repo"]
    if tok.startswith("@"):
        grp = resolve_repo_group(tok[1:], cfg, state_base=state_base, config_override=config_override)
        if not grp["exists"]:
            return False
        canon = ident["canonical_repo_root"].casefold()
        wt = ident["worktree_root"].casefold()
        rslug = ident["remote_slug"].casefold()
        raw_cf = ident["raw"].strip("/").casefold()
        if canon and any(canon == ex or canon.startswith(ex.rstrip("/") + "/") for ex in grp["excluded_paths"]):
            return False
        if rslug and any(fnmatch.fnmatchcase(rslug, ex) for ex in grp["excluded_remotes"]):
            return False
        if canon and canon in grp["local_paths"]:
            return True
        if wt and wt in grp["local_paths"]:
            return True
        if rslug and not ident["is_kernel_repo"] and (rslug in grp["remote_slugs"] or any(fnmatch.fnmatchcase(rslug, pat) for pat in grp["remote_patterns"])):
            return True
        if not ident["is_kernel_repo"] and (raw_cf in grp["rel_paths"] or raw_cf in grp["remote_slugs"]):
            return True
        # 支持以 manifest_workspace 子路径传本地绝对路径（如未在盘上的相对路径仅作 slug 比较）
        if canon:
            for lp in grp["local_paths"]:
                if canon == lp:
                    return True
        return False

    t_low = tok.strip("/").casefold()
    if t_low.endswith(".git"):
        t_low = t_low[:-4]
    if tok.startswith(("/", "~/", "./", "../")):
        tp = str(resolved(Path(tok).expanduser())).casefold()
        return bool((ident["canonical_repo_root"] and ident["canonical_repo_root"].casefold() == tp)
                    or (ident["worktree_root"] and ident["worktree_root"].casefold() == tp))
    if any(ch in t_low for ch in ("*", "?", "[")):
        return (not ident["is_kernel_repo"]) and any(fnmatch.fnmatchcase(a, t_low) for a in ident["aliases"])
    if t_low in ident["aliases"]:
        return True
    # 支持短名匹配 manifest 相对路径最后一段（如 repo-a -> org/repo-a）
    if "/" not in t_low:
        for a in ident["aliases"]:
            if not a.startswith("/") and a.rsplit("/", 1)[-1] == t_low:
                return True
    return False


def expand_meego_spaces(tokens, cfg):
    ms_map = (_authz_cfg(cfg).get("resource_groups") or {}).get("meego_spaces") or {}
    out = set()
    for raw in tokens or ():
        s = str(raw or "").strip()
        if not s:
            continue
        if s == "*":
            out.add("*")
        elif s.startswith("@"):
            for item in ms_map.get(s[1:]) or ():
                if isinstance(item, str) and item.strip():
                    out.add(item.strip().casefold())
        else:
            out.add(s.casefold())
    return out


def _clean_str_list(raw, label, *, allow_empty=True):
    if raw is None:
        return []
    if not isinstance(raw, (list, tuple)):
        raise AuthzError(f"{label} 必须为字符串数组")
    out = []
    for item in raw:
        if not isinstance(item, str) or not (s := item.strip()):
            continue
        if "\0" in s or has_forbidden_char(s):
            raise AuthzError(f"{label} 包含非法控制字符")
        if s not in out:
            out.append(s)
    if not allow_empty and not out:
        raise AuthzError(f"{label} 不能为空")
    return out


def normalize_policy(raw, *, source="runtime", existing_id=""):
    if not isinstance(raw, dict):
        raise AuthzError("授权策略必须为 JSON 对象")
    pid = str(raw.get("id") or existing_id or f"pol-{uuid.uuid4().hex[:8]}").strip()
    if not _ID_RE.fullmatch(pid):
        raise AuthzError(f"授权策略 ID 无效：{pid!r}")
    mode = str(raw.get("mode") or "auto").strip().lower()
    if mode not in VALID_MODES:
        raise AuthzError(f"审批模式无效：{mode!r}（可选：auto、approve、deny）")
    roles = _clean_str_list(raw.get("roles"), "roles", allow_empty=False)
    tools = _clean_str_list(raw.get("tools"), "tools", allow_empty=False)
    subcommands = _clean_str_list(raw.get("subcommands"), "subcommands", allow_empty=True)
    res_raw = raw.get("resources") if isinstance(raw.get("resources"), dict) else {}
    resources = {}
    if res_raw.get("repos"):
        resources["repos"] = _clean_str_list(res_raw.get("repos"), "resources.repos")
    if res_raw.get("meego_spaces"):
        resources["meego_spaces"] = _clean_str_list(res_raw.get("meego_spaces"), "resources.meego_spaces")
    if res_raw.get("feishu_space"):
        fs = str(res_raw.get("feishu_space") or "").strip().lower()
        if fs not in ("personal", "*"):
            raise AuthzError(f"feishu_space 仅支持 personal：{fs!r}")
        resources["feishu_space"] = fs
    if isinstance(res_raw.get("path_prefixes"), list) and res_raw.get("path_prefixes"):
        pp = []
        for p in res_raw["path_prefixes"]:
            norm = normalize_path_value(p, label="resources.path_prefixes", strict=True)
            if norm not in pp:
                pp.append(norm)
        resources["path_prefixes"] = pp
    if isinstance(res_raw.get("params"), dict) and res_raw.get("params"):
        resources["params"] = {
            norm_param_key(k): str(v).strip()
            for k, v in res_raw["params"].items()
            if str(k or "").strip() and str(v or "").strip()
        }
    note = str(raw.get("note") or "").strip()[:240]
    if has_forbidden_char(note):
        raise AuthzError("策略备注包含非法控制字符")
    return {
        "id": pid,
        "roles": roles,
        "tools": tools,
        "subcommands": subcommands,
        "resources": resources,
        "mode": mode,
        "note": note,
        "source": str(raw.get("source") or source),
        "revoked": bool(raw.get("revoked", False)),
        "updated_at": float(raw.get("updated_at") or time.time()),
    }


def _validate_policy_redlines(pol, *, cfg=None, roles_store=None, tools_store=None, state_base=None, config_override=None):
    if pol["mode"] == "deny":
        return
    if roles_store is not None:
        ro_roles = []
        for rname in pol["roles"]:
            if rname.startswith("@") or rname == "*":
                continue
            robj = roles_store.get_role(rname)
            if robj is not None and robj.get("read_only"):
                ro_roles.append(rname)
        if ro_roles:
            for tname in pol["tools"]:
                tentry = tools_store.get_tool(tname) if (tools_store is not None and tname != "*") else None
                cat = TOOL_CATALOG_DEFAULTS.get(tname) or {}
                if tname == "*" or (tentry and (tentry.get("write_tool") or tentry.get("outward") or (tentry.get("host_internal") and not tentry.get("host_readonly")))) or cat.get("write_tool"):
                    raise AuthzError(f"内核硬红线拦截：不能向只读角色（{', '.join(ro_roles)}）授予写工具或通配工具「{tname}」")
    if "git-branch-mr" in pol["tools"] or "*" in pol["tools"]:
        for rtok in (pol.get("resources") or {}).get("repos") or ():
            if rtok.startswith("@"):
                continue
            slug_chk = _parse_remote_slug(rtok) or rtok
            if _is_kernel_slug(slug_chk, cfg) or (
                rtok.startswith(("/", "~/", "./", "../"))
                and _is_kernel_path(Path(rtok).expanduser(), cfg=cfg, state_base=state_base, config_override=config_override)
            ):
                raise AuthzError(f"内核硬红线拦截：禁止为 git-branch-mr 授予内核自身仓库（{rtok}）")


class AuthzStore:
    def __init__(self, state_base=None, *, clock=time.time):
        self.base, self.clock = state_dir(state_base), clock
        self.path = authz_policies_path(self.base)
        self.lock_path = self.base / "authz_policies.lock"

    def _load_unlocked(self):
        raw = read_json(self.path, {})
        if not isinstance(raw, dict):
            return {"updated_at": 0.0, "policies": [], "revoked_ids": {}}
        pols = [p for p in (raw.get("policies") or ()) if isinstance(p, dict) and p.get("id")]
        revs = dict(raw.get("revoked_ids") or {}) if isinstance(raw.get("revoked_ids"), dict) else {}
        return {"updated_at": float(raw.get("updated_at") or 0.0), "policies": pols, "revoked_ids": revs}

    def list_runtime(self):
        with file_lock(self.lock_path, exclusive=False):
            return copy.deepcopy(self._load_unlocked())

    def upsert_policy(self, raw_policy, *, cfg=None, roles_store=None, tools_store=None, config_override=None):
        pol = normalize_policy(raw_policy, source="runtime")
        pol["source"] = "runtime"
        pol["updated_at"] = float(self.clock())
        pol["revoked"] = False
        _validate_policy_redlines(pol, cfg=cfg, roles_store=roles_store, tools_store=tools_store, state_base=self.base, config_override=config_override)
        with file_lock(self.lock_path, exclusive=True):
            data = self._load_unlocked()
            data["revoked_ids"].pop(pol["id"], None)
            kept = [p for p in data["policies"] if p.get("id") != pol["id"]]
            kept.append(pol)
            data["policies"] = kept
            data["updated_at"] = pol["updated_at"]
            atomic_json(self.path, data)
        return copy.deepcopy(pol)

    def revoke_policy(self, policy_id, *, reason="", cfg=None):
        pid = str(policy_id or "").strip()
        if not pid or not _ID_RE.fullmatch(pid):
            raise AuthzError(f"无效的策略 ID：{policy_id!r}")
        now = float(self.clock())
        with file_lock(self.lock_path, exclusive=True):
            data = self._load_unlocked()
            exists_rt = any(p.get("id") == pid for p in data["policies"])
            exists_cfg = any(isinstance(p, dict) and str(p.get("id") or "") == pid for p in (_authz_cfg(cfg).get("policies") or ()))
            if not exists_rt and not exists_cfg:
                raise AuthzError(f"未找到授权策略「{pid}」")
            for p in data["policies"]:
                if p.get("id") == pid:
                    p["revoked"] = True
                    p["revoked_at"] = now
                    p["revoked_reason"] = str(reason or "").strip()[:200]
            data["revoked_ids"][pid] = {"revoked_at": now, "reason": str(reason or "").strip()[:200]}
            data["updated_at"] = now
            atomic_json(self.path, data)
        return {"id": pid, "revoked": True, "revoked_at": now, "reason": str(reason or "").strip()[:200]}


def merge_effective_policies(cfg, authz_store=None, *, include_revoked=False):
    by_id = {}
    order = []
    for idx, raw in enumerate(_authz_cfg(cfg).get("policies") or ()):
        if not isinstance(raw, dict):
            continue
        try:
            pol = normalize_policy(raw, source="config", existing_id=f"cfg-{idx + 1}")
            pol["source"] = "config"
        except AuthzError as exc:
            import logging
            logging.warning("跳过无效的 authz 配置策略[%d]：%s", idx, exc)
            continue
        by_id[pol["id"]] = pol
        order.append(pol["id"])
    rev_map = {}
    if authz_store is not None:
        rt = authz_store.list_runtime()
        rev_map = rt.get("revoked_ids") or {}
        for raw in rt.get("policies") or ():
            try:
                pol = normalize_policy(raw, source="runtime")
                pol["source"] = "runtime"
            except AuthzError as exc:
                import logging
                logging.warning("跳过无效的运行时 authz 策略：%s", exc)
                continue
            if pol["id"] not in by_id:
                order.append(pol["id"])
            by_id[pol["id"]] = pol
    out = []
    for pid in order:
        pol = copy.deepcopy(by_id[pid])
        if pid in rev_map:
            pol["revoked"] = True
            pol["revoked_at"] = (rev_map[pid] or {}).get("revoked_at")
            pol["revoked_reason"] = (rev_map[pid] or {}).get("reason") or ""
        if include_revoked or not pol.get("revoked"):
            out.append(pol)
    return out


_RESOURCE_VALUE_FLAGS = frozenset({
    "--action", "-a", "--repo", "--gitlab-repo", "--space", "--project-key", "--file", "--url", "--doc", "-u",
    "--ref", "--base", "--head", "--path", "--limit", "--create-branch", "--branch", "--remote",
    "--message", "-m", "--review-task-id", "--author-task-id", "--caller-role", "--state-dir",
    "--source-branch", "--target-branch", "--iid", "--title", "--description", "--content",
    "--content-file", "--doc-format", "--doc-type", "--parent-token", "--command", "--pattern", "--block-id",
    "--caption", "--align", "--max-chars", "--config", "--id", "--work-item-id", "--type",
    "--priority", "--severity", "--template-id", "--status", "--assignee", "--role", "--op",
    "--fields-json", "--view-id", "--work-item-ids", "--meegle-bin",
})
_RESOURCE_BOOL_FLAGS = frozenset({"--dry-run", "--json", "--draft", "--stat"})


def extract_call_context(tool, extra_args):
    args = [str(x) for x in (extra_args or ())]
    declared = list(dict.fromkeys([
        *(tool.get("params") or ()),
        *(tool.get("free_params") or ()),
        "action", "repo", "gitlab_repo", "space", "project_key", "file", "url", "doc",
    ]))
    bools = list(dict.fromkeys([*(tool.get("bool_params") or ()), "dry_run", "json", "draft", "stat"]))
    val_flags = set(_RESOURCE_VALUE_FLAGS) | {f"--{norm_param_key(p).replace('_', '-')}" for p in declared} | {f"--{norm_param_key(p)}" for p in declared}
    bool_flags = set(_RESOURCE_BOOL_FLAGS) | {f"--{norm_param_key(p).replace('_', '-')}" for p in bools} | {f"--{norm_param_key(p)}" for p in bools}

    parse_rest = args[1:] if (args and not args[0].startswith("-")) else args
    parsed, _ = parse_call_params(parse_rest, declared_params=declared, bool_params=bools, allow_positional=True)

    has_double_dash = False
    glued_short_flag = False
    pos_tokens = []
    collected = {"action": [], "repo": [], "gitlab_repo": [], "space": [], "file": [], "doc_ref": [], "parent_token": [], "doc_type": []}
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            has_double_dash = True
            break
        if tok.startswith("-") and tok != "-":
            if not tok.startswith("--") and len(tok) > 2:
                glued_short_flag = True
                if tok.startswith("-a"):
                    collected["action"].append(tok[2:].lstrip("=").strip())
                elif tok.startswith("-u"):
                    collected["doc_ref"].append(tok[2:].lstrip("=").strip())
                i += 1
                continue
            if "=" in tok:
                fn, val = tok.split("=", 1)
                val = val.strip()
                has_val = True
            else:
                fn = tok
                has_val = False
                val = ""
            if fn in bool_flags and not has_val:
                i += 1
                continue
            if fn in val_flags or fn in ("--action", "-a", "--repo", "--gitlab-repo", "--space", "--project-key", "--file", "-u"):
                if not has_val:
                    if i + 1 < len(args):
                        val = args[i + 1].strip()
                        i += 2
                    else:
                        i += 1
                else:
                    i += 1
                if fn in ("--action", "-a"):
                    collected["action"].append(val)
                elif fn == "--repo":
                    collected["repo"].append(val)
                elif fn == "--gitlab-repo":
                    collected["gitlab_repo"].append(val)
                elif fn in ("--space", "--project-key"):
                    collected["space"].append(val)
                elif fn == "--file":
                    collected["file"].append(val)
                elif fn in ("--doc", "--url", "-u"):
                    collected["doc_ref"].append(val)
                elif fn == "--parent-token":
                    collected["parent_token"].append(val)
                elif fn == "--doc-type":
                    collected["doc_type"].append(val)
                continue
            i += 1
            continue
        pos_tokens.append(tok.strip())
        i += 1

    action_vals = [x for x in collected["action"] if x]
    action_conflict = bool(
        len(pos_tokens) > 1
        or (pos_tokens and collected["action"])
        or len({x.lower() for x in action_vals}) > 1
        or len(collected["action"]) > 1
    )
    subcmd = pos_tokens[0] if len(pos_tokens) == 1 else (action_vals[0] if len(action_vals) == 1 else "")

    duplicate_resource = bool(
        len(collected["repo"]) > 1
        or len(collected["gitlab_repo"]) > 1
        or len(collected["space"]) > 1
        or len(collected["file"]) > 1
        or len(collected["doc_ref"]) > 1
        or len(collected["parent_token"]) > 1
        or len(collected["doc_type"]) > 1
    )
    repo = collected["repo"][0] if len(collected["repo"]) == 1 else ""
    meego_space = collected["space"][0] if len(collected["space"]) == 1 else ""
    file_val = collected["file"][0] if len(collected["file"]) == 1 else ""
    return {
        "subcommand": subcmd,
        "repo": repo,
        "meego_space": meego_space,
        "feishu_space": "personal" if tool.get("name") == "feishu-doc-write" else "",
        "file": file_val,
        "params": parsed,
        "has_double_dash": has_double_dash,
        "glued_short_flag": glued_short_flag,
        "action_conflict": action_conflict,
        "duplicate_resource": duplicate_resource,
    }


def _is_write_call(tool, extra_args):
    tname = str(tool.get("name") or "")
    if tname == "lark-auth":
        return True
    if tool.get("write_tool"):
        return True
    from .tools_reg import is_readonly_tool_call
    if tool.get("outward") and not is_readonly_tool_call(tool, extra_args):
        return True
    if tool.get("host_internal") and not (tool.get("host_readonly") or is_readonly_tool_call(tool, extra_args)):
        return True
    return False


def _role_matches(pol_roles, caller_role, *, is_ro, excluded_workers):
    if caller_role in pol_roles or "*" in pol_roles:
        return True
    if "@all_workers" in pol_roles:
        return (not is_ro) and (caller_role not in excluded_workers)
    return False


def _resources_match(pol_res, ctx, tool, *, cfg, state_base=None, config_override=None):
    if not pol_res:
        return True
    if pol_res.get("repos"):
        if not ctx.get("repo"):
            return False
        ident = resolve_git_repo_identity(ctx["repo"], cfg=cfg, state_base=state_base, config_override=config_override)
        if not any(_repo_matches_token(ident, tok, cfg, state_base=state_base, config_override=config_override) for tok in pol_res["repos"]):
            return False
    if pol_res.get("meego_spaces"):
        sp = str(ctx.get("meego_space") or "").strip().casefold()
        if not sp:
            return False
        allowed_sp = expand_meego_spaces(pol_res["meego_spaces"], cfg)
        if "*" not in allowed_sp and sp not in allowed_sp:
            return False
    if fs := pol_res.get("feishu_space"):
        if fs == "personal" and ctx.get("feishu_space") != "personal":
            return False
    if pol_res.get("path_prefixes"):
        fv = str(ctx.get("file") or "").strip()
        if not fv or _has_dotdot(fv):
            return False
        nfv = normalize_path_value(os.path.expanduser(fv) if fv.startswith("~/") else fv, strict=False)
        if not nfv or not any(nfv == pref or nfv.startswith(pref.rstrip("/") + "/") for pref in pol_res["path_prefixes"]):
            return False
    if pol_res.get("params"):
        p_map = ctx.get("params") or {}
        for k, exp in pol_res["params"].items():
            vals = p_map.get(norm_param_key(k)) or []
            if not vals or not all(str(v) == str(exp) for v in vals):
                return False
    return True


def evaluate_authz(tool, extra_args, *, caller_role="user", role_read_only=False, is_owner=False,
                   cfg=None, authz_store=None, roles_store=None, state_base=None, config_override=None):
    """评估一次工具调用：返回 decision ∈ {auto, approve, deny, fallback} 及命中依据。"""
    cfg_eff = cfg if isinstance(cfg, dict) else load_config(config_override)
    tname = str(tool.get("name") or "")
    ctx = extract_call_context(tool, extra_args)

    role_obj = roles_store.get_role(caller_role) if (roles_store is not None and caller_role and caller_role != "user") else None
    is_ro = bool(role_read_only or (role_obj and role_obj.get("read_only")))

    # A. 内核硬红线（不可被任何配置覆盖）
    if is_ro and not is_owner and _is_write_call(tool, extra_args):
        return {
            "decision": "deny", "hard_guard": "read_only_role", "rule_id": "hard:read_only_role",
            "reason": f"内核硬红线拦截：角色「{caller_role}」为只读角色（read_only=true），禁止调用写工具「{tname}」",
            "context": ctx,
        }
    if tname == "git-branch-mr" and ctx.get("repo"):
        ident = resolve_git_repo_identity(ctx["repo"], cfg=cfg_eff, state_base=state_base, config_override=config_override)
        if ident["is_kernel_repo"]:
            return {
                "decision": "deny", "hard_guard": "kernel_repo_excluded", "rule_id": "hard:kernel_repo_excluded",
                "reason": f"内核硬红线拦截：git-branch-mr 禁止操作内核自身仓库（{ctx['repo']}）",
                "context": ctx,
            }

    managed = is_authz_managed_tool(tool, cfg_eff)
    if managed and (ctx.get("has_double_dash") or ctx.get("glued_short_flag") or ctx.get("action_conflict") or ctx.get("duplicate_resource")):
        return {
            "decision": "deny", "hard_guard": "ambiguous_args", "rule_id": "hard:ambiguous_args",
            "reason": "内核硬红线拦截：受控工具禁止传入黏连短参数、重复资源参数、冲突子命令或参数分隔符 --",
            "context": ctx,
        }
    if is_owner and caller_role == "user":
        if managed:
            return {"decision": "auto", "rule_id": "owner", "source": "owner", "reason": "宿主机本人调用（仍受插件硬红线约束）", "context": ctx}
        return {"decision": "fallback", "rule_id": None, "reason": "", "context": ctx}

    excluded = _excluded_worker_roles(cfg_eff)
    policies = merge_effective_policies(cfg_eff, authz_store, include_revoked=False)
    matched = []
    for pol in policies:
        if not _role_matches(pol["roles"], caller_role, is_ro=is_ro, excluded_workers=excluded):
            continue
        if tname not in pol["tools"] and "*" not in pol["tools"]:
            continue
        subs = pol.get("subcommands") or []
        if subs and "*" not in subs:
            if not ctx["subcommand"] or ctx["subcommand"] not in subs:
                continue
        if not _resources_match(pol.get("resources") or {}, ctx, tool, cfg=cfg_eff, state_base=state_base, config_override=config_override):
            continue
        matched.append(pol)

    if not matched:
        if managed:
            return {
                "decision": "deny", "rule_id": None, "source": "default_deny",
                "reason": f"未授予角色「{caller_role}」对工具「{tname}」及目标资源的访问权限（或权限已撤销）",
                "context": ctx,
            }
        return {"decision": "fallback", "rule_id": None, "reason": "", "context": ctx}

    # 任何命中 deny 优先；其次 runtime 覆盖 config；同级内 approve 优先于 auto（从严）
    denies = [p for p in matched if p["mode"] == "deny"]
    if denies:
        win = next((p for p in denies if p.get("source") == "runtime"), denies[0])
        return {"decision": "deny", "rule_id": win["id"], "source": win.get("source"), "reason": f"命中拒绝策略 {win['id']}（{win.get('note') or '已明确禁止'}）", "context": ctx}
    rt_hits = [p for p in matched if p.get("source") == "runtime"]
    pool = rt_hits if rt_hits else matched
    approves = [p for p in pool if p["mode"] == "approve"]
    win = approves[0] if approves else pool[0]
    return {
        "decision": win["mode"], "rule_id": win["id"], "source": win.get("source"),
        "reason": f"命中策略 {win['id']}（模式：{win['mode']}）", "context": ctx,
    }


def _mask_home_str(s):
    txt = str(s or "")
    home = str(Path.home())
    if txt.startswith(home):
        return "~" + txt[len(home):]
    return txt


def format_policy_brief(pol):
    roles = ",".join(pol.get("roles") or ())
    tools = ",".join(pol.get("tools") or ())
    subs = f"[{','.join(pol['subcommands'])}]" if pol.get("subcommands") else ""
    res_parts = []
    res = pol.get("resources") or {}
    if res.get("repos"):
        res_parts.append("仓=" + ",".join(_mask_home_str(x) for x in res["repos"]))
    if res.get("meego_spaces"):
        res_parts.append("空间=" + ",".join(res["meego_spaces"]))
    if res.get("feishu_space"):
        res_parts.append("飞书空间=" + res["feishu_space"])
    if res.get("path_prefixes"):
        res_parts.append("目录=" + ",".join(_mask_home_str(x) for x in res["path_prefixes"]))
    r_txt = "；".join(res_parts) or "默认范围"
    st = "（已撤权）" if pol.get("revoked") else ""
    return f"{pol['id']}｜{roles} → {tools}{subs}｜{r_txt}｜{pol['mode']}{st}"


def format_authz_list(cfg, authz_store=None, *, include_revoked=False):
    pols = merge_effective_policies(cfg, authz_store, include_revoked=include_revoked)
    if not pols:
        return "当前没有统一授权策略。"
    lines = ["【统一授权策略】"]
    for p in pols:
        lines.append(f"- {format_policy_brief(p)}" + (f"｜{p['note']}" if p.get("note") else ""))
    rg = (_authz_cfg(cfg).get("resource_groups") or {})
    rgs = rg.get("repo_groups") or {}
    if rgs:
        lines.append("【仓库组】")
        for gn in sorted(rgs):
            info = resolve_repo_group(gn, cfg)
            lines.append(f"- @{gn}：共 {info['count']} 个业务仓（示例：{', '.join(info['sample'][:6])}）")
    ms = rg.get("meego_spaces") or {}
    if ms:
        lines.append("【Meego 空间组】")
        for mn, mvals in sorted(ms.items()):
            lines.append(f"- @{mn}：{', '.join(mvals)}")
    return "\n".join(lines)


def build_board_authz_view(cfg, authz_store=None, *, roles_store=None, tools_store=None, state_base=None, config_override=None):
    policies = merge_effective_policies(cfg, authz_store, include_revoked=True)
    sanitized_policies = []
    for p in policies:
        res = copy.deepcopy(p.get("resources") or {})
        if res.get("repos"):
            res["repos"] = [_mask_home_str(x) for x in res["repos"]]
        if res.get("path_prefixes"):
            res["path_prefixes"] = [_mask_home_str(x) for x in res["path_prefixes"]]
        sanitized_policies.append({
            "id": p["id"], "roles": list(p["roles"]), "tools": list(p["tools"]),
            "subcommands": list(p.get("subcommands") or ()), "resources": res,
            "mode": p["mode"], "note": p.get("note") or "", "source": p.get("source") or "config",
            "revoked": bool(p.get("revoked")), "updated_text": fmt_bj(p.get("updated_at")),
            "revoked_reason": p.get("revoked_reason") or "",
        })

    rg = (_authz_cfg(cfg).get("resource_groups") or {})
    repo_groups = []
    for gn in sorted((rg.get("repo_groups") or {}).keys()):
        info = resolve_repo_group(gn, cfg, state_base=state_base, config_override=config_override)
        repo_groups.append({"id": f"@{gn}", "name": gn, "count": info["count"], "sample": info["sample"][:8]})
    meego_groups = [
        {"id": f"@{mn}", "name": mn, "values": list(mvals)}
        for mn, mvals in sorted((rg.get("meego_spaces") or {}).items())
    ]

    reg_tools = {t["name"]: t for t in (tools_store.list_tools() if tools_store is not None else ())}
    catalog = []
    seen = set()
    for tname, meta in TOOL_CATALOG_DEFAULTS.items():
        if tname in reg_tools or tname in ("git-readonly", "git-branch-mr", "feishu-doc-write", "meego-write"):
            t = reg_tools.get(tname) or {}
            catalog.append({
                "name": tname,
                "label": meta["label"],
                "resource_kind": meta["resource_kind"],
                "write_tool": bool(t.get("write_tool") or meta["write_tool"]),
                "authz_managed": bool(t.get("authz_managed") or tname in _managed_tool_names(cfg)),
                "subcommands": list(t.get("allowed_subcommands") or meta["subcommands"]),
                "registered": tname in reg_tools,
            })
            seen.add(tname)
    for tname in sorted(reg_tools):
        if tname in seen:
            continue
        t = reg_tools[tname]
        if t.get("authz_managed") or t.get("outward") or t.get("write_tool"):
            catalog.append({
                "name": tname,
                "label": (t.get("description") or tname)[:24],
                "resource_kind": "none",
                "write_tool": bool(t.get("write_tool") or t.get("outward") or (t.get("host_internal") and not t.get("host_readonly"))),
                "authz_managed": bool(t.get("authz_managed")),
                "subcommands": list(t.get("allowed_subcommands") or ()),
                "registered": True,
            })

    roles_meta = []
    if roles_store is not None:
        for r in roles_store.list_roles():
            roles_meta.append({
                "name": r["name"],
                "lead": bool(r.get("lead")),
                "read_only": bool(r.get("read_only")),
            })
    return {
        "policies": sanitized_policies,
        "active_count": sum(1 for p in sanitized_policies if not p["revoked"]),
        "excluded_worker_roles": sorted(_excluded_worker_roles(cfg)),
        "repo_groups": repo_groups,
        "meego_groups": meego_groups,
        "catalog": catalog,
        "roles": roles_meta,
    }
