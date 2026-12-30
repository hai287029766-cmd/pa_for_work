"""凭据与内核目录保护清单、agy settings 规则、Codex 沙箱配置与 macOS sandbox-exec SBPL（S1/S2/G13/G16）。"""
import json
import os
import re
import stat
import sys
import tempfile
import unicodedata
from collections import deque
from pathlib import Path

from .config import config_path, get_setting, knowledge_dir, load_config, owner_key_path, projects_dir
from .paths import BIN_DIR, ROOT, has_forbidden_char, socket_dir, socket_path, state_dir

_RUNTIME_TMP_DENY_PREFIXES = ("dudu-dsh-", "dudu-agy-cfg-", "dudu-rg-")
_RUNTIME_CORE_DIR_RE = re.compile(r"^dudu-core-\d+$", re.I)
_RULE_META_CHARS = frozenset("()*?\n\r\0")


def _is_safe_owned_dir(path):
    try:
        st = Path(path).lstat()
    except (OSError, ValueError):
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and (st.st_mode & 0o022) == 0

SANDBOX_EXEC = "/usr/bin/sandbox-exec"
WRITE_REL = (
    ".local/state/dudu-core", ".config/dudu-core", "Library/LaunchAgents",
    ".claude", ".codex", ".dsh", ".gemini", ".grok", ".kimi-code", ".zcode",
)
READ_REL = (
    ".lark-cli", ".config/lark-cli", ".config/gitlab", ".config/meegle", ".config/dudu-core",
    ".config/dudu-core/owner.key", ".local/state/dudu-core", ".ssh", ".aws", ".git-credentials", ".netrc",
    ".docker/config.json", ".npmrc", ".gnupg", ".config/gcloud",
    ".codex/auth.json", ".claude.json", ".claude/settings.json", ".claude/.credentials.json",
    ".gemini", ".dsh/.credentials.yaml", ".grok/auth.json", ".kimi-code/credentials",
    ".zcode/auth.json", ".config/gh/hosts.yml", "Library/Keychains", ".kube",
)
CREDENTIAL_CONFIG_KEYS = (
    "dsh.api_key_file", "amap.api_key_file", "memecub.api_key_file",
    "gitlab.pat_file", "release.kubeconfig", "meego.users_config",
)
BLOCKED_BINARIES = (
    "security", "lark-cli", "lark-dudu", "meegle", "glab", "git", "ssh", "scp",
    "osascript", "open", "launchctl", "sudo", "su", "dudu", "pa", "dudu-shell", "claude", "tmux", "expect",
)


def resolved(path):
    t = Path(path).expanduser()
    try:
        return t.resolve()
    except OSError:
        return Path(os.path.realpath(str(t)))


def absolute(paths):
    items = [Path(x).expanduser().absolute() for x in paths if x]
    return sorted({str(p) for p in items + [resolved(p) for p in items]})


def norm_path_cmp(path_obj):
    raw = str(Path(path_obj).expanduser())
    if not raw or raw == ".":
        return "."
    s = os.path.normpath(raw)
    if s.startswith("//"):
        s = "/" + s.lstrip("/")
    if sys.platform == "darwin":
        s = unicodedata.normalize("NFC", s).casefold()
    s = s.rstrip("/") or "/"
    if sys.platform == "darwin":
        if s == "/system/volumes/data":
            s = "/"
        elif s.startswith("/system/volumes/data/"):
            s = s[len("/system/volumes/data"):]
    return s


def is_under(path, roots):
    cand = norm_path_cmp(path)
    for r in roots:
        rc = norm_path_cmp(r)
        if rc == "/" or cand == rc or cand.startswith(rc + "/"):
            return True
    return False


def is_ancestor(path, targets):
    cand = norm_path_cmp(path)
    if cand == "/":
        return True
    for t in targets:
        tc = norm_path_cmp(t)
        if tc == cand or tc.startswith(cand + "/"):
            return True
    return False


def temp_root():
    return Path(os.environ.get("TMPDIR") or tempfile.gettempdir())


def cache_roots():
    h = Path.home()
    return [h / n for n in (".npm", "Library/Caches", ".cache", ".cargo", "go")]


def protected_paths(cfg=None, *, state_base=None, config_override=None):
    eff_cfg = cfg if isinstance(cfg, dict) else load_config(config_override)
    h, kb, st = Path.home(), knowledge_dir(eff_cfg), state_dir(state_base)
    cdir, okey, sdir = config_path(config_override).parent, owner_key_path(config_override), socket_dir()
    sparent = socket_path(state_base).parent if (os.environ.get("DUDU_SOCKET") or "").strip() else sdir
    extra_creds = []
    for key in CREDENTIAL_CONFIG_KEYS:
        raw = get_setting(key, "", config=eff_cfg)
        if isinstance(raw, str) and raw.strip() and "\0" not in raw:
            cand = Path(raw.strip()).expanduser()
            extra_creds.append(cand if cand.is_absolute() else cand.absolute())
    write = [h / x for x in WRITE_REL] + [ROOT, st, cdir, okey, sdir, sparent, kb / ".claude", kb / ".git", kb / "配置信息", kb / ".agents", kb / "智能体协作/.agents"] + extra_creds
    read = [h / x for x in READ_REL] + [st, cdir, okey, kb / "配置信息"] + extra_creds
    return absolute(write), absolute(read)


def code_meta(roots):
    return absolute([Path(r) / s for r in roots if r for s in (".git", ".claude")])


def _raw_role_write_roots(cfg=None, *, cwd=None, extra=()):
    return [knowledge_dir(cfg), projects_dir(cfg), temp_root(), Path("/private/tmp"), *cache_roots(), *([Path(cwd)] if cwd else ()), *(Path(x) for x in extra if x)]


def role_write_roots(cfg=None, *, cwd=None, extra=()):
    return absolute(_raw_role_write_roots(cfg, cwd=cwd, extra=extra))


_AGY_GEMINI_SENSITIVE = (
    "antigravity", "config", "sandbox", "settings.json", "oauth_creds.json", "google_accounts.json",
)
_AGY_CLI_SENSITIVE = (
    "antigravity-oauth-token", "conversations", "conversation_summaries.db", "daemon", "log", "cli.log",
    "implicit", "presence", "media_cas", "plugin_data", "plugin_cli_shims",
    "jetbox_summaries_proto.pb", "jetski_state.pbtxt", "settings.json",
)
_LEAD_STATE_RO_ALLOW = frozenset({"job-runs", "tasks"})
_LEAD_STATE_SENSITIVE = (
    "board_token", "board_info.json", "dsh-home", "pairing.json", "feishu_state.json",
    "approvals.json", "authz_policies.json", "outward_pending.json", "mailbox", "runs",
    "routine-runs", "jobs", "job-runs-unredacted", "social_users", "media", "backups", "plugins", "logs", "usage",
    "dudu.db", "bin", ".tmp", "notified_events.json", "roles.json", "tools.json", "projects.json",
    "routines.json", "routines_state.json", "skills.json", "resources.json", "health.jsonl",
    "health.jsonl.lock", "tool_calls.jsonl", "tool_calls.jsonl.lock", "daily_events.lock",
    "authz_policies.lock", "resources.lock", "roles.lock", "tools.lock", "projects.lock",
    "routines.lock", "skills.lock", "mailbox.lock", "tasks.lock", "jobs.lock", "feishu_state.lock",
    "outward_pending.lock", "approvals.lock", "pairing.lock", "social_users.lock",
)
_SESSION_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_AGY_CLI_RUNTIME_WRITABLE = (
    "antigravity-oauth-token", "conversations", "conversation_summaries.db", "conversation_summaries.db-wal",
    "conversation_summaries.db-shm", "brain", "daemon", "log", "cli.log",
    "implicit", "presence", "media_cas", "jetbox_summaries_proto.pb", "jetski_state.pbtxt",
    "annotations", "cache", "crashes", "installation_id", "last_check.timestamp", "persistent_terminals",
)
_AGY_GEMINI_WRITE_DENY = (
    "antigravity", "config", "sandbox", "settings.json", "oauth_creds.json", "google_accounts.json",
)
_AGY_CLI_WRITE_DENY = ("settings.json", "plugin_data", "plugin_cli_shims", "bin", "builtin", "updater")
_WALK_MAX_ENTRIES = 10000
_GENERIC_RUNTIME_RE = re.compile(
    r"^(?:python(?:\d+(?:\.\d+)*)?|node(?:js)?|deno|bun|ruby(?:\d+(?:\.\d+)*)?|perl(?:\d+(?:\.\d+)*)?|java|sh|bash|zsh|dash|env|xcrun)(?:\.exe)?$",
    re.I,
)
_SKIP_META_SCAN_DIRS = frozenset({".git", ".claude", "node_modules", ".venv", "venv", "__pycache__", "target", "dist", "build"})


def _blocked_binary_sbpl_target(blocked_names):
    rx = '(regex #"/(' + "|".join(re.escape(n) for n in blocked_names) + ')(\\.exe)?$")'
    search_dirs = list(dict.fromkeys([
        "/usr/bin", "/bin", "/opt/homebrew/bin", "/usr/local/bin",
        str(Path.home() / ".local/bin"), str(Path.home() / ".local/share/npm/bin"),
        *(d for d in os.environ.get("PATH", "").split(os.pathsep) if d.startswith("/")),
    ]))
    lits = []
    seen = set()
    for prog in (b for b in blocked_names if b not in ("dudu", "pa")):
        for folder in search_dirs:
            p = Path(folder) / prog
            try:
                if not (p.is_symlink() or p.exists()):
                    continue
                tp = resolved(p)
            except OSError:
                continue
            if _GENERIC_RUNTIME_RE.fullmatch(tp.name):
                continue
            for rp in absolute([tp]):
                if rp not in seen:
                    seen.add(rp)
                    lits.append("(literal " + json.dumps(rp, ensure_ascii=False) + ")")
    if not lits:
        return rx
    return f"(require-any {rx} {' '.join(lits)})"


def _discover_project_code_meta(cfg=None):
    pdir = Path(projects_dir(cfg))
    kdir = Path(knowledge_dir(cfg))
    roots = [pdir, kdir]
    p_lvl1 = 0
    for base, is_proj in ((pdir, True), (kdir, False)):
        if not base.is_dir() or base.is_symlink():
            continue
        seen_dirs = 0
        queue = deque([(base, 0)])
        while queue and seen_dirs < 2048:
            cur, depth = queue.popleft()
            if depth >= 3:
                continue
            try:
                entries = sorted(cur.iterdir(), key=lambda x: x.name)
            except OSError:
                continue
            for child in entries:
                if seen_dirs >= 2048:
                    break
                if child.name in _SKIP_META_SCAN_DIRS:
                    continue
                try:
                    if child.is_symlink() or not child.is_dir():
                        continue
                except OSError:
                    continue
                seen_dirs += 1
                if is_proj and depth == 0 and p_lvl1 < 512:
                    roots.append(child)
                    p_lvl1 += 1
                else:
                    try:
                        if (child / ".git").exists() or (child / ".claude").exists():
                            roots.append(child)
                    except OSError:
                        pass
                if depth + 1 < 3:
                    queue.append((child, depth + 1))
    return code_meta(roots)


def _dir_has_symlink(root_dir, *, max_entries=_WALK_MAX_ENTRIES):
    seen = 0
    try:
        for cur, dirs, files in os.walk(root_dir, followlinks=False):
            for nm in (*dirs, *files):
                seen += 1
                if seen > max_entries:
                    return True
                if (Path(cur) / nm).is_symlink():
                    return True
    except OSError:
        return True
    return False


def _symlink_entries_under(root_dir, *, max_entries=_WALK_MAX_ENTRIES):
    out = []
    seen = 0
    try:
        for cur, dirs, files in os.walk(root_dir, followlinks=False):
            for nm in (*dirs, *files):
                seen += 1
                if seen > max_entries:
                    return [Path(root_dir)]
                p = Path(cur) / nm
                if p.is_symlink():
                    out.append(p)
    except OSError:
        return [Path(root_dir)]
    return out


def _active_unredacted_job_dirs(st_p):
    out = []
    jruns = st_p / "job-runs"
    if jruns.exists() or jruns.is_symlink():
        if jruns.is_symlink() or not _is_safe_owned_dir(jruns):
            out.append(jruns)
        else:
            try:
                for child in jruns.iterdir():
                    try:
                        if child.is_symlink() or not _is_safe_owned_dir(child):
                            out.append(child)
                            continue
                        marker = child / ".unredacted"
                        if marker.exists() or marker.is_symlink():
                            out.append(child)
                    except OSError:
                        out.append(child)
            except OSError:
                out.append(jruns)
    jdir = st_p / "jobs"
    if jdir.is_dir() and not jdir.is_symlink():
        try:
            for jf in jdir.glob("*.json"):
                if jf.name.startswith("."):
                    continue
                if jf.is_symlink():
                    out.append(jruns)
                    continue
                try:
                    data = json.loads(jf.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    out.append(jruns / jf.stem)
                    continue
                if not isinstance(data, dict):
                    out.append(jruns / jf.stem)
                    continue
                if not data.get("strip_secrets", True):
                    jid = str(data.get("id") or jf.stem).strip()
                    if jid and "/" not in jid and "\\" not in jid and ".." not in jid and not has_forbidden_char(jid):
                        out.append(jruns / jid)
                    else:
                        out.append(jruns)
        except OSError:
            out.append(jruns)
    return list(dict.fromkeys(out))


def _agy_gemini_read_denies(home, *, allowed_session_dir=None):
    if not isinstance(allowed_session_dir, str) or not _SESSION_UUID_RE.fullmatch(allowed_session_dir.strip()):
        return [Path(home) / ".gemini"]
    sess_name = allowed_session_dir.strip()
    sess_fold = sess_name.casefold()
    gem = Path(home) / ".gemini"
    cli = gem / "antigravity-cli"
    brain = cli / "brain"
    sess_dir = brain / sess_name
    if gem.is_symlink() or not _is_safe_owned_dir(gem):
        return [gem]
    if cli.is_symlink() or not _is_safe_owned_dir(cli):
        return [gem]
    if brain.is_symlink() or not _is_safe_owned_dir(brain):
        return [gem]
    if not sess_dir.is_dir() or sess_dir.is_symlink() or not _is_safe_owned_dir(sess_dir):
        return [gem]
    if _dir_has_symlink(sess_dir):
        return [gem]
    denies = [gem / name for name in _AGY_GEMINI_SENSITIVE]
    try:
        for entry in gem.iterdir():
            if entry.name.casefold() != "antigravity-cli":
                denies.append(entry)
    except OSError:
        return [gem]
    denies.extend(cli / name for name in _AGY_CLI_SENSITIVE)
    try:
        for entry in cli.iterdir():
            if entry.name.casefold() != "brain":
                denies.append(entry)
        for entry in brain.iterdir():
            if entry.name.casefold() != sess_fold:
                denies.append(entry)
    except OSError:
        return [gem]
    return denies


def _ensure_private_state_subdirs(st_p):
    for nm in (".tmp", "job-runs-unredacted"):
        sub = st_p / nm
        if not sub.exists() and not sub.is_symlink():
            try:
                sub.mkdir(mode=0o700, exist_ok=True)
            except OSError:
                pass


def _state_dir_denies_except_lead_ro(st):
    st_p = Path(st)
    if st_p.is_symlink() or not _is_safe_owned_dir(st_p):
        return [st_p]
    _ensure_private_state_subdirs(st_p)
    denies = [st_p / name for name in _LEAD_STATE_SENSITIVE]
    for name in _LEAD_STATE_RO_ALLOW:
        cand = st_p / name
        if cand.exists() or cand.is_symlink():
            if cand.is_symlink() or not _is_safe_owned_dir(cand):
                denies.append(cand)
            else:
                denies.extend(_symlink_entries_under(cand))
    denies.extend(_active_unredacted_job_dirs(st_p))
    try:
        for entry in st_p.iterdir():
            if entry.name not in _LEAD_STATE_RO_ALLOW:
                denies.append(entry)
    except OSError:
        return [st_p]
    return denies


_SBPL_REGEX_META = frozenset(".^$*+?()[]{}|")


def _sbpl_ci_escape(text):
    out = []
    for c in str(text):
        if "a" <= c.lower() <= "z" and c.isascii():
            out.append(f"[{c.lower()}{c.upper()}]")
        elif c == "\\":
            out.append("\\\\")
        elif c == '"':
            # 含双引号路径由调用方跳过正则、依赖精确 Seatbelt subpath/literal 规则匹配。
            out.append(".")
        elif c in _SBPL_REGEX_META:
            out.append("\\" + c)
        else:
            out.append(c)
    return "".join(out)


def _sbpl_lit(paths):
    return " ".join("(literal " + json.dumps(p, ensure_ascii=False) + ")" for p in paths)


def _ancestor_paths(paths):
    ancs = set()
    for p in absolute([x for x in (paths or ()) if x]):
        cur = Path(p).parent
        while str(cur) not in ("", "/"):
            ancs.add(str(cur))
            if cur.parent == cur:
                break
            cur = cur.parent
    return sorted(ancs)


def _sbpl_ci_subpath_regex(paths):
    # 对含双引号的路径不做正则 . 通配（依赖同级 Seatbelt subpath 精确匹配，避免误伤兄弟文件）。
    parts = []
    for p in absolute([x for x in (paths or ()) if x]):
        if '"' in p:
            continue
        esc = _sbpl_ci_escape(p)
        parts.append(f'(regex #"^{esc}(/|$)")')
    return " ".join(parts)


def _sbpl_ci_ancestor_regex(paths):
    parts = []
    for a in _ancestor_paths(paths):
        if '"' in a:
            continue
        parts.append(f'(regex #"^{_sbpl_ci_escape(a)}$")')
    return " ".join(parts)


def _protected_with_defaults(cfg, *, state_base=None, config_override=None):
    eff_cfg = cfg if isinstance(cfg, dict) else load_config(config_override)
    write, read = protected_paths(eff_cfg, state_base=state_base, config_override=config_override)
    h = Path.home()
    defaults = [h / ".local/state/dudu-core", h / ".config/dudu-core"]
    write = list(dict.fromkeys([*write, *absolute(defaults)]))
    read = list(dict.fromkeys([*read, *absolute(defaults)]))
    return eff_cfg, write, read


_AGY_CLI_HISTORY_DENY = (
    "conversations", "conversation_summaries.db", "conversation_summaries.db-wal",
    "conversation_summaries.db-shm", "conversation_summaries.db-journal",
    "brain", "daemon", "log", "cli.log", "implicit", "presence", "media_cas",
    "plugin_data", "plugin_cli_shims", "jetbox_summaries_proto.pb", "jetski_state.pbtxt",
    "persistent_terminals", "settings.json", "annotations", "cache", "crashes",
)


def _agy_config_non_project_denies(gem_dir):
    cfg_dir = Path(gem_dir) / "config"
    if not (cfg_dir.exists() or cfg_dir.is_symlink()):
        return [cfg_dir / name for name in ("plugins", "settings.json", "mcp.json")], None, []
    if cfg_dir.is_symlink() or not _is_safe_owned_dir(cfg_dir):
        return [cfg_dir], None, []
    denies = [cfg_dir / name for name in ("plugins", "settings.json", "mcp.json")]
    try:
        for entry in cfg_dir.iterdir():
            if entry.name.casefold() != "projects":
                denies.append(entry)
    except OSError:
        return [cfg_dir], None, []
    proj_dir = cfg_dir / "projects"
    proj_denies = []
    if proj_dir.is_symlink():
        denies.append(proj_dir)
        return list(dict.fromkeys(denies)), None, []
    if proj_dir.exists():
        if not _is_safe_owned_dir(proj_dir):
            denies.append(proj_dir)
            return list(dict.fromkeys(denies)), None, []
        try:
            for pentry in proj_dir.iterdir():
                cf = pentry.name.casefold()
                if not (cf == "default-cli-project.json" or cf.startswith("default-cli-project.json.")):
                    proj_denies.append(pentry)
        except OSError:
            denies.append(proj_dir)
            return list(dict.fromkeys(denies)), None, []
    return list(dict.fromkeys(denies)), proj_dir, proj_denies


def agy_readonly_sbpl(cfg=None, *, state_base=None, config_override=None, read_allow_roots=None,
                      extra_writable=(), allow_write_files=(), allow_read_files=(),
                      allow_unix_sockets=(), agy_binary=None):
    """为 agy（Gemini）只读角色/外部多人普通群构造 OS 级硬隔离 Seatbelt：全盘禁写 + 宿主机历史/凭证与临时目录隔离 + $HOME 读白名单 + 仅放行指定 Unix socket 与 macOS DNS。"""
    _eff_cfg, write, read = _protected_with_defaults(cfg, state_base=state_base, config_override=config_override)
    h = Path.home()
    gem_dir = h / ".gemini"
    gem_cli = gem_dir / "antigravity-cli"
    gem_safe = (gem_dir.exists() and not gem_dir.is_symlink() and _is_safe_owned_dir(gem_dir))
    gem_cli_safe = (gem_safe and gem_cli.exists() and not gem_cli.is_symlink() and _is_safe_owned_dir(gem_cli))
    gem_norms = {norm_path_cmp(gem_dir), norm_path_cmp(resolved(gem_dir))}
    non_proj_denies, gem_proj, proj_entry_denies = _agy_config_non_project_denies(gem_dir) if gem_safe else ([gem_dir], None, [])

    # 严禁从 filtered_write 剔除受保护路径（防 allow_write_files/extra_writable 误传受保护路径导致写禁被绕过）
    filtered_write = [
        p for p in write
        if not any(norm_path_cmp(p) == g or norm_path_cmp(p).startswith(g + "/") for g in gem_norms)
    ]
    gem_write_base = (
        [
            *[gem_dir / name for name in _AGY_GEMINI_WRITE_DENY if name.casefold() != "config"],
            *non_proj_denies,
            *proj_entry_denies,
            *([gem_cli / name for name in dict.fromkeys((*_AGY_CLI_WRITE_DENY, *_AGY_CLI_HISTORY_DENY))] if gem_cli_safe else [gem_cli]),
        ]
        if gem_safe else [gem_dir]
    )
    gem_write_deny = absolute(gem_write_base)
    gem_ancs = _ancestor_paths([str(gem_cli / "settings.json")]) if gem_cli_safe else []
    gem_read_base = (
        [
            *[gem_dir / name for name in _AGY_GEMINI_WRITE_DENY if name.casefold() != "config"],
            *non_proj_denies,
            *proj_entry_denies,
            *([gem_cli / name for name in _AGY_CLI_HISTORY_DENY] if gem_cli_safe else [gem_cli]),
        ]
        if gem_safe else [gem_dir]
    )
    gem_read_deny = absolute(gem_read_base)
    read_base = sorted(set([
        *(p for p in read if not any(norm_path_cmp(p) == g or norm_path_cmp(p).startswith(g + "/") for g in gem_norms)),
        *gem_read_deny,
    ]))

    # 对 gem_proj 补充动态正则兜底，拦截运行期间并发创建的其他项目配置文件（仅放行 default-cli-project.json*）
    # 若展开路径含双引号导致正则无法覆盖，fail-closed 不将 gem_proj 纳入白名单。
    proj_regex_parts = []
    gem_proj_ok = False
    if gem_proj is not None:
        gp_abs = absolute([gem_proj])
        if gp_abs and all('"' not in gp for gp in gp_abs):
            gem_proj_ok = True
            for gp in gp_abs:
                gp_esc = _sbpl_ci_escape(gp)
                proj_regex_parts.append(
                    f'(require-all (subpath {json.dumps(gp, ensure_ascii=False)}) '
                    f'(require-not (regex #"^{gp_esc}/[Dd][Ee][Ff][Aa][Uu][Ll][Tt]-[Cc][Ll][Ii]-[Pp][Rr][Oo][Jj][Ee][Cc][Tt]\\.[Jj][Ss][Oo][Nn]($|\\.)")))'
                )
    proj_regex_expr = f"(require-any {' '.join(proj_regex_parts)})" if proj_regex_parts else ""

    # 对 gem_cli 采用最小白名单动态正则（全路径聚合，无 break；阻断未列举的历史/缓存/凭据等未来新增兄弟文件）
    # 若展开路径含双引号导致正则无法覆盖，fail-closed 不将 gem_cli 纳入白名单。
    gem_cli_read_parts, gem_cli_write_parts = [], []
    gem_cli_wl_ok = False
    if gem_cli_safe:
        gc_abs = absolute([gem_cli])
        if gc_abs and all('"' not in gc for gc in gc_abs):
            gem_cli_wl_ok = True
            r_pats = [
                f"{_sbpl_ci_escape('antigravity-oauth-token')}($|\\.)",
                f"{_sbpl_ci_escape('bin')}($|/)",
                f"{_sbpl_ci_escape('builtin')}($|/)",
                f"{_sbpl_ci_escape('installation_id')}$",
                f"{_sbpl_ci_escape('last_check.timestamp')}$",
                f"{_sbpl_ci_escape('updater')}($|/)",
            ]
            w_pats = [
                f"{_sbpl_ci_escape('antigravity-oauth-token')}($|\\.)",
                f"{_sbpl_ci_escape('last_check.timestamp')}$",
            ]
            r_names = "|".join(r_pats)
            w_names = "|".join(w_pats)
            for gc in gc_abs:
                gc_esc = _sbpl_ci_escape(gc)
                gem_cli_read_parts.append(f'(require-all (subpath {json.dumps(gc, ensure_ascii=False)}) (require-not (regex #"^{gc_esc}/({r_names})")))')
                gem_cli_write_parts.append(f'(require-all (subpath {json.dumps(gc, ensure_ascii=False)}) (require-not (regex #"^{gc_esc}/({w_names})")))')
    gem_cli_read_expr = f"(require-any {' '.join(gem_cli_read_parts)})" if gem_cli_read_parts else ""
    gem_cli_write_expr = f"(require-any {' '.join(gem_cli_write_parts)})" if gem_cli_write_parts else ""

    uid = os.getuid()
    runtime_deny_dirs = absolute([
        Path(f"/private/tmp/dudu-task-{uid}"),
        Path(f"/private/tmp/dudu-worktrees-{uid}"),
        Path(f"/private/tmp/dudu-core-{uid}"),
    ])
    tmp_bases = absolute([temp_root(), Path(tempfile.gettempdir()), Path("/private/tmp"), Path("/tmp"), Path("/var/tmp"), Path("/private/var/tmp")])
    tmp_prefix_re_parts = [
        f'(regex #"^{_sbpl_ci_escape(tb)}/dudu-(dsh|agy-cfg|rg)-")'
        for tb in tmp_bases
        if '"' not in tb
    ]
    def _not_runtime_tmp(p):
        ps = str(p)
        rp = resolved(ps)
        if (is_under(ps, runtime_deny_dirs) or is_under(rp, runtime_deny_dirs)
                or is_ancestor(ps, runtime_deny_dirs) or is_ancestor(rp, runtime_deny_dirs)):
            return False
        if (any(norm_path_cmp(ps) == norm_path_cmp(tb) or norm_path_cmp(rp) == norm_path_cmp(tb) for tb in tmp_bases)
                or is_ancestor(ps, tmp_bases) or is_ancestor(rp, tmp_bases)):
            return False
        for parts in (Path(ps).parts, rp.parts):
            if any(part.lower().startswith(("dudu-dsh-", "dudu-rg-")) for part in parts):
                return False
        return True
    safe_extra_w = filter_safe_tool_paths(extra_writable, write_protected=write, read_protected=read)
    safe_read_files = filter_safe_tool_paths(allow_read_files, write_protected=write, read_protected=read)
    safe_wfile_read = filter_safe_tool_paths(allow_write_files, write_protected=write, read_protected=read)
    allow_read_back_subs = absolute([p for p in safe_extra_w if _not_runtime_tmp(p)])
    allow_read_back_lits = [
        "(literal " + json.dumps(p, ensure_ascii=False) + ")"
        for p in absolute([p for p in (*safe_read_files, *safe_wfile_read) if _not_runtime_tmp(p)])
    ]

    # read_allow_roots=None 默认 fail-closed 视为空列表，避免直接调用时省略 $HOME 读白名单
    eff_ro_roots = () if read_allow_roots is None else read_allow_roots
    safe_reads = filter_safe_tool_paths(eff_ro_roots, write_protected=write, read_protected=read)
    safe_files = [p for p in safe_reads if Path(p).is_file()]
    safe_dirs = [p for p in safe_reads if Path(p).is_dir()]
    allow_subs = absolute([
        *safe_dirs,
        *([gem_cli] if gem_cli_wl_ok else ()),
        *([gem_proj] if gem_proj_ok else ()),
        *safe_extra_w, BIN_DIR, ROOT, *_runtime_read_roots(h, read_protected=read, include_dsh=False),
    ])
    allow_lits = [
        "(literal " + json.dumps(p, ensure_ascii=False) + ")"
        for p in absolute([*safe_files, *safe_read_files, *safe_wfile_read, *allow_unix_sockets])
    ]
    home_subs = _sbpl_sub(absolute([h]))
    allow_expr = " ".join(([_sbpl_sub(allow_subs)] if allow_subs else []) + allow_lits)
    home_wl_deny = (
        f"(deny file-read* (require-all (require-any {home_subs}) (require-not (require-any {allow_expr}))))"
        if allow_expr else f"(deny file-read* (require-any {home_subs}))"
    )
    home_wl_meta = f"(allow file-read-metadata {home_subs})"

    wfile_lits = ["(literal " + json.dumps(p, ensure_ascii=False) + ")" for p in absolute(allow_write_files)]
    sock_lits = ["(literal " + json.dumps(p, ensure_ascii=False) + ")" for p in absolute(allow_unix_sockets)]
    mdns_lits = ['(literal "/var/run/mDNSResponder")', '(literal "/private/var/run/mDNSResponder")']
    meta_allow = wfile_lits + sock_lits + mdns_lits
    write_allow_subs = absolute([
        *([gem_cli] if gem_cli_wl_ok else ()),
        *([gem_proj] if gem_proj_ok else ()),
        *safe_extra_w,
    ])
    approved = (
        ([_sbpl_sub(write_allow_subs)] if write_allow_subs else [])
        + wfile_lits
        + ['(literal "/dev/null") (literal "/dev/tty") (literal "/dev/ptmx") (regex #"^/dev/ttys[0-9]+$") (literal "/dev/dtracehelper") (subpath "/dev/fd")']
    )
    bin_re = _blocked_binary_sbpl_target(BLOCKED_BINARIES)
    exc_lits = [
        f"(require-not (literal {json.dumps(str(resolved(BIN_DIR / 'dudu')), ensure_ascii=False)}))",
        f"(require-not (literal {json.dumps(str(resolved(BIN_DIR / 'pa')), ensure_ascii=False)}))",
    ]
    if agy_binary:
        for ab in absolute([agy_binary]):
            exc_lits.append(f"(require-not (literal {json.dumps(ab, ensure_ascii=False)}))")
    bin_expr = f"(require-all {bin_re} {' '.join(exc_lits)})"
    gr_ci = _sbpl_ci_subpath_regex(gem_read_deny) if gem_read_deny else ""
    gw_ci = _sbpl_ci_subpath_regex(gem_write_deny) if gem_write_deny else ""
    rt_ci = _sbpl_ci_subpath_regex(runtime_deny_dirs) if runtime_deny_dirs else ""
    rb_expr = " ".join(([_sbpl_sub(allow_read_back_subs)] if allow_read_back_subs else []) + allow_read_back_lits)
    return "\n".join(ln for ln in (
        "(version 1)", "(allow default)",
        home_wl_deny,
        home_wl_meta,
        f"(deny file-read* {_sbpl_sub(read_base)})" if read_base else "",
        f"(deny file-read* (require-any {gr_ci}))" if gr_ci else "",
        f"(deny file-read* {gem_cli_read_expr})" if gem_cli_read_expr else "",
        f"(deny file-read* {proj_regex_expr})" if proj_regex_expr else "",
        f"(deny file-read* {_sbpl_sub(runtime_deny_dirs)})" if runtime_deny_dirs else "",
        f"(deny file-read* (require-any {rt_ci}))" if rt_ci else "",
        f"(deny file-read* (require-any {' '.join(tmp_prefix_re_parts)}))" if tmp_prefix_re_parts else "",
        f"(allow file-read* {rb_expr})" if rb_expr else "",
        f"(allow file-read-metadata {' '.join(meta_allow)})" if meta_allow else "",
        f"(deny file-write* (require-not (require-any {' '.join(approved)})))",
        f"(deny file-write* {_sbpl_sub(filtered_write)})" if filtered_write else "",
        f"(deny file-write* {_sbpl_sub(gem_write_deny)})" if gem_write_deny else "",
        f"(deny file-write* (require-any {gw_ci}))" if gw_ci else "",
        f"(deny file-write* {gem_cli_write_expr})" if gem_cli_write_expr else "",
        f"(deny file-write* {proj_regex_expr})" if proj_regex_expr else "",
        f"(deny file-write-unlink {_sbpl_lit(gem_ancs)})" if gem_ancs else "",
        '(deny file-write* (regex #"/[.](git|claude)(/|$)"))',
        f"(deny process-exec {bin_expr})",
        f"(deny file-read-data {bin_expr})",
        '(deny mach-lookup (global-name "com.apple.securityd") (global-name "com.apple.secd"))',
        "(deny network-outbound (local unix))",
        f"(allow network-outbound {' '.join(mdns_lits + sock_lits)})",
    ) if ln)


def agy_extra_write_guard_sbpl(cfg=None, *, state_base=None, config_override=None, extra_write_deny=(),
                               lead_state_readonly=False, full_workspace_sandbox=False,
                               writable_roots=(), allow_write_files=(), allow_unix_sockets=(),
                               agy_binary=None):
    """为 agy 后台道构造外层 OS 级隔离 Seatbelt（精确 subpath/literal 护栏 + 完整 READ_REL 读保护 + full_workspace_sandbox 不降级）。"""
    _eff_cfg, write, read = _protected_with_defaults(cfg, state_base=state_base, config_override=config_override)
    gem_dir = Path.home() / ".gemini"
    gem_cli = gem_dir / "antigravity-cli"
    gem_norms = {norm_path_cmp(gem_dir), norm_path_cmp(resolved(gem_dir))}
    st = state_dir(state_base)
    st_norms = {norm_path_cmp(st), norm_path_cmp(resolved(st))}
    filtered_write = [
        p for p in write
        if not any(norm_path_cmp(p) == g or norm_path_cmp(p).startswith(g + "/") for g in gem_norms)
    ]
    gem_write_deny = absolute([
        *[gem_dir / name for name in _AGY_GEMINI_WRITE_DENY],
        *[gem_cli / name for name in _AGY_CLI_WRITE_DENY],
    ])
    gem_ancs = _ancestor_paths([str(gem_cli / "settings.json")])
    gem_read_deny = absolute([
        *[gem_dir / name for name in _AGY_GEMINI_WRITE_DENY],
        gem_cli / "plugin_data",
        gem_cli / "plugin_cli_shims",
    ])
    read_base = [
        p for p in read
        if not any(norm_path_cmp(p) == g or norm_path_cmp(p).startswith(g + "/") for g in gem_norms)
    ]
    read_base.extend(gem_read_deny)
    if lead_state_readonly:
        read_base = [p for p in read_base if norm_path_cmp(p) not in st_norms]
        read_base.extend(absolute(_state_dir_denies_except_lead_ro(st)))
    read_base = sorted(set(read_base))
    wfile_lits = ["(literal " + json.dumps(p, ensure_ascii=False) + ")" for p in absolute(allow_write_files)]
    sock_lits = ["(literal " + json.dumps(p, ensure_ascii=False) + ")" for p in absolute(allow_unix_sockets)]
    meta_allow = wfile_lits + sock_lits
    lines = ["(version 1)", "(allow default)"]
    if read_base:
        lines.append(f"(deny file-read* {_sbpl_sub(read_base)})")
    if meta_allow:
        lines.append(f"(allow file-read-metadata {' '.join(meta_allow)})")
    if full_workspace_sandbox:
        # 放行 ~/.gemini/antigravity-cli 运行态目录（含 OAuth token 原子刷新临时文件与 cache/annotations 等），再由后续规则精确封禁敏感配置。
        approved = (
            [_sbpl_sub(absolute([*writable_roots, gem_cli]))]
            + wfile_lits
            + sock_lits
            + ['(literal "/dev/null") (literal "/dev/tty") (literal "/dev/ptmx") (regex #"^/dev/ttys[0-9]+$") (literal "/dev/dtracehelper") (subpath "/dev/fd")']
        )
        lines.append(f"(deny file-write* (require-not (require-any {' '.join(approved)})))")
    if cm := code_meta(writable_roots):
        lines.append(f"(deny file-write* {_sbpl_sub(cm)})")
    # 无论 full_workspace_sandbox 真假，始终拦截 BLOCKED_BINARIES 与钥匙串服务，仅放行精确 dudu/pa/agy 二进制。
    # macOS Seatbelt 使用 POSIX ERE，不支持 (?:...) 非捕获组；统一使用普通分组 (...)，并附加 npm 软链真实目标字面量。
    bin_re = _blocked_binary_sbpl_target(BLOCKED_BINARIES)
    exc_lits = [
        f"(require-not (literal {json.dumps(str(resolved(BIN_DIR / 'dudu')), ensure_ascii=False)}))",
        f"(require-not (literal {json.dumps(str(resolved(BIN_DIR / 'pa')), ensure_ascii=False)}))",
    ]
    if agy_binary:
        for ab in absolute([agy_binary]):
            exc_lits.append(f"(require-not (literal {json.dumps(ab, ensure_ascii=False)}))")
    bin_expr = f"(require-all {bin_re} {' '.join(exc_lits)})"
    lines.append(f"(deny process-exec {bin_expr})")
    lines.append(f"(deny file-read-data {bin_expr})")
    lines.append('(deny mach-lookup (global-name "com.apple.securityd") (global-name "com.apple.secd"))')
    if filtered_write:
        lines.append(f"(deny file-write* {_sbpl_sub(filtered_write)})")
    if gem_write_deny:
        lines.append(f"(deny file-write* {_sbpl_sub(gem_write_deny)})")
        if gw_ci := _sbpl_ci_subpath_regex(gem_write_deny):
            lines.append(f"(deny file-write* (require-any {gw_ci}))")
    if gem_ancs:
        lines.append(f"(deny file-write-unlink {_sbpl_lit(gem_ancs)})")
    if extra_write_deny:
        ew_abs = absolute([x for x in extra_write_deny if x])
        if ew_abs:
            lines.append(f"(deny file-write* {_sbpl_sub(ew_abs)})")
        if ci_expr := _sbpl_ci_subpath_regex(extra_write_deny):
            lines.append(f"(deny file-write* (require-any {ci_expr}))")
        if anc_abs := _ancestor_paths(extra_write_deny):
            lines.append(f"(deny file-write-unlink {_sbpl_lit(anc_abs)})")
        if anc_expr := _sbpl_ci_ancestor_regex(extra_write_deny):
            lines.append(f"(deny file-write-unlink (require-any {anc_expr}))")
    lines.append('(deny file-write* (regex #"/[.](git|claude)(/|$)"))')
    return "\n".join(lines)


def agy_settings_payload(cfg=None, *, state_base=None, config_override=None,
                         lead_state_readonly=False, agy_brain_session=None, extra_write_deny=()):
    write, read = protected_paths(cfg, state_base=state_base, config_override=config_override)
    h, st = Path.home(), state_dir(state_base)
    if agy_brain_session:
        gem_den = _agy_gemini_read_denies(h, allowed_session_dir=agy_brain_session)
        if len(gem_den) != 1 or norm_path_cmp(gem_den[0]) != norm_path_cmp(h / ".gemini"):
            gem_set = {norm_path_cmp(h / ".gemini"), norm_path_cmp(resolved(h / ".gemini"))}
            read = [p for p in read if norm_path_cmp(p) not in gem_set]
            read.extend(absolute(gem_den))
    if lead_state_readonly:
        st_set = {norm_path_cmp(st), norm_path_cmp(resolved(st))}
        read = [p for p in read if norm_path_cmp(p) not in st_set]
        read.extend(absolute(_state_dir_denies_except_lead_ro(st)))
    if extra_write_deny:
        write = list(dict.fromkeys([*write, *absolute([x for x in extra_write_deny if x])]))
    read = list(dict.fromkeys(read))
    if sys.platform == "darwin":
        read = list(dict.fromkeys([
            *read,
            *(f"/System/Volumes/Data{p}" for p in read if p.startswith("/") and not p.casefold().startswith("/system/")),
        ]))
        write = list(dict.fromkeys([
            *write,
            *(f"/System/Volumes/Data{p}" for p in write if p.startswith("/") and not p.casefold().startswith("/system/")),
        ]))
    return {"permissions": {"deny": list(dict.fromkeys([
        "schedule", "ask_question",
        *(f"read_file({p})" for p in read),
        *(f"{op}({p})" for p in write for op in ("write_file", "edit_file")),
    ]))}}


def untrusted_projects(folders):
    entries = ",".join(
        json.dumps(f, ensure_ascii=False) + '={trust_level="untrusted"}'
        for f in dict.fromkeys([str(Path(x).expanduser().absolute()) for x in folders if x] + [str(resolved(x)) for x in folders if x])
    )
    return "projects={" + entries + "}"


def filter_safe_tool_paths(paths, *, write_protected, read_protected):
    prot = list(set(write_protected) | set(read_protected))
    out = set()
    for raw in (paths or ()):
        if not raw:
            continue
        abs_p = Path(raw).expanduser().absolute()
        rp = resolved(raw)
        if is_under(abs_p, prot) or is_under(rp, prot) or is_ancestor(abs_p, prot) or is_ancestor(rp, prot):
            continue
        out.add(str(rp))
    return sorted(out)


def task_read_boundary(cfg=None, *, r_den=None, state_base=None, config_override=None):
    eff_cfg = cfg if isinstance(cfg, dict) else load_config(config_override)
    if r_den is None:
        _, r_den = protected_paths(eff_cfg, state_base=state_base, config_override=config_override)
    kb_root = knowledge_dir(eff_cfg)
    kb_abs_root = Path(kb_root).expanduser().absolute()
    kb_abs_sec = kb_abs_root / "配置信息"
    kb_res_root = resolved(kb_root)
    kb_res_sec = resolved(kb_abs_sec)
    kb_roots = [kb_abs_root, kb_res_root]
    kb_secret = [str(kb_abs_sec)]
    if is_under(kb_res_sec, [kb_res_root]):
        kb_secret.append(str(kb_res_sec))
    r_den_strict = [d for d in r_den if not is_under(d, kb_secret)]
    uid = os.getuid()
    t_root = temp_root()
    t_root_res = resolved(t_root)
    sdir = socket_dir()
    sdir_res = resolved(sdir)
    env_sock = (os.environ.get("DUDU_SOCKET") or "").strip()
    sparent_list = []
    if env_sock:
        try:
            sparent = Path(env_sock).expanduser().parent
            sparent_list = [sparent, resolved(sparent)]
        except (RuntimeError, OSError, ValueError):
            sparent_list = []
    task_root_raw = Path(f"/private/tmp/dudu-task-{uid}")
    task_root = resolved(task_root_raw)
    wt_root_raw = Path(f"/private/tmp/dudu-worktrees-{uid}")
    wt_root = resolved(wt_root_raw)
    core_root = Path(f"/private/tmp/dudu-core-{uid}")
    core_root_res = resolved(core_root)
    blocked_exact = {
        norm_path_cmp(x) for x in (
            Path("/"), Path("/private"), Path("/tmp"), Path("/private/tmp"), Path.home(), resolved(Path.home()),
            t_root, t_root_res, task_root_raw, task_root, core_root, core_root_res,
            sdir, sdir_res, *sparent_list,
        )
    }
    runtime_blocked = {
        "temp_roots": [t_root, t_root_res],
        "task_root": task_root,
        "task_root_safe": _is_safe_owned_dir(task_root_raw),
        "worktrees_root": wt_root,
        "worktrees_root_safe": _is_safe_owned_dir(wt_root_raw),
        "core_roots": list(dict.fromkeys([sdir, sdir_res, *sparent_list, core_root, core_root_res])),
    }
    return r_den, r_den_strict, blocked_exact, kb_roots, runtime_blocked


def safe_task_read_path(path, *, r_den, r_den_strict, blocked_exact, kb_roots=None,
                        runtime_blocked=None, allowed_scratch_dirs=(),
                        allow_worktree_child=None, allow_worktrees_root=False):
    if not isinstance(path, (str, Path)):
        return None
    raw = str(path)
    if not raw or has_forbidden_char(raw) or any(ch in _RULE_META_CHARS for ch in raw):
        return None
    if not (raw.startswith("/") or raw == "~" or raw.startswith("~/")):
        return None
    try:
        exp_p = Path(raw).expanduser()
        if not exp_p.is_absolute():
            return None
        abs_p = exp_p.absolute()
        rp = resolved(raw)
    except (RuntimeError, OSError, ValueError):
        return None
    rp_str = str(rp)
    if has_forbidden_char(rp_str) or any(ch in _RULE_META_CHARS for ch in rp_str):
        return None
    if sys.platform == "darwin":
        darwin_blocked = {"/system", "/system/volumes", "/system/volumes/data", "/volumes"}
        for raw_cand in (str(abs_p), rp_str):
            cs = os.path.normpath(raw_cand)
            if cs.startswith("//"):
                cs = "/" + cs.lstrip("/")
            cs = cs.casefold()
            if cs in darwin_blocked or cs.startswith("/system/volumes/data/"):
                return None
    if norm_path_cmp(abs_p) in blocked_exact or norm_path_cmp(rp) in blocked_exact:
        return None
    if is_under(abs_p, r_den) or is_under(rp, r_den):
        return None
    anc_targets = (
        r_den_strict
        if (kb_roots and is_under(abs_p, kb_roots) and is_under(rp, kb_roots))
        else r_den
    )
    if is_ancestor(abs_p, anc_targets) or is_ancestor(rp, anc_targets):
        return None
    if runtime_blocked:
        if is_ancestor(abs_p, runtime_blocked["temp_roots"]) or is_ancestor(rp, runtime_blocked["temp_roots"]):
            return None
        core_roots = runtime_blocked["core_roots"]
        if is_under(abs_p, core_roots) or is_under(rp, core_roots) or is_ancestor(abs_p, core_roots) or is_ancestor(rp, core_roots):
            return None
        for parts in (abs_p.parts, rp.parts):
            if any(part.lower().startswith(_RUNTIME_TMP_DENY_PREFIXES) or _RUNTIME_CORE_DIR_RE.match(part) for part in parts):
                return None
        task_root = runtime_blocked["task_root"]
        if is_under(abs_p, [task_root]) or is_under(rp, [task_root]):
            allowed_sc = set(allowed_scratch_dirs or ())
            if not (
                runtime_blocked.get("task_root_safe")
                and rp in allowed_sc
                and not abs_p.is_symlink()
                and rp.parent == task_root
                and rp.name.startswith("t-")
                and _is_safe_owned_dir(rp)
            ):
                return None
        wt_root = runtime_blocked["worktrees_root"]
        if is_under(abs_p, [wt_root]) or is_under(rp, [wt_root]):
            if rp == wt_root:
                if not (allow_worktrees_root and runtime_blocked.get("worktrees_root_safe") and not abs_p.is_symlink()):
                    return None
            else:
                if not (
                    runtime_blocked.get("worktrees_root_safe")
                    and not abs_p.is_symlink()
                    and _is_safe_owned_dir(rp)
                    and (
                        allow_worktrees_root
                        or (
                            allow_worktree_child is not None
                            and rp == allow_worktree_child
                            and rp.parent == wt_root
                        )
                    )
                ):
                    return None
    return rp


def _path_has_symlink_component(path_obj):
    p = Path(path_obj)
    cur = Path(p.anchor) if p.is_absolute() else Path(".")
    for part in (p.parts[1:] if p.is_absolute() else p.parts):
        cur = cur / part
        try:
            if cur.is_symlink():
                return True
        except OSError:
            return True
    return False


def _codex_write_paths(paths, *, deny_into=(), deny_symlink_into=()):
    out = []
    for x in (paths or ()):
        if not x:
            continue
        abs_p = Path(x).expanduser().absolute()
        had_symlink = _path_has_symlink_component(abs_p)
        try:
            rp = abs_p.resolve()
        except (OSError, RuntimeError):
            rp = Path(os.path.realpath(str(abs_p)))
        if _path_has_symlink_component(rp):
            continue
        if deny_into and is_under(rp, deny_into):
            continue
        if had_symlink and deny_symlink_into and is_under(rp, deny_symlink_into):
            continue
        out.append(str(rp))
    return sorted(set(out))


def codex_sandbox_settings(mode="workspace-write", *, cfg=None, state_base=None, config_override=None,
                           cwd=None, writable_roots=None, repo=None, network=None, task_session=False,
                           lead=False, role_socket=None, shell_env=None, tool_read_dirs=(), tool_state_dirs=(),
                           extra_write_deny=()):
    write, read = protected_paths(cfg, state_base=state_base, config_override=config_override)
    safe_states = filter_safe_tool_paths(tool_state_dirs, write_protected=write, read_protected=read)
    ew_expanded = []
    ew_parents_ro = []
    cwd_norm = norm_path_cmp(cwd) if cwd else ""
    for x in (extra_write_deny or ()):
        if x:
            xp = Path(x)
            nm = xp.name
            ew_expanded.extend([
                xp,
                xp.with_name(nm.lower()),
                xp.with_name(nm.upper()),
                xp.with_name(nm.capitalize()),
                xp.with_name(nm.title()),
            ])
            if cwd_norm and not task_session and mode == "workspace-write" and norm_path_cmp(xp.parent) == cwd_norm:
                ew_parents_ro.append(xp.parent)
    meta_ro = (
        code_meta([x for x in (repo, cwd if task_session else None, *(writable_roots or ())) if x])
        + (_discover_project_code_meta(cfg) if mode == "workspace-write" else [])
    )
    strict_no_write = list(dict.fromkeys([*write, *read, *meta_ro, *absolute(ew_expanded)]))
    fs = {":root": "read"}
    if mode == "workspace-write":
        raw_writes = (
            [*(list(writable_roots or ()) or ([cwd] if cwd else [])), *safe_states, *cache_roots()]
            if task_session else _raw_role_write_roots(cfg, cwd=cwd, extra=[*(writable_roots or ()), *safe_states])
        )
        for r in _codex_write_paths(raw_writes, deny_into=strict_no_write):
            fs[r] = "write"
    for p in write + meta_ro + absolute(ew_expanded) + absolute(ew_parents_ro):
        fs[p] = "read"
    if ew_parents_ro:
        # 后台道将角色目录本身收紧为只读（拦任意混合大小写新建/改名及祖先 rename），同时放行 scratch 子目录供临时草稿写入。
        for rdir_p in dict.fromkeys(ew_parents_ro):
            sc = rdir_p / "scratch"
            if not sc.is_symlink():
                try:
                    sc.mkdir(mode=0o700, exist_ok=True)
                except OSError:
                    pass
                if sc.is_dir() and not sc.is_symlink() and _is_safe_owned_dir(sc):
                    for sp in _codex_write_paths([sc], deny_into=strict_no_write):
                        fs[sp] = "write"
    for p in read:
        fs[p] = "deny"
    if not task_session and mode != "read-only":
        st_m = state_dir(state_base)
        mdir_cand = st_m / "media"
        if (
            st_m.is_dir() and not st_m.is_symlink() and _is_safe_owned_dir(st_m)
            and mdir_cand.is_dir() and not mdir_cand.is_symlink() and _is_safe_owned_dir(mdir_cand)
            and any(norm_path_cmp(resolved(w)) == norm_path_cmp(resolved(mdir_cand)) for w in (writable_roots or ()) if w and not Path(w).expanduser().is_symlink())
        ):
            mdir_res = resolved(mdir_cand)
            for mp in absolute([mdir_cand]):
                fs[mp] = "read"
            for sym in _symlink_entries_under(mdir_cand):
                rel_sym = sym.relative_to(mdir_cand)
                for sp_sym in dict.fromkeys([str(Path(sym).absolute()), str(mdir_res / rel_sym)]):
                    fs[sp_sym] = "deny"
    if lead and not task_session and mode != "read-only":
        st = state_dir(state_base)
        if not st.is_symlink() and _is_safe_owned_dir(st):
            _ensure_private_state_subdirs(st)
            for name in sorted(_LEAD_STATE_RO_ALLOW):
                cand = st / name
                if (cand.exists() or cand.is_symlink()) and not cand.is_symlink() and _is_safe_owned_dir(cand):
                    for cp in absolute([cand]):
                        fs[cp] = "read"
                    for sym in _symlink_entries_under(cand):
                        for cp in absolute([sym]):
                            fs[cp] = "deny"
            for udir in _active_unredacted_job_dirs(st):
                for cp in absolute([udir]):
                    fs[cp] = "deny"
    eff_cfg_sock = cfg if isinstance(cfg, dict) else load_config(config_override)
    h_sock, kb_sock, st_sock = Path.home(), knowledge_dir(eff_cfg_sock), state_dir(state_base)
    cdir_sock, okey_sock = config_path(config_override).parent, owner_key_path(config_override)
    extra_creds_sock = [
        cand if (cand := Path(raw.strip()).expanduser()).is_absolute() else cand.absolute()
        for key in CREDENTIAL_CONFIG_KEYS
        if isinstance(raw := get_setting(key, "", config=eff_cfg_sock), str) and raw.strip() and "\0" not in raw
    ]
    core_no_write = list(dict.fromkeys([
        *absolute([
            *(h_sock / x for x in (*WRITE_REL, *READ_REL)),
            ROOT, st_sock, cdir_sock, okey_sock,
            kb_sock / ".claude", kb_sock / ".git", kb_sock / "配置信息", kb_sock / ".agents", kb_sock / "智能体协作/.agents",
            *extra_creds_sock,
        ]),
        *read, *meta_ro, *absolute(ew_expanded),
    ]))
    sdir_res = resolved(socket_dir())
    env_sock_raw = (os.environ.get("DUDU_SOCKET") or "").strip()
    sparent_res = resolved(socket_path(state_base).parent) if env_sock_raw else sdir_res
    safe_sock_parent_norms = {
        norm_path_cmp(p) for p in dict.fromkeys([sdir_res, sparent_res])
        if not is_under(p, core_no_write) and not is_ancestor(p, core_no_write)
    }
    all_sock_dir_norms = {norm_path_cmp(sdir_res), norm_path_cmp(sparent_res)}
    allowed_role_socks = []
    if role_socket:
        for s in _codex_write_paths([role_socket], deny_into=core_no_write):
            sp_obj = Path(s)
            if norm_path_cmp(sp_obj) in all_sock_dir_norms:
                continue
            if is_under(sp_obj, [sdir_res, sparent_res]) and norm_path_cmp(sp_obj.parent) not in safe_sock_parent_norms:
                continue
            allowed_role_socks.append(s)
    for sock in allowed_role_socks:
        fs[sock] = "write"
    for prog in (b for b in BLOCKED_BINARIES if b not in ("dudu", "pa")):
        for folder in ("/usr/bin", "/bin", "/opt/homebrew/bin", "/usr/local/bin", str(Path.home() / ".local/bin"), str(Path.home() / ".local/share/npm/bin")):
            p = Path(folder) / prog
            fs[str(p)] = "deny"
            if p.is_symlink():
                tp = resolved(p)
                if not _GENERIC_RUNTIME_RE.fullmatch(tp.name):
                    fs[str(tp)] = "deny"
    net = bool(get_setting("codex.network", True, config=cfg)) if network is None else bool(network)
    if not net and allowed_role_socks:
        allowed_sock_norms = {norm_path_cmp(a) for a in allowed_role_socks}
        sock_table = "{" + ", ".join(
            f"{json.dumps(s, ensure_ascii=False)}=" + '"allow"'
            for s in absolute([role_socket])
            if norm_path_cmp(resolved(s)) in allowed_sock_norms
        ) + "}"
        net_settings = [
            "permissions.dudu.network.enabled=true",
            "features.network_proxy=true",
            "permissions.dudu.network.domains={}",
            f"permissions.dudu.network.unix_sockets={sock_table}",
        ]
    else:
        net_settings = [
            f"permissions.dudu.network.enabled={str(net).lower()}",
            "features.network_proxy=false",
        ]
    table = "{" + ", ".join(f"{json.dumps(k, ensure_ascii=False)}={json.dumps(v)}" for k, v in fs.items()) + "}"
    settings = [
        'default_permissions="dudu"', *net_settings,
        "permissions.dudu.filesystem=" + table, 'approval_policy="never"', 'web_search="disabled"', "mcp_servers={}",
        "plugins._default.enabled=false", "allow_login_shell=false", "features.hooks=false", "features.apps=false",
        "features.multi_agent=false", "features.plugins=false", "features.in_app_browser=false", 'shell_environment_policy.inherit="none"',
    ]
    if shell_env and (entries := ",".join(f"{k}={json.dumps(str(v), ensure_ascii=False)}" for k, v in shell_env.items() if v is not None and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(k)))):
        settings.append("shell_environment_policy.set={" + entries + "}")
    if cwd or repo:
        settings.append(untrusted_projects([p for p in (cwd, repo) if p]))
    return settings


def _sbpl_sub(paths):
    return " ".join("(subpath " + json.dumps(p, ensure_ascii=False) + ")" for p in paths)


def _runtime_read_roots(home_dir, *, read_protected, include_dsh=True):
    h = Path(home_dir).expanduser()
    h_abs, h_res = h.absolute(), resolved(h)
    prot = [Path(x) for x in read_protected]

    def _safe(p):
        pr = resolved(p)
        return not any(pr.is_relative_to(q) or q.is_relative_to(pr) for q in prot)

    static_rel = (
        ".local/share/npm", ".local/bin", ".local/opt",
        *((".dsh",) if include_dsh else ()),
        ".nvm", ".volta",
        ".local/share/uv/python", ".local/share/uv/tools", ".cache/uv",
        ".pyenv", ".local/share/mise", ".asdf", ".fnm", "Library/Application Support/fnm", ".bun",
    )
    roots = [r for rel in static_rel if _safe(r := (h / rel))]
    for raw in (
        getattr(sys, "prefix", ""), getattr(sys, "exec_prefix", ""),
        getattr(sys, "base_prefix", ""), getattr(sys, "base_exec_prefix", ""),
        str(Path(sys.executable).expanduser().absolute().parent.parent) if sys.executable else "",
        str(resolved(sys.executable).parent.parent) if sys.executable else "",
    ):
        if not raw:
            continue
        p = Path(raw).expanduser()
        p_abs, p_res = p.absolute(), resolved(p)
        if p_abs in (h_abs, h_res) or p_res in (h_abs, h_res):
            continue
        if not (p_abs.is_relative_to(h_abs) or p_res.is_relative_to(h_res)):
            continue
        if not any((p_res / marker).exists() for marker in ("pyvenv.cfg", "lib", "bin")):
            continue
        if _safe(p_res):
            roots.append(p_res)
    return roots


def sbpl(*, writable_roots=(), cfg=None, state_base=None, config_override=None, network=True,
         extra_read_denied=(), allow_read_exceptions=(), extra_writable=(), allow_write_files=(),
         extra_write_deny=(), allow_unix_sockets=(), block_git=True, allow_dudu_bin=False, tool_state_dirs=(),
         read_only=False, read_allow_roots=None):
    write, read = protected_paths(cfg, state_base=state_base, config_override=config_override)
    safe_states = () if read_only else filter_safe_tool_paths(tool_state_dirs, write_protected=write, read_protected=read)
    read = sorted(set(read) | set(absolute(extra_read_denied)))
    writable = absolute([*extra_writable]) if read_only else absolute([*writable_roots, *safe_states, *extra_writable])
    ew_deny = set(absolute([x for x in extra_write_deny if x]))
    write_all = sorted(set(write) | ew_deny) if read_only else sorted(set(write) | set(code_meta(writable_roots)) | ew_deny)
    wfile_lits = ["(literal " + json.dumps(p, ensure_ascii=False) + ")" for p in absolute(allow_write_files)]
    sock_lits = ["(literal " + json.dumps(p, ensure_ascii=False) + ")" for p in absolute(allow_unix_sockets)]
    blocked = [b for b in BLOCKED_BINARIES if (block_git or b != "git")]
    # macOS Seatbelt 使用 POSIX ERE，不支持 (?:...) 非捕获组；必须用普通分组 (...)，并附加 npm 软链真实目标字面量。
    bin_re = _blocked_binary_sbpl_target(blocked)
    if allow_dudu_bin:
        bin_re = (
            f"(require-all {bin_re}"
            f" (require-not (literal {json.dumps(str(resolved(BIN_DIR / 'dudu')), ensure_ascii=False)}))"
            f" (require-not (literal {json.dumps(str(resolved(BIN_DIR / 'pa')), ensure_ascii=False)})))"
        )
    approved = ([_sbpl_sub(writable)] if writable else []) + wfile_lits + ['(literal "/dev/null") (literal "/dev/tty") (literal "/dev/ptmx") (regex #"^/dev/ttys[0-9]+$") (literal "/dev/dtracehelper") (subpath "/dev/fd")']
    wexc = " ".join(([_sbpl_sub(absolute(extra_writable))] if extra_writable else []) + wfile_lits)
    deny_w = lambda expr: "" if not expr else (f"(deny file-write* (require-all (require-any {expr}) (require-not (require-any {wexc}))))" if wexc else f"(deny file-write* {expr})")
    rfilt = _sbpl_sub(read)
    if read and allow_read_exceptions:
        rfilt = f"(require-all (require-any {rfilt}) (require-not (require-any {_sbpl_sub(absolute(allow_read_exceptions))})))"
    home_wl_deny, home_wl_meta = "", ""
    if read_allow_roots is not None:
        h = Path.home()
        safe_reads = filter_safe_tool_paths(read_allow_roots, write_protected=write, read_protected=read)
        safe_files = [p for p in safe_reads if Path(p).is_file()]
        safe_dirs = [p for p in safe_reads if not Path(p).is_file()]
        allow_subs = absolute([
            *safe_dirs, *extra_writable, *allow_read_exceptions, BIN_DIR, ROOT,
            *_runtime_read_roots(h, read_protected=read),
        ])
        allow_lits = ["(literal " + json.dumps(p, ensure_ascii=False) + ")" for p in absolute([*safe_files, *allow_write_files, *allow_unix_sockets])]
        home_subs = _sbpl_sub(absolute([h]))
        allow_expr = " ".join(([_sbpl_sub(allow_subs)] if allow_subs else []) + allow_lits)
        home_wl_deny = (f"(deny file-read* (require-all (require-any {home_subs}) (require-not (require-any {allow_expr}))))"
                        if allow_expr else f"(deny file-read* (require-any {home_subs}))")
        home_wl_meta = f"(allow file-read-metadata {home_subs})"
    meta_allow = wfile_lits + sock_lits
    ew_abs = absolute([x for x in extra_write_deny if x]) if extra_write_deny else []
    ew_ci = _sbpl_ci_subpath_regex(extra_write_deny) if extra_write_deny else ""
    ew_anc_lits = _sbpl_lit(_ancestor_paths(extra_write_deny)) if extra_write_deny else ""
    ew_anc = _sbpl_ci_ancestor_regex(extra_write_deny) if extra_write_deny else ""
    return "\n".join(ln for ln in (
        "(version 1)", "(allow default)",
        home_wl_deny,
        home_wl_meta,
        f"(deny file-read* {rfilt})" if read else "",
        f"(allow file-read-metadata {' '.join(meta_allow)})" if meta_allow else "",
        f"(deny file-write* (require-not (require-any {' '.join(approved)})))",
        deny_w(_sbpl_sub(write_all) if write_all else ""), deny_w(rfilt if read else ""),
        f"(deny file-write* {_sbpl_sub(ew_abs)})" if ew_abs else "",
        f"(deny file-write* (require-any {ew_ci}))" if ew_ci else "",
        f"(deny file-write-unlink {ew_anc_lits})" if ew_anc_lits else "",
        f"(deny file-write-unlink (require-any {ew_anc}))" if ew_anc else "",
        '(deny file-write* (regex #"/[.](git|claude)(/|$)"))',
        f"(deny process-exec {bin_re})", f"(deny file-read-data {bin_re})",
        '(deny mach-lookup (global-name "com.apple.securityd") (global-name "com.apple.secd"))',
        "" if network else "(deny network*)",
        f"(allow network-outbound {' '.join(sock_lits)})" if sock_lits else "",
    ) if ln)


def sandbox_wrap(argv, profile):
    return [SANDBOX_EXEC, "-p", profile, *argv]
