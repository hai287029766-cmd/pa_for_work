"""凭据与内核目录保护清单、agy settings 规则、Codex 沙箱配置与 macOS sandbox-exec SBPL（S1/S2/G13/G16）。"""
import json
import os
import re
import sys
import tempfile
import unicodedata
from pathlib import Path

from .config import config_path, get_setting, knowledge_dir, load_config, owner_key_path, projects_dir
from .paths import BIN_DIR, ROOT, socket_dir, socket_path, state_dir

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
    return s.rstrip("/") or "/"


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
    sparent = socket_path(state_base).parent if os.environ.get("DUDU_SOCKET") else sdir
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


def role_write_roots(cfg=None, *, cwd=None, extra=()):
    return absolute([knowledge_dir(cfg), projects_dir(cfg), temp_root(), Path("/private/tmp"), *cache_roots(), *([Path(cwd)] if cwd else ()), *(Path(x) for x in extra if x)])


def agy_settings_payload(cfg=None, *, state_base=None, config_override=None):
    write, read = protected_paths(cfg, state_base=state_base, config_override=config_override)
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


def codex_sandbox_settings(mode="workspace-write", *, cfg=None, state_base=None, config_override=None,
                           cwd=None, writable_roots=None, repo=None, network=None, task_session=False,
                           role_socket=None, shell_env=None, tool_read_dirs=(), tool_state_dirs=()):
    write, read = protected_paths(cfg, state_base=state_base, config_override=config_override)
    safe_states = filter_safe_tool_paths(tool_state_dirs, write_protected=write, read_protected=read)
    fs = {":root": "read"}
    if mode == "workspace-write":
        writes = (absolute([*(list(writable_roots or ()) or ([cwd] if cwd else [])), *safe_states, *cache_roots()])
                  if task_session else role_write_roots(cfg, cwd=cwd, extra=[*(writable_roots or ()), *safe_states]))
        for r in writes:
            fs[r] = "write"
    for p in write + code_meta([x for x in (repo, cwd if task_session else None) if x]):
        fs[p] = "read"
    for p in read:
        fs[p] = "deny"
    if role_socket:
        for sock in absolute([role_socket]):
            fs[sock] = "write"
    for prog in (b for b in BLOCKED_BINARIES if b not in ("dudu", "pa")):
        for folder in ("/usr/bin", "/bin", "/opt/homebrew/bin", "/usr/local/bin", str(Path.home() / ".local/bin"), str(Path.home() / ".local/share/npm/bin")):
            p = Path(folder) / prog
            fs[str(p)] = "deny"
            if p.is_symlink():
                fs[str(resolved(p))] = "deny"
    net = bool(get_setting("codex.network", True, config=cfg)) if network is None else bool(network)
    if not net and role_socket:
        sock_table = "{" + ", ".join(f"{json.dumps(s, ensure_ascii=False)}=" + '"allow"' for s in absolute([role_socket])) + "}"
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


def _runtime_read_roots(home_dir, *, read_protected):
    h = Path(home_dir).expanduser()
    h_abs, h_res = h.absolute(), resolved(h)
    prot = [Path(x) for x in read_protected]

    def _safe(p):
        pr = resolved(p)
        return not any(pr.is_relative_to(q) or q.is_relative_to(pr) for q in prot)

    static_rel = (
        ".local/share/npm", ".local/bin", ".local/opt", ".dsh", ".nvm", ".volta",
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
         allow_unix_sockets=(), block_git=True, allow_dudu_bin=False, tool_state_dirs=(),
         read_only=False, read_allow_roots=None):
    write, read = protected_paths(cfg, state_base=state_base, config_override=config_override)
    safe_states = () if read_only else filter_safe_tool_paths(tool_state_dirs, write_protected=write, read_protected=read)
    read = sorted(set(read) | set(absolute(extra_read_denied)))
    writable = absolute([*extra_writable]) if read_only else absolute([*writable_roots, *safe_states, *extra_writable])
    write_all = sorted(set(write)) if read_only else sorted(set(write) | set(code_meta(writable_roots)))
    wfile_lits = ["(literal " + json.dumps(p, ensure_ascii=False) + ")" for p in absolute(allow_write_files)]
    sock_lits = ["(literal " + json.dumps(p, ensure_ascii=False) + ")" for p in absolute(allow_unix_sockets)]
    blocked = [b for b in BLOCKED_BINARIES if (block_git or b != "git")]
    bin_re = '(regex #"/(?:' + "|".join(re.escape(n) for n in blocked) + ')(?:\\.exe)?$")'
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
    return "\n".join(ln for ln in (
        "(version 1)", "(allow default)",
        home_wl_deny,
        home_wl_meta,
        f"(deny file-read* {rfilt})" if read else "",
        f"(allow file-read-metadata {' '.join(meta_allow)})" if meta_allow else "",
        f"(deny file-write* (require-not (require-any {' '.join(approved)})))",
        deny_w(_sbpl_sub(write_all) if write_all else ""), deny_w(rfilt if read else ""),
        '(deny file-write* (regex #"/[.]git(/|$)"))',
        f"(deny process-exec {bin_re})", f"(deny file-read-data {bin_re})",
        '(deny mach-lookup (global-name "com.apple.securityd") (global-name "com.apple.secd"))',
        "" if network else "(deny network*)",
        f"(allow network-outbound {' '.join(sock_lits)})" if sock_lits else "",
    ) if ln)


def sandbox_wrap(argv, profile):
    return [SANDBOX_EXEC, "-p", profile, *argv]
