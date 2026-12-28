"""DeepSeek Harness (dsh) 底座适配（S2：角色轮与任务会话均使用 macOS sandbox-exec + sbpl() 隔离）。"""
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from ..config import get_setting, knowledge_dir, projects_dir
from ..paths import has_forbidden_char, socket_path
from ..permissions import SANDBOX_EXEC, filter_safe_tool_paths, is_ancestor, is_under, protected_paths, resolved, safe_task_read_path, sandbox_wrap, sbpl, task_read_boundary
from . import EMPTY_REPLY_TEXT, SOFT_TIMEOUT_EXIT_CODE, STEP_BUDGET_EXIT_CODE, _resolve_exec, budget_exceeded_result, child_env, classify_error, exec_backend, fail_result, ok_result, resolve_cli_binary, resolve_cli_model, stream_objects

DEFAULT_MODEL = "deepseek-v4-pro"
NON_EXEC_TOOLS = frozenset({"todo_list", "todo"})
VALID_EFFORTS = ("low", "medium", "high", "max")
_RELAY_BASE_MODELS = ("deepseek-v4-pro", "deepseek-v4.1-flash", "deepseek-v4.1-flash-1214")


def _build_relay_yml(base_url, model):
    models = list(dict.fromkeys([*_RELAY_BASE_MODELS, *([model] if model else ())]))
    mlines = []
    for mid in models:
        mlines.append(f"          - id: {json.dumps(mid, ensure_ascii=False)}")
        mlines.append("            reasoningEfforts: {low: low, medium: medium, high: high, max: max}")
    return "\n".join([
        "- id: llm-pi-ai",
        "  config:",
        "    providers:",
        "      relay:",
        "        displayName: 中转商",
        "        api: openai-completions",
        f"        baseURL: {json.dumps(base_url, ensure_ascii=False)}",
        "        apiKeyEnv: RELAY_API_KEY",
        "        models:",
        *mlines,
        "- id: agent-default-model",
        "  config:",
        "    provider: relay",
        f"    model: {json.dumps(model, ensure_ascii=False)}",
        "",
    ])


def _resolve_base_url(cfg):
    raw = str(get_setting("dsh.base_url", "", config=cfg) or get_setting("relay.base_url", "", config=cfg) or "").strip()
    return raw.rstrip("/")


def _load_api_key(cfg):
    env_name = str(get_setting("dsh.api_key_env", "DEEPSEEK_API_KEY", config=cfg) or "DEEPSEEK_API_KEY").strip()
    for name in dict.fromkeys(x for x in (env_name, "DEEPSEEK_API_KEY", "RELAY_API_KEY") if x):
        if val := (os.environ.get(name) or "").strip():
            return val
    raw_file = str(get_setting("dsh.api_key_file", "", config=cfg) or "").strip()
    if raw_file:
        try:
            if val := Path(raw_file).expanduser().read_text(encoding="utf-8").strip():
                return val
        except OSError:
            pass
    if sys.platform == "darwin" and _resolve_base_url(cfg) and os.environ.get("DUDU_DISABLE_KEYCHAIN") != "1":
        items = get_setting("relay.keychain_items", {}, config=cfg)
        service = str((items.get("deepseek") if isinstance(items, dict) else "") or "dudu-core.deepseek").strip()
        user = (os.environ.get("USER") or "").strip()
        if service:
            cmd = ["/usr/bin/security", "find-generic-password", *(["-a", user] if user else ()), "-s", service, "-w"]
            try:
                res = subprocess.run(
                    cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5,
                    env={"PATH": "/usr/bin:/bin", "HOME": os.environ.get("HOME", ""), **({"USER": user} if user else {})},
                )
                if res.returncode == 0 and res.stdout.strip():
                    return res.stdout.strip()
            except (OSError, subprocess.SubprocessError):
                pass
    return ""


def resolve_relay_endpoint(cfg=None, model=None):
    base_url = _resolve_base_url(cfg)
    rmodel = resolve_model(model=model, cfg=cfg)
    api_key = _load_api_key(cfg)
    endpoint = (base_url if base_url.endswith("/chat/completions") else (base_url + "/chat/completions")) if base_url else ""
    return endpoint, api_key, rmodel


def resolve_binary(cfg=None):
    return resolve_cli_binary("DUDU_DSH", "paths.dsh", "dsh", (Path.home() / ".local/share/npm/bin/dsh",), cfg=cfg)


def resolve_model(model=None, cfg=None):
    return resolve_cli_model(model, "dsh.model", DEFAULT_MODEL, cfg=cfg)


def dsh_tool_activity(clock=None):
    running, seen_calls = {}, set()
    def observe(frame):
        if isinstance(frame, dict):
            if frame.get("type") == "tool_call" and (tname := str(frame.get("tool") or "tool")).lower() not in NON_EXEC_TOOLS:
                cid = frame.get("callId")
                if cid is not None:
                    if cid not in seen_calls:
                        seen_calls.add(cid)
                        observe.step_count += 1
                else:
                    observe.step_count += 1
                running[cid or tname] = {"since": float((clock or time.monotonic)()), "tool": tname}
            elif frame.get("type") == "tool_result":
                if (k := frame.get("callId")) is not None:
                    running.pop(k, None)
                elif len(running) == 1:
                    running.clear()
        return bool(running)
    observe.running = running
    observe.step_count = 0
    return observe


def dsh_terminal(frame):
    return isinstance(frame, dict) and frame.get("type") == "final"


def parse_output(stdout, stderr, returncode, *, session=None, model=""):
    output, actual_s, failure, final_u, ratio, step_u = "", session, "", None, None, False
    totals = {"input_tokens": None, "output_tokens": None, "cache_tokens": None, "thinking_tokens": None}
    mapping = (("input_tokens", ("inputTokens", "input_tokens", "prompt_tokens")),
               ("output_tokens", ("outputTokens", "output_tokens", "completion_tokens")),
               ("cache_tokens", ("cacheReadTokens", "cache_read_tokens", "cached_tokens", "cache_tokens")),
               ("thinking_tokens", ("thinkingTokens", "reasoningTokens", "thinking_tokens", "reasoning_tokens")))

    def acc(raw):
        nonlocal ratio
        if not isinstance(raw, dict):
            return
        for f, ks in mapping:
            if (v := next((raw[k] for k in ks if type(raw.get(k)) is int and raw[k] >= 0), None)) is not None:
                totals[f] = (totals[f] or 0) + v
        if isinstance(r := raw.get("context_usage_ratio"), (int, float)) and not isinstance(r, bool) and 0 <= r <= 1.5:
            ratio = r

    for row in stream_objects(stdout or ""):
        rt = row.get("type")
        if rt == "session" and row.get("sessionId"):
            actual_s = row["sessionId"]
        elif rt == "error":
            failure = str(row.get("message") or "")
        elif rt == "final":
            output, actual_s = str(row.get("text") or ""), row.get("sessionId") or actual_s
            final_u = row.get("usage") if isinstance(row.get("usage"), dict) else final_u
        if rt in ("final", "status") and not failure and isinstance(rsn := row.get("reason"), dict) and rsn.get("kind") == "error":
            err_obj = rsn.get("error")
            msg = err_obj.get("message") if isinstance(err_obj, dict) else str(err_obj or "")
            if msg and str(msg).strip():
                failure = str(msg).strip()
        if isinstance(row.get("usage"), dict) and row.get("phase") == "step_end":
            step_u = True
            acc(row["usage"])
    if not step_u and isinstance(final_u, dict):
        acc(final_u)

    usage = {**totals, "context_ratio": ratio}
    if returncode in (STEP_BUDGET_EXIT_CODE, SOFT_TIMEOUT_EXIT_CODE):
        partial = output.strip()
        if not partial:
            seen_tools = [
                str(r.get("tool") or "")
                for r in stream_objects(stdout or "")
                if r.get("type") == "tool_call" and str(r.get("tool") or "").lower() not in NON_EXEC_TOOLS
            ]
            if seen_tools:
                partial = f"已执行 {len(seen_tools)} 步工具调用（最近：{', '.join(seen_tools[-5:])}）"
        reason = "超出任务工具调用步数预算，已优雅中止" if returncode == STEP_BUDGET_EXIT_CODE else "达到任务软超时预算，已优雅中止"
        return budget_exceeded_result(reason, partial_text=partial, session=actual_s, model=model, usage=usage, code=returncode)
    if returncode == 0 and not failure:
        return ok_result(output.strip() or EMPTY_REPLY_TEXT, session=actual_s, model=model, usage=usage)
    diag = "\n".join(p for p in (failure, stderr or "") if str(p).strip()) or (stdout or "")[-4000:]
    kind, reason = classify_error(diag, returncode)
    return fail_result(reason, kind=kind, session=actual_s, model=model, usage=usage, code=returncode)


def build_sbpl_profile(*, task_session, cwd, writable_roots=(), home, work, sock,
                       cfg=None, state_base=None, config_override=None, tool_state_dirs=(), allow_write_files=(),
                       extra_write_deny=(), read_only=False, read_allow_roots=None, max_tool_steps=None, soft_timeout=None):
    w_roots = () if read_only else ((list(writable_roots or ()) or ([cwd] if cwd else [])) if task_session else [p for p in (cwd, knowledge_dir(cfg), projects_dir(cfg)) if p])
    return sbpl(writable_roots=w_roots, extra_writable=[home, work], allow_read_exceptions=[home, work],
                allow_write_files=allow_write_files, extra_write_deny=extra_write_deny, allow_unix_sockets=[sock], cfg=cfg, state_base=state_base,
                config_override=config_override, network=True, block_git=True, allow_dudu_bin=True,
                tool_state_dirs=tool_state_dirs, read_only=read_only, read_allow_roots=read_allow_roots)


def run(prompt, *, backend="deepseek", model=None, effort="high", session=None, cwd=None, cfg=None,
        idle=1200, first_byte_idle=None, extra_env=None, add_dirs=(), read_dirs=(), writable_roots=None, repo=None,
        task_session=False, lead=False, tool_read_dirs=(), tool_state_dirs=(),
        extra_write_deny=(), state_base=None, config_override=None, dsh_home=None, clock=time.monotonic,
        stop_event=None, cancel_event=None, stdout_log=None, process_meta=None, on_spawn=None,
        read_only=False, read_allow_roots=None, max_tool_steps=None, soft_timeout=None):
    rmodel, binary = resolve_model(model=model, cfg=cfg), resolve_binary(cfg)
    if not binary:
        return fail_result("CLI 不存在", session=session, model=rmodel, code=127)
    eff_read_allow = read_allow_roots
    if read_only and isinstance(read_dirs, (list, tuple)) and read_dirs:
        w_den, r_den = protected_paths(cfg, state_base=state_base, config_override=config_override)
        r_den, r_den_strict, blocked_exact, kb_roots, runtime_blocked = task_read_boundary(
            cfg, r_den=r_den, state_base=state_base, config_override=config_override,
        )
        def _safe_is_dir(p):
            try:
                return p.is_dir()
            except (OSError, ValueError):
                return False

        safe_rds = [
            str(rp) for rd in read_dirs
            if (rp := safe_task_read_path(
                rd, r_den=r_den, r_den_strict=r_den_strict, blocked_exact=blocked_exact,
                kb_roots=kb_roots, runtime_blocked=runtime_blocked,
                allowed_scratch_dirs=(), allow_worktree_child=None, allow_worktrees_root=False,
            )) is not None and _safe_is_dir(rp)
        ]
        safe_rds = filter_safe_tool_paths(safe_rds, write_protected=w_den, read_protected=r_den)
        if safe_rds:
            base_allows = list(read_allow_roots) if isinstance(read_allow_roots, (list, tuple)) else ([cwd] if (read_allow_roots is None and cwd) else [])
            eff_read_allow = list(dict.fromkeys([*base_allows, *safe_rds]))
    safe_role_rds = ()
    if not read_only and not task_session and read_dirs:
        _, r_den_role = protected_paths(cfg, state_base=state_base, config_override=config_override)
        cleaned = []
        for rd in read_dirs:
            if not isinstance(rd, (str, Path)):
                continue
            raw_s = str(rd)
            if "\0" in raw_s or has_forbidden_char(raw_s):
                continue
            rd_s = raw_s.strip()
            if not rd_s:
                continue
            try:
                rp = resolved(rd_s)
                if not rp.is_dir():
                    continue
            except (OSError, RuntimeError, ValueError):
                continue
            rp_s = str(rp)
            if has_forbidden_char(rp_s):
                continue
            if is_under(rd_s, r_den_role) or is_under(rp, r_den_role) or is_ancestor(rd_s, r_den_role) or is_ancestor(rp, r_den_role):
                continue
            cleaned.append(rp_s)
        safe_role_rds = tuple(cleaned)
    raw_dirs = (list(eff_read_allow or ([cwd] if cwd else ())) if read_only
                else ([*(writable_roots or ()), *([cwd] if cwd else ())] if task_session else [*add_dirs, *safe_role_rds, cwd, knowledge_dir(cfg), projects_dir(cfg)]))
    dirs = [a for s in dict.fromkeys(str(resolved(Path(d).expanduser())) for d in raw_dirs if d and Path(d).expanduser().is_dir()) for a in ("--add-dir", s)]
    base_url = _resolve_base_url(cfg)
    cand_eff = str(effort or "").strip().lower()
    eff = cand_eff if cand_eff in VALID_EFFORTS else "high"
    explicit_model = bool((isinstance(model, str) and model.strip()) or str(get_setting("dsh.model", "", config=cfg) or "").strip())

    with tempfile.TemporaryDirectory(prefix="dudu-dsh-") as tmp_raw:
        work = Path(tmp_raw)
        home = Path(dsh_home) if dsh_home else (work / "home")
        tmp_dir = work / "tmp"
        home.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        patch_args = []
        if base_url:
            ryml, ov = work / "relay.yml", work / "overlay.json"
            ryml.write_text(_build_relay_yml(base_url, rmodel), encoding="utf-8")
            ov.write_text(json.dumps([{"id": "agent-default-model", "config": {"provider": "relay", "model": rmodel, **({"reasoningEffort": eff} if rmodel.startswith("deepseek-v4") else {})}}], ensure_ascii=False), encoding="utf-8")
            patch_args = ["--patch", str(ryml), "--patch", str(ov)]
        elif explicit_model and rmodel:
            ov = work / "overlay.json"
            ov.write_text(json.dumps([{"id": "agent-default-model", "config": {"model": rmodel, **({"reasoningEffort": eff} if rmodel.startswith("deepseek-v4") else {})}}], ensure_ascii=False), encoding="utf-8")
            patch_args = ["--patch", str(ov)]

        use_outer_sandbox = Path(SANDBOX_EXEC).is_file()
        pmode = ["--permission-mode", "danger-full-access"] if use_outer_sandbox else (["--permission-mode", "read-only"] if read_only else [])
        argv = [binary, "--profile", "headless", *patch_args, *pmode, "--approval-policy", "never", "--json", *dirs, *(["--session-id", session] if session else []), "-"]
        sock = socket_path(state_base)
        log_files = [Path(stdout_log), Path(stdout_log).with_name("stderr.log")] if stdout_log else []
        if use_outer_sandbox:
            argv = sandbox_wrap(_resolve_exec(argv), build_sbpl_profile(
                task_session=task_session, cwd=cwd, writable_roots=writable_roots or (), home=home, work=work,
                sock=sock, cfg=cfg, state_base=state_base, config_override=config_override, tool_state_dirs=tool_state_dirs,
                allow_write_files=log_files, extra_write_deny=extra_write_deny, read_only=read_only, read_allow_roots=eff_read_allow,
            ))
        merged = {**(extra_env or {}), "DSH_HOME": str(home), "DUDU_SOCKET": str(sock),
                  "TMPDIR": str(tmp_dir), "TEMP": str(tmp_dir), "TMP": str(tmp_dir)}
        if tok := str(merged.get("DUDU_TOKEN") or "").strip():
            auth_file = work / ".dudu_session"
            fd = os.open(auth_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(tok)
            merged["DUDU_AUTH_FILE"] = str(auth_file)
        if api_key := _load_api_key(cfg):
            merged.setdefault("RELAY_API_KEY", api_key)
        env = child_env(proxy=str(get_setting("proxy", "", config=cfg) or ""), extra=merged, include_dudu_bin=True)
        return exec_backend(argv, env=env, cwd=cwd, idle=idle, first_byte_idle=first_byte_idle, terminal=dsh_terminal, frame_activity=dsh_tool_activity(clock=clock),
                            parse_fn=parse_output, session=session, model=rmodel, input_text=prompt, clock=clock,
                            stop_event=stop_event, cancel_event=cancel_event, stdout_log=stdout_log, process_meta=process_meta, on_spawn=on_spawn,
                            max_tool_steps=max_tool_steps, soft_timeout=soft_timeout)
