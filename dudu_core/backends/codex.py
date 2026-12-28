"""Codex CLI 底座适配：codex exec/resume 参数拼装、workspace-write 沙箱配置、工具活动检测、thread_id 与用量解析。"""
import time

from ..config import get_setting
from ..paths import socket_path
from ..permissions import codex_sandbox_settings
from . import (
    EMPTY_REPLY_TEXT, SOFT_TIMEOUT_EXIT_CODE, STEP_BUDGET_EXIT_CODE, budget_exceeded_result,
    child_env, classify_error, exec_backend, extract_usage,
    fail_result, ok_result, resolve_cli_binary, resolve_cli_model, stream_objects,
)

DESKTOP_CODEX = "/Applications/ChatGPT.app/Contents/Resources/codex-cli/bin/codex"
DEFAULT_MODEL = "gpt-6.3-astra"
DEFAULT_EFFORT = "medium"
VALID_EFFORTS = ("low", "medium", "high", "xhigh")
CODEX_TOOL_ITEM_TYPES = frozenset({
    "command_execution", "mcp_tool_call", "web_search", "file_change", "collab_tool_call", "tool_call",
})
_CODEX_ITEM_DONE_STATUSES = frozenset({"completed", "failed", "declined", "interrupted"})
_SHELL_ENV_KEYS = (
    "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TERM", "TMPDIR",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
)


def resolve_binary(cfg=None):
    return resolve_cli_binary("DUDU_CODEX", "paths.codex", "codex", (DESKTOP_CODEX,), cfg=cfg)


def resolve_model(model=None, cfg=None):
    return resolve_cli_model(model, "codex.model", DEFAULT_MODEL, cfg=cfg)


def resolve_effort(effort=None, cfg=None):
    cand = str(effort or "").strip().lower()
    if cand in VALID_EFFORTS:
        return cand
    cfg_eff = str(get_setting("codex.effort", DEFAULT_EFFORT, config=cfg) or "").strip().lower()
    if cfg_eff in VALID_EFFORTS:
        return cfg_eff
    return DEFAULT_EFFORT


def codex_tool_activity(clock=None):
    running, seen_keys = {}, set()

    def observe(frame):
        item = frame.get("item") if isinstance(frame, dict) else None
        if isinstance(item, dict) and item.get("type") in CODEX_TOOL_ITEM_TYPES:
            key = item.get("id") or f"{item['type']}:{observe.step_count + 1}"
            if frame.get("type") == "item.completed" or item.get("status") in _CODEX_ITEM_DONE_STATUSES:
                running.pop(key, None)
            elif frame.get("type") in ("item.started", "item.updated"):
                if item.get("id"):
                    if item["id"] not in seen_keys:
                        seen_keys.add(item["id"])
                        observe.step_count += 1
                elif frame.get("type") == "item.started":
                    observe.step_count += 1
                running.setdefault(key, {"since": float((clock or time.monotonic)()), "type": item["type"]})
        return bool(running)

    observe.running = running
    observe.step_count = 0
    return observe


def codex_terminal(frame):
    return isinstance(frame, dict) and frame.get("type") in ("turn.completed", "turn.failed")


def parse_output(stdout, stderr, returncode, *, session=None, model=""):
    frames = list(stream_objects(stdout or ""))
    terminal = next((f for f in reversed(frames) if f.get("type") in ("turn.completed", "turn.failed")), {})
    actual_session = next(
        (f["thread_id"] for f in reversed(frames) if f.get("type") == "thread.started" and f.get("thread_id")),
        session,
    )
    usage = extract_usage(terminal.get("usage"), input_includes_cache=True)
    item = next(
        (f["item"] for f in reversed(frames)
         if f.get("type") == "item.completed" and isinstance(f.get("item"), dict) and f["item"].get("type") == "agent_message"),
        None,
    )
    reply = (item.get("text") or "").strip() if isinstance(item, dict) else ""

    if returncode in (STEP_BUDGET_EXIT_CODE, SOFT_TIMEOUT_EXIT_CODE):
        tool_cnt = sum(
            1 for f in frames
            if f.get("type") == "item.started" and isinstance(f.get("item"), dict) and f["item"].get("type") in CODEX_TOOL_ITEM_TYPES
        )
        partial = reply or (f"已执行 {tool_cnt} 步工具调用" if tool_cnt else "")
        reason = "超出任务工具调用步数预算，已优雅中止" if returncode == STEP_BUDGET_EXIT_CODE else "达到任务软超时预算，已优雅中止"
        return budget_exceeded_result(reason, partial_text=partial, session=actual_session, model=model, usage=usage, code=returncode)
    if returncode == 0 and terminal.get("type") == "turn.completed":
        return ok_result(reply or EMPTY_REPLY_TEXT, session=actual_session, model=model, usage=usage)

    err_obj = terminal.get("error") if isinstance(terminal.get("error"), dict) else {}
    diagnostic = (
        err_obj.get("message")
        or next((f.get("message", "") for f in reversed(frames) if f.get("type") == "error"), "")
        or stderr or stdout or ""
    )
    kind, reason = classify_error(diagnostic, returncode)
    return fail_result(reason, kind=kind, session=actual_session, model=model, usage=usage, code=returncode)


def _shell_env_subset(env, *, task_session=False):
    sub = {k: env[k] for k in _SHELL_ENV_KEYS if k in env}
    sub.update(PYTHONDONTWRITEBYTECODE="1", GIT_TERMINAL_PROMPT="0")
    extra_keys = (
        ("DUDU_TASK_ID", "DUDU_TASK_LEAF", "DUDU_TOKEN", "DUDU_STATE", "DUDU_SOCKET")
        if task_session else ("DUDU_ROLE", "DUDU_TOKEN", "DUDU_STATE", "DUDU_SOCKET")
    )
    for k in extra_keys:
        if k in env:
            sub[k] = env[k]
    return sub


def build_argv(binary, prompt, *, model, effort=DEFAULT_EFFORT, session=None, sandbox_configs=()):
    eff = effort if effort in VALID_EFFORTS else DEFAULT_EFFORT
    cfg_args = [arg for item in sandbox_configs for arg in ("-c", item)] + ["-c", f'model_reasoning_effort="{eff}"']
    return [
        binary, "exec", *(["resume"] if session else []),
        "--json", "--skip-git-repo-check", "--ignore-user-config", "--ignore-rules",
        "-m", model, *cfg_args, *([session] if session else []), "--", prompt,
    ]


def run(prompt, *, backend="codex", model=None, effort=None, session=None, cwd=None, cfg=None,
        idle=1200, first_byte_idle=None, extra_env=None, add_dirs=(), read_dirs=(), writable_roots=None, repo=None,
        task_session=False, lead=False, network=None, tool_read_dirs=(), tool_state_dirs=(),
        read_only=False, extra_write_deny=(), state_base=None, config_override=None, clock=time.monotonic, stop_event=None,
        cancel_event=None, stdout_log=None, process_meta=None, on_spawn=None,
        max_tool_steps=None, soft_timeout=None):
    resolved_model = resolve_model(model=model, cfg=cfg)
    resolved_effort = resolve_effort(effort=effort, cfg=cfg)
    binary = resolve_binary(cfg)
    if not binary:
        return fail_result("CLI 不存在", session=session, model=resolved_model, code=127)

    role_sock = socket_path(state_base)
    merged_extra = {**(extra_env or {})}
    merged_extra.setdefault("DUDU_SOCKET", str(role_sock))
    env = child_env(proxy=str(get_setting("proxy", "", config=cfg) or ""), extra=merged_extra, include_dudu_bin=True)
    ro = bool(read_only)
    sandbox_configs = codex_sandbox_settings(
        "read-only" if ro else "workspace-write", cfg=cfg, state_base=state_base, config_override=config_override,
        cwd=cwd, writable_roots=() if ro else (list(writable_roots or ()) if task_session else list(add_dirs or ())),
        repo=None if ro else repo, network=False if ro else network, task_session=False if ro else task_session,
        lead=lead, role_socket=role_sock, shell_env=_shell_env_subset(env, task_session=task_session),
        tool_read_dirs=() if ro else tool_read_dirs, tool_state_dirs=() if ro else tool_state_dirs,
        extra_write_deny=extra_write_deny,
    )
    # 始终保留 Codex 原生内层沙箱（严禁传 --dangerously-bypass-approvals-and-sandbox 扩大 ~/.codex/auth.json 可读面）；
    # 后台道由 codex_sandbox_settings 将角色目录本身设 read 并仅放行 scratch，由 Codex 原生 XNU Seatbelt 拦截大小写与 rename 绕过。
    argv = build_argv(
        binary, prompt, model=resolved_model, effort=resolved_effort,
        session=None if ro else session, sandbox_configs=sandbox_configs,
    )
    return exec_backend(
        argv, env=env, cwd=cwd, idle=idle, first_byte_idle=first_byte_idle, terminal=codex_terminal,
        frame_activity=codex_tool_activity(clock=clock), parse_fn=parse_output,
        session=session, model=resolved_model, clock=clock, stop_event=stop_event,
        cancel_event=cancel_event, stdout_log=stdout_log, process_meta=process_meta, on_spawn=on_spawn,
        max_tool_steps=max_tool_steps, soft_timeout=soft_timeout,
    )
