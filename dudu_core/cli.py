"""dudu 命令行客户端：表驱动分发、经 Unix Socket 调内核、本机写操作附带 owner.key（S1）。"""
import argparse
import json
import math
import os
import subprocess
import sys
import time
from pathlib import Path

from .config import clear_pairing_identity, load_config, parse_config_value, read_owner_key
from .ipc import IPCError, request
from .pairing import PairingError, PairingStore, is_paired
from .paths import has_forbidden_char


def _normalize_cli_read_dir(d):
    if not isinstance(d, str) or has_forbidden_char(d):
        return str(d or "")
    s = d.strip(" \t")
    if not s or (s.startswith("~") and s != "~" and not s.startswith("~/")):
        return s
    try:
        return str(Path(s).expanduser().absolute())
    except (RuntimeError, OSError, ValueError):
        return s


def _format_roles(rows):
    out = []
    for r in rows:
        mp = f"/{r['model']}" if r.get("model") else ""
        rkind = "主理" if r.get("lead") else ("只读部门" if r.get("read_only") else "部门")
        al_part = f"｜别名：{','.join(r['aliases'])}" if r.get("aliases") else ""
        out.append(
            f"{r['name']}（{rkind}）{al_part}｜底座：{r['backend']}{mp}"
            f"｜备用：{','.join(r.get('fallback') or ()) or '无'}｜项目：{','.join(r.get('projects') or ()) or '无'}"
            f"｜技能：{','.join(r.get('skills') or ()) or '无'}｜职责：{r['duty']}"
        )
    return "\n".join(out)


def _split_multi(vals):
    return [p.strip() for it in (vals or ()) for p in str(it).split(",") if p.strip()]


def _parse_assignments(items):
    ops = []
    for item in items:
        for sep, op in (("+=", "add"), ("-=", "remove"), ("=", "set")):
            if sep in item:
                k, v = item.split(sep, 1)
                if not k.strip():
                    raise IPCError(f"参数格式错误（缺少字段名）：{item}")
                ops.append({"field": k.strip(), "op": op, "value": v})
                break
        else:
            raise IPCError(f"参数格式错误（应为 key=value、key+=value 或 key-=value）：{item}")
    return ops


def _parse_kv(items, flag):
    out = {}
    for item in items or ():
        if "=" not in str(item):
            raise IPCError(f"{flag} 参数格式须为 key=value：{item}")
        k, v = str(item).split("=", 1)
        if not k.strip() or not v.strip():
            raise IPCError(f"{flag} 键值均不能为空：{item}")
        out[k.strip()] = v.strip()
    return out


def _build_approval_match(args, *, is_patch=False):
    base = None
    if getattr(args, "match_json", None):
        try:
            parsed = json.loads(args.match_json)
        except ValueError as exc:
            raise IPCError(f"--match-json 不是合法 JSON：{exc}") from exc
        if not isinstance(parsed, dict):
            raise IPCError("--match-json 须为 JSON 对象")
        base = parsed
    patch = {**({"tool": args.tool} if getattr(args, "tool", None) else {}),
             **({"args_prefix": list(args.args_prefix)} if getattr(args, "args_prefix", None) else {})}
    params = _parse_kv(getattr(args, "params", None), "--param")
    for attr in ("chat_id", "meego_space", "category"):
        if val := getattr(args, attr, None):
            params[attr] = val
    if params:
        patch["params"] = params
    prefixes = _parse_kv(getattr(args, "prefixes", None), "--prefix")
    if getattr(args, "repo_prefix", None):
        prefixes["repo"] = args.repo_prefix
    if prefixes:
        patch["prefixes"] = prefixes
    if roles := _split_multi(getattr(args, "roles", None)):
        patch["roles"] = roles
    if base is not None:
        if patch:
            raise IPCError("--match-json 不能与其他单字段匹配参数同时混用")
        return base, True
    return ((patch or None), False) if is_patch else (patch, False)


def _client_auth():
    tok, role = os.environ.get("DUDU_TOKEN", ""), os.environ.get("DUDU_ROLE", "")
    if not tok and (auth_file := str(os.environ.get("DUDU_AUTH_FILE") or "").strip()):
        try:
            tok = Path(auth_file).read_text(encoding="utf-8").strip()
        except OSError:
            pass
    auth = {"token": tok, "caller_role": role}
    if not tok and not role and not os.environ.get("DUDU_TASK_LEAF"):
        try:
            if okey := read_owner_key():
                auth["owner_key"] = okey
        except OSError:
            pass
    return auth


def _add_args(parser, specs):
    for name, kw in specs:
        parser.add_argument(name, **kw)


def build_parser():
    invoked = Path(sys.argv[0]).name if sys.argv else ""
    prog_name = invoked if invoked in ("pa", "dudu") else "pa"
    parser = argparse.ArgumentParser(prog=prog_name, description="pa_for_work（dudu-core）命令行接口", allow_abbrev=False)
    sub = parser.add_subparsers(dest="command", required=True)
    _ap = lambda sp, name: sp.add_parser(name, allow_abbrev=False)
    _add_args(_ap(sub, "run"), (("--to", {"required": True, "dest": "to_role"}), ("--repo", {"default": None}), ("--read-dir", {"action": "append", "default": [], "dest": "read_dirs"}), ("--project", {"default": None}), ("--title", {"default": None}), ("--tier", {"choices": ["light", "standard", "heavy"], "default": ""}), ("--model", {"default": ""}), ("--effort", {"default": ""}), ("--priority", {"choices": ["high", "normal", "low"], "default": ""}), ("--supersede-key", {"default": "", "dest": "supersede_key"}), ("--mutex", {"action": "append", "default": [], "dest": "mutex_groups"}), ("--mutex-mode", {"choices": ["shared", "exclusive"], "default": "exclusive", "dest": "mutex_mode"}), ("--notify-each", {"action": "store_true", "dest": "notify_each"}), ("task", {})))
    _add_args(_ap(sub, "ask-owner"), (("--title", {"default": ""}), ("message", {})))
    _add_args(_ap(sub, "social-memo"), (("--nickname", {"default": None}), ("--persona", {"default": None}), ("--note", {"default": None}), ("--open-id", {"default": None, "dest": "open_id"})))
    _ap(sub, "cancel").add_argument("id")
    _ap(sub, "status")
    _add_args(_ap(sub, "board"), (("--url", {"action": "store_true"}), ("--project", {"default": None}), ("--json", {"action": "store_true", "dest": "as_json"})))

    ps = _ap(sub, "project").add_subparsers(dest="subcmd", required=True)
    _ap(ps, "list")
    _ap(ps, "show").add_argument("project")
    _add_args(_ap(ps, "add"), (("id", {}), ("--name", {"required": True}), ("--paths", {"action": "append", "default": []}), ("--cwd", {"default": ""}), ("--doc-entry", {"default": "", "dest": "doc_entry"}), ("--test-command", {"action": "append", "default": [], "dest": "test_command"}), ("--department", {"default": None})))
    for v in ("link", "unlink"):
        _add_args(_ap(ps, v), (("project", {}), ("department", {})))

    rs = _ap(sub, "roles").add_subparsers(dest="subcmd", required=True)
    _ap(rs, "list")
    _add_args(_ap(rs, "add"), (("name", {}), ("--backend", {"required": True}), ("--duty", {"required": True}), ("--model", {"default": ""}), ("--effort", {"default": ""}), ("--fallback", {"default": None}), ("--project", {"action": "append", "default": [], "dest": "projects"}), ("--skills", {"action": "append", "default": []}), ("--alias", {"action": "append", "default": [], "dest": "aliases"}), ("--files", {"default": None}), ("--read-only", {"action": "store_true", "dest": "read_only"})))
    _add_args(_ap(rs, "set"), (("name", {}), ("assignments", {"nargs": "+"})))
    _ap(rs, "remove").add_argument("name")

    ss = _ap(sub, "skills").add_subparsers(dest="subcmd", required=True)
    _ap(ss, "list")
    _add_args(_ap(ss, "add"), (("name", {}), ("path", {})))
    _ap(ss, "remove").add_argument("name")

    ts = _ap(sub, "tools").add_subparsers(dest="subcmd", required=True)
    _ap(ts, "list")
    _add_args(_ap(ts, "add"), (("name", {}), ("--cmd", {"required": True, "nargs": "+"}), ("--cwd", {"default": ""}), ("--desc", {"default": ""}), ("--sandbox-ok", {"action": "store_true", "dest": "sandbox_ok"}), ("--host-internal", {"action": "store_true", "dest": "host_internal"}), ("--host-readonly", {"action": "store_true", "dest": "host_readonly"}), ("--needs-credentials", {"action": "store_true", "dest": "needs_credentials"}), ("--outward", {"action": "store_true"}), ("--irreversible", {"action": "store_true"}), ("--strip-proxy", {"action": "store_true", "dest": "strip_proxy"}), ("--write-tool", {"action": "store_true", "dest": "write_tool"}), ("--authz-managed", {"action": "store_true", "dest": "authz_managed"}), ("--param-name", {"action": "append", "default": [], "dest": "params"}), ("--path-param", {"action": "append", "default": [], "dest": "path_params"}), ("--bool-param", {"action": "append", "default": [], "dest": "bool_params"}), ("--free-param", {"action": "append", "default": [], "dest": "free_params"}), ("--readonly-action", {"action": "append", "default": [], "dest": "readonly_actions"}), ("--readonly-param", {"action": "append", "default": [], "dest": "readonly_params"}), ("--subcmd", {"action": "append", "default": [], "dest": "allowed_subcommands"}), ("--int-range", {"action": "append", "default": [], "dest": "int_ranges"}), ("--allowed-path-root", {"action": "append", "default": [], "dest": "allowed_path_roots"}), ("--tool-dir", {"action": "append", "default": [], "dest": "tool_dirs"}), ("--state-dir", {"action": "append", "default": [], "dest": "state_dirs"}), ("--timeout", {"type": int, "default": None, "dest": "timeout_seconds"})))
    _ap(ts, "remove").add_argument("name")
    _add_args(_ap(sub, "tool"), (("name", {}), ("tool_args", {"nargs": argparse.REMAINDER})))

    rts = _ap(sub, "routines").add_subparsers(dest="subcmd", required=True)
    _ap(rts, "list")
    for verb, arg in (("install", "file"), ("enable", "id"), ("disable", "id")):
        _ap(rts, verb).add_argument(arg)
    _add_args(_ap(rts, "upsert"), (("file", {}), ("--enable", {"action": "store_true"}), ("--reset-state", {"action": "store_true", "dest": "reset_state"})))
    _add_args(_ap(rts, "remove"), (("id", {}), ("--missing-ok", {"action": "store_true", "dest": "missing_ok"})))

    js = _ap(sub, "job").add_subparsers(dest="subcmd", required=True)
    _add_args(_ap(js, "submit"), (("--tool", {"required": True}), ("--title", {"default": ""}), ("--project", {"default": None}), ("--mutex", {"action": "append", "default": [], "dest": "mutex_groups"}), ("--mutex-mode", {"choices": ["shared", "exclusive"], "default": "exclusive", "dest": "mutex_mode"}), ("--soft-deadline", {"default": None, "dest": "soft_deadline"}), ("--soft-signal", {"choices": ["none", "term", "int", "usr1", "usr2"], "default": "none", "dest": "soft_signal"}), ("--hard-drain-timeout", {"type": int, "default": None, "dest": "hard_drain_timeout_seconds"}), ("--timeout", {"type": int, "default": None, "dest": "timeout_seconds"}), ("tool_args", {"nargs": argparse.REMAINDER})))
    _add_args(_ap(js, "adopt"), (("--pid", {"required": True, "type": int}), ("--title", {"default": ""}), ("--project", {"default": None}), ("--callback-role", {"default": None, "dest": "callback_role"}), ("--mutex", {"action": "append", "default": [], "dest": "mutex_groups"}), ("--mutex-mode", {"choices": ["shared", "exclusive"], "default": "exclusive", "dest": "mutex_mode"}), ("--soft-deadline", {"default": None, "dest": "soft_deadline"}), ("--soft-signal", {"choices": ["none", "term", "int", "usr1", "usr2"], "default": "none", "dest": "soft_signal"}), ("--hard-drain-timeout", {"type": int, "default": None, "dest": "hard_drain_timeout_seconds"})))
    _ap(js, "list").add_argument("--all", action="store_true", dest="include_done")
    _ap(js, "show").add_argument("id")
    _add_args(_ap(js, "drain"), (("id", {}), ("--reason", {"default": ""})))
    _add_args(_ap(js, "cancel"), (("id", {}), ("--reason", {"default": ""})))

    match_flags = (("--tool", {"default": None}), ("--match-json", {"default": None, "dest": "match_json"}), ("--args-prefix", {"nargs": "+", "default": None, "dest": "args_prefix"}), ("--param", {"action": "append", "default": [], "dest": "params"}), ("--prefix", {"action": "append", "default": [], "dest": "prefixes"}), ("--chat-id", {"default": None, "dest": "chat_id"}), ("--repo-prefix", {"default": None, "dest": "repo_prefix"}), ("--meego-space", {"default": None, "dest": "meego_space"}), ("--category", {"default": None}), ("--roles", {"action": "append", "default": []}))
    aps = _ap(sub, "approvals").add_subparsers(dest="subcmd", required=True)
    _ap(aps, "list").add_argument("--all", action="store_true", dest="include_revoked")
    _ap(aps, "show").add_argument("id", type=int)
    _add_args(_ap(aps, "add"), (("--scope", {"required": True}), ("--evidence", {"required": True, "dest": "evidence_id"}), ("--excerpt", {"default": "", "dest": "evidence_excerpt"}), ("--irreversible-notify", {"action": "store_true", "dest": "irreversible_notify"}), *match_flags))
    _add_args(_ap(aps, "revoke"), (("id", {"type": int}), ("--reason", {"default": ""})))
    _add_args(_ap(aps, "tighten"), (("id", {"type": int}), ("--scope", {"default": None}), ("--irreversible-notify", {"action": "store_true", "default": None, "dest": "irreversible_notify"}), *match_flags))

    azs = _ap(sub, "authz").add_subparsers(dest="subcmd", required=True)
    _ap(azs, "list").add_argument("--all", action="store_true", dest="include_revoked")
    _add_args(_ap(azs, "check"), (("--role", {"required": True}), ("--tool", {"required": True}), ("--subcmd", {"default": "", "dest": "check_subcmd"}), ("--repo", {"default": ""}), ("--space", {"default": ""}), ("tool_args", {"nargs": argparse.REMAINDER})))
    _add_args(_ap(azs, "grant"), (("--id", {"default": ""}), ("--role", {"action": "append", "required": True, "dest": "roles"}), ("--tool", {"action": "append", "required": True, "dest": "tools"}), ("--subcmd", {"action": "append", "default": [], "dest": "subcommands"}), ("--repo", {"action": "append", "default": [], "dest": "repos"}), ("--space", {"action": "append", "default": [], "dest": "meego_spaces"}), ("--feishu-space", {"default": "", "dest": "feishu_space"}), ("--mode", {"choices": ["auto", "approve", "deny"], "default": "auto"}), ("--note", {"default": ""})))
    _add_args(_ap(azs, "revoke"), (("id", {}), ("--reason", {"default": ""})))

    cs = _ap(sub, "config").add_subparsers(dest="subcmd", required=True)
    _ap(cs, "get").add_argument("key", nargs="?", default=None)
    _add_args(_ap(cs, "set"), (("key", {}), ("value", {})))
    _ap(cs, "rollback").add_argument("version", nargs="?", default=None)
    _ap(sub, "pair").add_argument("--force", action="store_true")

    tks = _ap(sub, "task").add_subparsers(dest="subcmd", required=True)
    _add_args(_ap(tks, "finish"), (
        ("--status", {"required": True, "choices": ["ok", "failed", "timeout", "blocked"]}),
        ("--needs-lead", {"required": True, "dest": "needs_lead"}),
        ("--needs-owner", {"required": True, "dest": "needs_owner"}),
        ("--summary", {"required": True}),
        ("--ref", {"action": "append", "default": [], "dest": "refs"}),
    ))

    _add_args(_ap(sub, "metrics"), (
        ("--date", {"default": None}),
        ("--since", {"default": None}),
        ("--until", {"default": None}),
        ("--compare-prev", {"action": "store_true", "dest": "compare_prev"}),
        ("--check-queue-sla", {"action": "store_true", "dest": "check_queue_sla"}),
        ("--json", {"action": "store_true", "dest": "as_json"}),
    ))

    lds = _ap(sub, "lead").add_subparsers(dest="subcmd", required=True)
    _add_args(_ap(lds, "log"), (
        ("--summary", {"required": True}),
        ("--todo", {"default": "无"}),
        ("--source", {"default": ""}),
        ("--ref", {"action": "append", "default": [], "dest": "refs"}),
    ))
    _add_args(_ap(lds, "escalate"), (
        ("--summary", {"required": True}),
        ("--project", {"default": None}),
        ("--title", {"default": ""}),
        ("--ref", {"action": "append", "default": [], "dest": "refs"}),
        ("message", {}),
    ))
    return parser


def _parse_int_ranges(items):
    out = {}
    for item in items or ():
        s = str(item or "").strip()
        if "=" not in s or ".." not in s:
            raise IPCError(f"--int-range 格式须为 key=min..max：{item}")
        k, rng = s.split("=", 1)
        lo_s, hi_s = rng.split("..", 1)
        try:
            lo, hi = int(lo_s.strip()), int(hi_s.strip())
        except ValueError:
            raise IPCError(f"--int-range 区间须为整数：{item}") from None
        if not k.strip() or lo > hi:
            raise IPCError(f"--int-range 键值无效或 min > max：{item}")
        out[k.strip()] = [lo, hi]
    return out


def _resolve_tool_ipc_timeout(tool_name, state_base, auth=None):
    raw_env = os.environ.get("DUDU_TOOL_IPC_TIMEOUT")
    if raw_env is not None and raw_env.strip():
        try:
            val = float(raw_env.strip())
        except ValueError:
            raise IPCError(f"无效的 DUDU_TOOL_IPC_TIMEOUT：{raw_env!r}") from None
        if not math.isfinite(val) or not (1.0 <= val <= 86400.0):
            raise IPCError(f"无效的 DUDU_TOOL_IPC_TIMEOUT：{raw_env!r}")
        return val
    try:
        meta = request("tool_meta", state_base=state_base, timeout=10.0, name=tool_name, **(auth or {}))
    except (IPCError, OSError) as exc:
        if "超时" in str(exc) or "timeout" in str(exc).lower():
            print(f"提示：查询工具「{tool_name}」超时配置失败，回退默认 190s IPC 超时（可设 DUDU_TOOL_IPC_TIMEOUT 覆盖）", file=sys.stderr)
        meta = {}
    cfg_to = meta.get("timeout_seconds") if isinstance(meta, dict) else None
    if type(cfg_to) is int and cfg_to > 0:
        return min(86400.0, max(190.0, float(cfg_to) + 15.0))
    return 190.0


def _run_tool_command(tool_name, tool_args, *, state_base, auth, out, err):
    ipc_timeout = _resolve_tool_ipc_timeout(tool_name, state_base, auth=auth)
    plan = request("tool_plan", state_base=state_base, timeout=ipc_timeout, name=tool_name, args=list(tool_args), **auth)
    mode = plan.get("mode")
    if mode == "pending_approval":
        print(plan.get("text") or "对外工具已提交本人确认，等待私聊同意。", file=out)
        return 0
    if mode == "proxied":
        for s, txt in ((out, plan.get("stdout")), (err, plan.get("stderr"))):
            if txt:
                s.write(txt)
                s.flush()
        return int(plan.get("returncode", 0))
    if mode == "local":
        if os.environ.get("DUDU_NO_LOCAL_TOOLS"):
            raise IPCError(f"工具「{plan.get('tool') or tool_name}」为 sandbox_ok 本地工具，不允许在 agy 沙箱任务中本地执行（防绕过沙箱）")
        cmd, cwd, started = list(plan.get("command") or []), plan.get("cwd") or None, time.monotonic()
        env = {**os.environ, **{str(k): str(v) for k, v in (plan.get("env") or {}).items()}}
        try:
            proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=int(plan.get("timeout_seconds") or 180))
            rc, sout, serr = int(proc.returncode), proc.stdout or "", proc.stderr or ""
        except subprocess.TimeoutExpired as exc:
            rc = 124
            sout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            serr = (exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")) + "\n工具执行超时"
        except FileNotFoundError:
            rc, sout, serr = 127, "", f"找不到工具可执行文件：{cmd[0] if cmd else ''}\n"
        except OSError as exc:
            rc, sout, serr = 126, "", f"启动工具失败：{exc}\n"
        for s, txt in ((out, sout), (err, serr)):
            if txt:
                s.write(txt)
                s.flush()
        try:
            request("tool_record", state_base=state_base, call_id=plan.get("call_id"), tool=plan.get("tool") or tool_name,
                    returncode=rc, duration_ms=max(0, int((time.monotonic() - started) * 1000)),
                    stdout_preview=sout[:1000], stderr_preview=serr[:1000], command=cmd, cwd=cwd or "", **auth)
        except IPCError:
            pass
        return rc
    raise IPCError(f"未知的工具执行模式：{mode}")


def _handle_pair(args, state_base, auth, out):
    if auth.get("token") or auth.get("caller_role") or os.environ.get("DUDU_TASK_LEAF"):
        raise IPCError("dudu pair 仅允许本人在宿主机终端直接调用")
    try:
        print(request("pair_generate", state_base=state_base, force=bool(args.force), **auth)["text"], file=out)
    except IPCError as exc:
        if "未运行" not in str(exc) and "连接 dudu-core 失败" not in str(exc):
            raise
        if is_paired(load_config()):
            if not args.force:
                raise IPCError("当前配置已完成配对（已有 owner.open_id 与 feishu.dm_chat_id）；如需重新配对请加 --force") from None
            clear_pairing_identity()
        rec = PairingStore(state_base).generate()
        print(f"一次性配对码：{rec['code']}\n有效期：10 分钟（截止 {rec['expires_text']}，仅可使用一次）\n请在飞书私聊机器人发送：/绑定 {rec['code']}", file=out)


def _dispatch_table():
    req = lambda op, s, au, **kw: request(op, state_base=s, **au, **kw)["text"]
    return {
        ("status", None): lambda a, s, au, o: print(req("status", s, au), file=o),
        ("cancel", None): lambda a, s, au, o: print(req("cancel", s, au, id=a.id), file=o),
        ("run", None): lambda a, s, au, o: print(req("run", s, au, to=a.to_role, repo=str(Path(a.repo).expanduser().absolute()) if a.repo else None, **({"read_dirs": [_normalize_cli_read_dir(d) for d in a.read_dirs]} if a.read_dirs else {}), project=a.project, title=a.title, **({"tier": a.tier} if a.tier else {}), model=a.model, effort=a.effort, **({"priority": a.priority} if a.priority else {}), **({"supersede_key": a.supersede_key} if a.supersede_key else {}), **({"mutex_groups": _split_multi(a.mutex_groups), "mutex_mode": a.mutex_mode} if a.mutex_groups else {}), **({"notify_each": True} if a.notify_each else {}), text=a.task), file=o),
        ("ask-owner", None): lambda a, s, au, o: print(req("ask_owner", s, au, title=a.title, message=a.message), file=o),
        ("social-memo", None): lambda a, s, au, o: print(req("social_memo", s, au, nickname=a.nickname, persona=a.persona, note=a.note, open_id=a.open_id), file=o),
        ("board", None): lambda a, s, au, o: (print(request("board_url", state_base=s, **au)["url"], file=o) if a.url else (lambda d: print(json.dumps(d["snapshot"], ensure_ascii=False, indent=2) if a.as_json else d["text"], file=o))(request("board_snapshot", state_base=s, project=a.project, **au))),
        ("project", "list"): lambda a, s, au, o: print(req("project_list", s, au), file=o),
        ("project", "show"): lambda a, s, au, o: print(req("project_show", s, au, project=a.project), file=o),
        ("project", "add"): lambda a, s, au, o: print(req("project_add", s, au, id=a.id, name=a.name, paths=_split_multi(a.paths), cwd=a.cwd, doc_entry=a.doc_entry, test_command=list(a.test_command or []), department=a.department), file=o),
        ("project", "link"): lambda a, s, au, o: print(req("project_link", s, au, project=a.project, department=a.department), file=o),
        ("project", "unlink"): lambda a, s, au, o: print(req("project_unlink", s, au, project=a.project, department=a.department), file=o),
        ("roles", "list"): lambda a, s, au, o: print(_format_roles(request("roles_list", state_base=s, **au).get("roles") or []), file=o),
        ("roles", "add"): lambda a, s, au, o: print(req("roles_add", s, au, name=a.name, backend=a.backend, duty=a.duty, model=a.model, effort=a.effort, fallback=a.fallback, projects=_split_multi(a.projects), skills=_split_multi(a.skills), aliases=_split_multi(a.aliases), files=a.files, read_only=bool(a.read_only)), file=o),
        ("roles", "set"): lambda a, s, au, o: print(req("roles_set", s, au, name=a.name, ops=_parse_assignments(a.assignments)), file=o),
        ("roles", "remove"): lambda a, s, au, o: print(req("roles_remove", s, au, name=a.name), file=o),
        ("skills", "list"): lambda a, s, au, o: print(req("skills_list", s, au), file=o),
        ("skills", "add"): lambda a, s, au, o: print(req("skills_add", s, au, name=a.name, path=a.path), file=o),
        ("skills", "remove"): lambda a, s, au, o: print(req("skills_remove", s, au, name=a.name), file=o),
        ("tools", "list"): lambda a, s, au, o: print(req("tools_list", s, au), file=o),
        ("tools", "add"): lambda a, s, au, o: print(req("tools_add", s, au, name=a.name, command=list(a.cmd), cwd=a.cwd, description=a.desc, sandbox_ok=a.sandbox_ok, host_internal=a.host_internal, host_readonly=a.host_readonly, needs_credentials=a.needs_credentials, outward=a.outward, irreversible=a.irreversible, strip_proxy=bool(a.strip_proxy), write_tool=bool(a.write_tool), authz_managed=bool(a.authz_managed), params=_split_multi(a.params), path_params=_split_multi(a.path_params), bool_params=_split_multi(a.bool_params), free_params=_split_multi(a.free_params), readonly_actions=_split_multi(a.readonly_actions), readonly_params=_split_multi(a.readonly_params), allowed_subcommands=_split_multi(a.allowed_subcommands), int_ranges=_parse_int_ranges(a.int_ranges), allowed_path_roots=_split_multi(a.allowed_path_roots), tool_dirs=_split_multi(a.tool_dirs), state_dirs=_split_multi(a.state_dirs), **({"timeout_seconds": a.timeout_seconds} if a.timeout_seconds is not None else {})), file=o),
        ("tools", "remove"): lambda a, s, au, o: print(req("tools_remove", s, au, name=a.name), file=o),
        ("routines", "list"): lambda a, s, au, o: print(req("routines_list", s, au), file=o),
        ("routines", "install"): lambda a, s, au, o: print(req("routines_install", s, au, file=str(Path(a.file).expanduser().absolute())), file=o),
        ("routines", "upsert"): lambda a, s, au, o: print(req("routines_upsert", s, au, file=str(Path(a.file).expanduser().absolute()), enable=True if a.enable else None, **({"reset_state": True} if a.reset_state else {})), file=o),
        ("routines", "remove"): lambda a, s, au, o: print(req("routines_remove", s, au, id=a.id, missing_ok=bool(a.missing_ok)), file=o),
        ("routines", "enable"): lambda a, s, au, o: print(req("routines_enable", s, au, id=a.id), file=o),
        ("routines", "disable"): lambda a, s, au, o: print(req("routines_disable", s, au, id=a.id), file=o),
        ("job", "submit"): lambda a, s, au, o: print(req("job_submit", s, au, tool=a.tool, args=(a.tool_args[1:] if a.tool_args[:1] == ["--"] else list(a.tool_args or [])), title=a.title, project=a.project, mutex_groups=_split_multi(a.mutex_groups), mutex_mode=a.mutex_mode, soft_deadline=a.soft_deadline, soft_signal=a.soft_signal, hard_drain_timeout_seconds=a.hard_drain_timeout_seconds, timeout_seconds=a.timeout_seconds), file=o),
        ("job", "adopt"): lambda a, s, au, o: print(req("job_adopt", s, au, pid=a.pid, title=a.title, project=a.project, callback_role=a.callback_role, mutex_groups=_split_multi(a.mutex_groups), mutex_mode=a.mutex_mode, soft_deadline=a.soft_deadline, soft_signal=a.soft_signal, hard_drain_timeout_seconds=a.hard_drain_timeout_seconds), file=o),
        ("job", "list"): lambda a, s, au, o: print(req("job_list", s, au, include_done=bool(a.include_done)), file=o),
        ("job", "show"): lambda a, s, au, o: print(req("job_show", s, au, id=a.id), file=o),
        ("job", "drain"): lambda a, s, au, o: print(req("job_drain", s, au, id=a.id, reason=a.reason), file=o),
        ("job", "cancel"): lambda a, s, au, o: print(req("job_cancel", s, au, id=a.id, reason=a.reason), file=o),
        ("approvals", "list"): lambda a, s, au, o: print(req("approvals_list", s, au, include_revoked=a.include_revoked), file=o),
        ("approvals", "show"): lambda a, s, au, o: print(req("approvals_show", s, au, id=a.id), file=o),
        ("approvals", "add"): lambda a, s, au, o: print(req("approvals_add", s, au, scope=a.scope, match=_build_approval_match(a, is_patch=False)[0], evidence_message_id=a.evidence_id, evidence_excerpt=a.evidence_excerpt, irreversible_notify=bool(a.irreversible_notify)), file=o),
        ("approvals", "revoke"): lambda a, s, au, o: print(req("approvals_revoke", s, au, id=a.id, reason=a.reason), file=o),
        ("approvals", "tighten"): lambda a, s, au, o: (lambda m, full: print(req("approvals_tighten", s, au, id=a.id, scope=a.scope, irreversible_notify=a.irreversible_notify, **({"new_match": m} if full else {"patch": m})), file=o))(*_build_approval_match(a, is_patch=True)),
        ("authz", "list"): lambda a, s, au, o: print(req("authz_list", s, au, include_revoked=bool(a.include_revoked)), file=o),
        ("authz", "check"): lambda a, s, au, o: print(req("authz_check", s, au, role=a.role, tool=a.tool, args=[*([a.check_subcmd] if a.check_subcmd else ()), *(["--repo", a.repo] if a.repo else ()), *(["--space", a.space] if a.space else ()), *(a.tool_args[1:] if a.tool_args[:1] == ["--"] else list(a.tool_args or []))]), file=o),
        ("authz", "grant"): lambda a, s, au, o: print(req("authz_upsert", s, au, policy={**({"id": a.id} if a.id else {}), "roles": _split_multi(a.roles), "tools": _split_multi(a.tools), "subcommands": _split_multi(a.subcommands), "resources": {**({"repos": _split_multi(a.repos)} if a.repos else {}), **({"meego_spaces": _split_multi(a.meego_spaces)} if a.meego_spaces else {}), **({"feishu_space": a.feishu_space} if a.feishu_space else {})}, "mode": a.mode, "note": a.note}), file=o),
        ("authz", "revoke"): lambda a, s, au, o: print(req("authz_revoke", s, au, id=a.id, reason=a.reason), file=o),
        ("config", "get"): lambda a, s, au, o: print(req("config_get", s, au, key=a.key), file=o),
        ("config", "set"): lambda a, s, au, o: print(req("config_set", s, au, key=a.key, value=parse_config_value(a.value)), file=o),
        ("config", "rollback"): lambda a, s, au, o: print(req("config_rollback", s, au, version=a.version), file=o),
        ("pair", None): _handle_pair,
        ("task", "finish"): _handle_task_finish,
        ("metrics", None): _handle_metrics,
        ("lead", "log"): lambda a, s, au, o: print(req("lead_log", s, au, summary=a.summary, todo=a.todo, source=a.source, refs=list(a.refs or ())), file=o),
        ("lead", "escalate"): lambda a, s, au, o: print(req("lead_escalate", s, au, summary=a.summary, project=a.project, title=a.title, refs=list(a.refs or ()), message=a.message), file=o),
    }


def _handle_task_finish(args, state_base, auth, out):
    from .envelope import make_envelope, parse_strict_bool
    try:
        env = make_envelope(
            status=args.status,
            needs_lead=parse_strict_bool(args.needs_lead, label="--needs-lead"),
            needs_owner=parse_strict_bool(args.needs_owner, label="--needs-owner"),
            summary=args.summary,
            refs=list(args.refs or ()),
        )
    except ValueError as exc:
        raise IPCError(str(exc)) from None
    print(request("task_finish", state_base=state_base, envelope=env, **auth)["text"], file=out)


def _handle_metrics(args, state_base, _auth, out):
    import datetime as dt
    from .metrics import compare_windows, compute_metrics, format_metrics_report, parse_time_bound
    try:
        cur = compute_metrics(state_base, date_str=args.date, since=args.since, until=args.until)
        prev, comp = None, None
        if args.compare_prev:
            if args.date:
                prev_d = (dt.date.fromisoformat(args.date) - dt.timedelta(days=1)).isoformat()
                prev = compute_metrics(state_base, date_str=prev_d)
                comp = compare_windows(cur, prev, check_queue_sla=bool(args.check_queue_sla))
            elif args.since and args.until:
                t_s = parse_time_bound(args.since, end_of_day=False)
                t_e = parse_time_bound(args.until, end_of_day=True)
                if t_s is None or t_e is None or t_e <= t_s:
                    raise IPCError("--compare-prev 需要有效的 --since 与 --until（且 until > since）")
                span = t_e - t_s
                prev = compute_metrics(state_base, since=t_s - span, until=t_s)
                comp = compare_windows(cur, prev, check_queue_sla=bool(args.check_queue_sla))
            else:
                raise IPCError("--compare-prev 需配合 --date 或同时指定 --since 与 --until")
    except ValueError as exc:
        raise IPCError(f"日期或时间参数无效：{exc}") from None
    if args.as_json:
        payload = {"current": cur, **({"baseline": prev, "comparison": comp} if comp is not None else {})}
        print(json.dumps(payload, ensure_ascii=False, indent=2), file=out)
    else:
        print(format_metrics_report(cur, prev=prev, comparison=comp), file=out)


def main(argv=None, *, state_base=None, stdout=None, stderr=None):
    out, err = (stdout if stdout is not None else sys.stdout), (stderr if stderr is not None else sys.stderr)
    raw_argv, auth = list(sys.argv[1:] if argv is None else argv), _client_auth()
    if raw_argv[:1] == ["tool"] and len(raw_argv) >= 2 and raw_argv[1] not in ("-h", "--help"):
        try:
            return _run_tool_command(raw_argv[1], raw_argv[3:] if raw_argv[2:3] == ["--"] else raw_argv[2:], state_base=state_base, auth=auth, out=out, err=err)
        except IPCError as exc:
            print(f"错误：{exc}", file=err)
            return 1
    args = build_parser().parse_args(raw_argv)
    try:
        if args.command == "tool":
            return _run_tool_command(args.name, args.tool_args[1:] if args.tool_args[:1] == ["--"] else list(args.tool_args or []), state_base=state_base, auth=auth, out=out, err=err)
        if (handler := _dispatch_table().get((args.command, getattr(args, "subcmd", None)))) is None:
            raise IPCError(f"不支持的命令：{args.command}")
        handler(args, state_base, auth, out)
    except (IPCError, PairingError) as exc:
        print(f"错误：{exc}", file=err)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
