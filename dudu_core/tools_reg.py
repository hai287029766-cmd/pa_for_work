"""工具登记表 tools.json、dudu tool 路由与代跑、对外工具审批及运行记录（G2 / 默认拒绝）。"""
import copy
import itertools
import math
import os
import re
import subprocess
import time
import uuid
from pathlib import Path

from .approvals import norm_param_key
from .paths import (
    append_jsonl, atomic_json, file_lock, has_forbidden_char, outward_pending_path,
    read_json, read_jsonl, runs_root, state_dir, tool_calls_path, tools_path,
)

TOOL_NAME_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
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


def _normalize_tool_entry(name, raw):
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
    free_params = [p for p in _norm_param_list(raw.get("free_params")) if p not in params]
    return {
        "name": clean, "command": norm_cmd, "cwd": cwd, "description": desc,
        "sandbox_ok": bool(raw.get("sandbox_ok", False)),
        "needs_credentials": bool(raw.get("needs_credentials", False)),
        "outward": bool(raw.get("outward", False)), "irreversible": bool(raw.get("irreversible", False)),
        "params": params, "path_params": path_params, "free_params": free_params,
        "tool_dirs": list(dict.fromkeys(_expand_path(p) for p in (raw.get("tool_dirs") or ()) if str(p or "").strip())),
        "state_dirs": list(dict.fromkeys(_expand_path(p) for p in (raw.get("state_dirs") or ()) if str(p or "").strip())),
        "env": env_clean, "timeout_seconds": timeout,
    }


def _execution_mode(tool):
    """outward > needs_credentials > sandbox_ok；未声明任何执行属性默认拒绝（None）。"""
    for flag, mode in (("outward", "outward"), ("needs_credentials", "proxied"), ("sandbox_ok", "local")):
        if tool.get(flag):
            return mode
    return None


def _expand_env_map(mapping):
    return {k: (str(Path(v).expanduser().absolute()) if str(v).startswith("~/") else str(v)) for k, v in (mapping or {}).items()}


def _tool_kernel_env(tool, *, strip_secrets=False):
    blocked = {"DUDU_ROLE", "DUDU_TOKEN", "DUDU_TASK_ID", "DUDU_TASK_LEAF"}
    env = {
        k: v for k, v in os.environ.items()
        if k not in blocked and (not strip_secrets or not any(s in k.upper() for s in ("KEY", "PASSWORD", "SECRET", "TOKEN")))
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
    def __init__(self, state_base=None, *, approvals=None, clock=time.time):
        self.base, self.approvals, self.clock = state_dir(state_base), approvals, clock
        self.path, self.lock_path = tools_path(self.base), self.base / "tools.lock"
        self.calls_path, self.pending_path = tool_calls_path(self.base), outward_pending_path(self.base)
        self.pending_lock = self.base / "outward_pending.lock"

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
                entry = _normalize_tool_entry(name, val)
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
                 needs_credentials=False, outward=False, irreversible=False,
                 params=None, path_params=None, free_params=None, tool_dirs=None, state_dirs=None,
                 env=None, timeout_seconds=None):
        entry = _normalize_tool_entry(name, {
            "command": command, "cwd": cwd, "description": description, "sandbox_ok": sandbox_ok,
            "needs_credentials": needs_credentials, "outward": outward, "irreversible": irreversible,
            "params": params or [], "path_params": path_params or [], "free_params": free_params or [],
            "tool_dirs": tool_dirs or [], "state_dirs": state_dirs or [], "env": env or {},
            **({"timeout_seconds": timeout_seconds} if timeout_seconds is not None else {}),
        })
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

    def plan_call(self, name, extra_args=None, *, caller_role="user", task_id=None, run_id=None, letter_id=None, project=None):
        tool = self.get_tool(name)
        if tool is None:
            raise ToolError(f"未登记的工具「{name}」（可用 dudu tools list 查看）")
        if (mode := _execution_mode(tool)) is None:
            raise ToolError(f"工具「{tool['name']}」未声明执行属性（sandbox_ok / needs_credentials / outward），默认拒绝执行")
        args = _validate_extra_args(extra_args)
        full_argv, call_id = [*tool["command"], *args], self.next_call_id()
        ctx = dict(caller_role=caller_role, task_id=task_id, run_id=run_id, letter_id=letter_id, project=project)

        if mode == "local":
            self.log_call(self._rec(call_id=call_id, tool=tool["name"], mode="sandbox_local", status="started",
                                    role=caller_role, task_id=task_id, run_id=run_id, letter_id=letter_id,
                                    project=project, command=full_argv, cwd=tool.get("cwd") or ""))
            return {"mode": "local", "call_id": call_id, "tool": tool["name"], "command": full_argv,
                    "cwd": tool.get("cwd") or "", "env": _expand_env_map(tool.get("env")), "timeout_seconds": tool["timeout_seconds"]}
        if mode == "proxied":
            return self._execute_proxied(tool, full_argv, call_id=call_id, **ctx)

        if self.approvals is not None and (matched := self.approvals.find_match(
            tool["name"], args, caller_role=caller_role, declared_params=[*(tool.get("params") or ()), *(tool.get("free_params") or ())], path_params=tool.get("path_params") or (),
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

    def _execute_proxied(self, tool, full_argv, *, call_id, caller_role, task_id, run_id, letter_id, project, mode_label="kernel_proxied", approval_id=None):
        started = float(self.clock())
        env = _tool_kernel_env(tool, strip_secrets=not tool.get("needs_credentials") and not tool.get("outward"))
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
        extra = {"returncode": rc, "duration_ms": dur, "stdout_preview": _clip(out, 1000), "stderr_preview": _clip(err, 1000),
                 **({"approval_id": approval_id} if approval_id else {})}
        self.log_call(self._rec(call_id=call_id, tool=tool["name"], mode=mode_label, status=status, role=caller_role,
                                task_id=task_id, run_id=run_id, letter_id=letter_id, project=project, command=full_argv, cwd=tool.get("cwd") or "", **extra))
        return {"mode": "proxied", "call_id": call_id, "tool": tool["name"], "returncode": rc,
                "stdout": out[:MAX_IPC_OUTPUT], "stderr": err[:MAX_IPC_OUTPUT], "duration_ms": dur}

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

    def _create_approval(self, tool, full_argv, *, args, call_id, caller_role, task_id, run_id, letter_id, project):
        apr_id = f"apr-{next(_APR_SEQ):03d}-{uuid.uuid4().hex[:6]}"
        rec = {
            "id": apr_id, "call_id": call_id, "tool": tool["name"], "description": tool.get("description") or "",
            "command": full_argv, "args": list(args), "args_summary": _clip(" ".join(args), 240) if args else "（无额外参数）",
            "cwd": tool.get("cwd") or "", "env": dict(tool.get("env") or {}),
            "timeout_seconds": tool.get("timeout_seconds") or DEFAULT_TOOL_TIMEOUT,
            "needs_credentials": bool(tool.get("needs_credentials")), "outward": True, "irreversible": bool(tool.get("irreversible")),
            "declared_params": list(tool.get("params") or ()), "path_params": list(tool.get("path_params") or ()), "free_params": list(tool.get("free_params") or ()),
            "caller_role": caller_role, "task_id": task_id, "run_id": run_id, "letter_id": letter_id,
            "project": project, "status": "pending", "created_at": float(self.clock()), "decided_at": None, "result": None,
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

    def execute_approved(self, apr):
        spec = {"name": apr["tool"], "cwd": apr.get("cwd") or "", "env": apr.get("env") or {},
                "timeout_seconds": apr.get("timeout_seconds") or DEFAULT_TOOL_TIMEOUT,
                "needs_credentials": bool(apr.get("needs_credentials")), "outward": True}
        res = self._execute_proxied(
            spec, list(apr["command"]), call_id=apr.get("call_id") or self.next_call_id(),
            caller_role=apr.get("caller_role") or "user", task_id=apr.get("task_id"), run_id=apr.get("run_id"),
            letter_id=apr.get("letter_id"), project=apr.get("project"), mode_label="outward_approved", approval_id=apr["id"],
        )
        with file_lock(self.pending_lock, exclusive=True):
            data = self._load_pending_unlocked()
            if isinstance(rec := data.get(apr["id"]), dict):
                rec["status"] = "done" if res["returncode"] == 0 else "failed"
                rec["result"] = {"returncode": res["returncode"], "stdout_preview": _clip(res["stdout"], 2000),
                                 "stderr_preview": _clip(res["stderr"], 2000), "duration_ms": res["duration_ms"]}
                atomic_json(self.pending_path, data)
        return res

    def format_list(self):
        rows = self.list_tools()
        if not rows:
            return "当前没有已登记工具。"
        return "\n".join(
            f"- {t['name']}｜[{','.join(f for f in ('sandbox_ok', 'needs_credentials', 'outward') if t.get(f)) or '未声明(拒绝)'}]"
            f"｜命令：{' '.join(t['command'])}"
            + (f"｜参数：{','.join(t['params'])}" if t.get("params") else "")
            + (f"｜{t['description']}" if t.get("description") else "")
            for t in rows
        )
