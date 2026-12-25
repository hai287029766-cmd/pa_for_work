"""例行任务调度、时间表校验、命令原文回显与相同失败去重唤醒（R1 R3）。"""
import copy
import datetime as dt
import hashlib
import json
import logging
import math
import os
import re
import shutil
import signal
import stat
import subprocess
import threading
import time
import uuid
from pathlib import Path

from .backends import kill_pgid
from .board import record_health_event
from .config import get_setting
from .paths import BEIJING, atomic_json, file_lock, fmt_bj, has_forbidden_char, read_json, routines_path, routines_state_path, state_dir
from .permissions import is_under, protected_paths
from .resources import validate_gate, validate_mutex_groups, validate_mutex_mode, validate_on_conflict
from .tasks import TASK_BACKENDS, VALID_TASK_EFFORTS, VALID_TASK_TIERS, TaskError

CATCHUP_SECONDS, ECHO_CHUNK_LIMIT, MAX_FILE_BYTES = 30 * 60, 3500, 2 * 1024 * 1024
ROUTINE_RUN_RETENTION_SECONDS = 3 * 86400.0
OUTPUT_WAKE_FAIL_THRESHOLD = 3
DEFAULT_OUTPUT_BACKOFF_SECONDS = (300, 900, 3600)
_ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
_TEXT_ALLOWED_CC = frozenset({"\t", "\n"})
_VALID_WAKE = ("always", "output", "change", "never")
_VALID_DISPATCH = ("letter", "task")
_TASK_ONLY_FIELDS = ("backend", "tier", "model", "effort", "repo", "read_dirs")
_PROXY_ENV_KEYS = frozenset({
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
    "http_proxy", "https_proxy", "all_proxy",
})


class RoutineError(ValueError):
    """例行任务配置或管理错误。"""


def _is_int(v, lo, hi=None):
    return type(v) is int and v >= lo and (hi is None or v <= hi)


def _schedule_valid(sched):
    if not isinstance(sched, dict) or len(sched) != 1:
        return False
    kind, val = next(iter(sched.items()))
    if kind == "at":
        return isinstance(val, list) and bool(val) and all(isinstance(x, str) and re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", x) for x in val)
    if kind == "minutes":
        return isinstance(val, list) and bool(val) and all(_is_int(x, 0, 59) for x in val)
    return kind == "every_minutes" and _is_int(val, 1)


def schedule_text(sched):
    kind, val = next(iter(sched.items()))
    if kind == "at":
        return "每日 " + "、".join(sorted(set(val)))
    if kind == "minutes":
        return "每小时 " + "、".join(f":{m:02d}" for m in sorted(set(val)))
    return f"每 {val} 分钟"


def latest_slot(sched, minute):
    kind, val = next(iter(sched.items()))
    if kind == "every_minutes":
        return minute - ((minute + 8 * 60) % val)
    clk = dt.datetime.fromtimestamp(minute * 60, BEIJING)
    offsets, cur, period = (val, clk.minute, 60) if kind == "minutes" else ([int(s[:2]) * 60 + int(s[3:]) for s in val], clk.hour * 60 + clk.minute, 1440)
    return minute - min((cur - o) % period for o in offsets)


_MAX_EXPIRES_TS = dt.datetime(9999, 12, 30, 23, 59, 59, tzinfo=BEIJING).timestamp()


def parse_expires_at(val):
    """解析临时盯办到期时间（Unix epoch 秒、YYYY-MM-DD、YYYY-MM-DD HH:MM[:SS] 或 ISO-8601，无时区默认北京时间）。"""
    if isinstance(val, bool) or val is None:
        raise RoutineError("expires_at 须为有效的 Unix 时间戳或日期时间字符串")
    if isinstance(val, (int, float)):
        fval = float(val)
        if not math.isfinite(fval) or fval <= 0 or fval > _MAX_EXPIRES_TS:
            raise RoutineError("expires_at 时间戳须为合法正有限数值（且不超过 9999-12-30）")
        try:
            fmt_bj(fval)
        except (OverflowError, ValueError, OSError) as exc:
            raise RoutineError(f"expires_at 超出平台可表示范围：{val}") from exc
        return fval
    if not isinstance(val, str) or not (raw := val.strip()) or has_forbidden_char(raw):
        raise RoutineError("expires_at 格式无效")
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw):
        try:
            d = dt.date.fromisoformat(raw)
        except ValueError as exc:
            raise RoutineError(f"expires_at 日期无效：{raw}") from exc
        return dt.datetime(d.year, d.month, d.day, 23, 59, 59, tzinfo=BEIJING).timestamp()
    iso_s = raw.replace(" ", "T", 1)
    if iso_s.endswith(("Z", "z")):
        iso_s = iso_s[:-1] + "+00:00"
    iso_s = re.sub(r"\.(\d{1,5})(?=[+-]\d{2}:\d{2}|$)", lambda m: "." + m.group(1).ljust(6, "0"), iso_s)
    try:
        parsed = dt.datetime.fromisoformat(iso_s)
    except ValueError as exc:
        raise RoutineError(f"expires_at 时间格式无效：{raw}（示例：2026-12-26 18:00 或 2026-12-26）") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=BEIJING)
    ts = parsed.timestamp()
    if not math.isfinite(ts) or ts <= 0 or ts > _MAX_EXPIRES_TS:
        raise RoutineError(f"expires_at 超出允许范围：{raw}")
    try:
        fmt_bj(ts)
    except (OverflowError, ValueError, OSError) as exc:
        raise RoutineError(f"expires_at 超出平台可表示范围：{raw}") from exc
    return ts


def validate_row(row):
    if not isinstance(row, dict):
        raise RoutineError("例行任务须为 JSON 对象")
    ident = row.get("id")
    if not isinstance(ident, str) or not ident.strip():
        raise RoutineError("例行任务 id 须为非空字符串")
    if has_forbidden_char(ident) or ident.strip().lower() == "all" or not _ID_RE.fullmatch(ident):
        raise RoutineError(f"例行任务 id 无效或含非法字符：{ident!r}")

    def err(msg):
        raise RoutineError(f"例行任务 {ident}：{msg}")

    to_name, task, wake = row.get("to"), row.get("task"), row.get("wake", "always")
    if not isinstance(to_name, str) or not to_name.strip() or "\0" in to_name or has_forbidden_char(to_name):
        err("to 须填写有效角色名，且不含控制或不可见字符")
    if "enabled" in row and type(row["enabled"]) is not bool:
        err("enabled 须为布尔值")
    if not isinstance(task, str) or not task.strip() or "\0" in task or len(task) > 12000 or has_forbidden_char(task, allow_cc=_TEXT_ALLOWED_CC):
        err("task 须填写合法任务说明，最多 12000 字且不含控制或不可见字符")
    if not _schedule_valid(row.get("schedule")):
        err("schedule 须选 at、minutes 或 every_minutes，并填写有效时间")
    if (cmd := row.get("command")) is not None:
        if not (isinstance(cmd, list) and cmd and all(isinstance(a, str) for a in cmd) and cmd[0].strip()):
            err("command 须为非空字符串数组，首项为程序名")
        if any(has_forbidden_char(a, allow_cc=_TEXT_ALLOWED_CC) for a in cmd):
            err("command 含不可见或控制字符")
    if (cwd := row.get("cwd")) is not None and (not isinstance(cwd, str) or not cwd.strip() or has_forbidden_char(cwd) or not Path(cwd).expanduser().is_absolute()):
        err("cwd 须为合法绝对路径（支持 ~ 开头）")
    if wake not in _VALID_WAKE:
        err("wake 须为 always、output、change 或 never")
    if (ts := row.get("timeout_seconds")) is not None and not _is_int(ts, 1):
        err("timeout_seconds 须为正整数")
    if "strip_proxy" in row and type(row["strip_proxy"]) is not bool:
        err("strip_proxy 须为布尔值")
    extra_policy = {}
    if "output_backoff_seconds" in row and row["output_backoff_seconds"] is not None:
        bo = row["output_backoff_seconds"]
        if not (isinstance(bo, list) and len(bo) <= 10 and all(_is_int(x, 1, 86400) for x in bo)):
            err("output_backoff_seconds 须为不超过 10 项、每项 1–86400 的整数数组")
        extra_policy["output_backoff_seconds"] = list(bo)
    for lim_k in ("max_wakes_per_hour", "max_wakes_per_day"):
        if lim_k in row and row[lim_k] is not None:
            if not _is_int(row[lim_k], 0, 500):
                err(f"{lim_k} 须为 0–500 的整数")
            extra_policy[lim_k] = row[lim_k]
    if "mutex_groups" in row and row["mutex_groups"] is not None:
        try:
            extra_policy["mutex_groups"] = validate_mutex_groups(row["mutex_groups"])
        except ValueError as exc:
            err(str(exc))
    if "mutex_mode" in row and row["mutex_mode"] is not None:
        try:
            extra_policy["mutex_mode"] = validate_mutex_mode(row["mutex_mode"])
        except ValueError as exc:
            err(str(exc))
    if "on_conflict" in row and row["on_conflict"] is not None:
        try:
            extra_policy["on_conflict"] = validate_on_conflict(row["on_conflict"])
        except ValueError as exc:
            err(str(exc))
    if "max_defer_seconds" in row and row["max_defer_seconds"] is not None:
        if not _is_int(row["max_defer_seconds"], 0, 86400):
            err("max_defer_seconds 须为 0–86400 的整数")
        extra_policy["max_defer_seconds"] = row["max_defer_seconds"]
    if "gate" in row and row["gate"] is not None:
        try:
            extra_policy["gate"] = validate_gate(row["gate"])
        except ValueError as exc:
            err(str(exc))
    if "expires_at" in row and row["expires_at"] is not None:
        try:
            extra_policy["expires_at"] = parse_expires_at(row["expires_at"])
        except RoutineError as exc:
            err(str(exc))
    if "expire_notify" in row and row["expire_notify"] is not None:
        if type(row["expire_notify"]) is not bool:
            err("expire_notify 须为布尔值")
        if row["expire_notify"]:
            extra_policy["expire_notify"] = True
    if "needs_owner" in row and row["needs_owner"] is not None:
        if type(row["needs_owner"]) is not bool:
            err("needs_owner 须为布尔值")
        if row["needs_owner"]:
            extra_policy["needs_owner"] = True
    dispatch = row.get("dispatch", "letter")
    if dispatch is None:
        dispatch = "letter"
    if not isinstance(dispatch, str) or dispatch.strip().lower() not in _VALID_DISPATCH:
        err("dispatch 须为 letter 或 task")
    dispatch = dispatch.strip().lower()
    if dispatch != "task":
        for fk in _TASK_ONLY_FIELDS:
            if row.get(fk) is not None:
                err("backend/tier/model/effort/repo/read_dirs 仅在 dispatch='task' 时可用")
    else:
        extra_policy["dispatch"] = "task"
        if (rb := row.get("backend")) is not None:
            if not isinstance(rb, str) or rb.strip().lower() not in TASK_BACKENDS:
                err("backend 须为：" + "、".join(TASK_BACKENDS))
            extra_policy["backend"] = rb.strip().lower()
        if (rtier := row.get("tier")) is not None:
            if not isinstance(rtier, str) or rtier.strip().lower() not in VALID_TASK_TIERS:
                err("tier 须为：" + "、".join(VALID_TASK_TIERS))
            extra_policy["tier"] = rtier.strip().lower()
        if (rmodel := row.get("model")) is not None:
            if not isinstance(rmodel, str) or not rmodel.strip() or has_forbidden_char(rmodel) or len(rmodel.strip()) > 120:
                err("model 须为合法非空字符串（最多 120 字）")
            extra_policy["model"] = rmodel.strip()
        if (reff := row.get("effort")) is not None:
            if not isinstance(reff, str) or reff.strip().lower() not in VALID_TASK_EFFORTS:
                err("effort 须为：" + "、".join(VALID_TASK_EFFORTS))
            extra_policy["effort"] = reff.strip().lower()
        if extra_policy.get("backend") in ("claude", "deepseek") and extra_policy.get("effort") == "xhigh":
            err(f"底座 {extra_policy['backend']} 不支持 effort=xhigh")
        if extra_policy.get("backend") in ("codex", "gemini", "claude") and extra_policy.get("effort") == "max":
            err(f"底座 {extra_policy['backend']} 不支持 effort=max")
        if (rrepo := row.get("repo")) is not None:
            if not isinstance(rrepo, str) or has_forbidden_char(rrepo):
                err("repo 须为合法绝对路径")
            rs = rrepo.strip()
            try:
                repo_abs = bool(rs and (rs.startswith("/") or rs == "~" or rs.startswith("~/")) and Path(rs).expanduser().is_absolute())
            except (RuntimeError, OSError, ValueError):
                repo_abs = False
            if not repo_abs:
                err("repo 须为合法绝对路径（支持 ~/ 开头）")
            extra_policy["repo"] = rs
        if (rdirs := row.get("read_dirs")) is not None:
            if not isinstance(rdirs, list) or len(rdirs) > 20:
                err("read_dirs 须为不超过 20 项的目录路径数组")
            norm_rdirs = []
            for item_rd in rdirs:
                if not isinstance(item_rd, str) or has_forbidden_char(item_rd):
                    err("read_dirs 每项须为不含控制字符的路径字符串")
                ds = item_rd.strip()
                try:
                    d_abs = bool(ds and (ds.startswith("/") or ds == "~" or ds.startswith("~/")) and Path(ds).expanduser().is_absolute())
                except (RuntimeError, OSError, ValueError):
                    d_abs = False
                if not d_abs:
                    err("read_dirs 每项须为合法绝对路径（支持 ~/ 开头）")
                norm_rdirs.append(ds)
            extra_policy["read_dirs"] = norm_rdirs
    if (rproj := row.get("project")) is not None:
        if not isinstance(rproj, str) or not rproj.strip() or has_forbidden_char(rproj) or "/" in rproj or "\\" in rproj or ".." in rproj or len(rproj.strip()) > 64:
            err("project 须为合法非空项目标识（不含路径分隔符或 ..，最多 64 字）")
        extra_policy["project"] = rproj.strip()
    if (rtitle := row.get("title")) is not None:
        if not isinstance(rtitle, str) or not rtitle.strip() or has_forbidden_char(rtitle) or len(rtitle.strip()) > 80:
            err("title 须为合法非空字符串（最多 80 字）")
        extra_policy["title"] = rtitle.strip()
    return {
        "id": ident, "to": to_name.strip(), "enabled": bool(row.get("enabled", False)),
        "schedule": copy.deepcopy(row["schedule"]), "task": task, "wake": wake,
        **({"command": list(cmd)} if cmd is not None else {}),
        **({"cwd": cwd} if cwd is not None else {}),
        **({"timeout_seconds": ts} if ts is not None else {}),
        **({"strip_proxy": True} if row.get("strip_proxy") else {}),
        **extra_policy,
    }


def _validate_task_role_compat(item, ro, *, op_label="配置"):
    if item.get("dispatch") != "task" or ro is None:
        return
    if ro.get("read_only"):
        raise RoutineError(f"例行任务 {item['id']}：只读角色「{item['to']}」仅支持 dispatch='letter'，不允许{op_label} dispatch='task'")
    eff_b = item.get("backend") or ro.get("backend")
    eff_e = item.get("effort")
    if eff_b in ("claude", "deepseek") and eff_e == "xhigh":
        raise RoutineError(f"例行任务 {item['id']}：底座 {eff_b} 不支持 effort=xhigh")
    if eff_b in ("codex", "gemini", "claude") and eff_e == "max":
        raise RoutineError(f"例行任务 {item['id']}：底座 {eff_b} 不支持 effort=max")


def validate_config_data(value, *, roles=None):
    rows = value.get("routines") if isinstance(value, dict) else value
    if not isinstance(rows, list):
        raise RoutineError("例行配置须为数组，或含 routines 数组的对象")
    seen, out = set(), []
    for raw in rows:
        item = validate_row(raw)
        if item["id"] in seen:
            raise RoutineError(f"例行任务 id 重复：{item['id']}")
        seen.add(item["id"])
        if roles is not None and (ro := roles.get_role(item["to"])) is None:
            raise RoutineError(f"例行任务 {item['id']} 的目标角色不存在：{item['to']}")
        if roles is not None:
            _validate_task_role_compat(item, ro, op_label="配置")
        out.append(item)
    return out


def format_command_echo(operation, rows, *, limit=ECHO_CHUNK_LIMIT):
    if not rows:
        return []
    hint = "未写入" if operation == "install" else "未启用"
    op_lbl = "安装例行配置（写入后默认停用）" if operation == "install" else "启用例行任务"
    hdr = f"【内核回显】dudu-core 将要在本机执行以下命令（沙箱外）（当前操作：{op_lbl}，触发时间为北京时间）："
    parts = []
    for r in rows:
        body = json.dumps({
            "id": r["id"], "to": r["to"], "schedule": schedule_text(r["schedule"]),
            "cwd": r.get("cwd"), "wake": r.get("wake", "always"), "command": r["command"],
            **({"dispatch": "task",
                **({"tier": r.get("tier") or "light"} if (r.get("tier") or not (r.get("model") or r.get("effort"))) else {}),
                **{k: r[k] for k in ("backend", "model", "effort", "repo", "read_dirs") if r.get(k) is not None}}
               if r.get("dispatch") == "task" else {}),
            **({"expires_at": fmt_bj(r["expires_at"])} if r.get("expires_at") is not None else {}),
        }, ensure_ascii=False, indent=2)
        fence = "`" * max(3, max((len(m.group(0)) for m in re.finditer(r"`+", body)), default=0) + 1)
        msg = f"{hdr}\n\n{fence}json\n{body}\n{fence}\n如不同意，可停用：dudu routines disable {r['id']}"
        if len(msg) > limit:
            raise RoutineError(f"例行命令过长，无法完整回显，{hint}")
        parts.append(msg)
    return parts


def _command_env(row=None, *, envelope_path=None):
    drop_proxy = bool((row or {}).get("strip_proxy")) or str((row or {}).get("id") or "").startswith("perception-")
    env = {
        k: v for k, v in os.environ.items()
        if not any(s in k.upper() for s in ("KEY", "PASSWORD", "SECRET", "TOKEN"))
        and k not in ("DUDU_ROLE", "DUDU_TOKEN")
        and (not drop_proxy or k not in _PROXY_ENV_KEYS)
    }
    if envelope_path is not None:
        env["DUDU_ROUTINE_ENVELOPE"] = str(envelope_path)
    return env


def _capture_files(out_path, err_path):
    dig, out_dig, tail, has_out = hashlib.sha256(), hashlib.sha256(), b"", False
    for idx, p in enumerate((out_path, err_path)):
        if not p.is_file():
            continue
        if idx == 0 and p.stat().st_size > 0:
            has_out = True
        with p.open("rb") as fh:
            while chunk := fh.read(65536):
                dig.update(chunk)
                if idx == 0:
                    out_dig.update(chunk)
                tail = (tail + chunk)[-16000:]
    return has_out, dig.hexdigest(), (out_dig.hexdigest() if has_out else None), tail.decode("utf-8", errors="replace")[-4000:]


def _sig_obj(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def _exec_signature(row):
    return _sig_obj({
        "command": list(row.get("command") or ()) if row.get("command") is not None else None,
        "cwd": str(row.get("cwd") or ""),
        "wake": str(row.get("wake") or "always"),
        "dispatch": str(row.get("dispatch") or "letter"),
    })


def _schedule_signature(row):
    return _sig_obj(row.get("schedule") or {})


def _resource_signature(row):
    return _sig_obj({
        "mutex_groups": list(row.get("mutex_groups") or ()),
        "mutex_mode": str(row.get("mutex_mode") or "exclusive"),
        "on_conflict": str(row.get("on_conflict") or "defer"),
        "gate": row.get("gate") or {},
    })


def _clear_output_dedup(rt):
    for k in ("last_woken_output_digest", "last_woken_output_at", "same_output_streak"):
        rt.pop(k, None)


def _clear_breaker_state(rt):
    for k in ("circuit_open_until", "circuit_episode_active"):
        rt.pop(k, None)


def _clear_defer_state(rt):
    for k in ("deferred_since", "deferred_slot", "deferred_reason"):
        rt.pop(k, None)


class RoutineManager:
    def __init__(self, state_base=None, *, roles, mailbox, feishu, tasks=None, config_override=None,
                 wall_clock=time.time, on_wake=None, resources=None):
        self.base, self.roles, self.mailbox, self.feishu, self.tasks = state_dir(state_base), roles, mailbox, feishu, tasks
        self.config_override, self.wall_clock, self.on_wake = config_override, wall_clock, on_wake
        self.resources = resources
        self.path, self.state_path = routines_path(self.base), routines_state_path(self.base)
        self.lock_path, self.runs_dir = self.base / "routines.lock", self.base / "routine-runs"
        self._active_lock, self._active_cmds, self._last_scan_minute = threading.Lock(), {}, None
        self._resource_dirty = False
        self._has_deferred_cache = True
        self._last_deferred_scan_ts = 0.0

    def notify_resource_released(self):
        self._resource_dirty = True
        self._wake()

    def _has_deferred_unlocked(self):
        return bool(self._has_deferred_cache)

    def _wake(self):
        if callable(self.on_wake):
            try:
                self.on_wake()
            except Exception:
                pass

    def _load_rows_unlocked(self):
        return validate_config_data(read_json(self.path, [])) if self.path.is_file() else []

    def _load_state_unlocked(self):
        st = read_json(self.state_path, {})
        st = st if isinstance(st, dict) else {}
        if not isinstance(st.get("routines"), dict):
            st["routines"] = {}
        return st

    def _read_install_file(self, file_path):
        if not isinstance(file_path, str) or not file_path.strip() or "\0" in file_path:
            raise RoutineError("例行配置文件路径无效")
        raw = Path(file_path.strip()).expanduser()
        if raw.is_symlink():
            raise RoutineError("不允许通过符号链接读取例行配置文件")
        try:
            target = raw.resolve(strict=True)
        except OSError as exc:
            raise RoutineError(f"无法访问例行配置文件：{exc}") from exc
        _, read_denied = protected_paths(state_base=self.base, config_override=self.config_override)
        if is_under(target, read_denied):
            raise RoutineError("不允许从受保护目录读取例行配置文件")
        try:
            info = target.stat()
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE_BYTES:
                raise RoutineError("例行配置须为大小合规的普通文件")
            return target, json.loads(target.read_text(encoding="utf-8-sig"))
        except RoutineError:
            raise
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            raise RoutineError(f"例行配置文件不是合法 JSON：{exc}") from exc

    def _echo_commands(self, operation, rows):
        if not (cmd_rows := [r for r in rows if r.get("command")]):
            return []
        if not bool(get_setting("routines.echo_commands", False, path=self.config_override)):
            for r in cmd_rows:
                logging.info(
                    "例行命令操作（未私聊回显）：op=%s id=%s to=%s cwd=%s command=%s",
                    operation, r["id"], r["to"], r.get("cwd"), r["command"],
                )
            return []
        try:
            self.feishu.send_echo_parts(uuid.uuid4().hex[:20], format_command_echo(operation, cmd_rows), operation=operation)
        except RuntimeError as exc:
            raise RoutineError(str(exc)) from exc
        return [r["id"] for r in cmd_rows]

    def list_routines(self):
        with file_lock(self.lock_path, exclusive=False):
            if not self.path.is_file():
                return [], {}
            return self._load_rows_unlocked(), copy.deepcopy(self._load_state_unlocked().get("routines") or {})

    def list_text(self):
        rows, rt = self.list_routines()
        if not rows:
            return "当前没有配置例行任务。"
        return "\n".join([
            "例行任务（北京时间）：",
            *(f"- {r['id']}｜{r['to']}｜{schedule_text(r['schedule'])}{'｜命令' if r.get('command') else '｜投信'}"
              f"{('｜并行任务(' + tier_lbl + ')' if (tier_lbl := r.get('tier') or ('' if (r.get('model') or r.get('effort')) else 'light')) else '｜并行任务') if r.get('dispatch') == 'task' else ''}"
              f"｜{'启用' if r['enabled'] else '停用'}｜上次：{fmt_bj(rt.get(r['id'], {}).get('last_run'), empty='暂无')}｜结果：{rt.get(r['id'], {}).get('result') or '未运行'}"
              for r in rows),
        ])

    def install_data(self, value):
        with file_lock(self.lock_path, exclusive=True):
            rows = validate_config_data(value, roles=self.roles)
            for r in rows:
                r["enabled"] = False
            echoed = self._echo_commands("install", rows)
            atomic_json(self.path, rows)
            self._last_scan_minute = None
            return {"path": str(self.path), "count": len(rows), "ids": [r["id"] for r in rows], "echoed": echoed, "enabled": False}

    def install_file(self, file_path):
        target, data = self._read_install_file(file_path)
        return {**self.install_data(data), "source": str(target)}

    def upsert_row(self, value, *, enable=None, reset_state=False):
        with file_lock(self.lock_path, exclusive=True):
            item = validate_row(value)
            if self.roles is not None and (ro := self.roles.get_role(item["to"])) is None:
                raise RoutineError(f"例行任务 {item['id']}：目标角色「{item['to']}」不存在")
            if self.roles is not None:
                _validate_task_role_compat(item, ro, op_label="配置")
            rows = self._load_rows_unlocked() if self.path.is_file() else []
            idx = next((i for i, r in enumerate(rows) if r["id"] == item["id"]), None)
            old_row = copy.deepcopy(rows[idx]) if idx is not None else None
            prev_enabled = bool(old_row.get("enabled", False)) if old_row is not None else False
            item["enabled"] = bool(value.get("enabled", prev_enabled if old_row is not None else False)) if enable is None else bool(enable)
            op_echo = "enable" if item["enabled"] else "install"
            echoed = self._echo_commands(op_echo, [item]) if (item.get("command") and (item["enabled"] or idx is None or item != old_row)) else []
            st = self._load_state_unlocked()
            st_ch = False
            rt = st["routines"].get(item["id"])
            if old_row is not None and isinstance(rt, dict):
                if not rt.get("exec_sig"):
                    rt["exec_sig"] = _exec_signature(old_row)
                    st_ch = True
                if not rt.get("sched_sig"):
                    rt["sched_sig"] = _schedule_signature(old_row)
                    st_ch = True
                if not rt.get("res_sig"):
                    rt["res_sig"] = _resource_signature(old_row)
                    st_ch = True
                if not rt.get("version"):
                    rt["version"] = _sig_obj(old_row)
                    st_ch = True
            if reset_state and isinstance(rt, dict):
                for k in ("failing", "fail_streak", "last_failed_digest", "last_woken_failed_digest", "wake_history"):
                    rt.pop(k, None)
                _clear_output_dedup(rt)
                _clear_breaker_state(rt)
                _clear_defer_state(rt)
                rt["version"] = _sig_obj(item)
                rt["exec_sig"] = _exec_signature(item)
                rt["sched_sig"] = _schedule_signature(item)
                rt["res_sig"] = _resource_signature(item)
                if rt.get("phase") == "deferred":
                    rt["phase"] = "idle"
                    rt["result"] = "已显式重置熔断与错峰状态"
                    if self.resources is not None:
                        self.resources.cancel_wait(f"routine:{item['id']}")
                st_ch = True
            if st_ch:
                atomic_json(self.state_path, st)
            if idx is None:
                rows.append(item)
            else:
                rows[idx] = item
            atomic_json(self.path, rows)
            if item["enabled"]:
                self._last_scan_minute = None
            return {"path": str(self.path), "routine": copy.deepcopy(item), "created": idx is None, "echoed": echoed}

    def upsert_file(self, file_path, *, enable=None, reset_state=False):
        target, data = self._read_install_file(file_path)
        if isinstance(data, dict) and "routines" not in data:
            row = data
        else:
            items = data.get("routines") if isinstance(data, dict) else data
            if not isinstance(items, list) or len(items) != 1:
                raise RoutineError("routines upsert 仅允许写入单条例行任务")
            row = items[0]
        return {**self.upsert_row(row, enable=enable, reset_state=reset_state), "source": str(target)}

    def remove_row(self, ident, *, missing_ok=False):
        if not isinstance(ident, str) or not (tid := ident.strip()) or tid.lower() == "all":
            raise RoutineError("请提供单个例行任务 id")
        with file_lock(self.lock_path, exclusive=True):
            rows = self._load_rows_unlocked() if self.path.is_file() else []
            idx = next((i for i, r in enumerate(rows) if r["id"] == tid), None)
            if idx is None:
                if missing_ok:
                    return {"id": tid, "removed": False}
                raise RoutineError(f"未找到例行任务：{tid}")
            removed = rows.pop(idx)
            atomic_json(self.path, rows)
            if self.resources is not None:
                self.resources.cancel_wait(f"routine:{tid}")
            st = self._load_state_unlocked()
            if isinstance(rt := st["routines"].get(tid), dict) and rt.get("phase") == "deferred":
                _clear_defer_state(rt)
                rt.update(phase="skipped", result="例行任务已移除，取消错峰排队")
                atomic_json(self.state_path, st)
            return {"id": tid, "removed": True, "routine": removed}

    def set_enabled(self, ident, enabled):
        if not isinstance(ident, str) or not (tid := ident.strip()):
            raise RoutineError("请提供例行任务 id 或 all")
        with file_lock(self.lock_path, exclusive=True):
            rows = self._load_rows_unlocked() if self.path.is_file() else []
            targets = rows if tid == "all" else [r for r in rows if r["id"] == tid]
            if not targets:
                raise RoutineError("当前没有配置例行任务" if tid == "all" else f"未找到例行任务：{tid}")
            changing = [r for r in targets if r["enabled"] != bool(enabled)]
            if enabled and self.roles is not None:
                for r in changing:
                    if r.get("dispatch") == "task":
                        _validate_task_role_compat(r, self.roles.get_role(r["to"]), op_label="启用")
            echoed = self._echo_commands("enable", changing) if (enabled and changing) else []
            for r in changing:
                r["enabled"] = bool(enabled)
            if changing:
                atomic_json(self.path, rows)
            if not enabled:
                st = self._load_state_unlocked()
                st_ch = False
                for r in targets:
                    if self.resources is not None:
                        self.resources.cancel_wait(f"routine:{r['id']}")
                    rt = st["routines"].get(r["id"])
                    if isinstance(rt, dict) and rt.get("phase") == "deferred":
                        _clear_defer_state(rt)
                        rt.update(phase="skipped", result="例行任务已停用，取消错峰排队")
                        st_ch = True
                if st_ch:
                    atomic_json(self.state_path, st)
            if enabled:
                self._last_scan_minute = None
            return {"ids": [r["id"] for r in targets], "changed": [r["id"] for r in changing], "echoed": echoed}

    def _record_wake(self, rt, now_ts, *, is_probe=False, probe_gap=None):
        if is_probe:
            if probe_gap is not None and probe_gap > 0:
                rt["circuit_open_until"] = float(now_ts) + float(probe_gap)
            rt["last_probe_at"] = float(now_ts)
            rt["last_woken_at"] = float(now_ts)
            return
        hist = [float(t) for t in (rt.get("wake_history") or ()) if isinstance(t, (int, float)) and not isinstance(t, bool) and 0.0 <= (now_ts - float(t)) < 86400.0]
        hist.append(float(now_ts))
        rt["wake_history"] = hist[-1000:]
        rt["last_woken_at"] = float(now_ts)

    def _send_breaker_alert(self, row, cnt_1h, cnt_24h, max_h, max_d, cooldown_s, now_ts):
        lead = self.roles.get_lead() if hasattr(self.roles, "get_lead") else None
        lead_name = lead["name"] if isinstance(lead, dict) and lead.get("name") else row["to"]
        msg = (
            f"【例行唤醒熔断告警】例行任务「{row['id']}」（目标角色：{row['to']}）"
            f"过去 1 小时已唤醒 {cnt_1h} 次（上限 {max_h}），24 小时已唤醒 {cnt_24h} 次（上限 {max_d}）。"
            f"已自动降频熔断（冷却 {int(cooldown_s)} 秒至 {fmt_bj(now_ts + cooldown_s)}），期间仅保留到期兜底探测。"
        )
        try:
            self.mailbox.enqueue(
                lead_name, msg, sender="system", kind="notice",
                priority="high", supersede_key=f"routine-breaker:{row['id']}", title=f"例行熔断：{row['id']}",
            )
            self._wake()
        except Exception as exc:
            logging.warning("例行熔断告警投递失败（%s）：%s", row["id"], exc)
        try:
            record_health_event(
                self.base, role=row["to"], project=None, kind="routine_circuit_breaker", level="alert",
                message=f"例行任务 {row['id']} 触发唤醒熔断（1h={cnt_1h}/{max_h}，24h={cnt_24h}/{max_d}），已冷却 {int(cooldown_s)}s",
                timestamp=float(now_ts),
            )
        except Exception as exc:
            logging.warning("记录例行熔断健康事件失败（%s）：%s", row["id"], exc)

    def _allow_wake_under_breaker(self, row, rt, now_ts):
        hist = [float(t) for t in (rt.get("wake_history") or ()) if isinstance(t, (int, float)) and not isinstance(t, bool) and 0.0 <= (now_ts - float(t)) < 86400.0]
        rt["wake_history"] = hist
        max_h = int(row["max_wakes_per_hour"]) if "max_wakes_per_hour" in row else int(get_setting("routines.max_wakes_per_hour", 15, path=self.config_override) or 0)
        max_d = int(row["max_wakes_per_day"]) if "max_wakes_per_day" in row else int(get_setting("routines.max_wakes_per_day", 120, path=self.config_override) or 0)
        cooldown_s = float(get_setting("routines.breaker_cooldown_seconds", 3600, path=self.config_override) or 3600)
        probe_gap = cooldown_s
        if max_h > 0:
            probe_gap = max(probe_gap, float(math.ceil(3600.0 / max_h)))
        if max_d > 0:
            probe_gap = max(probe_gap, float(math.ceil(86400.0 / max_d)))
        open_until = float(rt.get("circuit_open_until") or 0.0)
        if open_until > 0.0:
            if (open_until - now_ts) > probe_gap:
                open_until = now_ts + probe_gap
                rt["circuit_open_until"] = open_until
            if now_ts < open_until:
                return False, False, 0.0, f"触发唤醒熔断降频中（冷却至 {fmt_bj(open_until)}）"
        cnt_1h = sum(1 for t in hist if 0.0 <= (now_ts - t) < 3600.0)
        cnt_24h = len(hist)
        over_limit = (max_h > 0 and cnt_1h >= max_h) or (max_d > 0 and cnt_24h >= max_d)
        if not over_limit:
            _clear_breaker_state(rt)
            return True, False, 0.0, ""
        if rt.get("circuit_episode_active"):
            return True, True, probe_gap, ""
        rt["circuit_open_until"] = now_ts + probe_gap
        rt["circuit_episode_active"] = True
        rt["circuit_tripped_count"] = int(rt.get("circuit_tripped_count") or 0) + 1
        self._send_breaker_alert(row, cnt_1h, cnt_24h, max_h, max_d, probe_gap, now_ts)
        return False, False, 0.0, f"触发唤醒熔断（1h={cnt_1h}/{max_h}，24h={cnt_24h}/{max_d}），已降频并告警主理"

    def _enqueue_routine_letter(self, row, attempt, *, evidence=None, envelope=None, envelope_error=""):
        from .envelope import append_daily_event, classify_envelope_route, make_safe_envelope, validate_envelope
        role_obj = self.roles.get_role(row["to"])
        if role_obj is None:
            logging.warning("例行任务 %s 跳过：角色 %s 不存在", row["id"], row["to"])
            return False, "，角色不存在", False
        code = evidence.get("returncode") if isinstance(evidence, dict) else 0
        st_raw = evidence.get("status_label") if isinstance(evidence, dict) else ""
        failed_exec = isinstance(evidence, dict) and (code not in (None, 0) or st_raw == "命令超时")
        forced_st = ("timeout" if (st_raw == "命令超时" or code == 124) else "failed") if failed_exec else "ok"
        valid_env, _err = validate_envelope(envelope)
        if valid_env is None:
            sum_txt = (
                f"例行 {row['id']} 退出码 {code}"
                + (f"（信封非法：{_err or envelope_error}）" if (envelope is not None or envelope_error) else "")
                if evidence is not None
                else f"例行 {row['id']} 到点触发"
            )
            valid_env = make_safe_envelope(
                status=forced_st,
                needs_lead=True,
                needs_owner=bool(row.get("needs_owner", False)),
                summary=sum_txt,
                refs=[f"routine:{row['id']}:{attempt}"],
                fallback_summary=f"例行 {row['id']} 结束",
            )
        elif failed_exec:
            valid_env = make_safe_envelope(
                status=forced_st,
                needs_lead=True,
                needs_owner=bool(valid_env.get("needs_owner") or row.get("needs_owner", False)),
                summary=f"例行 {row['id']} 失败（{st_raw or f'退出码 {code}'}）：{valid_env['summary']}",
                refs=[*(valid_env.get("refs") or ()), f"routine:{row['id']}:{attempt}"],
                fallback_summary=f"例行 {row['id']} 执行失败",
            )
        elif bool(row.get("needs_owner", False)) and not valid_env.get("needs_owner"):
            valid_env = {**valid_env, "needs_owner": True}
        eff_lane = None
        eff_prio = None
        if role_obj.get("lead"):
            route = classify_envelope_route(valid_env)
            if not failed_exec and not bool(row.get("needs_owner", False)) and route == "digest_only":
                lead_dir = self.roles.role_files(role_obj)[0].parent
                append_daily_event(
                    self.base, lead_dir,
                    source=f"routine:{row['id']}",
                    status=valid_env["status"], summary=valid_env["summary"], todo="无", refs=valid_env.get("refs") or (),
                    ts=float(self.wall_clock()),
                )
                logging.info("例行脚本按信封静默记账（未唤醒主理）：id=%s，attempt=%s", row["id"], attempt)
                return False, "，已按信封静默记账（未唤醒主理）", True
            eff_lane = "fg" if route == "fg" else "bg"
            eff_prio = "high" if route == "fg" else None
        body = f"【例行任务：{row['id']}】\n{row['task']}"
        if evidence is not None:
            body += f"\n\n命令退出码：{evidence.get('returncode')}"
            if out := (evidence.get("output") or "").strip():
                body += f"\n命令输出：\n{out}"
        enq = self.mailbox.enqueue(
            row["to"], body, sender="routine", kind="routine",
            project=row.get("project"), title=row.get("title"),
            priority=eff_prio, lane=eff_lane, envelope=valid_env,
            event_key=f"routine:{row['id']}:{attempt}", supersede_key=f"routine:{row['id']}",
        )
        if enq is not None:
            self._wake()
            return True, "", False
        return False, "，重复事件未入箱", False

    def _dispatch_routine_task(self, row, rt, attempt, *, evidence=None):
        if self.tasks is None:
            logging.warning("例行任务 %s 跳过并行派发：tasks 存储未初始化", row["id"])
            return False, "，任务存储未初始化"
        role_obj = self.roles.get_role(row["to"])
        if role_obj is None:
            return False, "，目标角色不存在"
        if role_obj.get("read_only"):
            return False, "，只读角色不支持并行任务派发"
        if str(rt.get("last_dispatched_attempt") or "") == str(attempt):
            return False, "，同批次例行任务已派发"
        if self.tasks.list_tasks(statuses=("queued", "running"), routine_id=row["id"]):
            return False, "，上轮例行任务仍在运行，未重复派发"
        body = f"【例行并行任务：{row['id']}】\n{row['task']}"
        if evidence is not None:
            body += f"\n\n命令退出码：{evidence.get('returncode')}"
            if out := (evidence.get("output") or "").strip():
                body += f"\n命令输出：\n{out}"
        body += (
            "\n\n【结构化收尾要求】任务结束前必须显式调用 `dudu task finish` 填写回执信封（系统只看信封字段路由，不从正文猜）：\n"
            "- 无异常、无需主理处理且无需老板知悉：`dudu task finish --status ok --needs-lead false --needs-owner false --summary \"一句话结论\"`（仅记账，不唤醒主理）；\n"
            "- 需要主理判断/编排：`--status ok|failed|timeout|blocked --needs-lead true --needs-owner false --summary \"一句话结论\"`；\n"
            "- 需要老板拍板或知悉：`--status ok --needs-lead false --needs-owner true --summary \"一句话结论\"`。\n"
            + ("（本例行配置了 needs_owner=true：只要发现需提醒老板的事项，调用 `dudu task finish` 时请传 `--needs-owner true`。）\n" if bool(row.get("needs_owner", False)) else "")
            + "若未调用收尾命令就结束，系统会默认按 `needs_lead=true` 交主理复核。"
        )
        rb = str(row.get("backend") or "").strip().lower()
        if not rb:
            role_bk = str(role_obj.get("backend") or "").strip().lower()
            rb = role_bk if role_bk in TASK_BACKENDS else "gemini"
        lead = self.roles.get_lead() if hasattr(self.roles, "get_lead") else None
        report_to = None if role_obj.get("lead") else (lead["name"] if isinstance(lead, dict) and lead.get("name") else None)
        extra_res = {}
        if not row.get("command"):
            if row.get("mutex_groups"):
                extra_res["mutex_groups"] = list(row["mutex_groups"])
                extra_res["mutex_mode"] = row.get("mutex_mode", "exclusive")
            if row.get("gate"):
                extra_res["gate"] = dict(row["gate"])
        try:
            t = self.tasks.create(
                owner_role=row["to"], backend=rb, text=body,
                batch_id=f"routine:{row['id']}:{attempt}", report_to=report_to,
                repo=row.get("repo"), read_dirs=row.get("read_dirs"),
                project=row.get("project"), title=row.get("title") or f"例行：{row['id']}",
                tier=row.get("tier") or ("" if (row.get("model") or row.get("effort")) else "light"),
                model=row.get("model") or "", effort=row.get("effort") or "",
                routine_id=row["id"], routine_attempt=str(attempt), silent_no_reply=True,
                **extra_res,
            )
        except TaskError as exc:
            logging.warning("例行任务 %s 创建并行任务失败：%s", row["id"], exc)
            try:
                record_health_event(
                    self.base, role=row["to"], project=row.get("project"),
                    kind="routine_task_failed", level="alert",
                    message=f"例行任务 {row['id']} 创建并行任务失败：{exc}",
                    timestamp=float(self.wall_clock()),
                )
            except Exception:
                pass
            return False, f"，创建并行任务失败：{exc}"
        rt["last_dispatched_attempt"] = str(attempt)
        rt["last_task_id"] = t["id"]
        self._wake()
        return True, f"，已派并行任务 {t['id']}"

    def _dispatch_routine_wake(self, row, rt, attempt, *, evidence=None, envelope=None, envelope_error=""):
        if row.get("dispatch") == "task":
            ok, note = self._dispatch_routine_task(row, rt, attempt, evidence=evidence)
            return ok, note, False
        return self._enqueue_routine_letter(row, attempt, evidence=evidence, envelope=envelope, envelope_error=envelope_error)

    def _try_wake(self, row, rt, attempt, now_ts, *, code, output, status_label="", envelope=None, envelope_error=""):
        if self.roles.get_role(row["to"]) is None:
            return False, "，目标角色不存在", False
        failed_exec = (code not in (None, 0) or status_label == "命令超时")
        if not failed_exec and row.get("dispatch") != "task" and not bool(row.get("needs_owner", False)) and envelope is not None:
            from .envelope import classify_envelope_route, validate_envelope
            v_env, _ = validate_envelope(envelope)
            ro_chk = self.roles.get_role(row["to"])
            if v_env is not None and ro_chk is not None and ro_chk.get("lead") and classify_envelope_route(v_env) == "digest_only":
                _, note, digest_only = self._enqueue_routine_letter(
                    row, attempt, evidence={"returncode": code, "output": output, "status_label": status_label},
                    envelope=v_env, envelope_error=envelope_error,
                )
                return False, note, digest_only
        ok_brk, is_probe, probe_gap, brk_msg = self._allow_wake_under_breaker(row, rt, now_ts)
        if not ok_brk:
            return False, f"，{brk_msg}", False
        ok, note, digest_only = self._dispatch_routine_wake(
            row, rt, attempt,
            evidence={"returncode": code, "output": output, "status_label": status_label},
            envelope=envelope, envelope_error=envelope_error,
        )
        if not ok:
            return False, note, digest_only
        self._record_wake(rt, now_ts, is_probe=is_probe, probe_gap=probe_gap)
        return True, note, digest_only

    def _finalize_command(self, row, attempt, code, status, *, has_stdout, digest, stdout_digest=None, output="", envelope=None, envelope_error=""):
        with file_lock(self.lock_path, exclusive=True):
            st = self._load_state_unlocked()
            rt = st["routines"].get(row["id"], {})
            if rt.get("attempt") != attempt or rt.get("phase") != "running":
                return
            now_ts = float(self.wall_clock())
            row_ver = _sig_obj(row)
            if rt.get("version") and rt.get("version") != row_ver:
                rt.update(phase="done", result=f"{status}（配置已变更，忽略旧版本结果与唤醒）", returncode=code, woke=False, finished_at=now_ts)
                atomic_json(self.state_path, st)
                return
            wake, prev_dig = row.get("wake", "always"), rt.get("output_digest", hashlib.sha256(b"").hexdigest())
            was_fail, woke, digest_only = bool(rt.get("failing")), False, False
            raw_status_label = status
            if code is not None and code != 0:
                streak = int(rt.get("fail_streak") or 0) + 1
                rt["failing"] = True
                rt["fail_streak"] = streak
                if digest is not None:
                    rt["last_failed_digest"] = digest
                if wake == "output":
                    if streak < OUTPUT_WAKE_FAIL_THRESHOLD:
                        status += f"，输出型轮询瞬时失败（连续 {streak}/{OUTPUT_WAKE_FAIL_THRESHOLD} 次），暂不唤醒"
                    elif digest is not None and digest == rt.get("last_woken_failed_digest"):
                        status += "，与上次失败输出相同，未重复唤醒"
                    else:
                        woke, note, _ = self._try_wake(row, rt, attempt, now_ts, code=code, output=output, status_label=raw_status_label, envelope=envelope, envelope_error=envelope_error)
                        status += note
                        if woke and digest is not None:
                            rt["last_woken_failed_digest"] = digest
                elif wake != "never":
                    same_fail = was_fail and digest is not None and digest == rt.get("last_woken_failed_digest")
                    if same_fail:
                        status += "，与上次失败输出相同，未重复唤醒"
                    else:
                        woke, note, _ = self._try_wake(row, rt, attempt, now_ts, code=code, output=output, status_label=raw_status_label, envelope=envelope, envelope_error=envelope_error)
                        status += note
                        if woke and digest is not None:
                            rt["last_woken_failed_digest"] = digest
            else:
                clear_fail = True
                if wake == "output":
                    if not has_stdout:
                        _clear_output_dedup(rt)
                    else:
                        eff_dig = stdout_digest if stdout_digest is not None else digest
                        raw_bo = row["output_backoff_seconds"] if "output_backoff_seconds" in row else get_setting("routines.output_backoff_seconds", list(DEFAULT_OUTPUT_BACKOFF_SECONDS), path=self.config_override)
                        backoff = list(raw_bo) if isinstance(raw_bo, (list, tuple)) else list(DEFAULT_OUTPUT_BACKOFF_SECONDS)
                        same_out = bool(backoff and eff_dig is not None and eff_dig == rt.get("last_woken_output_digest"))
                        if same_out:
                            o_streak = int(rt.get("same_output_streak") or 0)
                            wait_sec = float(backoff[min(o_streak, len(backoff) - 1)])
                            last_at = float(rt.get("last_woken_output_at") or 0.0)
                            if now_ts < last_at:
                                rt["last_woken_output_at"] = now_ts
                                last_at = now_ts
                            if (now_ts - last_at) < wait_sec:
                                status += f"，与上次输出摘要相同，退避冷却中（{int(wait_sec)}s）"
                            else:
                                woke, note, digest_only = self._try_wake(row, rt, attempt, now_ts, code=code, output=output, status_label=raw_status_label, envelope=envelope, envelope_error=envelope_error)
                                status += note
                                if woke or digest_only:
                                    rt["last_woken_output_at"] = now_ts
                                    rt["same_output_streak"] = o_streak + 1
                        else:
                            woke, note, digest_only = self._try_wake(row, rt, attempt, now_ts, code=code, output=output, status_label=raw_status_label, envelope=envelope, envelope_error=envelope_error)
                            status += note
                            if woke or digest_only:
                                rt["last_woken_output_digest"] = eff_dig
                                rt["last_woken_output_at"] = now_ts
                                rt["same_output_streak"] = 0
                elif wake != "never" and (was_fail or wake == "always" or (wake == "change" and digest is not None and digest != prev_dig)):
                    woke, note, digest_only = self._try_wake(row, rt, attempt, now_ts, code=code, output=output, status_label=raw_status_label, envelope=envelope, envelope_error=envelope_error)
                    status += note
                    if was_fail and not (woke or digest_only):
                        clear_fail = False
                if clear_fail:
                    rt.pop("failing", None)
                    rt.pop("fail_streak", None)
                    rt.pop("last_failed_digest", None)
                    rt.pop("last_woken_failed_digest", None)
            skip_change_digest = (code is None or code == 0) and wake == "change" and digest is not None and digest != prev_dig and not (woke or digest_only)
            if not rt.get("version") or rt.get("version") == _sig_obj(row):
                if digest is not None and not skip_change_digest:
                    rt["output_digest"] = digest
                rt.update(
                    exec_sig=_exec_signature(row), sched_sig=_schedule_signature(row), res_sig=_resource_signature(row),
                )
            rt.update(phase="done", result=status, returncode=code, woke=woke, finished_at=now_ts)
            atomic_json(self.state_path, st)

    def _run_command_worker(self, row, attempt, *, lease_held=False):
        from .envelope import load_envelope_file
        rdir = self.runs_dir / f"{row['id']}-{attempt}"
        rdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        out_p, err_p, env_p = rdir / "stdout.log", rdir / "stderr.log", rdir / "envelope.json"
        has_out, dig, out_dig, output, code, status = False, None, None, "", 127, "命令执行失败"
        env_obj, env_err = None, ""
        try:
            cwd_dir = str(Path(row["cwd"]).expanduser()) if row.get("cwd") else None
            with out_p.open("wb") as of, err_p.open("wb") as ef:
                proc = subprocess.Popen(row["command"], cwd=cwd_dir, env=_command_env(row, envelope_path=env_p),
                                        stdin=subprocess.DEVNULL, stdout=of, stderr=ef, start_new_session=True)
            try:
                code, status = proc.wait(timeout=row.get("timeout_seconds")), ""
                status = f"退出码 {code}"
            except subprocess.TimeoutExpired:
                kill_pgid(proc.pid, signal.SIGKILL)
                code, status = proc.wait(), "命令超时"
            has_out, dig, out_dig, output = _capture_files(out_p, err_p)
            env_obj, env_err = load_envelope_file(env_p)
        except (OSError, ValueError) as exc:
            code, status = 127, f"启动或执行命令失败（{type(exc).__name__}）"
            output, dig = status, hashlib.sha256(status.encode("utf-8")).hexdigest()
            out_dig = None
        finally:
            try:
                self._finalize_command(
                    row, attempt, code, status, has_stdout=has_out, digest=dig, stdout_digest=out_dig,
                    output=output, envelope=env_obj, envelope_error=env_err,
                )
            finally:
                with self._active_lock:
                    self._active_cmds.pop(row["id"], None)
                if lease_held and self.resources is not None:
                    self.resources.release(f"routine:{row['id']}")
                self._wake()

    def recover_on_startup(self, now=None):
        if not self.state_path.is_file():
            return []
        with file_lock(self.lock_path, exclusive=True):
            st, changed = self._load_state_unlocked(), False
            for rt in st["routines"].values():
                if rt.get("phase") == "running":
                    rt.update(phase="interrupted", result="命令中断，结果未知，未重复执行")
                    changed = True
            if changed:
                atomic_json(self.state_path, st)
        return []

    def has_active_commands(self):
        with self._active_lock:
            return any(t.is_alive() for t in self._active_cmds.values())

    def prune_runs(self, *, max_age_seconds=ROUTINE_RUN_RETENTION_SECONDS, now=None):
        """滚动清理超过保留期的 routine-runs 历史子目录（跳过正在运行的命令目录）。"""
        if not self.runs_dir.is_dir():
            return 0
        cutoff = float(self.wall_clock() if now is None else now) - float(max_age_seconds)
        with self._active_lock:
            active_prefixes = tuple(f"{aid}-" for aid in self._active_cmds)
        removed = 0
        for entry in list(self.runs_dir.iterdir()):
            if entry.is_symlink() or not entry.is_dir():
                continue
            if active_prefixes and entry.name.startswith(active_prefixes):
                continue
            try:
                if entry.stat().st_mtime < cutoff:
                    shutil.rmtree(entry, ignore_errors=True)
                    if not entry.exists():
                        removed += 1
            except OSError:
                continue
        return removed

    def format_watches(self, *, include_all=False, now=None):
        """格式化临时盯办（或全部例行）清单，供 /盯 指令直接回复。"""
        ts = float(self.wall_clock() if now is None else now)
        with file_lock(self.lock_path, exclusive=False):
            rows = self._load_rows_unlocked() if self.path.is_file() else []
            st = self._load_state_unlocked()
        rt_map = st.get("routines") or {}
        if include_all:
            items = list(rows)
            hdr = "全部例行与盯办"
        else:
            items = [r for r in rows if r.get("expires_at") is not None or str(r.get("id") or "").startswith("watch-")]
            hdr = "当前临时盯办"
        if not items:
            tip = "暂无临时盯办。" if not include_all else "当前没有任何例行任务。"
            return f"{tip}\n停用发 `/盯 停 <id>`，删除发 `/盯 删 <id>`，看全部例行发 `/盯 全部`。"
        lines = [f"{hdr}（共 {len(items)} 项）："]
        for r in items:
            ident = r["id"]
            rs = rt_map.get(ident) if isinstance(rt_map.get(ident), dict) else {}
            if rs.get("phase") == "expired" and not r.get("enabled"):
                status_lbl = "已到期"
            elif r.get("enabled"):
                status_lbl = "启用中"
            else:
                status_lbl = "已停用"
            exp_part = ""
            if r.get("expires_at") is not None:
                exp_ts = float(r["expires_at"])
                rem = int(exp_ts - ts)
                if rem > 0:
                    if rem >= 86400:
                        rem_s = f"剩余 {rem // 86400}天{(rem % 86400) // 3600}小时"
                    elif rem >= 3600:
                        rem_s = f"剩余 {rem // 3600}小时{(rem % 3600) // 60}分钟"
                    else:
                        rem_s = f"剩余 {max(1, rem // 60)}分钟"
                else:
                    rem_s = "已过截止时间"
                exp_part = f"｜截止：{fmt_bj(exp_ts)}（{rem_s}）"
            brief = " ".join(str(r.get("task") or "").split())[:60]
            tier_lbl = r.get("tier") or ("" if (r.get("model") or r.get("effort")) else "light")
            disp_tag = (f"｜并行任务({tier_lbl})" if tier_lbl else "｜并行任务") if r.get("dispatch") == "task" else ""
            lines.append(f"- `{ident}`｜{status_lbl}｜→ {r['to']}{disp_tag}｜{schedule_text(r['schedule'])}{exp_part}｜{brief}")
        lines.append("停用发 `/盯 停 <id>`，删除发 `/盯 删 <id>`，看全部例行发 `/盯 全部`。")
        return "\n".join(lines)

    def stop(self):
        with self._active_lock:
            threads = list(self._active_cmds.values())
        for t in threads:
            t.join(timeout=2.0)

    def step(self, now=None, *, force=False):
        if not self.path.is_file():
            return 0
        ts = float(self.wall_clock() if now is None else now)
        minute = int(ts // 60)
        res_dirty = self._resource_dirty
        if not force and not res_dirty and self._last_scan_minute == minute:
            if not self._has_deferred_unlocked():
                return 0
            if (ts >= self._last_deferred_scan_ts) and (ts - self._last_deferred_scan_ts) < 15.0:
                return 0
        self._resource_dirty = False
        self._last_scan_minute = minute
        self._last_deferred_scan_ts = ts
        to_spawn, triggered = [], 0
        try:
            with file_lock(self.lock_path, exclusive=True):
                try:
                    rows = self._load_rows_unlocked()
                except RoutineError as exc:
                    logging.warning("例行任务配置无效：%s", exc)
                    return 0
                if not rows:
                    self._has_deferred_cache = False
                    return 0
                st, changed, rows_changed = self._load_state_unlocked(), False, False
                for row in rows:
                    if not row.get("enabled"):
                        continue
                    ident = row["id"]
                    rt = st["routines"].setdefault(ident, {})
                    ver = _sig_obj(row)
                    if row.get("expires_at") is not None and ts >= float(row["expires_at"]):
                        exp_ts = float(row["expires_at"])
                        row["enabled"] = False
                        rows_changed = True
                        if self.resources is not None:
                            self.resources.cancel_wait(f"routine:{ident}")
                        _clear_defer_state(rt)
                        rt.update(
                            last_run=ts, phase="expired", woke=False,
                            result=f"临时盯办已到期自动停止（截止：{fmt_bj(exp_ts)}）",
                            expired_at=ts, version=_sig_obj(row),
                        )
                        changed = True
                        if row.get("expire_notify") and self.mailbox is not None and self.roles is not None and self.roles.get_role(row["to"]) is not None:
                            brief = str(row.get("task") or "").strip().splitlines()[0][:120]
                            self.mailbox.enqueue(
                                row["to"],
                                f"【临时盯办到期】{ident}\n已于 {fmt_bj(exp_ts)} 自动停止，不再执行或唤醒。\n说明：{brief}",
                                sender="routine", kind="notice", title=f"盯办到期：{ident}",
                                event_key=f"routine-expired:{ident}:{int(exp_ts)}",
                            )
                        continue
                    slot = latest_slot(row["schedule"], minute)
                    exec_sig = _exec_signature(row)
                    sched_sig = _schedule_signature(row)
                    res_sig = _resource_signature(row)
                    was_deferred = rt.get("phase") == "deferred"
                    ver_changed = bool(rt.get("version") and rt.get("version") != ver)
                    if ver_changed:
                        exec_changed = (not rt.get("exec_sig")) or (rt.get("exec_sig") != exec_sig)
                        sched_changed = (not rt.get("sched_sig")) or (rt.get("sched_sig") != sched_sig)
                        res_changed = (not rt.get("res_sig")) or (rt.get("res_sig") != res_sig)
                        # 仅在命令/工作目录/唤醒方式或时间表实质变更时清去重与失败计数；默认保留 wake_history 与熔断冷却
                        if exec_changed or sched_changed:
                            rt.pop("failing", None)
                            rt.pop("fail_streak", None)
                            rt.pop("last_failed_digest", None)
                            rt.pop("last_woken_failed_digest", None)
                            _clear_output_dedup(rt)
                        if (exec_changed or sched_changed or res_changed) and was_deferred:
                            _clear_defer_state(rt)
                            rt["phase"] = "idle"
                            rt["result"] = "执行或错峰配置已变更，重置错峰排队"
                            was_deferred = False
                            if self.resources is not None:
                                self.resources.cancel_wait(f"routine:{ident}")
                        rt["version"] = ver
                        rt["exec_sig"] = exec_sig
                        rt["sched_sig"] = sched_sig
                        rt["res_sig"] = res_sig
                        changed = True
                    else:
                        if not rt.get("exec_sig"):
                            rt["exec_sig"] = exec_sig
                            changed = True
                        if not rt.get("sched_sig"):
                            rt["sched_sig"] = sched_sig
                            changed = True
                        if not rt.get("res_sig"):
                            rt["res_sig"] = res_sig
                            changed = True
                    had_slot = rt.get("slot") is not None
                    if not had_slot and slot < minute and not was_deferred:
                        rt["slot"], changed = minute, True
                        logging.info("例行任务 %s：新例行首次扫描，初始化时间基线为当前时刻（minute=%d）", ident, minute)
                        continue
                    new_slot = (not had_slot) or slot > rt["slot"]
                    if new_slot:
                        rt["slot"], changed = slot, True
                        if ts - slot * 60 > CATCHUP_SECONDS and not was_deferred:
                            logging.info("例行任务 %s：错过 30 分钟补跑窗口，跳过旧时刻", ident)
                            continue
                        if was_deferred:
                            rt["deferred_slot"] = slot
                    elif not was_deferred:
                        continue
                    eff_slot = int(rt.get("deferred_slot") if was_deferred and rt.get("deferred_slot") is not None else slot)
                    if was_deferred:
                        eff_max_defer = (
                            int(row["max_defer_seconds"])
                            if "max_defer_seconds" in row
                            else int(get_setting("resources.default_max_defer_seconds", 21600, path=self.config_override))
                        )
                        def_since = float(rt.get("deferred_since") if rt.get("deferred_since") is not None else ts)
                        if ts < def_since:
                            def_since = ts
                            rt["deferred_since"] = ts
                            changed = True
                        if (ts - def_since) > eff_max_defer:
                            _clear_defer_state(rt)
                            if self.resources is not None:
                                self.resources.cancel_wait(f"routine:{ident}")
                            rt.update(
                                last_run=ts, phase="skipped", woke=False,
                                result=f"错峰等待超限（{int(ts - def_since)}s > {int(eff_max_defer)}s），已跳过",
                                version=ver,
                            )
                            changed = True
                            continue
                    with self._active_lock:
                        if ident in self._active_cmds:
                            continue
                    m_groups = row.get("mutex_groups") or ()
                    m_gate = row.get("gate") or None
                    lease_held = False
                    if self.resources is not None and (m_groups or m_gate):
                        holder_id = f"routine:{ident}"
                        m_mode = row.get("mutex_mode", "exclusive")
                        on_conflict = row.get("on_conflict", "defer")
                        is_cmd = bool(row.get("command"))
                        if is_cmd:
                            ok_res, res_reason = self.resources.try_acquire(
                                holder_id, m_groups, mode=m_mode, owner_kind="routine",
                                label=ident, gate=m_gate, now=ts, track_wait=(on_conflict == "defer"),
                            )
                            lease_held = bool(ok_res and m_groups)
                        else:
                            ok_res, res_reason = self.resources.can_acquire(
                                holder_id, m_groups, mode=m_mode, gate=m_gate,
                                now=ts, track_wait=(on_conflict == "defer"), label=ident,
                            )
                            if ok_res:
                                self.resources.cancel_wait(holder_id)
                        if not ok_res:
                            if on_conflict == "skip":
                                _clear_defer_state(rt)
                                self.resources.cancel_wait(holder_id)
                                rt.update(last_run=ts, phase="skipped", woke=False, result=f"资源繁忙或门禁跳过：{res_reason}", version=ver)
                                changed = True
                            else:
                                norm_prev = re.sub(r"，已等 \d+s", "", str(rt.get("deferred_reason") or ""))
                                norm_cur = re.sub(r"，已等 \d+s", "", str(res_reason or ""))
                                if not was_deferred or norm_prev != norm_cur or rt.get("deferred_slot") != eff_slot or rt.get("version") != ver:
                                    rt["phase"] = "deferred"
                                    rt.setdefault("deferred_since", ts)
                                    rt["deferred_slot"] = eff_slot
                                    rt["deferred_reason"] = res_reason
                                    rt["result"] = f"错峰排队中：{res_reason}"
                                    rt["version"] = ver
                                    changed = True
                            continue
                    if was_deferred or "deferred_since" in rt or "deferred_slot" in rt or "deferred_reason" in rt:
                        _clear_defer_state(rt)
                        changed = True
                    attempt = str(eff_slot * 60)
                    if row.get("command"):
                        rt.update(last_run=ts, phase="running", attempt=attempt, result="运行中", returncode=None, version=ver)
                        changed = True
                        to_spawn.append((copy.deepcopy(row), attempt, lease_held))
                    else:
                        if self.roles.get_role(row["to"]) is None:
                            rt.update(last_run=ts, phase="done", attempt=attempt, woke=False, result="已跳过，角色不存在", version=ver)
                        else:
                            ok_brk, is_probe, probe_gap, brk_msg = self._allow_wake_under_breaker(row, rt, ts)
                            if not ok_brk:
                                rt.update(last_run=ts, phase="done", attempt=attempt, woke=False, result=brk_msg, version=ver)
                            else:
                                ok, note, _ = self._dispatch_routine_wake(row, rt, attempt)
                                if ok:
                                    self._record_wake(rt, ts, is_probe=is_probe, probe_gap=probe_gap)
                                default_ok = "已派并行任务" if row.get("dispatch") == "task" else "已投递信箱"
                                res_txt = note.lstrip("，") if note else (default_ok if ok else "重复事件未入箱")
                                rt.update(last_run=ts, phase="done", attempt=attempt, woke=ok, result=res_txt, version=ver)
                        changed = True
                    triggered += 1
                self._has_deferred_cache = any(
                    isinstance(st["routines"].get(r["id"]), dict) and st["routines"][r["id"]].get("phase") == "deferred"
                    for r in rows if r.get("enabled")
                )
                if rows_changed:
                    atomic_json(self.path, rows)
                if changed:
                    atomic_json(self.state_path, st)
        except Exception:
            if self.resources is not None:
                for row, _attempt, lease_held in to_spawn:
                    if lease_held:
                        self.resources.release(f"routine:{row['id']}")
            raise

        for row, attempt, lease_held in to_spawn:
            t = threading.Thread(
                target=self._run_command_worker, args=(row, attempt),
                kwargs={"lease_held": lease_held}, name=f"dudu-routine-{row['id']}", daemon=True,
            )
            with self._active_lock:
                self._active_cmds[row["id"]] = t
            try:
                t.start()
            except Exception as exc:
                with self._active_lock:
                    self._active_cmds.pop(row["id"], None)
                if lease_held and self.resources is not None:
                    self.resources.release(f"routine:{row['id']}")
                self._finalize_command(row, attempt, 127, f"启动例行线程失败（{type(exc).__name__}）", has_stdout=False, digest=None)
                raise
        return triggered
