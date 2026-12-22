"""例行任务调度、时间表校验、命令原文回显与相同失败去重唤醒（R1 R3）。"""
import copy
import datetime as dt
import hashlib
import json
import logging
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
from .config import get_setting
from .paths import BEIJING, atomic_json, file_lock, fmt_bj, has_forbidden_char, read_json, routines_path, routines_state_path, state_dir
from .permissions import is_under, protected_paths

CATCHUP_SECONDS, ECHO_CHUNK_LIMIT, MAX_FILE_BYTES = 30 * 60, 3500, 2 * 1024 * 1024
ROUTINE_RUN_RETENTION_SECONDS = 3 * 86400.0
OUTPUT_WAKE_FAIL_THRESHOLD = 3
_ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
_TEXT_ALLOWED_CC = frozenset({"\t", "\n"})
_VALID_WAKE = ("always", "output", "change", "never")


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
    return {
        "id": ident, "to": to_name.strip(), "enabled": bool(row.get("enabled", False)),
        "schedule": copy.deepcopy(row["schedule"]), "task": task, "wake": wake,
        **({"command": list(cmd)} if cmd is not None else {}),
        **({"cwd": cwd} if cwd is not None else {}),
        **({"timeout_seconds": ts} if ts is not None else {}),
    }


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
        if roles is not None and roles.get_role(item["to"]) is None:
            raise RoutineError(f"例行任务 {item['id']} 的目标角色不存在：{item['to']}")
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
        body = json.dumps({"id": r["id"], "to": r["to"], "schedule": schedule_text(r["schedule"]),
                           "cwd": r.get("cwd"), "wake": r.get("wake", "always"), "command": r["command"]}, ensure_ascii=False, indent=2)
        fence = "`" * max(3, max((len(m.group(0)) for m in re.finditer(r"`+", body)), default=0) + 1)
        msg = f"{hdr}\n\n{fence}json\n{body}\n{fence}\n如不同意，可停用：dudu routines disable {r['id']}"
        if len(msg) > limit:
            raise RoutineError(f"例行命令过长，无法完整回显，{hint}")
        parts.append(msg)
    return parts


def _command_env():
    return {k: v for k, v in os.environ.items() if not any(s in k.upper() for s in ("KEY", "PASSWORD", "SECRET", "TOKEN")) and k not in ("DUDU_ROLE", "DUDU_TOKEN")}


def _capture_files(out_path, err_path):
    dig, tail, has_out = hashlib.sha256(), b"", False
    for idx, p in enumerate((out_path, err_path)):
        if not p.is_file():
            continue
        if idx == 0 and p.stat().st_size > 0:
            has_out = True
        with p.open("rb") as fh:
            while chunk := fh.read(65536):
                dig.update(chunk)
                tail = (tail + chunk)[-16000:]
    return has_out, dig.hexdigest(), tail.decode("utf-8", errors="replace")[-4000:]


class RoutineManager:
    def __init__(self, state_base=None, *, roles, mailbox, feishu, config_override=None, wall_clock=time.time, on_wake=None):
        self.base, self.roles, self.mailbox, self.feishu = state_dir(state_base), roles, mailbox, feishu
        self.config_override, self.wall_clock, self.on_wake = config_override, wall_clock, on_wake
        self.path, self.state_path = routines_path(self.base), routines_state_path(self.base)
        self.lock_path, self.runs_dir = self.base / "routines.lock", self.base / "routine-runs"
        self._active_lock, self._active_cmds, self._last_scan_minute = threading.Lock(), {}, None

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

    def upsert_row(self, value, *, enable=None):
        with file_lock(self.lock_path, exclusive=True):
            item = validate_row(value)
            if self.roles is not None and self.roles.get_role(item["to"]) is None:
                raise RoutineError(f"例行任务 {item['id']}：目标角色「{item['to']}」不存在")
            rows = self._load_rows_unlocked() if self.path.is_file() else []
            idx = next((i for i, r in enumerate(rows) if r["id"] == item["id"]), None)
            prev_enabled = bool(rows[idx].get("enabled", False)) if idx is not None else False
            item["enabled"] = bool(value.get("enabled", prev_enabled if idx is not None else False)) if enable is None else bool(enable)
            op_echo = "enable" if item["enabled"] else "install"
            echoed = self._echo_commands(op_echo, [item]) if (item.get("command") and (item["enabled"] or idx is None or item != rows[idx])) else []
            if idx is None:
                rows.append(item)
            else:
                rows[idx] = item
            atomic_json(self.path, rows)
            if item["enabled"]:
                self._last_scan_minute = None
            return {"path": str(self.path), "routine": copy.deepcopy(item), "created": idx is None, "echoed": echoed}

    def upsert_file(self, file_path, *, enable=None):
        target, data = self._read_install_file(file_path)
        if isinstance(data, dict) and "routines" not in data:
            row = data
        else:
            items = data.get("routines") if isinstance(data, dict) else data
            if not isinstance(items, list) or len(items) != 1:
                raise RoutineError("routines upsert 仅允许写入单条例行任务")
            row = items[0]
        return {**self.upsert_row(row, enable=enable), "source": str(target)}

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
            echoed = self._echo_commands("enable", changing) if (enabled and changing) else []
            for r in changing:
                r["enabled"] = bool(enabled)
            if changing:
                atomic_json(self.path, rows)
            if enabled:
                self._last_scan_minute = None
            return {"ids": [r["id"] for r in targets], "changed": [r["id"] for r in changing], "echoed": echoed}

    def _enqueue_routine_letter(self, row, attempt, *, evidence=None):
        if self.roles.get_role(row["to"]) is None:
            logging.warning("例行任务 %s 跳过：角色 %s 不存在", row["id"], row["to"])
            return False
        body = f"【例行任务：{row['id']}】\n{row['task']}"
        if evidence is not None:
            body += f"\n\n命令退出码：{evidence.get('returncode')}"
            if out := (evidence.get("output") or "").strip():
                body += f"\n命令输出：\n{out}"
        if self.mailbox.enqueue(row["to"], body, sender="routine", kind="routine", event_key=f"routine:{row['id']}:{attempt}") is not None:
            self._wake()
        return True

    def _finalize_command(self, row, attempt, code, status, *, has_stdout, digest, output):
        with file_lock(self.lock_path, exclusive=True):
            st = self._load_state_unlocked()
            rt = st["routines"].get(row["id"], {})
            if rt.get("attempt") != attempt or rt.get("phase") != "running":
                return
            wake, prev_dig = row.get("wake", "always"), rt.get("output_digest", hashlib.sha256(b"").hexdigest())
            was_fail, prev_fail_dig, woke = bool(rt.get("failing")), rt.get("last_failed_digest"), False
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
                        if not (woke := self._enqueue_routine_letter(row, attempt, evidence={"returncode": code, "output": output})):
                            status += "，目标角色不存在"
                        elif digest is not None:
                            rt["last_woken_failed_digest"] = digest
                elif wake != "never":
                    same_fail = was_fail and digest is not None and digest == prev_fail_dig
                    if same_fail:
                        status += "，与上次失败输出相同，未重复唤醒"
                    elif not (woke := self._enqueue_routine_letter(row, attempt, evidence={"returncode": code, "output": output})):
                        status += "，目标角色不存在"
            else:
                rt.pop("failing", None)
                rt.pop("fail_streak", None)
                rt.pop("last_failed_digest", None)
                rt.pop("last_woken_failed_digest", None)
                if wake != "never" and ((was_fail and wake != "output") or wake == "always" or (wake == "output" and has_stdout) or (wake == "change" and digest is not None and digest != prev_dig)):
                    if not (woke := self._enqueue_routine_letter(row, attempt, evidence={"returncode": code, "output": output})):
                        status += "，目标角色不存在"
            if digest is not None:
                rt["output_digest"] = digest
            rt.update(phase="done", result=status, returncode=code, woke=woke, finished_at=float(self.wall_clock()))
            atomic_json(self.state_path, st)

    def _run_command_worker(self, row, attempt):
        rdir = self.runs_dir / f"{row['id']}-{attempt}"
        rdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        out_p, err_p = rdir / "stdout.log", rdir / "stderr.log"
        has_out, dig, output, code, status = False, None, "", 127, "命令执行失败"
        try:
            cwd_dir = str(Path(row["cwd"]).expanduser()) if row.get("cwd") else None
            with out_p.open("wb") as of, err_p.open("wb") as ef:
                proc = subprocess.Popen(row["command"], cwd=cwd_dir, env=_command_env(),
                                        stdin=subprocess.DEVNULL, stdout=of, stderr=ef, start_new_session=True)
            try:
                code, status = proc.wait(timeout=row.get("timeout_seconds")), ""
                status = f"退出码 {code}"
            except subprocess.TimeoutExpired:
                kill_pgid(proc.pid, signal.SIGKILL)
                code, status = proc.wait(), "命令超时"
            has_out, dig, output = _capture_files(out_p, err_p)
        except (OSError, ValueError) as exc:
            code, status = 127, f"启动或执行命令失败（{type(exc).__name__}）"
            output, dig = status, hashlib.sha256(status.encode("utf-8")).hexdigest()
        finally:
            try:
                self._finalize_command(row, attempt, code, status, has_stdout=has_out, digest=dig, output=output)
            finally:
                with self._active_lock:
                    self._active_cmds.pop(row["id"], None)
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
        if not force and self._last_scan_minute == minute:
            return 0
        self._last_scan_minute = minute
        to_spawn, triggered = [], 0
        with file_lock(self.lock_path, exclusive=True):
            try:
                rows = self._load_rows_unlocked()
            except RoutineError as exc:
                logging.warning("例行任务配置无效：%s", exc)
                return 0
            if not rows:
                return 0
            st, changed = self._load_state_unlocked(), False
            for row in rows:
                if not row.get("enabled"):
                    continue
                ident = row["id"]
                rt, slot = st["routines"].setdefault(ident, {}), latest_slot(row["schedule"], minute)
                if rt.get("slot") is not None and slot <= rt["slot"]:
                    continue
                rt["slot"], changed = slot, True
                if ts - slot * 60 > CATCHUP_SECONDS:
                    logging.info("例行任务 %s：错过 30 分钟补跑窗口，跳过旧时刻", ident)
                    continue
                with self._active_lock:
                    if ident in self._active_cmds:
                        continue
                attempt = str(slot * 60)
                if row.get("command"):
                    ver = hashlib.sha256(json.dumps(row, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()
                    if rt.get("version") and rt.get("version") != ver:
                        rt.pop("failing", None)
                        rt.pop("last_failed_digest", None)
                    rt.update(last_run=ts, phase="running", attempt=attempt, result="运行中", returncode=None, version=ver)
                    to_spawn.append((copy.deepcopy(row), attempt))
                else:
                    ok = self._enqueue_routine_letter(row, attempt)
                    rt.update(last_run=ts, phase="done", attempt=attempt, result="已投递信箱" if ok else "已跳过，角色不存在")
                triggered += 1
            if changed:
                atomic_json(self.state_path, st)

        for row, attempt in to_spawn:
            t = threading.Thread(target=self._run_command_worker, args=(row, attempt), name=f"dudu-routine-{row['id']}", daemon=True)
            with self._active_lock:
                self._active_cmds[row["id"]] = t
            t.start()
        return triggered
