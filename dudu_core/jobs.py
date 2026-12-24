"""长耗时后台作业原生托管、重启重挂接、协作式软止损与统一退出回执（JobReceipt v1）。"""
import copy
import datetime as dt
import errno
import itertools
import json
import logging
import math
import os
import re
import select
import shutil
import signal
import stat
import subprocess
import threading
import time
import uuid
from pathlib import Path

from .backends import active_role_for_pid
from .config import get_setting
from .paths import BEIJING, atomic_bytes, atomic_json, file_lock, fmt_bj, has_forbidden_char, job_runs_root, jobs_root, read_json, state_dir
from .resources import validate_gate, validate_mutex_groups, validate_mutex_mode
from .tools_reg import _expand_env_map

ACTIVE_STATUSES = frozenset({"queued", "running", "draining"})
TERMINAL_STATUSES = frozenset({"done", "failed", "cancelled", "exited", "unknown"})
VALID_SOFT_SIGNALS = {
    "none": None,
    "term": signal.SIGTERM,
    "int": signal.SIGINT,
    "usr1": signal.SIGUSR1,
    "usr2": signal.SIGUSR2,
}
MAX_RECEIPT_BYTES = 256 * 1024
_JOB_SEQ = itertools.count(1)
_REL_DELTA_RE = re.compile(r"^\+(\d+)([smhd])$", re.I)
_HHMM_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
_PHONE_RE = re.compile(r"(?<!\d)(1[3-9]\d{9})(?!\d)")
_TOKEN_PREFIX_RE = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{12,}|mb_[A-Za-z0-9]{12,}|glpat-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{12,}|gho_[A-Za-z0-9]{12,}|ghs_[A-Za-z0-9]{12,}|xox[baprs]-[A-Za-z0-9-]{12,})\b")
_BEARER_RE = re.compile(r"(?i)(\b(?:bearer|basic)\s+)([A-Za-z0-9._~+/=-]{4,})")
_URL_CRED_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://[^\s:/@]*:)([^\s/]+)(@[^\s/@]+)")
_KV_SECRET_RE = re.compile(
    r"(?i)((?:[A-Za-z0-9_-]*(?:token|secret(?:[_-]?key)?|access[_-]?key|password|passwd|api[_-]?key|authorization|bearer|cookies?|private[_-]?key|credentials?))|(?:(?:^|(?<=[\s{,\"';&?-]))(?:--?|db[_-]|user[_-]|auth[_-])?pass))([\"']?\s*[:=]\s*)([\"']?)([^\s\"',;\}]+)\3"
)
_ARGV_SECRET_FLAG_RE = re.compile(
    r"(?i)^--?[A-Za-z0-9_-]*(?:token|secret(?:[_-]?key)?|access[_-]?key|password|passwd|pass|api[_-]?key|authorization|bearer|cookies?|private[_-]?key|credentials?)$"
)
_SECRET_KEY_SUBS = (
    "token", "secret", "password", "passwd", "api_key", "api-key", "apikey",
    "access_key", "access-key", "accesskey",
    "authorization", "cookie", "private_key", "private-key", "credential", "bearer",
)
_RECEIPT_BUSINESS_KEYS = ("planned", "completed", "counts", "issues", "faults", "stopped", "artifacts", "summary", "error")


class JobError(ValueError):
    """后台托管作业参数、权限或状态错误。"""


def redact_receipt_value(val, _depth=0):
    """递归脱敏 11 位大陆手机号、URL 凭据与常见 token / 密钥字符串。"""
    if _depth > 8:
        return "…"
    if isinstance(val, str):
        s = _PHONE_RE.sub("1**********", val)
        s = _URL_CRED_RE.sub(r"\1[REDACTED]\3", s)
        s = _TOKEN_PREFIX_RE.sub("[REDACTED]", s)
        s = _BEARER_RE.sub(r"\1[REDACTED]", s)
        s = _KV_SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}[REDACTED]{m.group(3)}", s)
        return s
    if isinstance(val, dict):
        out = {}
        for k, v in list(val.items())[:80]:
            ks = str(k)
            kl = ks.lower().replace(" ", "")
            if any(sec in kl for sec in _SECRET_KEY_SUBS) or kl in ("pass", "db_pass", "user_pass", "auth_pass"):
                out[ks] = "[REDACTED]"
            else:
                out[ks] = redact_receipt_value(v, _depth + 1)
        return out
    if isinstance(val, (list, tuple)):
        items = list(val)[:100]
        out = []
        mask_next = False
        for x in items:
            if mask_next:
                out.append("[REDACTED]")
                mask_next = False
                continue
            if isinstance(x, str) and _ARGV_SECRET_FLAG_RE.fullmatch(x.strip()):
                out.append(x)
                mask_next = True
                continue
            out.append(redact_receipt_value(x, _depth + 1))
        return out
    return val


def public_job_view(job, *, include_command=False):
    """生成可对外返回的作业投影：永不暴露 env，command 默认省略并在显式返回时脱敏。"""
    if not isinstance(job, dict):
        return None
    out = {k: copy.deepcopy(v) for k, v in job.items() if k not in ("env", "command")}
    if include_command and "command" in job:
        out["command"] = redact_receipt_value(list(job.get("command") or ()))
    if isinstance(out.get("receipt"), dict):
        out["receipt"] = redact_receipt_value(out["receipt"])
    return out


def parse_soft_deadline(raw, *, now_ts):
    """解析软止损截止时间：支持 +Ns/+Nm/+Nh/+Nd、北京时间 HH:MM 或 ISO8601。"""
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return None
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        ts = float(raw)
        if not math.isfinite(ts) or ts <= float(now_ts):
            raise JobError("soft_deadline 必须为有限且晚于当前时间的时间戳")
        return ts
    text = str(raw).strip()
    if m := _REL_DELTA_RE.fullmatch(text):
        val = int(m.group(1))
        unit = m.group(2).lower()
        mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
        delta = val * mult
        if not (10 <= delta <= 7 * 86400):
            raise JobError("相对 soft_deadline 须在 10s–7d 之间")
        return float(now_ts) + float(delta)
    if m := _HHMM_RE.fullmatch(text):
        hh, mm = int(m.group(1)), int(m.group(2))
        now_dt = dt.datetime.fromtimestamp(float(now_ts), BEIJING)
        cand = now_dt.replace(hour=hh, minute=mm, second=0, microsecond=0)
        if cand.timestamp() <= float(now_ts):
            cand = cand + dt.timedelta(days=1)
        return float(cand.timestamp())
    norm = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = dt.datetime.fromisoformat(norm)
    except ValueError as exc:
        raise JobError(f"soft_deadline 格式无效：{text!r}（支持 +90m、HH:MM 或 ISO8601）") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=BEIJING)
    ts = float(parsed.timestamp())
    if not math.isfinite(ts) or ts <= float(now_ts):
        raise JobError(f"soft_deadline 必须晚于当前时间：{text!r}")
    return ts


def normalize_soft_signal(raw):
    if raw is None or not str(raw).strip():
        return "none"
    s = str(raw).strip().lower()
    if s.startswith("sig"):
        s = s[3:]
    if s not in VALID_SOFT_SIGNALS:
        raise JobError(f"soft_signal 无效：{raw!r}（可选：none / term / int / usr1 / usr2）")
    return s


def validate_job_options(*, mutex_groups=(), mutex_mode="exclusive", gate=None,
                         soft_deadline=None, soft_signal="none",
                         hard_drain_timeout_seconds=None, timeout_seconds=None, now_ts=None):
    """统一校验后台作业的互斥、门禁、软止损与超时参数（建审批卡前可提前拦截）。"""
    cur_ts = float(time.time() if now_ts is None else now_ts)
    try:
        mg = validate_mutex_groups(mutex_groups) if mutex_groups else []
        mm = validate_mutex_mode(mutex_mode) if mg else "exclusive"
        g = validate_gate(gate) if gate else {}
    except ValueError as exc:
        raise JobError(str(exc)) from exc
    sd_at = parse_soft_deadline(soft_deadline, now_ts=cur_ts)
    ss = normalize_soft_signal(soft_signal)
    if hard_drain_timeout_seconds is not None and (type(hard_drain_timeout_seconds) is not int or hard_drain_timeout_seconds < 1):
        raise JobError("hard_drain_timeout_seconds 须为正整数")
    if timeout_seconds is not None and (type(timeout_seconds) is not int or timeout_seconds < 1):
        raise JobError("timeout_seconds 须为正整数")
    return mg, mm, g, sd_at, ss


def ps_process_identity(pid):
    """查询进程 (uid, pid, pgid, state, lstart, command)，防 PID 复用误判。"""
    try:
        pid_i = int(pid)
    except (TypeError, ValueError):
        return None
    if pid_i <= 1:
        return None
    try:
        env = {**os.environ, "LC_ALL": "C"}
        res = subprocess.run(
            ["ps", "-o", "uid=,pid=,pgid=,state=,lstart=,command=", "-p", str(pid_i)],
            env=env, capture_output=True, text=True, timeout=3.0,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0:
        return None
    line = (res.stdout or "").strip()
    if not line:
        return None
    toks = line.split(None, 9)
    if len(toks) < 9:
        return None
    try:
        uid_i, r_pid, r_pgid = int(toks[0]), int(toks[1]), int(toks[2])
    except ValueError:
        return None
    state = toks[3]
    lstart = " ".join(toks[4:9])
    cmd = toks[9] if len(toks) >= 10 else ""
    return {"uid": uid_i, "pid": r_pid, "pgid": r_pgid, "state": state, "lstart": lstart, "command": cmd}


def is_same_process_alive(pid, expected_lstart, *, expected_uid=None):
    ident = ps_process_identity(pid)
    if ident is None:
        return False
    if ident["state"].upper().startswith("Z"):
        return False
    uid_want = os.getuid() if expected_uid is None else int(expected_uid)
    if ident["uid"] != uid_want:
        return False
    if expected_lstart and ident["lstart"] != expected_lstart:
        return False
    return True


def _open_regular_nofollow(path_obj):
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path_obj), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            return None, None
        return fd, st
    except OSError:
        os.close(fd)
        raise


def _tail_text(path_obj, *, max_bytes=16000, max_chars=2500):
    try:
        fd, st = _open_regular_nofollow(path_obj)
        if fd is None:
            return ""
        try:
            if st.st_size > max_bytes:
                os.lseek(fd, -max_bytes, os.SEEK_END)
            chunks, left = [], max_bytes
            while left > 0:
                buf = os.read(fd, min(8192, left))
                if not buf:
                    break
                chunks.append(buf)
                left -= len(buf)
            return b"".join(chunks).decode("utf-8", errors="replace")[-max_chars:]
        finally:
            os.close(fd)
    except OSError:
        return ""


def _read_business_receipt(path_obj):
    try:
        fd, st = _open_regular_nofollow(path_obj)
        if fd is None:
            return {}
        try:
            if st.st_size == 0 or st.st_size > MAX_RECEIPT_BYTES:
                return {}
            chunks, total = [], 0
            while total <= MAX_RECEIPT_BYTES:
                buf = os.read(fd, min(16384, MAX_RECEIPT_BYTES + 1 - total))
                if not buf:
                    break
                chunks.append(buf)
                total += len(buf)
            if total == 0 or total > MAX_RECEIPT_BYTES:
                return {}
            data = json.loads(b"".join(chunks).decode("utf-8"))
            return data if isinstance(data, dict) else {}
        finally:
            os.close(fd)
    except (OSError, UnicodeDecodeError, ValueError):
        return {}


def _job_env(base_env=None, *, strip_proxy=False, strip_secrets=False, job_env=None):
    blocked = {"DUDU_ROLE", "DUDU_TOKEN", "DUDU_TASK_ID", "DUDU_TASK_LEAF"}
    proxy_keys = {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"}
    src = os.environ if base_env is None else base_env
    out = {
        k: v for k, v in src.items()
        if k not in blocked
        and (not strip_proxy or k not in proxy_keys)
        and (not strip_secrets or not any(s in k.upper() for s in ("KEY", "PASSWORD", "SECRET", "TOKEN")))
    }
    if isinstance(job_env, dict):
        out.update(_expand_env_map(job_env))
    return out


class JobManager:
    """管理脱离内核生命周期、支持重启重挂接、互斥锁与协作软止损的长耗时后台作业。"""

    def __init__(self, state_base=None, *, resources=None, mailbox=None, roles=None, tools=None,
                 config_override=None, wall_clock=time.time, on_wake=None):
        self.base = state_dir(state_base)
        self.resources, self.mailbox, self.roles, self.tools = resources, mailbox, roles, tools
        self.config_override, self.wall_clock, self.on_wake = config_override, wall_clock, on_wake
        self.root, self.runs_dir = jobs_root(self.base), job_runs_root(self.base)
        self.lock_path = self.base / "jobs.lock"
        self._mem_lock = threading.Lock()
        self._procs = {}                  # job_id -> Popen
        self._waiters = {}                # job_id -> Thread
        self._pending_exit_override = {}  # job_id -> (force_status, reason, hard_timeout)
        self._stop_watch = threading.Event()
        self._kq_watched = {}             # pid -> job_id
        self._kq_lock = threading.Lock()
        self._kq = None
        self._wake_r, self._wake_w = None, None
        self._kq_thread = None
        self._last_fallback_probe = 0.0

    def _wake(self):
        if callable(self.on_wake):
            try:
                self.on_wake()
            except Exception:
                pass

    def _job_path(self, job_id):
        return self.root / f"{job_id}.json"

    def _job_run_dir(self, job_id):
        return self.runs_dir / job_id

    def _iter_active_unlocked(self):
        if not self.root.is_dir():
            return []
        return [
            (p, d) for p in sorted(self.root.glob("*.json"))
            if not p.name.startswith(".") and isinstance(d := read_json(p), dict) and isinstance(d.get("id"), str)
        ]

    def _iter_done_unlocked(self, *, newest_first=True):
        ddir = self.root / "done"
        if not ddir.is_dir():
            return []
        out = []
        for md in sorted((x for x in ddir.iterdir() if x.is_dir() and not x.name.startswith(".")), reverse=newest_first):
            for p in sorted(md.glob("*.json"), reverse=newest_first):
                if not p.name.startswith(".") and isinstance(d := read_json(p), dict) and isinstance(d.get("id"), str):
                    out.append((p, d))
        return out

    def _get_unlocked(self, job_id):
        if not isinstance(job_id, str) or not (jid := job_id.strip()) or "/" in jid or ".." in jid:
            return None
        if isinstance(d := read_json(self._job_path(jid)), dict):
            return copy.deepcopy(d)
        if (ddir := self.root / "done").is_dir():
            for md in sorted((x for x in ddir.iterdir() if x.is_dir()), reverse=True):
                if isinstance(d := read_json(md / f"{jid}.json"), dict):
                    return copy.deepcopy(d)
        return None

    def _archive_unlocked(self, src_path, job):
        ts = job.get("finished_at") or job.get("created") or float(self.wall_clock())
        dst_dir = self.root / "done" / fmt_bj(ts, "%Y-%m")
        dst_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        dst = dst_dir / src_path.name
        atomic_json(dst, job)
        if src_path != dst:
            src_path.unlink(missing_ok=True)
        return dst

    def _write_control_files(self, job, *, state, stop_new_dispatch, reason=""):
        rdir = self._job_run_dir(job["id"])
        rdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        now_ts = float(self.wall_clock())
        ctrl = {
            "job_id": job["id"],
            "state": state,
            "stop_new_dispatch": bool(stop_new_dispatch),
            "reason": str(reason or ""),
            "soft_deadline_at": job.get("soft_deadline_at"),
            "updated_at": now_ts,
        }
        atomic_json(rdir / "control.json", ctrl)
        if stop_new_dispatch:
            atomic_bytes(rdir / "DRAIN", f"{reason or 'draining'}\n".encode("utf-8"), mode=0o600)

    def _signal_job(self, job, sig):
        """安全发送信号：expected_lstart 必填防 PID 复用；adopted 进程绝不 killpg 防误杀同组。"""
        if sig is None:
            return False
        pid, pgid, lstart = job.get("pid"), job.get("pgid"), str(job.get("lstart") or "").strip()
        if not lstart:
            with self._mem_lock:
                inproc = self._procs.get(job.get("id"))
            if inproc is not None and inproc.poll() is None and inproc.pid == pid:
                try:
                    if not job.get("adopted"):
                        os.killpg(inproc.pid, sig)
                    else:
                        inproc.send_signal(sig)
                    return True
                except (ProcessLookupError, PermissionError, OSError):
                    return False
            logging.warning("作业 %s 缺少启动时间戳 lstart，拒绝发送信号 %s 以防 PID 复用误杀", job.get("id"), sig)
            return False
        ident = ps_process_identity(pid)
        if ident is None or ident["state"].upper().startswith("Z"):
            return False
        if ident["uid"] != os.getuid() or ident["lstart"] != lstart:
            return False
        try:
            if (not job.get("adopted")) and pgid and int(pgid) == int(pid) and ident["pgid"] == int(pid):
                os.killpg(int(pid), sig)
            else:
                os.kill(int(pid), sig)
            return True
        except (ProcessLookupError, PermissionError):
            return False

    def _ensure_kqueue_started(self):
        if not (hasattr(select, "kqueue") and hasattr(select, "KQ_FILTER_PROC") and hasattr(select, "KQ_NOTE_EXIT")):
            return False
        with self._kq_lock:
            if self._kq_thread is not None and self._kq_thread.is_alive():
                return True
            if self._stop_watch.is_set():
                return False
            kq = r_fd = w_fd = None
            try:
                kq = select.kqueue()
                r_fd, w_fd = os.pipe()
                os.set_blocking(r_fd, False)
                os.set_blocking(w_fd, False)
                kq.control([select.kevent(r_fd, filter=select.KQ_FILTER_READ, flags=select.KQ_EV_ADD)], 0, 0)
                self._kq, self._wake_r, self._wake_w = kq, r_fd, w_fd
                t = threading.Thread(target=self._kqueue_loop, name="dudu-job-kqueue", daemon=True)
                self._kq_thread = t
                t.start()
                return True
            except Exception as exc:
                self._kq_thread = self._kq = self._wake_r = self._wake_w = None
                if kq is not None:
                    try:
                        kq.close()
                    except OSError:
                        pass
                for raw_fd in (r_fd, w_fd):
                    if raw_fd is not None:
                        try:
                            os.close(raw_fd)
                        except OSError:
                            pass
                logging.warning("初始化 kqueue 失败，将回退低频进程身份检查：%s", exc)
                return False

    def _ping_kqueue(self):
        w = self._wake_w
        if w is not None:
            try:
                os.write(w, b"x")
            except OSError:
                pass

    def _register_kqueue_pid(self, pid, job_id):
        if not self._ensure_kqueue_started():
            return False
        with self._kq_lock:
            kq = self._kq
            if kq is None or self._stop_watch.is_set():
                return False
            try:
                ev = select.kevent(
                    int(pid), filter=select.KQ_FILTER_PROC,
                    flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT,
                    fflags=select.KQ_NOTE_EXIT,
                )
                kq.control([ev], 0, 0)
                self._kq_watched[int(pid)] = job_id
                return True
            except OSError as exc:
                if exc.errno == errno.ESRCH:
                    return False
                logging.warning("注册 kqueue 监听失败（pid=%s, job=%s）：%s", pid, job_id, exc)
                return False

    def _kqueue_loop(self):
        while not self._stop_watch.is_set():
            with self._kq_lock:
                kq = self._kq
                wake_r = self._wake_r
            if kq is None:
                return
            try:
                events = kq.control(None, 16, 1.0)
            except (OSError, ValueError):
                return
            exited = []
            for ev in events:
                if wake_r is not None and ev.ident == wake_r and ev.filter == select.KQ_FILTER_READ:
                    try:
                        os.read(wake_r, 4096)
                    except OSError:
                        pass
                elif ev.filter == select.KQ_FILTER_PROC and (ev.fflags & select.KQ_NOTE_EXIT):
                    with self._kq_lock:
                        jid = self._kq_watched.pop(int(ev.ident), None)
                    if jid:
                        exited.append(jid)
            for jid in exited:
                try:
                    self._finalize_job_exit(jid, returncode=None)
                except Exception:
                    logging.exception("处理 kqueue 退出事件失败（job=%s）", jid)

    def stop_watchers(self):
        """停止监听线程与 kqueue fd；绝不终止任何被托管后台作业进程。"""
        self._stop_watch.set()
        self._ping_kqueue()
        with self._kq_lock:
            t = self._kq_thread
            self._kq_thread = None
            kq, r_fd, w_fd = self._kq, self._wake_r, self._wake_w
            self._kq = self._wake_r = self._wake_w = None
            self._kq_watched.clear()
        if t is not None:
            t.join(timeout=2.0)
        if kq is not None:
            try:
                kq.close()
            except OSError:
                pass
        for raw_fd in (r_fd, w_fd):
            if raw_fd is not None:
                try:
                    os.close(raw_fd)
                except OSError:
                    pass

    def submit(self, *, owner_role, callback_role=None, report_to=None, tool_name="", command, args=(),
               cwd="", env=None, strip_proxy=False, strip_secrets=False, title="", project=None,
               mutex_groups=(), mutex_mode="exclusive", gate=None, soft_deadline=None, soft_signal="none",
               hard_drain_timeout_seconds=None, timeout_seconds=None, reply_anchor=None,
               approval_id=None, call_id=None, outward=False):
        now_ts = float(self.wall_clock())
        if not isinstance(command, (list, tuple)) or not command or not all(isinstance(x, str) for x in command) or not command[0].strip():
            raise JobError("作业命令须为非空字符串数组")
        clean_args = [str(x) for x in (args or ())]
        if any("\0" in x or has_forbidden_char(x, allow_ws=True) for x in (*command, *clean_args)):
            raise JobError("作业命令参数含非法控制字符")
        if cwd and (not Path(cwd).expanduser().is_absolute() or has_forbidden_char(cwd)):
            raise JobError("cwd 须为合法绝对路径")
        mg, mm, g, sd_at, ss = validate_job_options(
            mutex_groups=mutex_groups, mutex_mode=mutex_mode, gate=gate,
            soft_deadline=soft_deadline, soft_signal=soft_signal,
            hard_drain_timeout_seconds=hard_drain_timeout_seconds,
            timeout_seconds=timeout_seconds, now_ts=now_ts,
        )
        seq, short = next(_JOB_SEQ), uuid.uuid4().hex[:8]
        jid = f"j-{dt.datetime.fromtimestamp(now_ts, BEIJING).strftime('%Y%m%d-%H%M%S')}-{seq:04d}-{short}"
        full_cmd = [*command, *clean_args]
        rdir = self._job_run_dir(jid)
        rec = {
            "id": jid,
            "owner_role": str(owner_role or "user"),
            "callback_role": str(callback_role or owner_role or "user"),
            "report_to": report_to,
            "tool_name": str(tool_name or ""),
            "command": full_cmd,
            "cwd": str(Path(cwd).expanduser().absolute()) if cwd else "",
            "env": dict(env or {}) if isinstance(env, dict) else {},
            "strip_proxy": bool(strip_proxy),
            "strip_secrets": bool(strip_secrets),
            "title": str(title or "").strip()[:80],
            "project": str(project).strip() if project else None,
            "status": "queued",
            "adopted": False,
            "pid": None,
            "pgid": None,
            "lstart": "",
            "created": now_ts,
            "started_at": None,
            "finished_at": None,
            "returncode": None,
            "exit_status": None,
            "queue_reason": "",
            "soft_deadline_at": sd_at,
            "soft_deadline_triggered": False,
            "soft_signal": ss,
            "hard_drain_timeout_seconds": hard_drain_timeout_seconds,
            "hard_timeout_triggered": False,
            "timeout_seconds": timeout_seconds,
            "drain_started_at": None,
            "drain_reason": "",
            "reply_anchor": dict(reply_anchor) if isinstance(reply_anchor, dict) else {},
            "approval_id": approval_id,
            "call_id": call_id,
            "outward": bool(outward or approval_id),
            "run_dir": str(rdir),
            "control_file": str(rdir / "control.json"),
            "drain_flag": str(rdir / "DRAIN"),
            "receipt_file": str(rdir / "receipt.json"),
            "receipt": None,
            "callback_sent": False,
            **({"mutex_groups": mg, "mutex_mode": mm} if mg else {}),
            **({"gate": g} if g else {}),
        }
        with file_lock(self.lock_path, exclusive=True):
            self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
            atomic_json(self._job_path(jid), rec)
        self.schedule_jobs(now=now_ts)
        return self.get(jid) or copy.deepcopy(rec)

    def submit_from_approval(self, apr, *, extra_env=None):
        spec = apr.get("job_spec") if isinstance(apr.get("job_spec"), dict) else {}
        cmd = list(apr.get("command") or ())
        if not cmd:
            raise JobError("审批记录缺少可执行命令")
        tool_name = str(apr.get("tool") or "")
        sd_val = spec.get("soft_deadline_at") if spec.get("soft_deadline_at") is not None else spec.get("soft_deadline")
        merged_env = dict(apr.get("env") or {})
        if isinstance(extra_env, dict):
            merged_env.update({str(k): str(v) for k, v in extra_env.items() if k})
        return self.submit(
            owner_role=apr.get("caller_role") or "user",
            callback_role=spec.get("callback_role") or apr.get("caller_role") or "user",
            report_to=spec.get("report_to"),
            tool_name=tool_name,
            command=cmd,
            args=(),
            cwd=apr.get("cwd") or "",
            env=merged_env,
            strip_proxy=bool(apr.get("strip_proxy")) or tool_name.startswith("perception-"),
            strip_secrets=False,
            title=spec.get("title") or tool_name,
            project=apr.get("project"),
            mutex_groups=spec.get("mutex_groups") or (),
            mutex_mode=spec.get("mutex_mode") or "exclusive",
            gate=spec.get("gate") or None,
            soft_deadline=sd_val,
            soft_signal=spec.get("soft_signal") or "none",
            hard_drain_timeout_seconds=spec.get("hard_drain_timeout_seconds"),
            timeout_seconds=spec.get("timeout_seconds"),
            reply_anchor=spec.get("reply_anchor") or {},
            approval_id=apr.get("id"),
            call_id=apr.get("call_id"),
            outward=True,
        )

    def adopt(self, *, pid, owner_role, callback_role=None, report_to=None, title="", project=None,
              mutex_groups=(), mutex_mode="exclusive", soft_deadline=None, soft_signal="none",
              hard_drain_timeout_seconds=None, reply_anchor=None):
        now_ts = float(self.wall_clock())
        try:
            pid_i = int(pid)
        except (TypeError, ValueError) as exc:
            raise JobError(f"PID 无效：{pid!r}") from exc
        if pid_i <= 1 or pid_i == os.getpid():
            raise JobError("不允许纳管 init 或内核自身 PID")
        if active_role_for_pid(pid_i) is not None:
            raise JobError(f"PID {pid_i} 属于内核活跃子会话进程组，不允许重复纳管")
        ident = ps_process_identity(pid_i)
        if ident is None or ident["state"].upper().startswith("Z"):
            raise JobError(f"进程 {pid_i} 不存在或已退出")
        if ident["uid"] != os.getuid():
            raise JobError(f"拒绝纳管非当前用户拥有的进程（pid={pid_i}）")
        mg, mm, _g, sd_at, ss = validate_job_options(
            mutex_groups=mutex_groups, mutex_mode=mutex_mode, gate=None,
            soft_deadline=soft_deadline, soft_signal=soft_signal,
            hard_drain_timeout_seconds=hard_drain_timeout_seconds, timeout_seconds=None, now_ts=now_ts,
        )
        seq, short = next(_JOB_SEQ), uuid.uuid4().hex[:8]
        jid = f"j-{dt.datetime.fromtimestamp(now_ts, BEIJING).strftime('%Y%m%d-%H%M%S')}-{seq:04d}-{short}"
        rdir = self._job_run_dir(jid)
        rec = {
            "id": jid,
            "owner_role": str(owner_role or "user"),
            "callback_role": str(callback_role or owner_role or "user"),
            "report_to": report_to,
            "tool_name": "",
            "command": [ident["command"]] if ident.get("command") else [],
            "cwd": "",
            "env": {},
            "strip_proxy": False,
            "strip_secrets": False,
            "title": str(title or ident.get("command") or f"adopt-{pid_i}").strip()[:80],
            "project": str(project).strip() if project else None,
            "status": "running",
            "adopted": True,
            "pid": pid_i,
            "pgid": ident["pgid"],
            "lstart": ident["lstart"],
            "created": now_ts,
            "started_at": now_ts,
            "finished_at": None,
            "returncode": None,
            "exit_status": None,
            "queue_reason": "",
            "soft_deadline_at": sd_at,
            "soft_deadline_triggered": False,
            "soft_signal": ss,
            "hard_drain_timeout_seconds": hard_drain_timeout_seconds,
            "hard_timeout_triggered": False,
            "timeout_seconds": None,
            "drain_started_at": None,
            "drain_reason": "",
            "reply_anchor": dict(reply_anchor) if isinstance(reply_anchor, dict) else {},
            "approval_id": None,
            "call_id": None,
            "run_dir": str(rdir),
            "control_file": str(rdir / "control.json"),
            "drain_flag": str(rdir / "DRAIN"),
            "receipt_file": str(rdir / "receipt.json"),
            "receipt": None,
            "callback_sent": False,
            **({"mutex_groups": mg, "mutex_mode": mm} if mg else {}),
        }
        lease_held = False
        try:
            with file_lock(self.lock_path, exclusive=True):
                for _, d in self._iter_active_unlocked():
                    if d.get("status") in ("running", "draining") and d.get("pid") == pid_i and d.get("lstart") == ident["lstart"]:
                        raise JobError(f"进程 {pid_i} 已被作业 {d['id']} 纳管")
                if mg and self.resources is not None:
                    ok, reason = self.resources.try_acquire(
                        f"job:{jid}", mg, mode=mm, owner_kind="job", label=title or jid, now=now_ts, track_wait=False,
                    )
                    if not ok:
                        raise JobError(f"无法获取互斥租约：{reason}")
                    lease_held = True
                self._write_control_files(rec, state="running", stop_new_dispatch=False)
                self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
                atomic_json(self._job_path(jid), rec)
        except Exception:
            if lease_held and self.resources is not None:
                self.resources.release(f"job:{jid}")
            raise
        if not self._register_kqueue_pid(pid_i, jid):
            if not is_same_process_alive(pid_i, ident["lstart"]):
                self._finalize_job_exit(jid, returncode=None)
        self._wake()
        return self.get(jid) or copy.deepcopy(rec)

    def _max_concurrent(self):
        try:
            val = int(get_setting("jobs.max_concurrent", 8, path=self.config_override))
        except (TypeError, ValueError):
            val = 8
        return max(1, val)

    def _spawn_detached(self, job):
        rdir = self._job_run_dir(job["id"])
        rdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        out_p, err_p = rdir / "stdout.log", rdir / "stderr.log"
        self._write_control_files(job, state="running", stop_new_dispatch=False)
        sd_iso = fmt_bj(job["soft_deadline_at"], "%Y-%m-%dT%H:%M:%S+08:00") if job.get("soft_deadline_at") else ""
        env = _job_env(
            strip_proxy=bool(job.get("strip_proxy")),
            strip_secrets=bool(job.get("strip_secrets")),
            job_env={
                **(job.get("env") or {}),
                "DUDU_JOB_ID": job["id"],
                "DUDU_JOB_DIR": str(rdir),
                "DUDU_JOB_CONTROL_FILE": str(rdir / "control.json"),
                "DUDU_JOB_DRAIN_FLAG": str(rdir / "DRAIN"),
                "DUDU_JOB_RECEIPT_FILE": str(rdir / "receipt.json"),
                "DUDU_JOB_SOFT_DEADLINE": sd_iso,
            },
        )
        with out_p.open("wb") as of, err_p.open("wb") as ef:
            proc = subprocess.Popen(
                list(job["command"]),
                cwd=job.get("cwd") or None,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=of,
                stderr=ef,
                start_new_session=True,
                close_fds=True,
            )
        return proc

    def _start_wait_thread(self, job_id, proc):
        def _wait():
            try:
                rc = proc.wait()
            except Exception:
                rc = None
            with self._mem_lock:
                self._procs.pop(job_id, None)
                self._waiters.pop(job_id, None)
            try:
                self._finalize_job_exit(job_id, returncode=rc)
            except Exception:
                logging.exception("作业退出回调失败（job=%s）", job_id)

        t = threading.Thread(target=_wait, name=f"dudu-job-wait-{job_id[:16]}", daemon=True)
        with self._mem_lock:
            self._procs[job_id] = proc
            self._waiters[job_id] = t
        try:
            t.start()
        except Exception:
            with self._mem_lock:
                self._procs.pop(job_id, None)
                self._waiters.pop(job_id, None)
            raise

    def schedule_jobs(self, *, now=None):
        now_ts = float(self.wall_clock() if now is None else now)
        limit = self._max_concurrent()
        launched, spawn_failed = [], []
        with file_lock(self.lock_path, exclusive=True):
            items = self._iter_active_unlocked()
            active_cnt = sum(1 for _, d in items if d.get("status") in ("running", "draining"))
            queued = sorted(
                ((p, d) for p, d in items if d.get("status") == "queued"),
                key=lambda x: (float(x[1].get("created") or 0.0), x[0].name),
            )
            for p, job in queued:
                jid = job["id"]
                if active_cnt >= limit:
                    if job.get("queue_reason") != f"已达后台作业并发上限（{limit}）":
                        atomic_json(p, dict(job, queue_reason=f"已达后台作业并发上限（{limit}）"))
                    break
                mg = job.get("mutex_groups") or ()
                gate = job.get("gate") or None
                lease_held = False
                if self.resources is not None and (mg or gate):
                    ok, reason = self.resources.try_acquire(
                        f"job:{jid}", mg, mode=job.get("mutex_mode", "exclusive"),
                        owner_kind="job", label=job.get("title") or jid,
                        gate=gate, now=now_ts, track_wait=True,
                    )
                    if not ok:
                        if job.get("queue_reason") != reason:
                            atomic_json(p, dict(job, queue_reason=reason))
                        continue
                    lease_held = bool(mg)
                try:
                    proc = self._spawn_detached(job)
                except Exception as exc:
                    if lease_held and self.resources is not None:
                        self.resources.release(f"job:{jid}")
                    err_txt = f"启动后台作业失败：{exc}"
                    upd = dict(
                        job, status="failed", exit_status="spawn_failed", returncode=127,
                        finished_at=now_ts, queue_reason="", callback_sent=False,
                        receipt=self._build_receipt(job, status="failed", exit_status="spawn_failed", rc=127, now_ts=now_ts, extra_error=err_txt),
                    )
                    self._archive_unlocked(p, upd)
                    spawn_failed.append(upd)
                    continue
                upd = dict(job, status="running", pid=proc.pid, pgid=proc.pid, lstart="", started_at=now_ts, queue_reason="")
                try:
                    atomic_json(p, upd)
                except Exception:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except OSError:
                        try:
                            proc.kill()
                        except OSError:
                            pass
                    try:
                        proc.wait(timeout=1.0)
                    except Exception:
                        pass
                    if lease_held and self.resources is not None:
                        self.resources.release(f"job:{jid}")
                    raise
                launched.append((jid, proc))
                active_cnt += 1

        # 锁外查询 lstart 并写回，避免持 jobs.lock 期间阻塞 ps 调用
        for jid, proc in launched:
            ident = ps_process_identity(proc.pid)
            if ident is not None:
                with file_lock(self.lock_path, exclusive=True):
                    p = self._job_path(jid)
                    cur = read_json(p)
                    if isinstance(cur, dict) and cur.get("status") in ("running", "draining") and cur.get("pid") == proc.pid:
                        atomic_json(p, dict(cur, pgid=ident["pgid"], lstart=ident["lstart"]))
            try:
                self._start_wait_thread(jid, proc)
            except Exception as exc:
                logging.warning("启动作业等待线程失败（job=%s），交由兜底探针跟踪：%s", jid, exc)
        for failed_job in spawn_failed:
            if self._enqueue_callback(failed_job):
                self._mark_callback_sent(failed_job["id"])
        return len(launched)

    def _mark_callback_sent(self, job_id):
        try:
            with file_lock(self.lock_path, exclusive=True):
                if (ddir := self.root / "done").is_dir():
                    for md in sorted((x for x in ddir.iterdir() if x.is_dir()), reverse=True):
                        target = md / f"{job_id}.json"
                        if isinstance(d := read_json(target), dict) and not d.get("callback_sent"):
                            atomic_json(target, dict(d, callback_sent=True))
                            return
        except OSError:
            pass

    def _build_receipt(self, job, *, status, exit_status, rc, now_ts, extra_error=""):
        rdir = self._job_run_dir(job["id"])
        biz = _read_business_receipt(rdir / "receipt.json")
        out_tail = redact_receipt_value(_tail_text(rdir / "stdout.log"))
        err_tail = redact_receipt_value(_tail_text(rdir / "stderr.log"))
        started = job.get("started_at") or job.get("created") or now_ts
        dur = max(0.0, round(float(now_ts) - float(started), 2))
        rec = {
            "schema": "dudu.job_receipt.v1",
            "job_id": job["id"],
            "title": job.get("title") or "",
            "tool": job.get("tool_name") or "",
            "project": job.get("project"),
            "owner_role": job.get("owner_role") or "",
            "callback_role": job.get("callback_role") or "",
            "status": status,
            "exit_status": exit_status,
            "returncode": rc,
            "adopted": bool(job.get("adopted")),
            "soft_deadline_triggered": bool(job.get("soft_deadline_triggered")),
            "hard_timeout_triggered": bool(job.get("hard_timeout_triggered")),
            "started_at": started,
            "finished_at": now_ts,
            "duration_seconds": dur,
            "mutex_groups": list(job.get("mutex_groups") or ()),
            "mutex_mode": job.get("mutex_mode") or "",
            "stdout_tail": out_tail,
            "stderr_tail": err_tail,
        }
        for k in _RECEIPT_BUSINESS_KEYS:
            if k in biz:
                rec[k] = redact_receipt_value(biz[k])
        if extra_error:
            rec["error"] = redact_receipt_value(extra_error)
        return rec

    def _format_callback_letter(self, job, receipt):
        rc_s = "未知（脱离期间退出）" if receipt.get("returncode") is None else str(receipt["returncode"])
        lines = [
            f"【后台作业退出回执】（编号：{job['id']}｜状态：{receipt['status']}｜退出码：{rc_s}）",
            f"标题：{job.get('title') or job['id']}",
            f"耗时：{receipt['duration_seconds']} 秒｜软止损触发：{'是' if receipt.get('soft_deadline_triggered') else '否'}",
        ]
        if receipt.get("planned") is not None or receipt.get("completed") is not None:
            lines.append(f"进度：{receipt.get('completed', '?')}/{receipt.get('planned', '?')}｜停止标记：{receipt.get('stopped', False)}")
        if receipt.get("counts"):
            lines.append("统计：" + json.dumps(receipt["counts"], ensure_ascii=False))
        if receipt.get("summary"):
            lines.append("业务摘要：" + str(receipt["summary"])[:800])
        if receipt.get("error"):
            lines.append("异常：" + str(receipt["error"])[:600])
        if receipt.get("status") == "unknown":
            lines.append("注意：外部动作结果不明（脱离期间退出或超时中止，无明确退出码），请先核对外部实际状态再决定是否补发，严禁盲目重跑。")
        if receipt.get("stdout_tail"):
            lines.append("stdout 尾部：\n" + receipt["stdout_tail"][-1200:])
        if receipt.get("stderr_tail"):
            lines.append("stderr 尾部：\n" + receipt["stderr_tail"][-800:])
        lines.append(f"回执文件：{job.get('run_dir', '')}/receipt.json")
        return "\n".join(lines)

    def _enqueue_callback(self, job):
        if self.mailbox is None:
            return False
        tgt = str(job.get("callback_role") or job.get("owner_role") or "").strip()
        if not tgt or (self.roles is not None and self.roles.get_role(tgt) is None):
            if self.roles is not None and (lead := self.roles.get_lead()):
                tgt = lead["name"]
            else:
                return False
        receipt = job.get("receipt") or {}
        anchor = job.get("reply_anchor") if isinstance(job.get("reply_anchor"), dict) else {}
        ek = f"job-exit:{job['id']}"
        res = self.mailbox.enqueue(
            tgt,
            self._format_callback_letter(job, receipt),
            sender="system",
            project=job.get("project"),
            title=job.get("title") or f"作业结束：{job['id']}",
            kind="job_result",
            priority="high",
            report_to=job.get("report_to"),
            event_key=ek,
            reply_chat_id=anchor.get("reply_chat_id") or "",
            reply_to=anchor.get("reply_to") or "",
            reply_in_thread=bool(anchor.get("reply_in_thread", True)),
            is_team=bool(anchor.get("is_team", False)),
            channel_tag=anchor.get("channel_tag") or None,
            origin_query=anchor.get("origin_query") or None,
            origin_created=anchor.get("origin_created"),
        )
        if res is not None:
            self._wake()
            return True
        return False

    def _finalize_job_exit(self, job_id, *, returncode=None, cancelled_reason="", force_status=None, hard_timeout=False):
        finalized_job = None
        try:
            with self._mem_lock:
                ov = self._pending_exit_override.pop(job_id, None)
            if ov is not None:
                ov_status, ov_reason, ov_hard = ov
                force_status = force_status or ov_status
                cancelled_reason = cancelled_reason or ov_reason
                hard_timeout = hard_timeout or ov_hard
            with file_lock(self.lock_path, exclusive=True):
                p = self._job_path(job_id)
                job = read_json(p)
                if not isinstance(job, dict) or job.get("status") in TERMINAL_STATUSES:
                    return None
                now_ts = float(self.wall_clock())
                rc = returncode
                if rc is None and not cancelled_reason and not force_status:
                    biz = _read_business_receipt(self._job_run_dir(job_id) / "receipt.json")
                    if type(biz.get("rc")) is int:
                        rc = biz["rc"]
                    elif type(biz.get("returncode")) is int:
                        rc = biz["returncode"]
                is_outward = bool(job.get("approval_id") or job.get("outward"))
                if force_status:
                    status, exit_status = force_status, force_status
                elif cancelled_reason:
                    status, exit_status = "cancelled", "cancelled"
                elif hard_timeout and is_outward and rc != 0:
                    status, exit_status = "unknown", "unknown"
                elif rc == 0:
                    status, exit_status = "done", "ok"
                elif rc is None:
                    status, exit_status = ("unknown", "unknown") if is_outward else ("exited", "exited")
                else:
                    status, exit_status = "failed", f"exit_{rc}"
                if hard_timeout:
                    job["hard_timeout_triggered"] = True
                receipt = self._build_receipt(job, status=status, exit_status=exit_status, rc=rc, now_ts=now_ts, extra_error=cancelled_reason)
                upd = dict(
                    job,
                    status=status,
                    exit_status=exit_status,
                    returncode=rc,
                    finished_at=now_ts,
                    receipt=receipt,
                    callback_sent=False,
                )
                self._archive_unlocked(p, upd)
                finalized_job = copy.deepcopy(upd)
        finally:
            if self.resources is not None:
                self.resources.release(f"job:{job_id}")
        if finalized_job is None:
            return None
        if finalized_job.get("status") == "unknown" and finalized_job.get("approval_id") and self.tools is not None:
            try:
                self.tools.mark_approval_unknown(
                    finalized_job["approval_id"],
                    reason="对外后台托管作业脱离期间退出或硬超时中止，外部结果不明，请先对账再决定是否补发",
                    job_id=finalized_job["id"],
                )
            except Exception:
                logging.exception("联动标记关联审批单 unknown 失败（job=%s, apr=%s）", finalized_job["id"], finalized_job["approval_id"])
        if finalized_job.get("tool_name") and self.tools is not None:
            try:
                rec = finalized_job["receipt"]
                self.tools.log_call(self.tools._rec(
                    call_id=finalized_job.get("call_id") or self.tools.next_call_id(),
                    tool=finalized_job["tool_name"],
                    mode="job_exit",
                    status=rec["exit_status"],
                    role=finalized_job.get("owner_role") or "user",
                    project=finalized_job.get("project"),
                    command=redact_receipt_value(finalized_job.get("command") or []),
                    cwd=finalized_job.get("cwd") or "",
                    returncode=rec.get("returncode"),
                    duration_ms=int(float(rec.get("duration_seconds") or 0.0) * 1000),
                    stdout_preview=str(rec.get("stdout_tail") or "")[-1000:],
                    stderr_preview=str(rec.get("stderr_tail") or "")[-1000:],
                    job_id=finalized_job["id"],
                    **({"approval_id": finalized_job["approval_id"]} if finalized_job.get("approval_id") else {}),
                ))
            except Exception:
                pass
        if self._enqueue_callback(finalized_job):
            self._mark_callback_sent(finalized_job["id"])
            finalized_job["callback_sent"] = True
        return finalized_job

    def drain(self, job_id, *, reason="manual_drain"):
        with file_lock(self.lock_path, exclusive=True):
            p = self._job_path(job_id)
            job = read_json(p)
            if not isinstance(job, dict):
                archived = self._get_unlocked(job_id)
                if archived is None:
                    raise JobError(f"未找到后台作业：{job_id}")
                return archived, False
            if job.get("status") not in ("running", "draining"):
                return copy.deepcopy(job), False
            now_ts = float(self.wall_clock())
            first_drain = job.get("status") == "running"
            upd = dict(
                job,
                status="draining",
                soft_deadline_triggered=True,
                drain_started_at=job.get("drain_started_at") or now_ts,
                drain_reason=str(reason or "manual_drain"),
            )
            atomic_json(p, upd)
        self._write_control_files(upd, state="draining", stop_new_dispatch=True, reason=upd["drain_reason"])
        if first_drain:
            sig = VALID_SOFT_SIGNALS.get(str(upd.get("soft_signal") or "none").lower())
            if sig is not None:
                self._signal_job(upd, sig)
        return copy.deepcopy(upd), first_drain

    def cancel(self, job_id, *, reason="manual_cancel"):
        target = str(job_id or "").strip()
        with file_lock(self.lock_path, exclusive=True):
            p = self._job_path(target)
            job = read_json(p)
            if not isinstance(job, dict):
                archived = self._get_unlocked(target)
                return (archived, archived.get("status")) if archived else (None, None)
            prev = job.get("status")
            if prev in TERMINAL_STATUSES:
                return copy.deepcopy(job), prev
            if prev == "queued":
                now_ts = float(self.wall_clock())
                upd = dict(
                    job, status="cancelled", exit_status="cancelled", finished_at=now_ts, queue_reason="",
                    receipt=self._build_receipt(job, status="cancelled", exit_status="cancelled", rc=None, now_ts=now_ts, extra_error=reason),
                    callback_sent=False,
                )
                self._archive_unlocked(p, upd)
                if self.resources is not None:
                    self.resources.cancel_wait(f"job:{target}")
                return copy.deepcopy(upd), prev
        with self._mem_lock:
            self._pending_exit_override[target] = ("cancelled", reason, False)
        self._signal_job(job, signal.SIGTERM)
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            if not is_same_process_alive(job.get("pid"), job.get("lstart") or ""):
                break
            time.sleep(0.05)
        if is_same_process_alive(job.get("pid"), job.get("lstart") or ""):
            self._signal_job(job, signal.SIGKILL)
        finalized = self._finalize_job_exit(target, returncode=None, cancelled_reason=reason, force_status="cancelled")
        return finalized or self.get(target), prev

    def recover_on_startup(self, *, now=None):
        """内核启动早期调用（先于 routines.step）：存活作业立即恢复互斥租约并重挂 kqueue；已退出作业立即补发回执。"""
        now_ts = float(self.wall_clock() if now is None else now)
        reattached, exited = [], []
        with file_lock(self.lock_path, exclusive=False):
            active = [(p, d) for p, d in self._iter_active_unlocked() if d.get("status") in ("running", "draining")]
        for _p, job in active:
            jid = job["id"]
            if is_same_process_alive(job.get("pid"), job.get("lstart") or ""):
                mg = job.get("mutex_groups") or ()
                if mg and self.resources is not None:
                    ok_r, r_reason = self.resources.try_acquire(
                        f"job:{jid}", mg, mode=job.get("mutex_mode", "exclusive"),
                        owner_kind="job", label=job.get("title") or jid,
                        now=now_ts, track_wait=False, force_reattach=True,
                    )
                    if not ok_r:
                        logging.warning("重启恢复托管作业 %s 互斥租约失败：%s", jid, r_reason)
                if not self._register_kqueue_pid(job["pid"], jid):
                    if not is_same_process_alive(job.get("pid"), job.get("lstart") or ""):
                        exited.append(jid)
                        continue
                reattached.append(jid)
            else:
                exited.append(jid)
        for jid in exited:
            self._finalize_job_exit(jid, returncode=None)
        return {"reattached": reattached, "exited": exited}

    def next_timer_timeout(self, default=5.0):
        best = float(default)
        now_ts = float(self.wall_clock())
        with file_lock(self.lock_path, exclusive=False):
            for _, job in self._iter_active_unlocked():
                st = job.get("status")
                if st == "running" and job.get("soft_deadline_at"):
                    best = min(best, max(0.05, float(job["soft_deadline_at"]) - now_ts))
                if st == "draining" and job.get("hard_drain_timeout_seconds") and job.get("drain_started_at"):
                    end = float(job["drain_started_at"]) + float(job["hard_drain_timeout_seconds"])
                    best = min(best, max(0.05, end - now_ts))
                if st in ("running", "draining") and job.get("timeout_seconds") and job.get("started_at"):
                    end = float(job["started_at"]) + float(job["timeout_seconds"])
                    best = min(best, max(0.05, end - now_ts))
        return best

    def step(self, *, now=None):
        now_ts = float(self.wall_clock() if now is None else now)
        self.schedule_jobs(now=now_ts)
        with file_lock(self.lock_path, exclusive=False):
            active = [copy.deepcopy(d) for _, d in self._iter_active_unlocked() if d.get("status") in ("running", "draining")]
        do_probe = (now_ts < self._last_fallback_probe) or ((now_ts - self._last_fallback_probe) >= 10.0)
        if do_probe:
            self._last_fallback_probe = now_ts
        for job in active:
            jid = job["id"]
            if job.get("status") == "running" and job.get("soft_deadline_at") is not None and now_ts >= float(job["soft_deadline_at"]):
                self.drain(jid, reason="soft_deadline")
                job["status"] = "draining"
                job["drain_started_at"] = job.get("drain_started_at") or now_ts
            hard_hit = False
            if job.get("status") == "draining" and job.get("hard_drain_timeout_seconds") and job.get("drain_started_at"):
                if (now_ts - float(job["drain_started_at"])) >= float(job["hard_drain_timeout_seconds"]):
                    hard_hit = True
            if not hard_hit and job.get("timeout_seconds") and job.get("started_at"):
                if (now_ts - float(job["started_at"])) >= float(job["timeout_seconds"]):
                    hard_hit = True
            if hard_hit:
                is_outward = bool(job.get("approval_id") or job.get("outward"))
                hard_status = "unknown" if is_outward else "failed"
                hard_reason = "硬超时终止（外部结果不明，请先对账）" if is_outward else "硬超时终止"
                with self._mem_lock:
                    self._pending_exit_override[jid] = (hard_status, hard_reason, True)
                self._signal_job(job, signal.SIGTERM)
                deadline = time.monotonic() + 1.0
                while time.monotonic() < deadline and is_same_process_alive(job.get("pid"), job.get("lstart") or ""):
                    time.sleep(0.05)
                if is_same_process_alive(job.get("pid"), job.get("lstart") or ""):
                    self._signal_job(job, signal.SIGKILL)
                self._finalize_job_exit(jid, returncode=None, cancelled_reason=hard_reason, force_status=hard_status, hard_timeout=True)
                continue
            with self._mem_lock:
                has_inproc_waiter = jid in self._procs
            if do_probe and not has_inproc_waiter:
                if not is_same_process_alive(job.get("pid"), job.get("lstart") or ""):
                    self._finalize_job_exit(jid, returncode=None)

    def get(self, job_id):
        with file_lock(self.lock_path, exclusive=False):
            return self._get_unlocked(job_id)

    def list_jobs(self, *, statuses=None, owner_role=None, include_done=False, limit=50):
        allowed = set(statuses) if statuses is not None else None
        need_done = include_done or (allowed is not None and not allowed.issubset(ACTIVE_STATUSES))
        with file_lock(self.lock_path, exclusive=False):
            items = [d for _, d in self._iter_active_unlocked()]
            if need_done:
                items.extend(d for _, d in self._iter_done_unlocked(newest_first=True))
        items = [
            d for d in items
            if (allowed is None or d.get("status") in allowed)
            and (owner_role is None or d.get("owner_role") == owner_role)
        ]
        items.sort(key=lambda d: (0 if d.get("status") in ACTIVE_STATUSES else 1, -float(d.get("created") or 0.0)))
        return [copy.deepcopy(d) for d in (items[:limit] if limit else items)]

    def prune_runs(self, *, now=None):
        if not self.runs_dir.is_dir():
            return 0
        try:
            days = int(get_setting("jobs.retention_days", 7, path=self.config_override))
        except (TypeError, ValueError):
            days = 7
        cutoff = float(self.wall_clock() if now is None else now) - float(max(1, days) * 86400)
        with file_lock(self.lock_path, exclusive=False):
            active_ids = {d["id"] for _, d in self._iter_active_unlocked() if d.get("status") in ACTIVE_STATUSES}
        removed = 0
        for entry in list(self.runs_dir.iterdir()):
            if entry.is_symlink() or not entry.is_dir() or entry.name in active_ids:
                continue
            try:
                if entry.stat().st_mtime < cutoff:
                    shutil.rmtree(entry, ignore_errors=True)
                    if not entry.exists():
                        removed += 1
            except OSError:
                continue
        return removed

    def format_list(self, *, include_done=False, owner_role=None):
        rows = self.list_jobs(include_done=include_done, owner_role=owner_role, limit=30)
        if not rows:
            return "当前没有后台托管作业。"
        now_ts = float(self.wall_clock())
        out = ["后台托管作业："]
        for j in rows:
            st = j.get("status")
            mg = ",".join(j.get("mutex_groups") or ()) or "无"
            mm = j.get("mutex_mode") or "-"
            dur = max(0, int((j.get("finished_at") or now_ts) - float(j.get("started_at") or j.get("created") or now_ts)))
            sd = f"｜软止损：{fmt_bj(j['soft_deadline_at'], '%H:%M')}" if j.get("soft_deadline_at") else ""
            pid_s = f"｜PID:{j['pid']}" if j.get("pid") else ""
            q_s = f"｜原因：{j['queue_reason']}" if j.get("queue_reason") else ""
            out.append(f"- {j['id']}｜{st}｜{j.get('owner_role')}｜「{j.get('title') or j.get('tool_name') or '作业'}」{pid_s}｜互斥：{mg}({mm}){sd}｜{dur}s{q_s}")
        return "\n".join(out)

    def format_show(self, job_id, *, job=None):
        j = job if isinstance(job, dict) else self.get(job_id)
        if j is None:
            raise JobError(f"未找到后台作业：{job_id}")
        lines = [
            f"作业编号：{j['id']}",
            f"状态：{j.get('status')}（退出：{j.get('exit_status') or '—'}，返回码：{j.get('returncode')}）",
            f"标题：{j.get('title') or '—'}｜工具：{j.get('tool_name') or '（纳管进程）'}",
            f"归属：{j.get('owner_role')}｜回调：{j.get('callback_role')}｜项目：{j.get('project') or '无'}",
            f"进程：PID={j.get('pid')} PGID={j.get('pgid')} 纳管={'是' if j.get('adopted') else '否'}",
            f"互斥组：{','.join(j.get('mutex_groups') or ()) or '无'}（{j.get('mutex_mode') or '—'}）",
            f"软止损：{fmt_bj(j.get('soft_deadline_at'))}｜已触发：{'是' if j.get('soft_deadline_triggered') else '否'}｜信号：{j.get('soft_signal') or 'none'}",
            f"控制文件：{j.get('control_file')}",
            f"回执文件：{j.get('receipt_file')}",
        ]
        if j.get("queue_reason"):
            lines.append(f"排队原因：{j['queue_reason']}")
        if j.get("receipt"):
            lines.append("统一回执：" + json.dumps(redact_receipt_value(j["receipt"]), ensure_ascii=False, indent=2)[:2500])
        return "\n".join(lines)
