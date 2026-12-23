"""状态目录、原子文件持久化与通用校验/时间辅助（atomic_json、read_json、JSONL 追加与文件锁）。"""
import datetime as dt
import fcntl
import hashlib
import json
import os
import tempfile
import unicodedata
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN_DIR = ROOT / "bin"
BEIJING = dt.timezone(dt.timedelta(hours=8))
FORBIDDEN_CC = frozenset({"Cc", "Cf", "Zl", "Zp", "Co", "Cs", "Cn"})


def has_forbidden_char(value, *, allow_ws=False, allow_cc=()):
    allowed = ("\t", "\n") if allow_ws else allow_cc
    return any(unicodedata.category(ch) in FORBIDDEN_CC and ch not in allowed for ch in str(value))


def fmt_bj(ts, fmt="%Y-%m-%d %H:%M:%S", empty="—"):
    return dt.datetime.fromtimestamp(float(ts), BEIJING).strftime(fmt) if isinstance(ts, (int, float)) else empty


def state_dir(override=None):
    if override is not None:
        return Path(override).expanduser().resolve()
    raw = (os.environ.get("DUDU_STATE") or "").strip()
    return Path(raw).expanduser().resolve() if raw else (Path.home() / ".local/state/dudu-core").resolve()


def _sub(name):
    return lambda base=None: state_dir(base) / name


roles_path, mailbox_root, runs_root, tasks_root = _sub("roles.json"), _sub("mailbox"), _sub("runs"), _sub("tasks")
jobs_root, job_runs_root = _sub("jobs"), _sub("job-runs")
routines_path, routines_state_path, usage_root = _sub("routines.json"), _sub("routines_state.json"), _sub("usage")
projects_state_path, skills_path, tools_path = _sub("projects.json"), _sub("skills.json"), _sub("tools.json")
health_log_path, tool_calls_path = _sub("health.jsonl"), _sub("tool_calls.jsonl")
outward_pending_path, approvals_path, pairing_path = _sub("outward_pending.json"), _sub("approvals.json"), _sub("pairing.json")
authz_policies_path = _sub("authz_policies.json")
board_token_path, board_info_path = _sub("board_token"), _sub("board_info.json")


def socket_dir():
    return Path(f"/private/tmp/dudu-core-{os.getuid()}")


def socket_path(base=None):
    if raw := (os.environ.get("DUDU_SOCKET") or "").strip():
        return Path(raw).expanduser()
    resolved = state_dir(base)
    sdir = socket_dir()
    sdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(sdir, 0o700)
    return sdir / f"{hashlib.sha256(os.fsencode(str(resolved))).hexdigest()[:16]}.sock"


def read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default


def atomic_bytes(path, raw_bytes, *, mode=0o600):
    target = Path(path)
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".dudu-", suffix=".tmp", dir=str(target.parent))
    cand = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        cand.replace(target)
    finally:
        cand.unlink(missing_ok=True)


def atomic_json(path, data, *, mode=0o600):
    atomic_bytes(path, (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8"), mode=mode)


def append_jsonl(path, record):
    target = Path(path)
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
    with target.with_suffix(target.suffix + ".lock").open("a", encoding="utf-8") as lfh:
        fcntl.flock(lfh.fileno(), fcntl.LOCK_EX)
        fd = os.open(target, os.O_APPEND | os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())


def read_jsonl(path):
    try:
        with Path(path).open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    try:
                        yield json.loads(line)
                    except ValueError:
                        continue
    except FileNotFoundError:
        return


@contextmanager
def file_lock(path, *, exclusive=True):
    target = Path(path)
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        yield
