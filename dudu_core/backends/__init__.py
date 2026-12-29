"""底座公共能力：统一文件落盘运行与崩溃接管（G8）、卡住检测、进程组鉴权（S1）、错误分类、用量提取与协议残留清理（G9）。"""
import html
import json
import math
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from ..config import get_setting
from ..paths import BIN_DIR

EMPTY_REPLY_TEXT = "（本轮无文字结论）"
STEP_BUDGET_EXIT_CODE = -201
SOFT_TIMEOUT_EXIT_CODE = -202
_ACTIVE_LOCK, _ACTIVE_PGIDS = threading.Lock(), {}

# G9：仅剥离已闭合协议块，不加 |\Z 避免未闭合标签截断其后全部正文
_RECEIPT_BLOCK = re.compile(r"(?m)^[ \t]*```agent-receipt[ \t]*\r?\n.*?^[ \t]*```[ \t]*(?=\r?$)", re.S)
_XML_TOOL_BLOCK = re.compile(r"<\s*(?P<tag>invoke|tool_calls?|tool_results?|tool_use|function_calls?|function_results?)\b.*?<\s*/\s*(?P=tag)\s*>", re.I | re.S)
_XML_ORPHAN_TAG = re.compile(r"<\s*/?\s*(?:invoke|tool_calls?|tool_results?|tool_use|function_calls?|function_results?|parameter)\b[^>]*>", re.I)
_SPECIAL_TOKEN_BLOCK = re.compile(r"<\s*\|\s*(?:DSML|tool_call|tool_response)\s*\|.*?<\s*\|\s*(?:im_end|end_of_turn)\s*\|\s*>|<\s*\|\s*(?:im_start|im_end|DSML|tool_call|tool_response)\s*\|\s*>", re.I | re.S)
_JSON_TOOL_LINE = re.compile(r"(?m)^[ \t]*\{[^\n]*(?:\"tool_calls\"|\"function_call\"|\"tool_use_id\"|\"tool_call_id\"|\"type\"\s*:\s*\"(?:function_call|tool_call|tool_result|tool_use)\"|\"role\"\s*:\s*\"tool\")[^\n]*\}[ \t]*\r?\n?", re.I)


def empty_usage():
    return {"input_tokens": None, "output_tokens": None, "cache_tokens": None, "thinking_tokens": None, "context_ratio": None}


def extract_usage(raw, *, input_includes_cache=False):
    if not isinstance(raw, dict):
        return empty_usage()
    pick = lambda *ks: next((raw[k] for k in ks if type(raw.get(k)) is int and raw[k] >= 0), None)
    inp, out = pick("input_tokens", "prompt_tokens", "inputTokens"), pick("output_tokens", "completion_tokens", "outputTokens")
    cache = pick("cache_read_tokens", "cached_input_tokens", "cached_tokens", "cache_tokens", "cacheReadTokens")
    think = pick("thinking_tokens", "reasoning_output_tokens", "reasoning_tokens", "thinkingTokens", "reasoningTokens")
    if input_includes_cache and inp is not None and cache is not None:
        inp = max(0, inp - cache)
    ratio = raw.get("context_usage_ratio")
    if not (isinstance(ratio, (int, float)) and not isinstance(ratio, bool) and 0 <= ratio <= 1.5):
        win = pick("context_window")
        ratio = min(1.0, (inp + (cache or 0)) / win) if (win and win > 0 and inp is not None) else None
    return {"input_tokens": inp, "output_tokens": out, "cache_tokens": cache, "thinking_tokens": think, "context_ratio": ratio}


def ok_result(text, *, session=None, model="", usage=None):
    return {"ok": True, "text": text, "session": session, "model": model, "usage": usage or empty_usage(), "error_kind": None, "error_reason": None, "returncode": 0}


def fail_result(reason, *, kind="unavailable", session=None, model="", usage=None, code=1):
    return {"ok": False, "text": "", "session": session, "model": model, "usage": usage or empty_usage(), "error_kind": kind, "error_reason": reason, "returncode": code}


def budget_exceeded_result(reason, *, partial_text="", session=None, model="", usage=None, code=STEP_BUDGET_EXIT_CODE):
    return {
        "ok": False, "text": str(partial_text or "").strip(), "session": session, "model": model,
        "usage": usage or empty_usage(), "error_kind": "budget_exceeded", "error_reason": reason, "returncode": code,
    }


def clean_protocol_residue(text):
    if not isinstance(text, str):
        return ""
    cleaned = _JSON_TOOL_LINE.sub("", _SPECIAL_TOKEN_BLOCK.sub("", _XML_ORPHAN_TAG.sub("", _XML_TOOL_BLOCK.sub("", _RECEIPT_BLOCK.sub("", text)))))
    if "&lt;" in cleaned and ("tool_call" in cleaned or "function_call" in cleaned or "DSML" in cleaned):
        cleaned = _SPECIAL_TOKEN_BLOCK.sub("", _XML_ORPHAN_TAG.sub("", _XML_TOOL_BLOCK.sub("", html.unescape(cleaned))))
    return re.sub(r"\n{3,}", "\n\n", cleaned).strip()


def resolve_cli_binary(env_var, cfg_key, bin_name, fallback_paths=(), *, cfg=None):
    for raw in ((os.environ.get(env_var) or "").strip(), str(get_setting(cfg_key, "", config=cfg) or "").strip()):
        if raw:
            p = Path(raw).expanduser()
            return str(p) if p.is_file() else None
    if found := shutil.which(bin_name):
        return found
    return next((str(p) for fb in fallback_paths if (p := Path(fb).expanduser()).is_file()), None)


def resolve_cli_model(model, cfg_key, default, *, cfg=None):
    return model.strip() if (isinstance(model, str) and model.strip()) else str(get_setting(cfg_key, default, config=cfg) or default).strip()


def child_env(*, proxy="", extra=None, include_dudu_bin=True):
    env = {
        k: v for k, v in os.environ.items()
        if not k.startswith(("CLAUDE", "ANTHROPIC", "ANTIGRAVITY_", "DYLD_", "LD_", "PYTHON"))
        and k not in {
            "OPENAI_API_KEY", "DUDU_ROLE", "DUDU_TOKEN", "DUDU_AUTH_FILE",
            "DUDU_TASK_ID", "DUDU_TASK_LEAF", "DUDU_CONFIG",
        }
    }
    if eff_proxy := (proxy or env.get("HTTPS_PROXY") or env.get("HTTP_PROXY") or "").strip():
        env.update(HTTP_PROXY=eff_proxy, HTTPS_PROXY=eff_proxy)
        env.setdefault("NO_PROXY", "127.0.0.1,localhost")
    bin_s = str(BIN_DIR)
    parts = [p for p in str(env.get("PATH") or "").split(os.pathsep) if p and p != bin_s]
    env["PATH"] = os.pathsep.join([bin_s, *parts] if include_dudu_bin else parts)
    if extra:
        env.update({k: str(v) for k, v in extra.items() if v is not None})
    return env


_PERM_TLS_CERT_RE = re.compile(
    r"x509:|certificate (?:has expired|expired|is not yet valid|is valid for|verify failed|has been revoked|revoked)|"
    r"failed to verify certificate|unable to verify the first certificate|"
    r"local issuer certificate|issuer[_ -]?cert(?:[_ -]?locally)?|"
    r"cert(?:ificate)?[_ -]?verify[_ -]?failed|cert[_ -]?authority[_ -]?invalid|"
    r"cert[_ -]?revoked|cert[_ -]?has[_ -]?expired|cert[_ -]?not[_ -]?yet[_ -]?valid|"
    r"cert[_ -]?date[_ -]?invalid|cert[_ -]?common[_ -]?name[_ -]?invalid|"
    r"cert[_ -]?altname[_ -]?invalid|err[_ -]?cert[_ -]?invalid|cert[_ -]?untrusted|"
    r"weak[_ -]?signature[_ -]?algorithm|pinned[_ -]?key[_ -]?not[_ -]?in[_ -]?cert[_ -]?chain|"
    r"hostname[_ -]?mismatch|unable[_ -]?to[_ -]?verify[_ -]?leaf[_ -]?signature|"
    r"(?:tlsv1(?:3)?|sslv3) alert (?:unknown ca|(?:bad|expired|unsupported)[_ ]certificate|certificate[_ ](?:expired|unknown|required))|"
    r"tls:\s*(?:(?:bad|expired|unsupported)[_ ]certificate|certificate[_ ](?:expired|unknown|required)|unknown[_ ]certificate)(?:$|[^A-Za-z0-9_])|"
    r"unknown (?:certificate )?authority|self[-_ ]signed|"
    r"(?:^|[^A-Za-z0-9])revoked(?:$|[^A-Za-z0-9])|bad[_ -]?cert[_ -]?domain",
    re.I,
)


_CONTENT_SAFETY_RE = re.compile(
    r"\b(?:response|output|request|prompt|message|generation|completion)\s+(?:was\s+)?blocked by (?:the\s+)?(?:content[ _-]?)?(?:safety|filtering)(?: filters?| policy| system)?\b|"
    r"\bresponse was filtered due to the prompt triggering\b|"
    r"\bblocked by (?:content[ _-]?)?safety(?: filters?| system)\b|"
    r"(?<![A-Za-z0-9_])[\"']?(?:finish_reason|block_?reason|stop_reason)[\"']?\s*[:=]\s*[\"']?(?:safety|content_filter|prohibited_content)[\"']?(?![A-Za-z0-9_])|"
    r"(?<![A-Za-z0-9_])[\"']?(?:code|type|error_code|error_type)[\"']?\s*[:=]\s*[\"']?content_policy_violation[\"']?(?![A-Za-z0-9_])|"
    r"(?:触发|违反|命中)了?内容安全(?:过滤|拦截|策略|审核)|"
    r"内容安全(?:过滤|拦截|审核)(?:未通过|拒绝|阻断)|"
    r"被内容安全(?:过滤|拦截|策略)(?:器)?(?:拦截|阻断|拒绝)",
    re.I,
)


def classify_error(message, code=1):
    msg = str(message or "")
    if code == 124:
        return "stall", "卡住超时"
    if re.search(r"no conversation found|session.{0,80}(?:corrupt|not found|invalid|does not exist)|会话损坏|会话失效", msg, re.I):
        return "session_expired", "会话失效"
    if re.search(r"\b(?:disk|storage|filesystem|file system|inode|prompt length|token length)\b|disk_quota|context_length|context_window|file quota|retry quota|磁盘|存储空间|上下文(?:超限|过长|窗口|长度|限制)", msg, re.I):
        return "unavailable", "本地或上下文限制"
    for reason, pat in (
        ("认证失败", r"^(?:401|403)$|\bHTTP(?:/[\d.]+)?\s+(?:401|403)\b|\b(?:unauthenticated|unauthorized)\b|authentication[ _-](?:failed|error|required)|not (?:logged|signed) in|(?:invalid|incorrect)[ _-]?api[ _-]?key|(?:api[ _-]?key|token)(?: is)? (?:expired|invalid)|鉴权失败|认证失败|未登录|密钥无效"),
        ("余额不足", r"^402$|\bHTTP(?:/[\d.]+)?\s+402\b|insufficient[ _-]?(?:balance|credits?|funds)|payment required|(?:credit )?balance (?:is )?too low|余额不足"),
        ("额度不足", r"\binsufficient[ _-]quota\b|\bquota[ _-](?:exceeded|exhausted|depleted)\b|exceeded your (?:current )?quota|\bquota limit reached\b|\bresource_exhausted\b|usage[ _-]limit[ _-](?:reached|exceeded)|hit your usage limit|out of credits|billing[ _-]hard[ _-]limit|(?:额度|配额)(?:不足|已?[用耗]尽|已达上限)|用量已达上限"),
        ("限流", r"^(?:429|rate[ _-]limit)$|\b(?:HTTP(?:/[\d.]+)?|API Error)\s+429\b|\b429\s+rate[ _-]limit\b|rate[ _-]limit(?:ed|[ _-](?:exceeded|reached|error))\b|too many requests|限流|请求过于频繁"),
        ("服务过载", r"overloaded|\b529\b"),
        (
            "上游流连接中断",
            r"unexpected eof|read sse stream|connection reset|econnreset|broken pipe|"
            r"tls handshake timeout|"
            r"\btls:\s*(?:received record with version|first record does not look like a tls handshake|bad record mac|oversized record received)|"
            r"http2:\s*(?:client connection (?:force closed|lost)|server sent goaway)|"
            r"stream (?:closed|ended|aborted|disconnected)",
        ),
        ("上游错误", r"upstream|server error|\b5\d\d\b"),
    ):
        if re.search(pat, msg, re.I):
            if reason == "上游流连接中断" and _PERM_TLS_CERT_RE.search(msg):
                continue
            return "unavailable", reason
    if _CONTENT_SAFETY_RE.search(msg):
        return "content_blocked", "内容安全过滤拦截"
    if re.search(r"\bcontext\b|上下文", msg, re.I):
        return "unavailable", "本地或上下文限制"
    return "unavailable", "进程异常退出"


def stream_objects(raw_text):
    if isinstance(raw_text, (bytes, bytearray)):
        raw_text = raw_text.decode("utf-8", "replace")
    for line in (raw_text or "").splitlines():
        if line.strip():
            try:
                val = json.loads(line)
            except ValueError:
                continue
            for item in (val if isinstance(val, list) else [val]):
                if isinstance(item, dict):
                    yield item


def _resolve_exec(args):
    if not args:
        return args
    try:
        if not stat.S_ISREG(os.stat(str(args[0])).st_mode):
            return args
        with open(str(args[0]), "rb") as fh:
            head = fh.read(128)
    except OSError:
        return args
    if not head.startswith(b"#!"):
        return args
    first = head.splitlines()[0][2:].strip().decode("utf-8", "ignore").split()
    if first in (["/usr/bin/python3"], ["/usr/local/bin/python3"], ["/usr/bin/env", "python3"]):
        return [sys.executable, *args]
    return ["/bin/sh", *args] if first == ["/bin/sh"] else args


def pid_exists(pid):
    if not isinstance(pid, int) or pid <= 1:
        return False
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except (ProcessLookupError, OverflowError):
        return False


def _process_state(pid):
    if not isinstance(pid, int) or pid <= 1:
        return "missing", None
    try:
        env = {k: v for k, v in os.environ.items() if not k.startswith("LC_") and k != "LANG"}
        env["LC_ALL"] = "C"
        res = subprocess.run(["/bin/ps", "-ww", "-p", str(pid), "-o", "stat=", "-o", "lstart=", "-o", "command="], capture_output=True, text=True, timeout=2, env=env)
    except (OSError, subprocess.TimeoutExpired):
        return "unknown", {}
    line = res.stdout.strip()
    if res.returncode != 0 or not line:
        return "missing", None
    parts = line.split(maxsplit=6)
    if len(parts) < 7:
        return "unknown", {}
    if "Z" in parts[0]:
        return "zombie", None
    return "alive", {"stat": parts[0], "lstart": " ".join(parts[1:6]), "command": parts[6].strip()}


def process_info(pid):
    state, info = _process_state(pid)
    return info if state == "alive" else ({} if state == "unknown" else None)


def process_alive(pid, *, expected_lstart=None, expected_command=None):
    if not pid_exists(pid) or (info := process_info(pid)) is None:
        return False
    if not info:
        return True
    return not ((expected_lstart and info.get("lstart") and info["lstart"] != expected_lstart) or (expected_command and info.get("command") and info["command"] != expected_command))


def _walk_ancestors_pgids(pid, *, stop_at_pid=None):
    cur, visited = pid, set()
    while cur > 1 and cur not in visited and len(visited) < 16:
        if stop_at_pid and cur == stop_at_pid and cur != pid:
            break
        visited.add(cur)
        try:
            parts = subprocess.check_output(["/bin/ps", "-o", "ppid=,pgid=", "-p", str(cur)], text=True, timeout=1).split()
            if len(parts) < 2:
                break
            yield cur, int(parts[1])
            cur = int(parts[0])
        except (OSError, ValueError, subprocess.SubprocessError):
            break


def pid_belongs_to_pgid(peer_pid, expected_pgid):
    if not isinstance(peer_pid, int) or peer_pid <= 0 or not isinstance(expected_pgid, int) or expected_pgid <= 0:
        return False
    try:
        if os.getpgid(peer_pid) == expected_pgid:
            return True
    except OSError:
        return False
    return any(cur == expected_pgid or cpgid == expected_pgid for cur, cpgid in _walk_ancestors_pgids(peer_pid, stop_at_pid=os.getpid()))


def active_role_for_pid(pid):
    if not isinstance(pid, int) or pid <= 0:
        return None
    with _ACTIVE_LOCK:
        snap = dict(_ACTIVE_PGIDS)
    if not snap:
        return None
    try:
        if (pgid := os.getpgid(pid)) in snap:
            return snap[pgid]
    except OSError:
        pass
    for cur, cpgid in _walk_ancestors_pgids(pid, stop_at_pid=os.getpid()):
        if cur in snap:
            return snap[cur]
        if cpgid in snap:
            return snap[cpgid]
    return None


def kill_pgid(pgid, sig=signal.SIGTERM):
    if isinstance(pgid, int) and pgid > 1:
        try:
            os.killpg(pgid, sig)
        except (ProcessLookupError, PermissionError):
            pass


def kill_active_matching(*, run_id=None, letter_id=None, task_id=None):
    with _ACTIVE_LOCK:
        targets = [g for g, m in _ACTIVE_PGIDS.items() if (run_id and m.get("run_id") == run_id) or (letter_id and m.get("letter_id") == letter_id) or (task_id and m.get("task_id") == task_id)]
    for g in targets:
        kill_pgid(g, signal.SIGTERM)
    return bool(targets)


def kill_all_active():
    with _ACTIVE_LOCK:
        pgids = list(_ACTIVE_PGIDS)
    for g in pgids:
        kill_pgid(g, signal.SIGTERM)


def _read_text(path):
    return path.read_bytes().decode("utf-8", "replace") if path.is_file() else ""


def _pos_finite(v):
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return math.inf
    try:
        f = float(v)
    except (TypeError, ValueError, OverflowError):
        return math.inf
    return f if (math.isfinite(f) and f > 0) else math.inf


def _monitor_logs(*, pid, group_id, proc, out_path, err_path, idle, first_byte_idle=None, grace, terminal, frame_activity, clock, stop_event, cancel_event, process_meta, max_tool_steps=None, soft_timeout=None, expected_lstart=None, expected_command=None):
    is_owned = proc is not None
    with _ACTIVE_LOCK:
        _ACTIVE_PGIDS[group_id] = dict(process_meta or {})
    incomplete, ended, tool_active, terminal_seen = bytearray(), None, False, False
    started_at = float(clock())
    run_idle = _pos_finite(idle)
    fb_idle = _pos_finite(first_byte_idle)
    eff_first_idle = min(run_idle, fb_idle)
    first_ready = not math.isfinite(fb_idle)
    init_span = run_idle if first_ready else eff_first_idle
    idle_until = (started_at + init_span) if math.isfinite(init_span) else math.inf
    soft_deadline = (started_at + float(soft_timeout)) if (soft_timeout and float(soft_timeout) > 0) else math.inf
    step_lim = int(max_tool_steps) if (max_tool_steps and int(max_tool_steps) > 0) else 0
    out_pos, err_pos, kill_on_exit = 0, 0, is_owned

    def _non_owned_exited_result():
        out_t, err_t = _read_text(out_path), _read_text(err_path)
        seen_t = terminal_seen or any(terminal(f) for f in stream_objects(out_t))
        return out_t, err_t, (0 if seen_t else 1), seen_t

    def _non_owned_alive():
        return process_alive(pid, expected_lstart=expected_lstart, expected_command=expected_command)

    def _can_sigkill_non_owned():
        st, info = _process_state(pid)
        if st == "unknown":
            return True
        if st in ("zombie", "missing"):
            # zombie 时 PID 未释放；missing（PID 1 在 0.15s 内迅速回收 leader）且 group_id == pid 时保留 cd57bf1 孤儿孙进程清理，
            # POSIX 无法在回收后原子排除极低概率 PID/PGID 同窗复用；group_id != pid 则保守跳过。
            return group_id == pid
        return not (
            (expected_lstart and info.get("lstart") and info["lstart"] != expected_lstart)
            or (expected_command and info.get("command") and info["command"] != expected_command)
        )

    try:
        while True:
            if cancel_event is not None and cancel_event.is_set():
                kill_on_exit = True
                kill_pgid(group_id, signal.SIGTERM)
                return _read_text(out_path), _read_text(err_path), -signal.SIGKILL, terminal_seen
            if stop_event is not None and stop_event.is_set():
                if is_owned:
                    kill_pgid(group_id, signal.SIGTERM)
                return _read_text(out_path), _read_text(err_path), -signal.SIGTERM, terminal_seen

            out_c = err_c = b""
            if out_path.is_file():
                with out_path.open("rb") as fh:
                    fh.seek(out_pos)
                    out_c = fh.read(65536)
                    out_pos += len(out_c)
            if err_path.is_file():
                with err_path.open("rb") as fh:
                    fh.seek(err_pos)
                    err_c = fh.read(65536)
                    err_pos += len(err_c)

            if out_c or err_c:
                if frame_activity is None and out_c and not first_ready:
                    first_ready = True
                if first_ready:
                    idle_until = (float(clock()) + run_idle) if math.isfinite(run_idle) else math.inf
                if out_c and ended is None:
                    incomplete.extend(out_c)
                    lines = incomplete.split(b"\n")
                    incomplete[:] = lines.pop()
                    for line in lines:
                        for frame in stream_objects(line):
                            if not first_ready:
                                first_ready = True
                                idle_until = (float(clock()) + run_idle) if math.isfinite(run_idle) else math.inf
                            if frame_activity is not None:
                                was = tool_active
                                tool_active = bool(frame_activity(frame))
                                if was and not tool_active:
                                    idle_until = (float(clock()) + run_idle) if math.isfinite(run_idle) else math.inf
                                if step_lim and int(getattr(frame_activity, "step_count", 0)) > step_lim:
                                    if not is_owned and not _non_owned_alive():
                                        return _non_owned_exited_result()
                                    kill_on_exit = True
                                    return _read_text(out_path), _read_text(err_path), STEP_BUDGET_EXIT_CODE, terminal_seen
                            if terminal(frame):
                                ended, terminal_seen = float(clock()) + float(grace), True
                now_c = float(clock())
                if ended is None and not math.isinf(soft_deadline) and now_c >= soft_deadline:
                    if (proc.poll() is None) if is_owned else _non_owned_alive():
                        kill_on_exit = True
                        return _read_text(out_path), _read_text(err_path), SOFT_TIMEOUT_EXIT_CODE, terminal_seen
                    if not is_owned:
                        return _non_owned_exited_result()
                if ended is None and not tool_active and not math.isinf(idle_until) and now_c >= idle_until:
                    if (proc.poll() is None) if is_owned else _non_owned_alive():
                        kill_on_exit = True
                        return _read_text(out_path), _read_text(err_path), 124, terminal_seen
                    if not is_owned:
                        return _non_owned_exited_result()
                continue

            if is_owned:
                if (rc := proc.poll()) is not None:
                    return _read_text(out_path), _read_text(err_path), rc, terminal_seen
            elif not pid_exists(pid):
                return _non_owned_exited_result()

            now_m = float(clock())
            if ended is None and now_m >= soft_deadline:
                if not is_owned and not _non_owned_alive():
                    return _non_owned_exited_result()
                kill_on_exit = True
                return _read_text(out_path), _read_text(err_path), SOFT_TIMEOUT_EXIT_CODE, terminal_seen
            deadline = ended if ended is not None else min(soft_deadline, (math.inf if tool_active else idle_until))
            rem = deadline - now_m
            if rem <= 0:
                if ended is None and not is_owned and not _non_owned_alive():
                    return _non_owned_exited_result()
                kill_on_exit = True
                rc_exit = 0 if ended is not None else (SOFT_TIMEOUT_EXIT_CODE if soft_deadline <= idle_until or tool_active else 124)
                return _read_text(out_path), _read_text(err_path), rc_exit, terminal_seen
            step = 0.02 if is_owned else 0.05
            time.sleep(step if math.isinf(rem) else max(0.0, min(rem, step)))
    finally:
        with _ACTIVE_LOCK:
            _ACTIVE_PGIDS.pop(group_id, None)
        if kill_on_exit:
            kill_pgid(group_id, signal.SIGTERM)
            if is_owned:
                try:
                    proc.wait(timeout=0.5)
                except subprocess.TimeoutExpired:
                    pass
                kill_pgid(group_id, signal.SIGKILL)
            else:
                time.sleep(0.15)
                if ended is not None or _can_sigkill_non_owned():
                    kill_pgid(group_id, signal.SIGKILL)


def run_group(args, *, env=None, cwd=None, idle=None, first_byte_idle=None, grace=5.0, terminal=lambda _: False,
              frame_activity=None, input_text=None, clock=time.monotonic, stop_event=None,
              cancel_event=None, stdout_log=None, stderr_log=None, process_meta=None, on_spawn=None,
              max_tool_steps=None, soft_timeout=None):
    tmp_ctx = tempfile.TemporaryDirectory(prefix="dudu-rg-") if stdout_log is None else None
    try:
        out_p = Path(stdout_log) if stdout_log is not None else (Path(tmp_ctx.name) / "stdout.log")
        err_p = Path(stderr_log) if stderr_log else out_p.with_name("stderr.log")
        out_p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        stdin_f = None
        if input_text is not None:
            stdin_f = tempfile.TemporaryFile()
            stdin_f.write(input_text.encode("utf-8") if isinstance(input_text, str) else bytes(input_text))
            stdin_f.seek(0)
        with out_p.open("wb") as ow, err_p.open("wb") as ew:
            try:
                proc = subprocess.Popen(_resolve_exec(args), cwd=str(cwd) if cwd else None, env=env,
                                        stdin=stdin_f if stdin_f is not None else subprocess.DEVNULL, stdout=ow, stderr=ew, start_new_session=True)
            finally:
                if stdin_f is not None:
                    stdin_f.close()
        pid = int(proc.pid)
        if callable(on_spawn):
            try:
                on_spawn(pid, pid, {})
                if info := (process_info(pid) or {}):
                    on_spawn(pid, pid, info)
            except Exception:
                pass
        out_t, err_t, code, _ = _monitor_logs(
            pid=pid, group_id=pid, proc=proc, out_path=out_p, err_path=err_p, idle=idle, first_byte_idle=first_byte_idle, grace=grace,
            terminal=terminal, frame_activity=frame_activity, clock=clock, stop_event=stop_event, cancel_event=cancel_event, process_meta=process_meta,
            max_tool_steps=max_tool_steps, soft_timeout=soft_timeout,
        )
        return out_t, err_t, code
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


def wait_existing_process(pid, *, pgid=None, expected_lstart=None, expected_command=None, stdout_log, stderr_log=None,
                          idle=None, first_byte_idle=None, grace=1.0, terminal=lambda _: False, frame_activity=None,
                          clock=time.monotonic, stop_event=None, cancel_event=None, process_meta=None,
                          max_tool_steps=None, soft_timeout=None):
    out_p, err_p = Path(stdout_log), Path(stderr_log) if stderr_log else Path(stdout_log).with_name("stderr.log")
    if not process_alive(pid, expected_lstart=expected_lstart, expected_command=expected_command):
        out_t, err_t = _read_text(out_p), _read_text(err_p)
        seen = any(terminal(f) for f in stream_objects(out_t))
        return out_t, err_t, (0 if seen else 1), seen
    return _monitor_logs(pid=int(pid), group_id=int(pgid or pid), proc=None, out_path=out_p, err_path=err_p, idle=idle, first_byte_idle=first_byte_idle, grace=grace,
                         terminal=terminal, frame_activity=frame_activity, clock=clock, stop_event=stop_event, cancel_event=cancel_event, process_meta=process_meta,
                         max_tool_steps=max_tool_steps, soft_timeout=soft_timeout, expected_lstart=expected_lstart, expected_command=expected_command)


def exec_backend(argv, *, env, cwd, idle, first_byte_idle=None, terminal, frame_activity, parse_fn, session, model,
                 input_text=None, clock=time.monotonic, stop_event=None, cancel_event=None,
                 stdout_log=None, process_meta=None, on_spawn=None, max_tool_steps=None, soft_timeout=None):
    try:
        stdout, stderr, code = run_group(argv, env=env, cwd=cwd, idle=idle, first_byte_idle=first_byte_idle, terminal=terminal, frame_activity=frame_activity,
                                         input_text=input_text, clock=clock, stop_event=stop_event, cancel_event=cancel_event,
                                         stdout_log=stdout_log, process_meta=process_meta, on_spawn=on_spawn,
                                         max_tool_steps=max_tool_steps, soft_timeout=soft_timeout)
    except FileNotFoundError:
        return fail_result("CLI 不存在", session=session, model=model, code=127)
    except OSError as exc:
        return fail_result(f"进程启动失败：{type(exc).__name__}", session=session, model=model, code=126)
    return parse_fn(stdout, stderr, code, session=session, model=model)
