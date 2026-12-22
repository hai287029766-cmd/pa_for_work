"""每轮 token 用量流水：usage/YYYY-MM.jsonl。

从 CLI 输出解析输入、输出、缓存、思考 token；读不到的字段一律记「未上报」，不估算。
"""
import datetime as dt
import time

from .paths import append_jsonl, read_jsonl, usage_root

UNREPORTED = "未上报"
TOKEN_FIELDS = ("input_tokens", "output_tokens", "cache_tokens", "thinking_tokens")


def normalize_token_field(raw_usage, key):
    if isinstance(raw_usage, dict) and type(val := raw_usage.get(key)) is int and val >= 0:
        return val
    return UNREPORTED


def usage_file_for_time(state_base=None, timestamp=None):
    ts = float(time.time() if timestamp is None else timestamp)
    return usage_root(state_base) / f"{dt.datetime.fromtimestamp(ts).strftime('%Y-%m')}.jsonl"


def record_usage(state_base=None, *, run_id, letter_id, role, backend, model="",
                 project=None, status="ok", raw_usage=None, timestamp=None):
    ts = float(time.time() if timestamp is None else timestamp)
    tokens = {field: normalize_token_field(raw_usage, field) for field in TOKEN_FIELDS}
    reported = any(type(v) is int for v in tokens.values())
    row = {
        "time": ts, "run_id": str(run_id), "letter_id": str(letter_id or ""),
        "role": str(role), "project": project, "backend": str(backend), "model": str(model or ""),
        "status": str(status), "usage_status": "已上报" if reported else UNREPORTED, **tokens,
    }
    append_jsonl(usage_file_for_time(state_base, ts), row)
    return row


def list_usage(state_base=None, month=None):
    folder = usage_root(state_base)
    if not folder.is_dir():
        return []
    files = [folder / f"{month}.jsonl"] if month else sorted(folder.glob("*.jsonl"))
    return [row for path in files if path.is_file() for row in read_jsonl(path)]
