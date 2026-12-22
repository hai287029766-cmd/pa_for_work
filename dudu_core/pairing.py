"""试跑机器人配对：一次性 6 位配对码（10 分钟有效，连续输错 5 次立即作废并静默）。"""
import copy
import datetime as dt
import hmac
import secrets
import time

from .config import get_setting
from .paths import atomic_json, file_lock, pairing_path, read_json, state_dir

PAIRING_TTL_SECONDS = 600
MAX_PAIRING_ATTEMPTS = 5
BEIJING = dt.timezone(dt.timedelta(hours=8))


class PairingError(ValueError):
    """配对码生成或消费错误。"""


def is_paired(cfg):
    owner = str(get_setting("owner.open_id", "", config=cfg) or "").strip()
    chat_id = str(get_setting("feishu.dm_chat_id", "", config=cfg) or "").strip()
    return bool(owner and chat_id)


def _fmt_time(ts):
    return dt.datetime.fromtimestamp(float(ts), BEIJING).strftime("%Y-%m-%d %H:%M:%S")


class PairingStore:
    """持久化 pairing.json，保证配对码一次性使用、10 分钟过期与错 5 次即作废。"""

    def __init__(self, state_base=None, *, clock=time.time):
        self.base = state_dir(state_base)
        self.path = pairing_path(self.base)
        self.lock_path = self.base / "pairing.lock"
        self.clock = clock

    def generate(self, *, ttl_seconds=PAIRING_TTL_SECONDS):
        ttl = float(ttl_seconds)
        if ttl <= 0:
            raise PairingError("配对码有效期须大于 0")
        now = float(self.clock())
        code = f"{secrets.randbelow(1_000_000):06d}"
        record = {
            "code": code, "created_at": now, "expires_at": now + ttl,
            "expires_text": _fmt_time(now + ttl), "used": False, "used_at": None,
            "used_by": "", "chat_id": "", "failed_attempts": 0, "invalidated": False,
        }
        with file_lock(self.lock_path, exclusive=True):
            atomic_json(self.path, record, mode=0o600)
        return copy.deepcopy(record)

    def current(self):
        with file_lock(self.lock_path, exclusive=False):
            raw = read_json(self.path, None)
            return copy.deepcopy(raw) if isinstance(raw, dict) else None

    def has_active_code(self):
        rec = self.current()
        if not isinstance(rec, dict) or not rec.get("code"):
            return False
        if rec.get("used") or rec.get("invalidated"):
            return False
        return float(self.clock()) <= float(rec.get("expires_at") or 0.0)

    def consume(self, candidate_code, *, sender_id, chat_id):
        """校验并一次性消费配对码；返回 (ok, detail_or_record)。detail 为空串表示已作废静默不回复。"""
        code = str(candidate_code or "").strip()
        sender = str(sender_id or "").strip()
        chat = str(chat_id or "").strip()
        if not code:
            return False, "请提供 6 位配对码（用法：/绑定 <6位配对码>）。"
        if not sender or not chat:
            return False, "缺少发送者 open_id 或私聊会话号，无法绑定。"

        now = float(self.clock())
        with file_lock(self.lock_path, exclusive=True):
            rec = read_json(self.path, None)
            if not isinstance(rec, dict) or not rec.get("code"):
                return False, "尚未生成配对码，请先在终端运行 `dudu pair`。"
            if rec.get("invalidated"):
                return False, ""
            if rec.get("used"):
                return False, "配对码已使用（只能使用一次），请重新运行 `dudu pair`。"
            if now > float(rec.get("expires_at") or 0.0):
                return False, "配对码已过期（超过 10 分钟），请重新运行 `dudu pair`。"
            if not hmac.compare_digest(code, str(rec["code"])):
                attempts = int(rec.get("failed_attempts") or 0) + 1
                rec["failed_attempts"] = attempts
                if attempts >= MAX_PAIRING_ATTEMPTS:
                    rec["invalidated"] = True
                    rec["invalidated_at"] = now
                    atomic_json(self.path, rec, mode=0o600)
                    return False, ""
                atomic_json(self.path, rec, mode=0o600)
                return False, "配对码不正确，请核对后重试。"

            rec.update(used=True, used_at=now, used_by=sender, chat_id=chat)
            atomic_json(self.path, rec, mode=0o600)
            return True, copy.deepcopy(rec)
