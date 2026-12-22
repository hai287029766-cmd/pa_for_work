"""外部普通群按群友 open_id 隔离的偏好记忆存储（social_users/）。"""
import copy
import hashlib
import re
import time
from pathlib import Path

from .paths import atomic_json, file_lock, read_json, state_dir

MAX_NOTES_PER_USER = 15
MAX_NOTE_CHARS = 120


def _clean_text(val, limit=80):
    return re.sub(r"\s+", " ", str(val or "")).strip()[:limit]


class SocialMemoryStore:
    """按 sender open_id 分片存储群友称呼、偏好人设与长期要点，避免跨群友混串。"""

    def __init__(self, state_base=None, *, clock=time.time):
        self.base, self.clock = state_dir(state_base), clock
        self.root = self.base / "social_users"
        self.lock_path = self.base / "social_users.lock"

    def _user_path(self, open_id):
        sid = str(open_id or "").strip()
        if not sid:
            raise ValueError("open_id 不能为空")
        digest = hashlib.sha256(sid.encode("utf-8")).hexdigest()[:24]
        return self.root / f"{digest}.json"

    def get_profile(self, open_id):
        sid = str(open_id or "").strip()
        if not sid:
            return None
        p = self._user_path(sid)
        with file_lock(self.lock_path, exclusive=False):
            raw = read_json(p, None)
        return copy.deepcopy(raw) if isinstance(raw, dict) else None

    def update_profile(self, open_id, *, nickname=None, preferred_persona=None, add_note=None):
        sid = str(open_id or "").strip()
        if not sid:
            raise ValueError("缺少群友 open_id，无法更新偏好记忆")
        p = self._user_path(sid)
        with file_lock(self.lock_path, exclusive=True):
            self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
            cur = read_json(p, None)
            rec = dict(cur) if isinstance(cur, dict) else {
                "open_id": sid, "nickname": "", "preferred_persona": "", "notes": [], "updated_at": 0.0,
            }
            if nickname is not None and (nn := _clean_text(nickname, 40)):
                rec["nickname"] = nn
            if preferred_persona is not None and (pp := _clean_text(preferred_persona, 30)):
                rec["preferred_persona"] = pp
            if add_note is not None and (note := _clean_text(add_note, MAX_NOTE_CHARS)):
                notes = [str(x) for x in (rec.get("notes") or ()) if isinstance(x, str) and x.strip() and x != note]
                notes.append(note)
                rec["notes"] = notes[-MAX_NOTES_PER_USER:]
            rec["open_id"] = sid
            rec["updated_at"] = float(self.clock())
            atomic_json(p, rec, mode=0o600)
        return copy.deepcopy(rec)

    def format_for_prompt(self, open_id):
        prof = self.get_profile(open_id)
        if not prof:
            return ""
        parts = []
        if prof.get("nickname"):
            parts.append(f"称呼/印象：{prof['nickname']}")
        if prof.get("preferred_persona"):
            parts.append(f"偏好互动风格：{prof['preferred_persona']}")
        if notes := [str(x).strip() for x in (prof.get("notes") or ()) if str(x).strip()]:
            parts.append("历史偏好要点：" + "；".join(notes[-8:]))
        return "\n".join(parts)
