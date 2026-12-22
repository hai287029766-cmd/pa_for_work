"""角色信箱：mailbox/<角色>/<时间-编号>.json；已结束信件归档至 done/YYYY-MM/（S3）。"""
import copy
import datetime as dt
import itertools
import math
import re
import time
import uuid

from .paths import atomic_json, file_lock, fmt_bj, mailbox_root, read_json, state_dir
from .roles import normalize_role_name

_SEQ = itertools.count(1)
_CTRL_CLEAN_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")
ACTIVE_STATUSES, TERMINAL_STATUSES = frozenset({"queued", "running"}), frozenset({"done", "failed", "cancelled"})
EVENTS_RETENTION_SECONDS = 7 * 86400.0


class Mailbox:
    def __init__(self, state_base=None, *, clock=time.time):
        self.base, self.clock = state_dir(state_base), clock
        self.root, self.lock_path, self.events_path = mailbox_root(self.base), self.base / "mailbox.lock", self.base / "notified_events.json"

    def role_dir(self, role_name):
        folder = self.root / normalize_role_name(role_name)
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        return folder

    def _iter_active_unlocked(self, role_name):
        folder = self.root / normalize_role_name(role_name)
        if not folder.is_dir():
            return []
        return [(p, d) for p in sorted(folder.glob("*.json")) if not p.name.startswith(".") and isinstance(d := read_json(p), dict) and isinstance(d.get("id"), str)]

    def _iter_done_unlocked(self, role_name, *, newest_first=False):
        ddir = self.root / normalize_role_name(role_name) / "done"
        if not ddir.is_dir():
            return []
        out = []
        for mdir in sorted((d for d in ddir.iterdir() if d.is_dir() and not d.name.startswith(".")), reverse=newest_first):
            for p in sorted(mdir.glob("*.json"), reverse=newest_first):
                if not p.name.startswith(".") and isinstance(d := read_json(p), dict) and isinstance(d.get("id"), str):
                    out.append((p, d))
        return out

    def _archive_file_unlocked(self, role_name, src_path, letter):
        ts = letter.get("finished_at") or letter.get("created") or float(self.clock())
        dst_dir = self.root / normalize_role_name(role_name) / "done" / fmt_bj(ts, "%Y-%m")
        dst_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        dst = dst_dir / src_path.name
        if dst.exists() and dst != src_path:
            dst = dst_dir / f"{src_path.stem}-{uuid.uuid4().hex[:6]}.json"
        atomic_json(dst, letter)
        if src_path != dst:
            src_path.unlink(missing_ok=True)
        return dst

    def _find_unlocked(self, role_name, letter_id, *, include_done=True):
        found = next(((p, d) for p, d in self._iter_active_unlocked(role_name) if d.get("id") == letter_id), (None, None))
        if found[0] is not None or not include_done:
            return found
        return next(((p, d) for p, d in self._iter_done_unlocked(role_name, newest_first=True) if d.get("id") == letter_id), (None, None))

    @staticmethod
    def _priority_key(item):
        p, l = item
        return (0 if (l.get("from") == "user" and l.get("kind", "task") == "task") else 1, float(l.get("created") or 0.0), p.name)

    def _prune_events_unlocked(self, now):
        seen = read_json(self.events_path, {})
        seen = seen if isinstance(seen, dict) else {}
        cutoff = float(now) - EVENTS_RETENTION_SECONDS
        pruned = {k: v for k, v in seen.items() if isinstance(v, (int, float)) and float(v) >= cutoff}
        return pruned, len(pruned) != len(seen)

    def prune_notified_events(self):
        with file_lock(self.lock_path, exclusive=True):
            if not self.events_path.is_file():
                return 0
            before = read_json(self.events_path, {})
            pruned, changed = self._prune_events_unlocked(float(self.clock()))
            if changed:
                atomic_json(self.events_path, pruned)
            return max(0, (len(before) if isinstance(before, dict) else 0) - len(pruned))

    def archive_finished(self):
        moved = 0
        with file_lock(self.lock_path, exclusive=True):
            if not self.root.is_dir():
                return 0
            for rf in sorted(self.root.iterdir()):
                if rf.is_dir() and not rf.name.startswith("."):
                    for p, l in self._iter_active_unlocked(rf.name):
                        if l.get("status") in TERMINAL_STATUSES:
                            self._archive_file_unlocked(rf.name, p, l)
                            moved += 1
        return moved

    def enqueue(self, to_role, text, *, sender="user", project=None, title=None, attachments=None,
                kind="task", report_to=None, event_key=None, source_message_id=None,
                reply_chat_id=None, reply_to=None, reply_in_thread=False, is_team=False,
                is_social=False, hide_signature=False, social_policy=None,
                channel_tag=None, origin_query=None, origin_created=None):
        trole, now, seq, short = normalize_role_name(to_role), float(self.clock()), next(_SEQ), uuid.uuid4().hex[:8]
        ch_tag = _CTRL_CLEAN_RE.sub(" ", str(channel_tag or "")).replace("】", "").replace("【", "").replace("｜", "").replace("|", "").strip()[:24]
        orig_q = " ".join(_CTRL_CLEAN_RE.sub(" ", str(origin_query or "")).split())[:300]
        orig_ts = (
            float(origin_created)
            if (isinstance(origin_created, (int, float)) and not isinstance(origin_created, bool) and math.isfinite(origin_created) and origin_created > 0)
            else None
        )
        if not ch_tag:
            orig_q, orig_ts = "", None
        letter = {
            "id": f"m-{dt.datetime.fromtimestamp(now).strftime('%Y%m%d-%H%M%S')}-{seq:04d}-{short}",
            "to": trole, "from": str(sender or "user"),
            "project": project.strip() if isinstance(project, str) and project.strip() else None,
            "title": title.strip()[:80] if isinstance(title, str) and title.strip() else None,
            "text": str(text or ""), "attachments": list(attachments) if isinstance(attachments, list) else [],
            "created": now, "status": "queued", "result": None, "runs": [],
            "kind": kind, "report_to": report_to, "stall_count": 0, "started_at": None,
            "reply_chat_id": str(reply_chat_id or "").strip(), "reply_to": str(reply_to or "").strip(),
            "reply_in_thread": bool(reply_in_thread), "is_team": bool(is_team),
            **({"is_social": True} if is_social else {}),
            **({"hide_signature": True} if hide_signature else {}),
            **({"social_policy": dict(social_policy)} if isinstance(social_policy, dict) else {}),
            **({"channel_tag": ch_tag} if ch_tag else {}),
            **({"origin_query": orig_q} if orig_q else {}),
            **({"origin_created": orig_ts} if orig_ts is not None else {}),
            **({"source_message_id": str(source_message_id)} if source_message_id else {}),
            **({"event_key": str(event_key)} if event_key else {}),
        }
        with file_lock(self.lock_path, exclusive=True):
            if event_key:
                seen, _ = self._prune_events_unlocked(now)
                if event_key in seen:
                    return None
                seen[event_key] = now
                atomic_json(self.events_path, seen)
            atomic_json(self.role_dir(trole) / f"{int(now * 1000):013d}-{seq:04d}-{short}.json", letter)
        return copy.deepcopy(letter)

    def list_letters(self, role_name, *, statuses=None):
        allowed = set(statuses) if statuses is not None else None
        need_done = allowed is None or not allowed.issubset(ACTIVE_STATUSES)
        with file_lock(self.lock_path, exclusive=False):
            items = self._iter_active_unlocked(role_name) + (self._iter_done_unlocked(role_name) if need_done else [])
        if allowed is not None:
            items = [(p, d) for p, d in items if d.get("status") in allowed]
        items.sort(key=self._priority_key if allowed == {"queued"} else (lambda x: (float(x[1].get("created") or 0.0), x[0].name)))
        return [copy.deepcopy(d) for _, d in items]

    def recent_finished(self, role_name, *, limit=5):
        found = []
        with file_lock(self.lock_path, exclusive=False):
            found.extend(d for _, d in self._iter_active_unlocked(role_name) if d.get("status") in ("done", "failed"))
            ddir = self.root / normalize_role_name(role_name) / "done"
            if ddir.is_dir():
                for mdir in sorted((p for p in ddir.iterdir() if p.is_dir() and not p.name.startswith(".")), reverse=True):
                    for p in sorted(mdir.glob("*.json"), reverse=True):
                        if not p.name.startswith(".") and isinstance(d := read_json(p), dict) and d.get("status") in ("done", "failed"):
                            found.append(d)
                            if len(found) >= limit * 2:
                                break
                    if len(found) >= limit * 2:
                        break
        found.sort(key=lambda l: float(l.get("finished_at") or l.get("created") or 0.0), reverse=True)
        return [copy.deepcopy(l) for l in found[:limit]]

    def get_letter(self, role_name, letter_id):
        with file_lock(self.lock_path, exclusive=False):
            _, data = self._find_unlocked(role_name, letter_id, include_done=True)
            return copy.deepcopy(data) if data else None

    def role_snapshot(self, role_name):
        with file_lock(self.lock_path, exclusive=False):
            items = self._iter_active_unlocked(role_name)
        running = next((copy.deepcopy(d) for _, d in items if d.get("status") == "running"), None)
        queued = sorted(((p, d) for p, d in items if d.get("status") == "queued"), key=self._priority_key)
        return running, [copy.deepcopy(d) for _, d in queued]

    def running_count(self, role_name):
        with file_lock(self.lock_path, exclusive=False):
            return sum(1 for _, d in self._iter_active_unlocked(role_name) if d.get("status") == "running")

    def claim_next(self, role_name, run_id=None, *, allow_parallel_social=False):
        with file_lock(self.lock_path, exclusive=True):
            items = self._iter_active_unlocked(role_name)
            running = [d for _, d in items if d.get("status") == "running"]
            if running and not (allow_parallel_social and all(d.get("is_social") for d in running)):
                return None
            queued = sorted(
                ((p, d) for p, d in items if d.get("status") == "queued" and (not running or d.get("is_social"))),
                key=self._priority_key,
            )
            if not queued:
                return None
            p, l = queued[0]
            runs = list(l.get("runs") or [])
            if run_id and run_id not in runs:
                runs.append(run_id)
            updated = dict(l, status="running", started_at=float(self.clock()), runs=runs)
            atomic_json(p, updated)
            return copy.deepcopy(updated)

    def _mutate(self, role_name, letter_id, mutator, *, archive_if_terminal=False):
        with file_lock(self.lock_path, exclusive=True):
            p, l = self._find_unlocked(role_name, letter_id, include_done=False)
            if p is None:
                return None
            mutator(l)
            self._archive_file_unlocked(role_name, p, l) if (archive_if_terminal and l.get("status") in TERMINAL_STATUSES) else atomic_json(p, l)
            return copy.deepcopy(l)

    def append_run(self, role_name, letter_id, run_id):
        return self._mutate(role_name, letter_id, lambda l: l.__setitem__("runs", list(dict.fromkeys([*(l.get("runs") or ()), *([run_id] if run_id else ())]))))

    def update_stall_count(self, role_name, letter_id, stall_count):
        return self._mutate(role_name, letter_id, lambda l: l.update(stall_count=int(stall_count)))

    def complete(self, role_name, letter_id, result_text, *, card_updated=None):
        def _apply(l):
            if l.get("status") != "cancelled":
                l.update(status="done", result=str(result_text or ""), finished_at=float(self.clock()),
                         **({"card_updated": bool(card_updated)} if card_updated is not None else {}))
        return self._mutate(role_name, letter_id, _apply, archive_if_terminal=True)

    def fail(self, role_name, letter_id, error_text):
        return self._mutate(role_name, letter_id, lambda l: l.get("status") != "cancelled" and l.update(status="failed", result=str(error_text or ""), finished_at=float(self.clock())), archive_if_terminal=True)

    def _role_folders(self):
        return [d for d in sorted(self.root.iterdir()) if d.is_dir() and not d.name.startswith(".")] if self.root.is_dir() else []

    def find_any(self, letter_id):
        if not isinstance(letter_id, str) or not (tid := letter_id.strip()):
            return None, None
        with file_lock(self.lock_path, exclusive=False):
            for inc in (False, True):
                for f in self._role_folders():
                    _, d = self._find_unlocked(f.name, tid, include_done=inc)
                    if d is not None:
                        return f.name, copy.deepcopy(d)
        return None, None

    def cancel(self, letter_id):
        if not isinstance(letter_id, str) or not (tid := letter_id.strip()):
            return None, None, None
        with file_lock(self.lock_path, exclusive=True):
            for f in self._role_folders():
                p, l = self._find_unlocked(f.name, tid, include_done=False)
                if p is not None:
                    prev = l.get("status")
                    if prev not in ACTIVE_STATUSES:
                        return f.name, copy.deepcopy(l), prev
                    upd = dict(l, status="cancelled", result="已取消", finished_at=float(self.clock()))
                    self._archive_file_unlocked(f.name, p, upd)
                    return f.name, copy.deepcopy(upd), prev
            for f in self._role_folders():
                _, l = self._find_unlocked(f.name, tid, include_done=True)
                if l is not None:
                    return f.name, copy.deepcopy(l), l.get("status")
        return None, None, None

    def list_running(self):
        with file_lock(self.lock_path, exclusive=False):
            return [(f.name, copy.deepcopy(l)) for f in self._role_folders() for _, l in self._iter_active_unlocked(f.name) if l.get("status") == "running"]

    def mark_stalled_requeue(self, role_name, letter_id):
        return self._mutate(role_name, letter_id, lambda l: l.update(status="queued", started_at=None, stall_count=int(l.get("stall_count") or 0) + 1, recovered=True))

    def transfer_unprocessed(self, from_role, to_role):
        """删除角色时仅将 queued 状态的信转给主理，不重复转移 running 中的信。"""
        src, dst, out = normalize_role_name(from_role), normalize_role_name(to_role), []
        with file_lock(self.lock_path, exclusive=True):
            dfolder = self.role_dir(dst)
            for p, l in self._iter_active_unlocked(src):
                if l.get("status") != "queued":
                    continue
                raw = str(l.get("text") or "")
                upd = dict(l, to=dst, status="queued", started_at=None, transferred_from=src,
                           text=raw if raw.startswith("【原收件角色") else (f"【原收件角色「{src}」已删除，转交处理】\n" + raw))
                dp = dfolder / p.name
                if dp.exists():
                    dp = dfolder / f"{p.stem}-{uuid.uuid4().hex[:6]}.json"
                atomic_json(dp, upd)
                p.unlink(missing_ok=True)
                out.append(copy.deepcopy(upd))
        return out
