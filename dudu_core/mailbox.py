"""角色信箱：mailbox/<角色>/<时间-编号>.json；已结束信件归档至 done/YYYY-MM/（S3）。"""
import copy
import datetime as dt
import itertools
import json
import logging
import math
import re
import time
import uuid

from .paths import atomic_json, file_lock, fmt_bj, has_forbidden_char, mailbox_root, read_json, state_dir
from .roles import normalize_role_name

_SEQ = itertools.count(1)
_CTRL_CLEAN_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")
ACTIVE_STATUSES, TERMINAL_STATUSES = frozenset({"queued", "running"}), frozenset({"done", "failed", "cancelled", "superseded"})
_VALID_PRIORITIES = frozenset({"", "high", "normal", "low"})
_PURE_INTERNAL_RECEIPT_KINDS = frozenset({"task_summary", "result", "job_result", "tool_result"})


def eff_lead_lane(letter):
    """主理双道归属（纯结构化字段）：显式 lane > user/needs_owner=fg > 其余=bg。"""
    ln = letter.get("lane")
    if ln in ("fg", "bg"):
        return ln
    if letter.get("from") == "user":
        return "fg"
    env = letter.get("envelope")
    if isinstance(env, dict) and env.get("needs_owner") is True:
        return "fg"
    return "bg"


def _letter_tier(letter, lead_name="主理"):
    """4 级队列优先级：0=user直发 > 1=主理/高优/审批回执/面向user交付/needs_owner > 2=常规部门协作 > 3=system汇总/job_result/routine/notice/low。"""
    if letter.get("from") == "user":
        return 0
    prio = str(letter.get("priority") or "").strip().lower()
    kind = str(letter.get("kind") or "task")
    src = str(letter.get("from") or "")
    env = letter.get("envelope")
    env_owner = isinstance(env, dict) and env.get("needs_owner") is True
    if (
        prio == "high"
        or env_owner
        or bool(letter.get("from_lead"))
        or (lead_name and src == lead_name)
        or kind == "tool_result"
        or (kind in ("result", "task_summary", "job_result") and letter.get("report_to") == "user")
    ):
        return 1
    if prio != "low" and src not in ("system", "routine") and kind not in ("routine", "task_summary", "job_result", "notice"):
        return 2
    return 3


def effective_letter_tier(letter, *, lead_name="主理", now=None, aging_promote_seconds=60):
    """计算含防饿死提权（aging）的有效优先级：task_summary/result 排队满阈值提权至 tier=1，仍次于 user(0)。"""
    base = _letter_tier(letter, lead_name=lead_name)
    if base < 2:
        return base
    kind = str(letter.get("kind") or "task")
    promote_s = int(aging_promote_seconds or 0)
    if promote_s > 0 and now is not None and kind in ("task_summary", "result", "job_result"):
        created = float(letter.get("created") or 0.0)
        if created > 0.0 and (float(now) - created) >= float(promote_s):
            return 1
    return base
def _is_batchable_internal(letter):
    return (
        letter.get("from") != "user"
        and not letter.get("is_social")
        and letter.get("report_to") != "user"
        and not letter.get("channel_tag")
        and not (letter.get("attachments") or ())
    )


def _is_batchable_user(letter):
    return (
        letter.get("from") == "user"
        and bool(str(letter.get("reply_chat_id") or "").strip())
        and not letter.get("is_social")
        and not letter.get("is_team")
        and not bool(letter.get("reply_in_thread", False))
        and not letter.get("channel_tag")
    )


def _anchor_key(letter):
    return (
        str(letter.get("reply_chat_id") or "").strip(),
        str(letter.get("reply_to") or "").strip(),
        bool(letter.get("reply_in_thread", False)),
    )


def _eff_reply_target(letter, lead_name="主理"):
    kind = str(letter.get("kind") or "task")
    if kind == "routine" and not letter.get("report_to"):
        return None
    rt = letter.get("report_to") if kind in ("result", "task_summary", "job_result") else letter.get("from")
    if not rt:
        return None
    return lead_name if rt in ("system", "routine") else str(rt)
EVENTS_RETENTION_SECONDS = 7 * 86400.0


def _running_lane(d):
    if d.get("status") == "running" and d.get("claimed_lane") in ("fg", "bg"):
        return d.get("claimed_lane")
    return eff_lead_lane(d)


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
    def _priority_key(item, lead_name="主理", *, now=None, aging_promote_seconds=60):
        p, l = item
        return (
            effective_letter_tier(l, lead_name=lead_name, now=now, aging_promote_seconds=aging_promote_seconds),
            float(l.get("created") or 0.0),
            p.name,
        )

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
                channel_tag=None, origin_query=None, origin_created=None,
                priority=None, supersede_key=None, from_lead=False, lane=None, envelope=None):
        trole, now, seq, short = normalize_role_name(to_role), float(self.clock()), next(_SEQ), uuid.uuid4().hex[:8]
        prio = str(priority or "").strip().lower()
        if prio not in _VALID_PRIORITIES:
            raise ValueError(f"信件 priority 无效：{priority!r}（可选：high / normal / low）")
        raw_skey = str(supersede_key or "")
        if raw_skey and (has_forbidden_char(raw_skey) or "\0" in raw_skey):
            raise ValueError("信件 supersede_key 不能包含控制字符")
        skey = raw_skey.strip()[:120]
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
            **({"priority": prio} if prio and prio != "normal" else {}),
            **({"from_lead": True} if from_lead else {}),
            **({"supersede_key": skey} if skey and not is_social else {}),
            **({"is_social": True} if is_social else {}),
            **({"hide_signature": True} if hide_signature else {}),
            **({"social_policy": dict(social_policy)} if isinstance(social_policy, dict) else {}),
            **({"channel_tag": ch_tag} if ch_tag else {}),
            **({"origin_query": orig_q} if orig_q else {}),
            **({"origin_created": orig_ts} if orig_ts is not None else {}),
            **({"source_message_id": str(source_message_id)} if source_message_id else {}),
            **({"event_key": str(event_key)} if event_key else {}),
            **({"lane": lane} if lane in ("fg", "bg") else {}),
            **({"envelope": copy.deepcopy(envelope)} if isinstance(envelope, dict) else {}),
        }
        with file_lock(self.lock_path, exclusive=True):
            if event_key:
                seen, _ = self._prune_events_unlocked(now)
                if event_key in seen:
                    return None
                seen[event_key] = now
                atomic_json(self.events_path, seen)
            if skey and not is_social:
                _prank = {"low": 0, "": 1, "normal": 1, "high": 2}
                new_anchor = _anchor_key(letter)
                new_rank = _prank.get(str(letter.get("priority") or "normal"), 1)
                sup_ids, sup_cnt = [], 0
                for old_p, old_l in self._iter_active_unlocked(trole):
                    if (
                        old_l.get("status") == "queued"
                        and old_l.get("supersede_key") == skey
                        and old_l.get("from") != "user"
                        and not old_l.get("is_social")
                        and old_l.get("from") == letter["from"]
                        and old_l.get("kind") == letter["kind"]
                        and old_l.get("report_to") == letter["report_to"]
                        and old_l.get("project") == letter["project"]
                        and bool(old_l.get("from_lead")) == bool(letter.get("from_lead"))
                        and bool(old_l.get("is_team")) == bool(letter.get("is_team"))
                        and (old_l.get("channel_tag") or "") == (letter.get("channel_tag") or "")
                        and not (old_l.get("attachments") or ())
                        and not (letter.get("attachments") or ())
                        and _anchor_key(old_l) == new_anchor
                        and eff_lead_lane(old_l) == eff_lead_lane(letter)
                        and new_rank >= _prank.get(str(old_l.get("priority") or "normal"), 1)
                    ):
                        upd_old = dict(
                            old_l, status="superseded", superseded_by=letter["id"], finished_at=now,
                            result=f"已被同类新信件 {letter['id']} 覆盖折叠",
                        )
                        self._archive_file_unlocked(trole, old_p, upd_old)
                        sup_ids.append(old_l["id"])
                        sup_cnt += 1 + int(old_l.get("superseded_count") or 0)
                if sup_cnt:
                    letter["superseded_ids"] = sup_ids[-20:]
                    letter["superseded_count"] = sup_cnt
            atomic_json(self.role_dir(trole) / f"{int(now * 1000):013d}-{seq:04d}-{short}.json", letter)
        return copy.deepcopy(letter)

    def list_letters(self, role_name, *, statuses=None, lead_name="主理", aging_promote_seconds=60):
        allowed = set(statuses) if statuses is not None else None
        need_done = allowed is None or not allowed.issubset(ACTIVE_STATUSES)
        with file_lock(self.lock_path, exclusive=False):
            items = self._iter_active_unlocked(role_name) + (self._iter_done_unlocked(role_name) if need_done else [])
        if allowed is not None:
            items = [(p, d) for p, d in items if d.get("status") in allowed]
        now_ts = float(self.clock())
        items.sort(
            key=(lambda x: self._priority_key(x, lead_name=lead_name, now=now_ts, aging_promote_seconds=aging_promote_seconds))
            if allowed == {"queued"}
            else (lambda x: (float(x[1].get("created") or 0.0), x[0].name))
        )
        return [copy.deepcopy(d) for _, d in items]

    def recent_finished(self, role_name, *, limit=5):
        found = []
        with file_lock(self.lock_path, exclusive=False):
            found.extend(d for _, d in self._iter_active_unlocked(role_name) if d.get("status") in ("done", "failed") and not d.get("bundled_into"))
            ddir = self.root / normalize_role_name(role_name) / "done"
            if ddir.is_dir():
                for mdir in sorted((p for p in ddir.iterdir() if p.is_dir() and not p.name.startswith(".")), reverse=True):
                    for p in sorted(mdir.glob("*.json"), reverse=True):
                        if not p.name.startswith(".") and isinstance(d := read_json(p), dict) and d.get("status") in ("done", "failed") and not d.get("bundled_into"):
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

    def role_snapshot(self, role_name, *, lead_name="主理", aging_promote_seconds=60, lane=None):
        with file_lock(self.lock_path, exclusive=False):
            items = self._iter_active_unlocked(role_name)
        eff_lane = lane if lane in ("fg", "bg") else None
        if eff_lane is not None:
            items = [(p, d) for p, d in items if _running_lane(d) == eff_lane]
        now_ts = float(self.clock())
        running = next((copy.deepcopy(d) for _, d in items if d.get("status") == "running" and not d.get("bundled_into")), None)
        queued = sorted(
            ((p, d) for p, d in items if d.get("status") == "queued"),
            key=lambda x: self._priority_key(x, lead_name=lead_name, now=now_ts, aging_promote_seconds=aging_promote_seconds),
        )
        return running, [copy.deepcopy(d) for _, d in queued]

    def peek_batch_wait(self, role_name, *, lead_name="主理", now=None, aging_promote_seconds=60,
                        coalesce_seconds=15, max_letters=6, lane=None):
        """判断角色队首是否为未满短窗的低优先级内部信；返回仍需等待的秒数（None 表示可立即领取）。"""
        coal_s = float(coalesce_seconds or 0.0)
        if coal_s <= 0.0:
            return None
        lim_n = max(1, int(max_letters or 1))
        if lim_n <= 1:
            return None
        now_ts = float(self.clock() if now is None else now)
        aging_s = int(aging_promote_seconds or 0)
        with file_lock(self.lock_path, exclusive=False):
            items = self._iter_active_unlocked(role_name)
        eff_lane = lane if lane in ("fg", "bg") else None
        running = [d for _, d in items if d.get("status") == "running" and (eff_lane is None or _running_lane(d) == eff_lane)]
        if running:
            return None
        queued = sorted(
            ((p, d) for p, d in items if d.get("status") == "queued" and (eff_lane is None or eff_lead_lane(d) == eff_lane)),
            key=lambda x: self._priority_key(x, lead_name=lead_name, now=now_ts, aging_promote_seconds=aging_s),
        )
        if not queued:
            return None
        l1 = queued[0][1]
        if l1.get("is_social") or not _is_batchable_internal(l1):
            return None
        if effective_letter_tier(l1, lead_name=lead_name, now=now_ts, aging_promote_seconds=aging_s) < 2:
            return None
        is_rt1 = l1.get("kind") == "routine"
        batchable = [lc for _, lc in queued if _is_batchable_internal(lc) and (lc.get("kind") == "routine") == is_rt1]
        if len(batchable) >= lim_n:
            return None
        created = min(float(lc.get("created") or now_ts) for lc in batchable)
        rem = coal_s - max(0.0, now_ts - created)
        if rem <= 0.0:
            return None
        if aging_s > 0 and str(l1.get("kind") or "") in ("task_summary", "result", "job_result") and created > 0.0:
            age_rem = float(aging_s) - max(0.0, now_ts - created)
            if age_rem <= 0.0:
                return None
            rem = min(rem, age_rem)
        return rem

    def running_count(self, role_name):
        with file_lock(self.lock_path, exclusive=False):
            return sum(1 for _, d in self._iter_active_unlocked(role_name) if d.get("status") == "running" and not d.get("bundled_into"))

    def claim_next(self, role_name, run_id=None, *, allow_parallel_social=False):
        return self.claim_next_batch(
            role_name, run_id=run_id, max_letters=1, max_chars=0, allow_parallel_social=allow_parallel_social,
        )

    def claim_next_batch(self, role_name, run_id=None, *, max_letters=6, max_chars=15000,
                         lead_name="主理", is_lead=False, allow_parallel_social=False,
                         aging_promote_seconds=60, relaxed_internal=False, lane=None,
                         claimed_lane=None):
        lim_n = max(1, int(max_letters or 1))
        lim_c = max(0, int(max_chars or 0))
        eff_lane = lane if lane in ("fg", "bg") else None
        eff_claimed = claimed_lane if claimed_lane in ("fg", "bg") else None
        with file_lock(self.lock_path, exclusive=True):
            now = float(self.clock())
            items = self._iter_active_unlocked(role_name)
            running = [d for _, d in items if d.get("status") == "running" and (eff_lane is None or _running_lane(d) == eff_lane)]
            if running and not (allow_parallel_social and all(d.get("is_social") for d in running)):
                return None
            queued = sorted(
                ((p, d) for p, d in items if d.get("status") == "queued" and (not running or d.get("is_social")) and (eff_lane is None or eff_lead_lane(d) == eff_lane)),
                key=lambda x: self._priority_key(x, lead_name=lead_name, now=now, aging_promote_seconds=aging_promote_seconds),
            )
            if not queued:
                return None
            p1, l1 = queued[0]
            selected = [(p1, l1)]
            resolved_rt = None if is_lead else _eff_reply_target(l1, lead_name=lead_name)
            if lim_n > 1 and not running and _is_batchable_internal(l1):
                anchor1 = _anchor_key(l1)
                tier1 = _letter_tier(l1, lead_name=lead_name)
                is_rt1 = l1.get("kind") == "routine"
                total_chars = len(str(l1.get("text") or ""))
                blocked_senders = set()
                for pc, lc in queued[1:]:
                    if len(selected) >= lim_n:
                        break
                    src = str(lc.get("from") or "")
                    if not _is_batchable_internal(lc):
                        if not relaxed_internal and src:
                            blocked_senders.add(src)
                        continue
                    if relaxed_internal:
                        if bool(lc.get("is_team")) != bool(l1.get("is_team")):
                            continue
                        if (lc.get("kind") == "routine") != is_rt1:
                            continue
                        cand_anchor = _anchor_key(lc)
                        if is_lead:
                            both_pure = (
                                not bool(l1.get("is_team"))
                                and l1.get("kind") in _PURE_INTERNAL_RECEIPT_KINDS
                                and lc.get("kind") in _PURE_INTERNAL_RECEIPT_KINDS
                                and str(lc.get("channel_tag") or "") == str(l1.get("channel_tag") or "")
                            )
                            if not both_pure and cand_anchor != anchor1:
                                continue
                        elif is_rt1:
                            if cand_anchor != anchor1:
                                continue
                            if _eff_reply_target(lc, lead_name=lead_name) != resolved_rt:
                                continue
                    else:
                        if (
                            src in blocked_senders
                            or _anchor_key(lc) != anchor1
                            or _letter_tier(lc, lead_name=lead_name) != tier1
                            or (lc.get("kind") == "routine") != is_rt1
                        ):
                            if src:
                                blocked_senders.add(src)
                            continue
                        cand_rt = None if is_lead else _eff_reply_target(lc, lead_name=lead_name)
                        if not is_lead and cand_rt != resolved_rt:
                            if src:
                                blocked_senders.add(src)
                            continue
                    cand_len = len(str(lc.get("text") or ""))
                    if lim_c > 0 and (total_chars + cand_len) > lim_c:
                        if not relaxed_internal and src:
                            blocked_senders.add(src)
                        continue
                    selected.append((pc, lc))
                    total_chars += cand_len
            elif lim_n > 1 and not running and _is_batchable_user(l1):
                chat1 = str(l1.get("reply_chat_id") or "").strip()
                total_chars = len(str(l1.get("text") or "")) + (len(json.dumps(l1["attachments"], ensure_ascii=False)) if l1.get("attachments") else 0)
                for pc, lc in queued[1:]:
                    if len(selected) >= lim_n:
                        break
                    if not _is_batchable_user(lc):
                        break
                    if str(lc.get("reply_chat_id") or "").strip() != chat1:
                        break
                    cand_len = len(str(lc.get("text") or "")) + (len(json.dumps(lc["attachments"], ensure_ascii=False)) if lc.get("attachments") else 0)
                    if lim_c > 0 and (total_chars + cand_len) > lim_c:
                        break
                    selected.append((pc, lc))
                    total_chars += cand_len
            if len(selected) == 1:
                runs = list(l1.get("runs") or [])
                if run_id and run_id not in runs:
                    runs.append(run_id)
                extra_fields = {**({"lane": eff_lane} if eff_lane else {}), **({"claimed_lane": eff_claimed} if eff_claimed else {})}
                updated = dict(l1, status="running", started_at=now, runs=runs, **extra_fields)
                atomic_json(p1, updated)
                return copy.deepcopy(updated)
            batched_ids = [lc["id"] for _, lc in selected[1:]]
            is_user_dm_batch = _is_batchable_user(l1) and len(selected) > 1
            bundled_meta = [
                {
                    "id": lc["id"],
                    "from": lc.get("from") or "",
                    "kind": lc.get("kind") or "task",
                    "report_to": lc.get("report_to"),
                    "source_message_id": lc.get("source_message_id"),
                    "attachments": list(lc.get("attachments") or ()),
                    "reply_target": None if is_lead else _eff_reply_target(lc, lead_name=lead_name),
                    "reply_chat_id": str(lc.get("reply_chat_id") or "").strip(),
                    "reply_to": str(lc.get("reply_to") or "").strip(),
                    "reply_in_thread": bool(lc.get("reply_in_thread", False)),
                    "is_team": bool(lc.get("is_team", False)),
                    "channel_tag": str(lc.get("channel_tag") or "").strip(),
                    "is_social": bool(lc.get("is_social", False)),
                    "title": lc.get("title") or "",
                    "project": lc.get("project"),
                    "created": float(lc.get("created") or 0.0),
                    "text": str(lc.get("text") or ""),
                    "superseded_count": int(lc.get("superseded_count") or 0),
                    **({"lane": eff_lane} if eff_lane else {}),
                    **({"claimed_lane": eff_claimed} if eff_claimed else {}),
                    **({"envelope": copy.deepcopy(lc["envelope"])} if isinstance(lc.get("envelope"), dict) else {}),
                }
                for _, lc in selected
            ]
            if not is_lead and not resolved_rt:
                resolved_rt = next((m["reply_target"] for m in bundled_meta if m.get("reply_target")), None)
            extra_fields = {**({"lane": eff_lane} if eff_lane else {}), **({"claimed_lane": eff_claimed} if eff_claimed else {})}
            for pc, lc in selected[1:]:
                cruns = list(lc.get("runs") or [])
                if run_id and run_id not in cruns:
                    cruns.append(run_id)
                atomic_json(pc, dict(lc, status="running", started_at=now, runs=cruns, bundled_into=l1["id"], **extra_fields))
            runs = list(l1.get("runs") or [])
            if run_id and run_id not in runs:
                runs.append(run_id)
            updated = dict(
                l1, status="running", started_at=now, runs=runs,
                project=l1.get("project") or next((m["project"] for m in bundled_meta if m.get("project")), None),
                batched_letter_ids=batched_ids,
                batched_letters=bundled_meta,
                batch_reply_target=resolved_rt,
                **extra_fields,
                **({"user_dm_batch": True} if is_user_dm_batch else {}),
            )
            atomic_json(p1, updated)
            logging.info(
                "信箱批量合并领取：角色=%s，通道=%s，主信=%s，合并数=%d，子信=%s，类型=%s",
                role_name, eff_lane or "single", l1["id"], len(selected), ",".join(batched_ids),
                "user_dm" if is_user_dm_batch else "internal",
            )
            return copy.deepcopy(updated)

    def _mutate(self, role_name, letter_id, mutator, *, archive_if_terminal=False, sync_companions=None):
        with file_lock(self.lock_path, exclusive=True):
            p, l = self._find_unlocked(role_name, letter_id, include_done=False)
            if p is None:
                return None
            comp_ids = list(l.get("batched_letter_ids") or ())
            mutator(l)
            self._archive_file_unlocked(role_name, p, l) if (archive_if_terminal and l.get("status") in TERMINAL_STATUSES) else atomic_json(p, l)
            if sync_companions is not None and comp_ids:
                for cid in comp_ids:
                    cp, cl = self._find_unlocked(role_name, cid, include_done=False)
                    if cp is None:
                        continue
                    sync_companions(cl)
                    self._archive_file_unlocked(role_name, cp, cl) if (archive_if_terminal and cl.get("status") in TERMINAL_STATUSES) else atomic_json(cp, cl)
            return copy.deepcopy(l)

    def append_run(self, role_name, letter_id, run_id):
        _fn = lambda l: l.__setitem__("runs", list(dict.fromkeys([*(l.get("runs") or ()), *([run_id] if run_id else ())])))
        return self._mutate(role_name, letter_id, _fn, sync_companions=_fn)

    def update_stall_count(self, role_name, letter_id, stall_count):
        return self._mutate(role_name, letter_id, lambda l: l.update(stall_count=int(stall_count)))

    def complete(self, role_name, letter_id, result_text, *, card_updated=None, executed_lane=None):
        now = float(self.clock())
        extra = {}
        if card_updated is not None:
            extra["card_updated"] = bool(card_updated)
        if executed_lane in ("fg", "bg"):
            extra["executed_lane"] = executed_lane
        def _apply(l):
            if l.get("status") != "cancelled":
                l.update(status="done", result=str(result_text or ""), finished_at=now, **extra)
        return self._mutate(role_name, letter_id, _apply, archive_if_terminal=True, sync_companions=_apply)

    def fail(self, role_name, letter_id, error_text, *, executed_lane=None):
        now = float(self.clock())
        extra = {"executed_lane": executed_lane} if executed_lane in ("fg", "bg") else {}
        _apply = lambda l: l.get("status") != "cancelled" and l.update(status="failed", result=str(error_text or ""), finished_at=now, **extra)
        return self._mutate(role_name, letter_id, _apply, archive_if_terminal=True, sync_companions=_apply)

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
                    if prev == "running" and (parent_id := l.get("bundled_into")):
                        pp, pl = self._find_unlocked(f.name, parent_id, include_done=False)
                        if pp is not None and pl.get("status") == "running":
                            raise ValueError(f"信件 {tid} 已合并至主批信件 {parent_id} 运行中，不可单独取消；如需中止整批请取消 {parent_id}")
                    now = float(self.clock())
                    comp_ids = list(l.get("batched_letter_ids") or ())
                    upd = dict(l, status="cancelled", result="已取消", finished_at=now)
                    self._archive_file_unlocked(f.name, p, upd)
                    for cid in comp_ids:
                        cp, cl = self._find_unlocked(f.name, cid, include_done=False)
                        if cp is not None and cl.get("status") in ACTIVE_STATUSES:
                            self._archive_file_unlocked(f.name, cp, dict(cl, status="cancelled", result="已随主批信件取消", finished_at=now))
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
        def _primary(l):
            l.update(status="queued", started_at=None, stall_count=int(l.get("stall_count") or 0) + 1, recovered=True)
            for k in ("batched_letter_ids", "batched_letters", "batch_reply_target", "bundled_into", "user_dm_batch"):
                l.pop(k, None)
        def _companion(l):
            if l.get("status") == "running":
                l.update(status="queued", started_at=None, stall_count=int(l.get("stall_count") or 0) + 1, recovered=True)
                l.pop("bundled_into", None)
        return self._mutate(role_name, letter_id, _primary, sync_companions=_companion)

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
