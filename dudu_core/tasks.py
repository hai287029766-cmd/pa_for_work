"""一次性任务会话存储、批次汇总与已结束归档 done/YYYY-MM/（R3 / S3）。"""
import copy
import datetime as dt
import itertools
import os
import time
import uuid
from pathlib import Path

from .config import get_setting, knowledge_dir, load_config
from .paths import atomic_json, file_lock, fmt_bj, read_json, state_dir, tasks_root
from .permissions import resolved
from .worktree import prepare_worktree

TASK_BACKENDS = ("codex", "gemini", "claude", "deepseek")
ACTIVE_STATUSES, TERMINAL_STATUSES = frozenset({"queued", "running"}), frozenset({"done", "failed", "cancelled"})
_TASK_SEQ = itertools.count(1)


class TaskError(ValueError):
    """任务会话创建或管理错误。"""


def _validate_project(project):
    if project is None or not (raw := str(project).strip()):
        return None
    if "/" in raw or "\\" in raw or ".." in raw or "\0" in raw or len(raw) > 64:
        raise TaskError("项目名无效，不能包含路径分隔符或 ..")
    return raw


def _default_fallback(backend, cfg):
    chain = get_setting("task_fallback", ["codex", "gemini", "claude"], config=cfg)
    return list(dict.fromkeys(
        n for item in (chain if isinstance(chain, list) else ["codex", "gemini", "claude"])
        if (n := str(item or "").strip().lower()) in TASK_BACKENDS and n != backend
    ))


class TaskStore:
    def __init__(self, state_base=None, *, config_override=None, projects=None, clock=time.time):
        self.base, self.config_override, self.projects, self.clock = state_dir(state_base), config_override, projects, clock
        self.root, self.lock_path = tasks_root(self.base), self.base / "tasks.lock"

    def _task_path(self, task_id):
        return self.root / f"{task_id}.json"

    def _iter_active_unlocked(self):
        return [(p, d) for p in sorted(self.root.glob("*.json")) if not p.name.startswith(".") and isinstance(d := read_json(p), dict) and isinstance(d.get("id"), str)] if self.root.is_dir() else []

    def _iter_done_unlocked(self, *, newest_first=False):
        ddir = self.root / "done"
        if not ddir.is_dir():
            return []
        return [
            (p, d)
            for md in sorted((x for x in ddir.iterdir() if x.is_dir() and not x.name.startswith(".")), reverse=newest_first)
            for p in sorted(md.glob("*.json"), reverse=newest_first)
            if not p.name.startswith(".") and isinstance(d := read_json(p), dict) and isinstance(d.get("id"), str)
        ]

    def _archive_file_unlocked(self, src_path, task):
        dst_dir = self.root / "done" / fmt_bj(task.get("finished_at") or task.get("created") or float(self.clock()), "%Y-%m")
        dst_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        dst = dst_dir / src_path.name
        atomic_json(dst, task)
        if src_path != dst:
            src_path.unlink(missing_ok=True)
        return dst

    def archive_finished(self):
        moved = 0
        with file_lock(self.lock_path, exclusive=True):
            for p, t in self._iter_active_unlocked():
                if t.get("status") in TERMINAL_STATUSES and t.get("batch_notified"):
                    self._archive_file_unlocked(p, t)
                    moved += 1
        return moved

    def create(self, *, owner_role, backend, text, batch_id=None, parent_letter_id=None,
               report_to=None, repo=None, project=None, title=None, model="", effort=""):
        if (cb := str(backend or "").strip().lower()) not in TASK_BACKENDS:
            raise TaskError("任务会话底座须为：" + "、".join(TASK_BACKENDS))
        if not (body := str(text or "").strip()):
            raise TaskError("任务内容不能为空")
        cproj = _validate_project(project)
        pobj = self.projects.get_project(cproj) if (self.projects is not None and cproj) else None
        if pobj is not None:
            cproj = pobj["id"]
        cfg, now, seq, short = load_config(self.config_override), float(self.clock()), next(_TASK_SEQ), uuid.uuid4().hex[:8]
        tid = f"t-{dt.datetime.fromtimestamp(now).strftime('%Y%m%d-%H%M%S')}-{seq:04d}-{short}"

        wt = None
        if repo:
            try:
                wt = prepare_worktree(repo, tid, cfg=cfg, state_base=self.base, config_override=self.config_override)
            except ValueError as exc:
                raise TaskError(str(exc)) from exc
            wdir, wroots = wt["worktree"], [wt["worktree"]]
            if pobj is not None or cproj:
                pkb = Path(pobj["card_dir"]) if pobj is not None else (knowledge_dir(cfg) / "项目" / cproj)
                pkb.mkdir(mode=0o700, parents=True, exist_ok=True)
                wroots.append(str(resolved(pkb)))
            elif (inferred := knowledge_dir(cfg) / "项目" / Path(wt["repo_root"]).name).is_dir():
                wroots.append(str(resolved(inferred)))
        else:
            tdir = Path(f"/private/tmp/dudu-task-{os.getuid()}") / tid
            tdir.mkdir(mode=0o700, parents=True, exist_ok=True)
            tdir_str = str(resolved(tdir))
            proj_dirs = []
            if pobj is not None:
                if pobj.get("card_dir"):
                    Path(pobj["card_dir"]).expanduser().mkdir(mode=0o700, parents=True, exist_ok=True)
                for raw_d in (pobj.get("cwd"), *(pobj.get("paths") or ()), pobj.get("card_dir")):
                    if raw_d and str(raw_d).strip():
                        cand = Path(str(raw_d)).expanduser()
                        if cand.is_dir():
                            proj_dirs.append(str(resolved(cand)))
            elif cproj and (inferred := knowledge_dir(cfg) / "项目" / cproj).is_dir():
                proj_dirs.append(str(resolved(inferred)))
            proj_dirs = list(dict.fromkeys(proj_dirs))
            wdir = proj_dirs[0] if proj_dirs else tdir_str
            wroots = list(dict.fromkeys([tdir_str, *proj_dirs]))

        rec = {
            "id": tid, "owner_role": str(owner_role), "batch_id": str(batch_id or tid),
            "parent_letter_id": str(parent_letter_id) if parent_letter_id else None, "report_to": report_to,
            "backend": cb, "original_backend": cb, "fallback": _default_fallback(cb, cfg),
            "model": str(model or "").strip(), "effort": str(effort or "").strip().lower(),
            "title": str(title or "").strip()[:80], "project": cproj,
            "repo": wt["repo_root"] if wt else None, "worktree": wt["worktree"] if wt else None,
            "branch": wt["branch"] if wt else None, "base_sha": wt["base_sha"] if wt else None,
            "base_branch": wt["base_branch"] if wt else None, "work_dir": wdir, "writable_roots": wroots,
            "text": body, "status": "queued", "created": now, "started_at": None, "finished_at": None,
            "session": None, "stall_count": 0, "runs": [], "result": None, "error": None,
            "commit": None, "commits": [], "diff_stat": "", "batch_notified": False,
        }
        with file_lock(self.lock_path, exclusive=True):
            self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
            atomic_json(self._task_path(tid), rec)
        return copy.deepcopy(rec)

    def get(self, task_id):
        if not isinstance(task_id, str) or not (tid := task_id.strip()) or "/" in tid or ".." in tid:
            return None
        with file_lock(self.lock_path, exclusive=False):
            if isinstance(d := read_json(self._task_path(tid)), dict):
                return copy.deepcopy(d)
            if (ddir := self.root / "done").is_dir():
                for md in sorted((x for x in ddir.iterdir() if x.is_dir()), reverse=True):
                    if isinstance(d := read_json(md / f"{tid}.json"), dict):
                        return copy.deepcopy(d)
        return None

    def list_tasks(self, *, statuses=None, batch_id=None, owner_role=None):
        allowed = set(statuses) if statuses is not None else None
        need_done = allowed is None or not allowed.issubset(ACTIVE_STATUSES)
        with file_lock(self.lock_path, exclusive=False):
            items = [d for _, d in self._iter_active_unlocked()] + ([d for _, d in self._iter_done_unlocked()] if need_done else [])
        items = [d for d in items if (allowed is None or d.get("status") in allowed) and (batch_id is None or d.get("batch_id") == batch_id) and (owner_role is None or d.get("owner_role") == owner_role)]
        items.sort(key=lambda d: (float(d.get("created") or 0.0), str(d.get("id") or "")))
        return [copy.deepcopy(d) for d in items]

    def list_running(self):
        return self.list_tasks(statuses=("running",))

    def _mutate(self, task_id, mutator):
        with file_lock(self.lock_path, exclusive=True):
            p = self._task_path(task_id)
            if not isinstance(d := read_json(p), dict):
                return None
            mutator(d)
            atomic_json(p, d)
            return copy.deepcopy(d)

    def claim_next(self, run_id):
        with file_lock(self.lock_path, exclusive=True):
            queued = sorted(((p, d) for p, d in self._iter_active_unlocked() if d.get("status") == "queued"), key=lambda x: (float(x[1].get("created") or 0.0), x[0].name))
            if not queued:
                return None
            p, t = queued[0]
            upd = dict(t, status="running", started_at=float(self.clock()), runs=list(dict.fromkeys([*(t.get("runs") or ()), *([run_id] if run_id else ())])))
            atomic_json(p, upd)
            return copy.deepcopy(upd)

    def append_run(self, task_id, run_id):
        return self._mutate(task_id, lambda t: t.__setitem__("runs", list(dict.fromkeys([*(t.get("runs") or ()), *([run_id] if run_id else ())]))))

    def update(self, task_id, **fields):
        return self._mutate(task_id, lambda t: t.update(fields))

    def mark_stalled_requeue(self, task_id):
        return self._mutate(task_id, lambda t: t.update(status="queued", started_at=None, stall_count=int(t.get("stall_count") or 0) + 1, recovered=True))

    def complete(self, task_id, result_text, *, session=None, git_info=None):
        def _apply(t):
            if t.get("status") == "cancelled":
                return
            t.update(status="done", result=str(result_text or ""), error=None, session=session or t.get("session"), finished_at=float(self.clock()))
            if isinstance(git_info, dict):
                t.update(branch=git_info.get("branch") or t.get("branch"), commit=git_info.get("commit"),
                         commits=list(git_info.get("commits") or []), diff_stat=str(git_info.get("diff_stat") or ""))
        return self._mutate(task_id, _apply)

    def fail(self, task_id, error_text):
        return self._mutate(task_id, lambda t: t.get("status") != "cancelled" and t.update(status="failed", error=str(error_text or ""), finished_at=float(self.clock())))

    def cancel(self, task_id):
        with file_lock(self.lock_path, exclusive=True):
            p = self._task_path(task_id)
            if not isinstance(d := read_json(p), dict):
                archived = self.get(task_id)
                return (archived, archived.get("status")) if archived else (None, None)
            prev = d.get("status")
            if prev not in ACTIVE_STATUSES:
                return copy.deepcopy(d), prev
            upd = dict(d, status="cancelled", error="已取消", finished_at=float(self.clock()))
            atomic_json(p, upd)
            return copy.deepcopy(upd), prev

    def ready_batches(self, *, active_parent_letters=(), mailbox=None):
        active_set, grouped, ready = set(active_parent_letters), {}, []
        with file_lock(self.lock_path, exclusive=False):
            for _, d in self._iter_active_unlocked():
                if not d.get("batch_notified"):
                    grouped.setdefault(d["batch_id"], []).append(copy.deepcopy(d))
        for bid, tasks in grouped.items():
            tasks.sort(key=lambda d: (float(d.get("created") or 0.0), d["id"]))
            if not all(t.get("status") in TERMINAL_STATUSES for t in tasks):
                continue
            if pid := next((t.get("parent_letter_id") for t in tasks if t.get("parent_letter_id")), None):
                if pid in active_set:
                    continue
                if mailbox is not None and (pl := mailbox.find_any(pid)[1]) is not None and pl.get("status") in ACTIVE_STATUSES:
                    continue
            ready.append((bid, tasks[0]["owner_role"], next((t.get("report_to") for t in tasks if t.get("report_to")), None),
                          next((t.get("project") for t in tasks if t.get("project")), None), tasks))
        return ready

    def mark_batch_notified(self, batch_id):
        with file_lock(self.lock_path, exclusive=True):
            for p, t in self._iter_active_unlocked():
                if t.get("batch_id") == batch_id and not t.get("batch_notified"):
                    upd = dict(t, batch_notified=True)
                    self._archive_file_unlocked(p, upd) if upd.get("status") in TERMINAL_STATUSES else atomic_json(p, upd)


def format_batch_summary(batch_id, tasks):
    cnt = lambda st: sum(1 for t in tasks if t.get("status") == st)
    lines = [f"【任务会话全部结束汇总】（批次：{batch_id}｜共 {len(tasks)} 项：完成 {cnt('done')}，失败 {cnt('failed')}，取消 {cnt('cancelled')}）"]
    labels = {"done": "完成", "failed": "失败", "cancelled": "已取消"}
    for idx, t in enumerate(tasks, 1):
        title = f"「{t['title']}」" if t.get("title") else ""
        proj = f"｜项目：{t['project']}" if t.get("project") else ""
        lines.append(f"\n{idx}. {t['id']}{title}｜底座：{t['backend']}｜状态：{labels.get(t['status'], t['status'])}{proj}")
        if t.get("worktree"):
            lines.extend([f"   - 工作树：{t['worktree']}", f"   - 分支：{t.get('branch') or '无'}", f"   - 提交号：{t['commit'] or '无新增提交'}"])
            if t.get("diff_stat"):
                lines.append("   - diff --stat：\n     " + "\n     ".join(t["diff_stat"].splitlines()))
        lines.append(f"   - 结论：{t.get('result') or '（空）'}" if t.get("status") == "done" else f"   - 失败原因：{t.get('error') or '未知原因'}")
    return "\n".join(lines)


def format_multi_batch_summary(batch_items):
    items = [(bid, list(ts)) for bid, ts in (batch_items or ()) if ts]
    if not items:
        return "【任务会话全部结束汇总】（无任务）"
    if len(items) == 1:
        return format_batch_summary(items[0][0], items[0][1])
    all_tasks = [(bid, t) for bid, ts in items for t in ts]
    cnt = lambda st: sum(1 for _, t in all_tasks if t.get("status") == st)
    bnames = ", ".join(bid for bid, _ in items)
    lines = [f"【任务会话全部结束汇总】（短窗合并 {len(items)} 个批次：{bnames}｜共 {len(all_tasks)} 项：完成 {cnt('done')}，失败 {cnt('failed')}，取消 {cnt('cancelled')}）"]
    labels = {"done": "完成", "failed": "失败", "cancelled": "已取消"}
    for idx, (bid, t) in enumerate(all_tasks, 1):
        title = f"「{t['title']}」" if t.get("title") else ""
        proj = f"｜项目：{t['project']}" if t.get("project") else ""
        lines.append(f"\n{idx}. {t['id']}{title}｜批次：{bid}｜底座：{t['backend']}｜状态：{labels.get(t['status'], t['status'])}{proj}")
        if t.get("worktree"):
            lines.extend([f"   - 工作树：{t['worktree']}", f"   - 分支：{t.get('branch') or '无'}", f"   - 提交号：{t['commit'] or '无新增提交'}"])
            if t.get("diff_stat"):
                lines.append("   - diff --stat：\n     " + "\n     ".join(t["diff_stat"].splitlines()))
        lines.append(f"   - 结论：{t.get('result') or '（空）'}" if t.get("status") == "done" else f"   - 失败原因：{t.get('error') or '未知原因'}")
    return "\n".join(lines)
