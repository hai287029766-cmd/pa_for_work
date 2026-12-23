"""重资源声明式互斥组（shared / exclusive）与唤醒前负载/磁盘水位门禁协调器。"""
import copy
import math
import os
import re
import shutil
import threading
import time
from pathlib import Path

from .config import get_setting
from .paths import has_forbidden_char, state_dir

GROUP_NAME_RE = re.compile(r"[A-Za-z0-9_.:-]{1,48}")
VALID_MUTEX_MODES = ("shared", "exclusive")
VALID_ON_CONFLICT = ("defer", "skip")
_GATE_ALLOWED_KEYS = frozenset({
    "max_load_per_cpu", "max_load_1m", "min_free_gb", "min_free_pct", "disk_path", "is_cleanup",
})
_GIB = float(1024 ** 3)


def validate_mutex_groups(raw):
    """校验并返回规范化排序去重后的互斥组名数组（防 AB/BA 死锁）。"""
    if raw is None:
        return []
    if not isinstance(raw, (list, tuple)):
        raise ValueError("mutex_groups 须为字符串数组")
    out = []
    for item in raw:
        if not isinstance(item, str) or not (name := item.strip()) or not GROUP_NAME_RE.fullmatch(name):
            raise ValueError(f"mutex_groups 包含无效组名：{item!r}（仅允许 1–48 位英文、数字及 _ . : -）")
        if name not in out:
            out.append(name)
    if len(out) > 16:
        raise ValueError("mutex_groups 最多声明 16 个互斥组")
    return sorted(out)


def validate_mutex_mode(raw, *, default="exclusive"):
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return default
    if not isinstance(raw, str) or (mode := raw.strip().lower()) not in VALID_MUTEX_MODES:
        raise ValueError(f"mutex_mode 无效：{raw!r}（可选：shared / exclusive）")
    return mode


def validate_on_conflict(raw, *, default="defer"):
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return default
    if not isinstance(raw, str) or (act := raw.strip().lower()) not in VALID_ON_CONFLICT:
        raise ValueError(f"on_conflict 无效：{raw!r}（可选：defer / skip）")
    return act


def _check_pos_float(val, key, lo, hi):
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"gate.{key} 须为数值")
    fv = float(val)
    if not math.isfinite(fv) or not (lo < fv <= hi):
        raise ValueError(f"gate.{key} 须在 ({lo}, {hi}] 范围内")
    return fv


def validate_gate(raw, *, is_cleanup=False):
    """校验资源门禁配置；清理类任务严禁设置磁盘剩余空间下限，防止磁盘满时死锁。"""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("gate 须为 JSON 对象")
    unknown = sorted(set(raw.keys()) - _GATE_ALLOWED_KEYS)
    if unknown:
        raise ValueError(f"gate 包含不支持的字段：{', '.join(unknown)}")
    if "is_cleanup" in raw and type(raw["is_cleanup"]) is not bool:
        raise ValueError("gate.is_cleanup 须为布尔值")
    cleanup = bool(is_cleanup) or bool(raw.get("is_cleanup", False))
    if cleanup and ("min_free_gb" in raw and raw["min_free_gb"] is not None or "min_free_pct" in raw and raw["min_free_pct"] is not None):
        raise ValueError("清理类任务禁止配置磁盘剩余空间下限门禁（min_free_gb / min_free_pct），防止磁盘满时死锁")
    out = {}
    if raw.get("max_load_per_cpu") is not None:
        out["max_load_per_cpu"] = _check_pos_float(raw["max_load_per_cpu"], "max_load_per_cpu", 0.0, 100.0)
    if raw.get("max_load_1m") is not None:
        out["max_load_1m"] = _check_pos_float(raw["max_load_1m"], "max_load_1m", 0.0, 1000.0)
    if raw.get("min_free_gb") is not None:
        out["min_free_gb"] = _check_pos_float(raw["min_free_gb"], "min_free_gb", 0.0, 100000.0)
    if raw.get("min_free_pct") is not None:
        out["min_free_pct"] = _check_pos_float(raw["min_free_pct"], "min_free_pct", 0.0, 99.0)
    if raw.get("disk_path") is not None:
        dp = raw["disk_path"]
        if not isinstance(dp, str) or not dp.strip() or "\0" in dp or has_forbidden_char(dp) or not Path(dp.strip()).expanduser().is_absolute():
            raise ValueError("gate.disk_path 须为合法绝对路径（支持 ~ 开头）")
        out["disk_path"] = dp.strip()
    if "is_cleanup" in raw:
        out["is_cleanup"] = bool(raw["is_cleanup"])
    return out


def _nearest_existing_dir(raw_path):
    cand = Path(str(raw_path or "/")).expanduser()
    while not cand.exists():
        parent = cand.parent
        if parent == cand:
            return Path("/")
        cand = parent
    return cand


def _default_load_probe():
    cpus = max(1, int(os.cpu_count() or 1))
    try:
        load1 = float(os.getloadavg()[0])
    except OSError:
        load1 = 0.0
    return load1, cpus


def _default_disk_probe(path_str):
    target = _nearest_existing_dir(path_str)
    usage = shutil.disk_usage(target)
    return float(usage.free) / _GIB, float(usage.total) / _GIB


class ResourceCoordinator:
    """线程安全的 shared/exclusive 资源互斥组租约与负载/磁盘水位门禁。"""

    def __init__(self, state_base=None, *, config_override=None, wall_clock=time.time,
                 on_release=None, load_probe_fn=None, disk_probe_fn=None):
        self.base = state_dir(state_base)
        self.config_override = config_override
        self.wall_clock = wall_clock
        self.on_release = on_release
        self._load_probe = load_probe_fn or _default_load_probe
        self._disk_probe = disk_probe_fn or _default_disk_probe
        self._lock = threading.Lock()
        self._holders = {}
        self._group_holders = {}
        self._exclusive_waiters = {}

    def _aging_seconds(self):
        try:
            val = int(get_setting("resources.exclusive_aging_seconds", 1800, path=self.config_override))
        except (TypeError, ValueError):
            val = 1800
        return float(max(10, val))

    def _disk_path_for(self, gate=None):
        raw = (gate or {}).get("disk_path") if isinstance(gate, dict) else ""
        if not raw:
            raw = str(get_setting("resources.default_disk_path", "", path=self.config_override) or "").strip()
        return raw or str(self.base)

    def check_gate(self, gate, *, is_cleanup=False, now=None):
        """检查负载与磁盘水位门禁，返回 (ok, reason)。清理任务自动跳过剩余空间下限。"""
        del now
        if not gate:
            return True, ""
        g = dict(gate) if isinstance(gate, dict) else {}
        cleanup = bool(is_cleanup) or bool(g.get("is_cleanup", False))
        need_load = ("max_load_per_cpu" in g and g["max_load_per_cpu"] is not None) or ("max_load_1m" in g and g["max_load_1m"] is not None)
        if need_load:
            try:
                load1, cpus = self._load_probe()
                load1 = float(load1)
                cpus = max(1, int(cpus))
            except Exception:
                load1, cpus = 0.0, 1
            if (lim_cpu := g.get("max_load_per_cpu")) is not None:
                ratio = load1 / float(cpus)
                if ratio > float(lim_cpu):
                    return False, f"系统负载过高（1m/CPU={ratio:.2f} > {float(lim_cpu):.2f}）"
            if (lim_1m := g.get("max_load_1m")) is not None and load1 > float(lim_1m):
                return False, f"系统 1m 负载过高（{load1:.2f} > {float(lim_1m):.2f}）"
        if not cleanup:
            need_disk = ("min_free_gb" in g and g["min_free_gb"] is not None) or ("min_free_pct" in g and g["min_free_pct"] is not None)
            if need_disk:
                dpath = self._disk_path_for(g)
                try:
                    free_gb, total_gb = self._disk_probe(dpath)
                    free_gb, total_gb = float(free_gb), max(0.0, float(total_gb))
                except OSError as exc:
                    return False, f"无法读取磁盘可用空间（{exc}）"
                if (min_gb := g.get("min_free_gb")) is not None and free_gb < float(min_gb):
                    return False, f"磁盘可用空间不足（{free_gb:.1f} GiB < {float(min_gb):.1f} GiB）"
                if (min_pct := g.get("min_free_pct")) is not None and total_gb > 0.0:
                    free_pct = (free_gb / total_gb) * 100.0
                    if free_pct < float(min_pct):
                        return False, f"磁盘可用比例不足（{free_pct:.1f}% < {float(min_pct):.1f}%）"
        return True, ""

    def _prune_stale_waiters_locked(self, now_ts, aging_s):
        cutoff = now_ts - max(300.0, aging_s * 2.0)
        for g in list(self._exclusive_waiters.keys()):
            wmap = self._exclusive_waiters[g]
            for hid in list(wmap.keys()):
                if float(wmap[hid].get("last_seen") or 0.0) < cutoff:
                    wmap.pop(hid, None)
            if not wmap:
                self._exclusive_waiters.pop(g, None)

    def _check_groups_locked(self, holder_id, norm_groups, mode, now_ts, aging_s, *, track_wait=False, label="", force_reattach=False):
        for g in norm_groups:
            hids = [h for h in (self._group_holders.get(g) or ()) if h != holder_id]
            if mode == "exclusive":
                if hids:
                    if track_wait:
                        wmap = self._exclusive_waiters.setdefault(g, {})
                        prev = wmap.get(holder_id)
                        since = min(float(prev["since"]), now_ts) if isinstance(prev, dict) else now_ts
                        wmap[holder_id] = {"since": since, "last_seen": now_ts, "label": label or holder_id}
                    sample = ", ".join(self._holders[h]["label"] for h in sorted(hids)[:3] if h in self._holders) or str(len(hids))
                    return False, f"互斥组 {g} 正被占用（{sample}）"
            else:
                excl = [h for h in hids if self._holders.get(h, {}).get("mode") == "exclusive"]
                if excl:
                    sample = ", ".join(self._holders[h]["label"] for h in sorted(excl)[:2] if h in self._holders) or str(len(excl))
                    return False, f"互斥组 {g} 正处于独占模式（{sample}）"
                if not force_reattach:
                    wmap = self._exclusive_waiters.get(g) or {}
                    aged = [
                        (wid, w) for wid, w in wmap.items()
                        if wid != holder_id and (now_ts - float(w.get("since") or now_ts)) >= aging_s
                    ]
                    if aged:
                        aged.sort(key=lambda kv: float(kv[1].get("since") or now_ts))
                        w_label = aged[0][1].get("label") or aged[0][0]
                        waited = int(now_ts - float(aged[0][1].get("since") or now_ts))
                        return False, f"互斥组 {g} 优先让行久候独占任务（{w_label}，已等 {waited}s）"
        return True, ""

    def _clear_waiter_locked(self, holder_id):
        for g in list(self._exclusive_waiters.keys()):
            wmap = self._exclusive_waiters[g]
            if holder_id in wmap:
                wmap.pop(holder_id, None)
                if not wmap:
                    self._exclusive_waiters.pop(g, None)

    def can_acquire(self, holder_id, groups, *, mode="exclusive", gate=None, is_cleanup=False, now=None, track_wait=False, label=""):
        """仅探测是否可满足门禁与互斥组（不占位），用于纯投信型例行。"""
        now_ts = float(self.wall_clock() if now is None else now)
        norm_groups = validate_mutex_groups(groups)
        norm_mode = validate_mutex_mode(mode)
        if gate:
            ok_g, g_reason = self.check_gate(gate, is_cleanup=is_cleanup, now=now_ts)
            if not ok_g:
                return False, g_reason
        if not norm_groups:
            return True, ""
        aging_s = self._aging_seconds()
        with self._lock:
            self._prune_stale_waiters_locked(now_ts, aging_s)
            ok, reason = self._check_groups_locked(
                str(holder_id), norm_groups, norm_mode, now_ts, aging_s,
                track_wait=track_wait, label=label or str(holder_id),
            )
            if ok:
                self._clear_waiter_locked(str(holder_id))
            return ok, reason

    def try_acquire(self, holder_id, groups, *, mode="exclusive", owner_kind="job", label="",
                    gate=None, is_cleanup=False, now=None, track_wait=False, force_reattach=False):
        """原子检查门禁并获取全部互斥组租约；未获取时绝不产生部分占位。"""
        hid = str(holder_id)
        now_ts = float(self.wall_clock() if now is None else now)
        norm_groups = validate_mutex_groups(groups)
        norm_mode = validate_mutex_mode(mode)
        if not force_reattach and gate:
            ok_g, g_reason = self.check_gate(gate, is_cleanup=is_cleanup, now=now_ts)
            if not ok_g:
                return False, g_reason
        if not norm_groups:
            return True, ""
        aging_s = self._aging_seconds()
        with self._lock:
            self._prune_stale_waiters_locked(now_ts, aging_s)
            cur = self._holders.get(hid)
            if cur is not None and tuple(cur["groups"]) == tuple(norm_groups) and cur["mode"] == norm_mode:
                return True, ""
            ok, reason = self._check_groups_locked(
                hid, norm_groups, norm_mode, now_ts, aging_s,
                track_wait=track_wait, label=label or hid, force_reattach=force_reattach,
            )
            if not ok:
                return False, reason
            if cur is not None:
                for old_g in cur["groups"]:
                    s = self._group_holders.get(old_g)
                    if s is not None:
                        s.discard(hid)
                        if not s:
                            self._group_holders.pop(old_g, None)
            self._holders[hid] = {
                "holder_id": hid,
                "owner_kind": str(owner_kind or "job"),
                "label": str(label or hid),
                "groups": norm_groups,
                "mode": norm_mode,
                "acquired_at": now_ts,
            }
            for g in norm_groups:
                self._group_holders.setdefault(g, set()).add(hid)
            self._clear_waiter_locked(hid)
            return True, ""

    def cancel_wait(self, holder_id):
        with self._lock:
            self._clear_waiter_locked(str(holder_id))

    def release(self, holder_id):
        hid = str(holder_id)
        released = False
        with self._lock:
            cur = self._holders.pop(hid, None)
            if cur is not None:
                released = True
                for g in cur["groups"]:
                    s = self._group_holders.get(g)
                    if s is not None:
                        s.discard(hid)
                        if not s:
                            self._group_holders.pop(g, None)
            self._clear_waiter_locked(hid)
        if released and callable(self.on_release):
            try:
                self.on_release()
            except Exception:
                pass
        return released

    def snapshot(self, *, now=None):
        now_ts = float(self.wall_clock() if now is None else now)
        aging_s = self._aging_seconds()
        dpath = self._disk_path_for(None)
        try:
            load1, cpus = self._load_probe()
            load1, cpus = round(float(load1), 2), max(1, int(cpus))
        except Exception:
            load1, cpus = None, max(1, int(os.cpu_count() or 1))
        try:
            free_gb, total_gb = self._disk_probe(dpath)
            free_gb, total_gb = round(float(free_gb), 1), round(float(total_gb), 1)
        except OSError:
            free_gb, total_gb = None, None
        with self._lock:
            self._prune_stale_waiters_locked(now_ts, aging_s)
            all_groups = sorted(set(self._group_holders.keys()) | set(self._exclusive_waiters.keys()))
            groups_out = []
            for g in all_groups:
                h_list = [copy.deepcopy(self._holders[h]) for h in sorted(self._group_holders.get(g) or ()) if h in self._holders]
                w_map = self._exclusive_waiters.get(g) or {}
                w_list = [
                    {"holder_id": wid, "label": w.get("label") or wid, "since": float(w.get("since") or now_ts),
                     "waited_seconds": max(0, int(now_ts - float(w.get("since") or now_ts)))}
                    for wid, w in sorted(w_map.items(), key=lambda kv: float(kv[1].get("since") or now_ts))
                ]
                mode = "exclusive" if any(h["mode"] == "exclusive" for h in h_list) else ("shared" if h_list else "idle")
                groups_out.append({"group": g, "mode": mode, "holders": h_list, "waiters": w_list})
        return {
            "groups": groups_out,
            "load_1m": load1,
            "cpu_count": cpus,
            "load_per_cpu": round(load1 / float(cpus), 2) if load1 is not None else None,
            "free_gb": free_gb,
            "total_gb": total_gb,
            "disk_path": dpath,
        }
