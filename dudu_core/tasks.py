"""一次性任务会话存储、批次汇总与已结束归档 done/YYYY-MM/（R3 / S3）。"""
import copy
import datetime as dt
import itertools
import os
import re
import stat
import time
import uuid
from pathlib import Path

from .backends import agy as agy_backend, codex as codex_backend, dsh as dsh_backend
from .config import DEFAULT_CONFIG, get_setting, knowledge_dir, load_config
from .paths import atomic_json, file_lock, fmt_bj, has_forbidden_char, read_json, state_dir, tasks_root
from .permissions import _is_safe_owned_dir, is_under, protected_paths, resolved, safe_task_read_path, task_read_boundary
from .resources import validate_gate, validate_mutex_groups, validate_mutex_mode
from .worktree import prepare_worktree, remove_worktree

_TASK_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_.:/@?=&-])((?:~/|/(?:Users|private|etc|var|opt|Volumes|tmp|System|Library)/)[^\s\"'`,;；，。！？()（）\[\]{}<>*]+)"
)
_NEGATED_CTX_RE = re.compile(
    r"(?:禁止|严禁|不要|不得|切勿|不可|跳过|排除|不读|不碰|请勿|无需访问|不访问|避免|忽略|"
    r"\bdo\s+not\b|\bdon't\b|\bnever\b|\bavoid\b|\bexclude\b|\bskip\b|\bwithout\b|\bignore\b)",
    re.I,
)
_REVIEW_DISCUSS_RE = re.compile(
    r"(?:拦截逻辑|校验逻辑|权限规则|审查|review|代码评审|单元测试|单测|diff\b|源码分析)",
    re.I,
)

TASK_BACKENDS = ("codex", "gemini", "claude", "deepseek")
VALID_TASK_TIERS = ("light", "standard", "heavy")
VALID_TASK_EFFORTS = ("low", "medium", "high", "xhigh", "max")
_AGY_EFFORT_SUFFIXES = ("-xhigh", "-high", "-medium", "-low")
ACTIVE_STATUSES, TERMINAL_STATUSES = frozenset({"queued", "running"}), frozenset({"done", "failed", "cancelled"})
_TASK_SEQ = itertools.count(1)


class TaskError(ValueError):
    """任务会话创建或管理错误。"""


def normalize_task_tier(tier):
    if tier is None:
        return ""
    if not isinstance(tier, str):
        raise TaskError(f"任务档位须为字符串（可选：{', '.join(VALID_TASK_TIERS)}）")
    norm = tier.strip().lower()
    if not norm:
        return ""
    if norm not in VALID_TASK_TIERS:
        raise TaskError(f"无效的任务档位：{tier!r}（可选：{', '.join(VALID_TASK_TIERS)}）")
    return norm


def _agy_suffix_effort(model_name):
    low = str(model_name or "").strip().lower()
    return next((s[1:] for s in _AGY_EFFORT_SUFFIXES if low.endswith(s)), "")


def _tier_spec_from_cfg(tier_name, backend, cfg):
    builtin = ((DEFAULT_CONFIG.get("tasks") or {}).get("tiers") or {}).get(tier_name) or {}
    tcfg = cfg.get("tasks") if isinstance(cfg, dict) and isinstance(cfg.get("tasks"), dict) else {}
    custom_tier = ((tcfg.get("tiers") or {}).get(tier_name) if isinstance(tcfg.get("tiers"), dict) else None) or {}
    b_def = builtin.get(backend) if isinstance(builtin.get(backend), dict) else {}
    c_def = custom_tier.get(backend) if (isinstance(custom_tier, dict) and isinstance(custom_tier.get(backend), dict)) else {}
    b_model = str(b_def.get("model") or "").strip()
    b_effort = str(b_def.get("effort") or "").strip().lower()
    model = str(c_def.get("model") if ("model" in c_def and c_def.get("model") is not None) else b_model).strip()
    effort = str(c_def.get("effort") if ("effort" in c_def and c_def.get("effort") is not None) else b_effort).strip().lower()
    eff_only = bool(effort and model == b_model and effort != b_effort)
    return model, effort, eff_only


def resolve_task_spec(backend, *, tier="", model="", effort="", cfg=None, allow_task_defaults=True):
    """按严格四级优先级解析一次性任务底座规格：显式 model/effort > tier > 任务默认档 > 后端兜底默认。"""
    cb = str(backend or "").strip().lower()
    if cb not in TASK_BACKENDS:
        raise TaskError("任务会话底座须为：" + "、".join(TASK_BACKENDS))
    req_tier = normalize_task_tier(tier)
    if model is not None and not isinstance(model, str):
        raise TaskError("任务模型名（--model）必须为字符串")
    if effort is not None and not isinstance(effort, str):
        raise TaskError("任务推理强度（--effort）必须为字符串")
    exp_model = str(model or "").strip()
    exp_effort = str(effort or "").strip().lower()
    if exp_effort:
        if exp_effort not in VALID_TASK_EFFORTS:
            raise TaskError(f"无效的推理强度：{effort!r}（可选：{', '.join(VALID_TASK_EFFORTS)}）")
        if cb == "codex" and exp_effort == "max":
            raise TaskError("codex 底座不支持 effort=max（可选：low、medium、high、xhigh）")
        if cb == "claude" and exp_effort not in ("low", "medium", "high"):
            raise TaskError("claude 底座不支持 effort=" + exp_effort + "（可选：low、medium、high）")
        if cb == "deepseek" and exp_effort not in ("low", "medium", "high", "max"):
            raise TaskError("deepseek 底座不支持 effort=" + exp_effort + "（可选：low、medium、high、max）")

    tcfg = cfg.get("tasks") if isinstance(cfg, dict) and isinstance(cfg.get("tasks"), dict) else {}
    eff_tier, base_model, base_effort, eff_only_override = "", "", "", False
    if req_tier:
        eff_tier = req_tier
        base_model, base_effort, eff_only_override = _tier_spec_from_cfg(req_tier, cb, cfg)
    elif allow_task_defaults:
        def_tier = normalize_task_tier(tcfg.get("default_tier") or "")
        tier_m, tier_e, tier_eo = _tier_spec_from_cfg(def_tier, cb, cfg) if def_tier else ("", "", False)
        dmap = tcfg.get("defaults") if isinstance(tcfg.get("defaults"), dict) else {}
        d_entry = dmap.get(cb) if isinstance(dmap.get(cb), dict) else None
        d_model = str(d_entry.get("model") or "").strip() if d_entry else ""
        d_effort = str(d_entry.get("effort") or "").strip().lower() if d_entry else ""
        if d_entry is not None and (d_model or d_effort):
            base_model = d_model or tier_m
            base_effort = d_effort or tier_e
            eff_only_override = bool(d_effort and not d_model)
        elif def_tier:
            eff_tier = "" if exp_model else def_tier
            base_model, base_effort, eff_only_override = tier_m, tier_e, tier_eo

    if cb in ("claude", "gemini"):
        if exp_model:
            resolved_model = exp_model
            resolved_effort = "" if agy_backend.is_no_effort_model(resolved_model) else (_agy_suffix_effort(resolved_model) or exp_effort or base_effort or "high")
        elif exp_effort:
            if base_model:
                resolved_model = agy_backend.adapt_model_effort(cb, base_model, exp_effort, cfg=cfg)
            else:
                resolved_model = agy_backend.resolve_model(cb, model=None, effort=exp_effort, cfg=cfg)
            resolved_effort = "" if agy_backend.is_no_effort_model(resolved_model) else (_agy_suffix_effort(resolved_model) or exp_effort)
        else:
            if base_model:
                resolved_model = agy_backend.adapt_model_effort(cb, base_model, base_effort, cfg=cfg) if (eff_only_override and base_effort) else base_model
                resolved_effort = "" if agy_backend.is_no_effort_model(resolved_model) else (_agy_suffix_effort(resolved_model) or base_effort or "high")
            else:
                eff_in = base_effort or "high"
                resolved_model = agy_backend.resolve_model(cb, model=None, effort=eff_in, cfg=cfg)
                resolved_effort = "" if agy_backend.is_no_effort_model(resolved_model) else (_agy_suffix_effort(resolved_model) or eff_in)
    elif cb == "codex":
        resolved_model = exp_model or base_model or codex_backend.resolve_model(model=None, cfg=cfg)
        resolved_effort = exp_effort or base_effort or codex_backend.resolve_effort(effort=None, cfg=cfg)
    else:
        resolved_model = exp_model or base_model or dsh_backend.resolve_model(model=None, cfg=cfg)
        cand_eff = exp_effort or base_effort
        resolved_effort = cand_eff if cand_eff in ("low", "medium", "high", "max") else "high"

    return {
        "tier": req_tier,
        "effective_tier": eff_tier,
        "requested_model": exp_model,
        "requested_effort": exp_effort,
        "model": resolved_model,
        "effort": resolved_effort,
    }


def resolve_task_budget(task, cfg):
    """解析一次性任务的 (max_tool_steps, soft_timeout_seconds)，优先取当前档位配置。"""
    tcfg = cfg.get("tasks") if isinstance(cfg, dict) and isinstance(cfg.get("tasks"), dict) else {}
    def_tcfg = DEFAULT_CONFIG.get("tasks") or {}
    tier_name = str(task.get("effective_tier") or task.get("tier") or "").strip().lower()
    tiers_map = tcfg.get("tiers") if isinstance(tcfg.get("tiers"), dict) else {}
    t_entry = tiers_map.get(tier_name) if (tier_name and isinstance(tiers_map.get(tier_name), dict)) else {}
    def_tier_entry = ((def_tcfg.get("tiers") or {}).get(tier_name) or {}) if tier_name else {}

    def _pick(key):
        if key in t_entry and type(t_entry.get(key)) is int and t_entry[key] >= 0:
            return int(t_entry[key])
        if key in tcfg and type(tcfg.get(key)) is int and tcfg[key] >= 0:
            return int(tcfg[key])
        if key in def_tier_entry and type(def_tier_entry.get(key)) is int:
            return int(def_tier_entry[key])
        return int(def_tcfg.get(key) or 0)

    return _pick("max_tool_steps"), _pick("soft_timeout_seconds")


def _normalize_read_dirs(read_dirs, *, cfg, state_base=None, config_override=None):
    if read_dirs is None:
        return []
    if not isinstance(read_dirs, (list, tuple)):
        raise TaskError("--read-dir 须为目录路径列表")
    r_den, r_den_strict, blocked_exact, kb_roots, runtime_blocked = task_read_boundary(
        cfg, state_base=state_base, config_override=config_override,
    )
    out = []
    for raw in read_dirs:
        if not isinstance(raw, str):
            raise TaskError(f"只读目录路径须为字符串：{raw!r}")
        if has_forbidden_char(raw):
            raise TaskError(f"只读目录路径包含非法字符：{raw!r}")
        s = raw.strip()
        if not s or not (s.startswith("/") or s == "~" or s.startswith("~/")):
            raise TaskError(f"只读目录须为合法绝对路径：{raw!r}")
        try:
            is_abs = Path(s).expanduser().is_absolute()
        except (RuntimeError, OSError, ValueError):
            is_abs = False
        if not is_abs:
            raise TaskError(f"只读目录须为合法绝对路径：{raw!r}")
        rp = safe_task_read_path(
            s, r_den=r_den, r_den_strict=r_den_strict, blocked_exact=blocked_exact,
            kb_roots=kb_roots, runtime_blocked=runtime_blocked,
            allowed_scratch_dirs=(), allow_worktree_child=None, allow_worktrees_root=False,
        )
        if rp is None:
            raise TaskError(f"只读目录受安全策略保护禁止访问：{s}")
        try:
            st = os.stat(rp)
        except PermissionError:
            raise TaskError(f"只读目录无访问权限：{s}") from None
        except OSError as exc:
            raise TaskError(f"只读目录不可访问：{s}（{exc.strerror or type(exc).__name__}）") from None
        if not stat.S_ISDIR(st.st_mode):
            raise TaskError(f"只读目录不是目录：{s}")
        if not os.access(rp, os.R_OK | os.X_OK):
            raise TaskError(f"只读目录缺少读取或进入权限：{s}")
        rp_s = str(rp)
        if rp_s not in out:
            out.append(rp_s)
    return out


def preflight_task_access(task, *, cfg=None, state_base=None, config_override=None):
    """启动任务 CLI 前执行最小路径与权限预检；命中硬拦截或无读取权限时立即返回 (False, 原因)。"""
    w_den, r_den = protected_paths(cfg, state_base=state_base, config_override=config_override)
    r_den, r_den_strict, blocked_exact, kb_roots, runtime_blocked = task_read_boundary(
        cfg, r_den=r_den, state_base=state_base, config_override=config_override,
    )
    repo = task.get("repo")
    if repo:
        rp = Path(str(repo)).expanduser()
        r_abs, r_res = rp.absolute(), resolved(rp)
        if is_under(r_res, r_den) or is_under(r_abs, r_den):
            return False, f"任务代码仓受安全策略保护禁止访问（{repo}）"
        try:
            st = os.stat(rp)
        except PermissionError:
            return False, f"任务代码仓无访问权限（{repo}）"
        except OSError as exc:
            return False, f"任务代码仓不可访问（{repo}：{exc.strerror or type(exc).__name__}）"
        if not stat.S_ISDIR(st.st_mode):
            return False, f"任务代码仓路径不是目录（{repo}）"
        if not os.access(rp, os.R_OK | os.X_OK):
            return False, f"任务代码仓缺少读取或进入权限（{repo}）"

    task_root = runtime_blocked["task_root"]
    wt_root = runtime_blocked["worktrees_root"]
    raw_tid = task.get("id")
    tid_ok = isinstance(raw_tid, str) and not has_forbidden_char(raw_tid) and bool(re.fullmatch(r"t-[A-Za-z0-9-]+", raw_tid))
    own_sc = None
    if tid_ok:
        cand_sc = task_root / raw_tid
        try:
            if not cand_sc.is_symlink() and _is_safe_owned_dir(cand_sc):
                expected_sc = resolved(cand_sc)
                raw_sc = task.get("scratch_dir")
                if raw_sc is None:
                    own_sc = expected_sc
                elif isinstance(raw_sc, str) and not has_forbidden_char(raw_sc):
                    sc_res = resolved(raw_sc)
                    if sc_res == expected_sc:
                        own_sc = expected_sc
        except (RuntimeError, OSError, ValueError):
            own_sc = None
    own_wt = None
    raw_wt = task.get("worktree")
    if isinstance(raw_wt, str) and raw_wt.strip() and not has_forbidden_char(raw_wt):
        try:
            wt_p = Path(raw_wt).expanduser()
            wt_res = resolved(wt_p)
            if is_under(wt_res, [wt_root]) or is_under(wt_p.absolute(), [wt_root]):
                if tid_ok:
                    cand_wt = wt_root / raw_tid
                    if not cand_wt.is_symlink() and _is_safe_owned_dir(cand_wt) and wt_res == resolved(cand_wt):
                        own_wt = wt_res
            else:
                own_wt = wt_res
        except (RuntimeError, OSError, ValueError):
            own_wt = None
    w_targets = []
    if task.get("work_dir"):
        w_targets.append(("工作目录", str(task["work_dir"])))
    for wr in (task.get("writable_roots") or ()):
        if wr and str(wr) != str(task.get("work_dir") or ""):
            w_targets.append(("可写目录", str(wr)))
    for label, raw_w in w_targets:
        if has_forbidden_char(raw_w):
            return False, f"任务{label}路径包含非法字符（{raw_w!r}）"
        try:
            wp = Path(raw_w).expanduser()
            w_abs, w_res = wp.absolute(), resolved(wp)
            if is_under(w_res, r_den) or is_under(w_abs, r_den):
                return False, f"任务{label}受安全策略保护禁止访问（{raw_w}）"
            if is_under(w_res, [task_root]) or is_under(w_abs, [task_root]):
                if not (runtime_blocked.get("task_root_safe") and own_sc is not None and w_res == own_sc and not wp.is_symlink() and _is_safe_owned_dir(wp)):
                    return False, f"任务{label}越界指向非本任务临时目录（{raw_w}）"
            if is_under(w_res, [wt_root]) or is_under(w_abs, [wt_root]):
                if not (runtime_blocked.get("worktrees_root_safe") and own_wt is not None and w_res == own_wt and not wp.is_symlink() and _is_safe_owned_dir(wp)):
                    return False, f"任务{label}越界指向非本任务工作树目录（{raw_w}）"
            in_w_den = is_under(w_res, w_den) or is_under(w_abs, w_den)
            st = os.stat(wp)
        except PermissionError:
            return False, f"任务{label}无访问权限（{raw_w}）"
        except (RuntimeError, OSError, ValueError) as exc:
            return False, f"任务{label}不可访问（{raw_w}：{getattr(exc, 'strerror', None) or type(exc).__name__}）"
        if not stat.S_ISDIR(st.st_mode):
            return False, f"任务{label}不是目录（{raw_w}）"
        if in_w_den:
            if not os.access(wp, os.R_OK | os.X_OK):
                return False, f"任务{label}缺少读取权限（{raw_w}）"
            continue
        if not os.access(wp, os.R_OK | os.W_OK | os.X_OK):
            return False, f"任务{label}缺少读写权限（{raw_w}）"

    raw_rds = task.get("read_dirs")
    if raw_rds is not None and not isinstance(raw_rds, (list, tuple)):
        return False, "任务只读目录配置格式无效"
    for raw_rd in (raw_rds or ()):
        if not isinstance(raw_rd, str):
            return False, f"任务只读目录路径无效（{raw_rd!r}）"
        if has_forbidden_char(raw_rd):
            return False, f"任务只读目录路径无效（{raw_rd!r}）"
        rd_s = raw_rd.strip()
        try:
            rd_abs_ok = bool(rd_s and (rd_s.startswith("/") or rd_s == "~" or rd_s.startswith("~/")) and Path(rd_s).expanduser().is_absolute())
        except (RuntimeError, OSError, ValueError):
            rd_abs_ok = False
        if not rd_abs_ok:
            return False, f"任务只读目录路径无效（{raw_rd}）"
        rp = safe_task_read_path(
            rd_s, r_den=r_den, r_den_strict=r_den_strict, blocked_exact=blocked_exact,
            kb_roots=kb_roots, runtime_blocked=runtime_blocked,
            allowed_scratch_dirs=(), allow_worktree_child=None, allow_worktrees_root=False,
        )
        if rp is None:
            return False, f"任务只读目录受安全策略保护禁止访问（{rd_s}）"
        try:
            st = os.stat(rp)
        except PermissionError:
            return False, f"任务只读目录无访问权限（{rd_s}）"
        except OSError as exc:
            return False, f"任务只读目录不可访问（{rd_s}：{exc.strerror or type(exc).__name__}）"
        if not stat.S_ISDIR(st.st_mode):
            return False, f"任务只读目录不是目录（{rd_s}）"
        if not os.access(rp, os.R_OK | os.X_OK):
            return False, f"任务只读目录缺少读取或进入权限（{rd_s}）"

    text = str(task.get("text") or "")
    is_review_discuss = bool(_REVIEW_DISCUSS_RE.search(text))
    seen_checked = set()
    for m in _TASK_PATH_RE.finditer(text):
        prefix = text[max(0, m.start() - 80):m.start()]
        line_prefix = prefix.rsplit("\n", 1)[-1]
        is_negated = bool(_NEGATED_CTX_RE.search(line_prefix)) or bool(
            re.match(r"^\s*[-*•\d.]+\s*$", line_prefix)
            and _NEGATED_CTX_RE.search(prefix)
        )
        raw_tok = m.group(1).rstrip(".,:;!?）)]}、。*")
        if not raw_tok or raw_tok in seen_checked:
            continue
        seen_checked.add(raw_tok)
        cp = Path(raw_tok).expanduser()
        c_abs, c_res = cp.absolute(), resolved(cp)
        if not is_negated and not is_review_discuss and (is_under(c_res, r_den) or is_under(c_abs, r_den)):
            return False, f"任务目标路径受安全策略保护禁止访问（{raw_tok}）"
        if is_negated:
            continue
        try:
            os.stat(cp)
        except PermissionError:
            return False, f"任务目标路径无读取权限（{raw_tok}）"
        except OSError:
            continue
        if not os.access(cp, os.R_OK):
            return False, f"任务目标路径无读取权限（{raw_tok}）"
    return True, ""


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
        if not self.root.is_dir():
            return []
        out = []
        for p in sorted(self.root.glob("*.json")):
            if p.name.startswith("."):
                continue
            try:
                d = read_json(p)
            except (OSError, ValueError):
                continue
            if isinstance(d, dict) and isinstance(d.get("id"), str):
                out.append((p, d))
        return out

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
               report_to=None, repo=None, read_dirs=None, project=None, title=None, tier="", model="", effort="",
               mutex_groups=None, mutex_mode="exclusive", gate=None, notify_each=None,
               routine_id=None, routine_attempt=None, silent_no_reply=False):
        if (cb := str(backend or "").strip().lower()) not in TASK_BACKENDS:
            raise TaskError("任务会话底座须为：" + "、".join(TASK_BACKENDS))
        if not (body := str(text or "").strip()):
            raise TaskError("任务内容不能为空")
        try:
            norm_mg = validate_mutex_groups(mutex_groups) if mutex_groups is not None else []
            norm_mm = validate_mutex_mode(mutex_mode) if norm_mg else "exclusive"
            norm_gate = validate_gate(gate) if gate is not None else {}
        except ValueError as exc:
            raise TaskError(str(exc)) from exc
        cproj = _validate_project(project)
        pobj = self.projects.get_project(cproj) if (self.projects is not None and cproj) else None
        if pobj is not None:
            cproj = pobj["id"]
        cfg, now, seq, short = load_config(self.config_override), float(self.clock()), next(_TASK_SEQ), uuid.uuid4().hex[:8]
        norm_read_dirs = _normalize_read_dirs(read_dirs, cfg=cfg, state_base=self.base, config_override=self.config_override)
        eff_notify_each = bool(get_setting("tasks.notify_each", False, config=cfg)) if notify_each is None else bool(notify_each)
        spec = resolve_task_spec(cb, tier=tier, model=model, effort=effort, cfg=cfg)
        tid = f"t-{dt.datetime.fromtimestamp(now).strftime('%Y%m%d-%H%M%S')}-{seq:04d}-{short}"

        wt = None
        if repo:
            try:
                wt = prepare_worktree(repo, tid, cfg=cfg, state_base=self.base, config_override=self.config_override)
            except ValueError as exc:
                raise TaskError(str(exc)) from exc
        troot = Path(f"/private/tmp/dudu-task-{os.getuid()}")
        try:
            troot.mkdir(mode=0o700, parents=True, exist_ok=True)
            st_tr = troot.lstat()
            if not (stat.S_ISDIR(st_tr.st_mode) and st_tr.st_uid == os.getuid() and (st_tr.st_mode & 0o022) == 0):
                raise TaskError(f"任务临时根目录权限或属主异常：{troot}")
            tdir = troot / tid
            tdir.mkdir(mode=0o700, exist_ok=True)
            if tdir.is_symlink() or not _is_safe_owned_dir(tdir):
                raise TaskError(f"任务临时目录权限或属主异常：{tdir}")
            tdir_str = str(resolved(tdir))
        except TaskError:
            if wt is not None:
                remove_worktree(wt["repo_root"], wt["worktree"], branch=wt["branch"])
            raise
        except OSError as exc:
            if wt is not None:
                remove_worktree(wt["repo_root"], wt["worktree"], branch=wt["branch"])
            raise TaskError(f"任务临时目录不可用：{troot / tid}（{exc.strerror or type(exc).__name__}）") from None
        troot_res = resolved(troot)
        wt_root_res = resolved(Path(f"/private/tmp/dudu-worktrees-{os.getuid()}"))
        if wt is not None:
            wdir, wroots = wt["worktree"], [wt["worktree"]]
            if pobj is not None or cproj:
                pkb = Path(pobj["card_dir"]).expanduser() if pobj is not None else (knowledge_dir(cfg) / "项目" / cproj)
                pkb_res = resolved(pkb)
                if not is_under(pkb_res, [troot_res, wt_root_res]):
                    pkb.mkdir(mode=0o700, parents=True, exist_ok=True)
                    wroots.append(str(pkb_res))
            elif (inferred := knowledge_dir(cfg) / "项目" / Path(wt["repo_root"]).name).is_dir():
                inf_res = resolved(inferred)
                if not is_under(inf_res, [troot_res, wt_root_res]):
                    wroots.append(str(inf_res))
            wroots = list(dict.fromkeys([*wroots, tdir_str]))
        else:
            proj_dirs = []
            if pobj is not None:
                if pobj.get("card_dir"):
                    cd_p = Path(pobj["card_dir"]).expanduser()
                    if not is_under(resolved(cd_p), [troot_res, wt_root_res]):
                        cd_p.mkdir(mode=0o700, parents=True, exist_ok=True)
                for raw_d in (pobj.get("cwd"), *(pobj.get("paths") or ()), pobj.get("card_dir")):
                    if raw_d and str(raw_d).strip():
                        cand = Path(str(raw_d)).expanduser()
                        if cand.is_dir():
                            cand_res = resolved(cand)
                            if is_under(cand_res, [troot_res, wt_root_res]):
                                continue
                            proj_dirs.append(str(cand_res))
            elif cproj and (inferred := knowledge_dir(cfg) / "项目" / cproj).is_dir():
                inf_res = resolved(inferred)
                if not is_under(inf_res, [troot_res, wt_root_res]):
                    proj_dirs.append(str(inf_res))
            proj_dirs = list(dict.fromkeys(proj_dirs))
            wdir = proj_dirs[0] if proj_dirs else tdir_str
            wroots = list(dict.fromkeys([tdir_str, *proj_dirs]))

        rec = {
            "id": tid, "owner_role": str(owner_role), "batch_id": str(batch_id or tid),
            "parent_letter_id": str(parent_letter_id) if parent_letter_id else None, "report_to": report_to,
            "backend": cb, "original_backend": cb, "fallback": _default_fallback(cb, cfg),
            "tier": spec["tier"], "effective_tier": spec["effective_tier"],
            "requested_model": spec["requested_model"], "requested_effort": spec["requested_effort"],
            "model": spec["model"], "effort": spec["effort"],
            "title": str(title or "").strip()[:80], "project": cproj,
            "repo": wt["repo_root"] if wt else None, "worktree": wt["worktree"] if wt else None,
            "branch": wt["branch"] if wt else None, "base_sha": wt["base_sha"] if wt else None,
            "base_branch": wt["base_branch"] if wt else None, "work_dir": wdir, "scratch_dir": tdir_str, "writable_roots": wroots,
            "text": body, "status": "queued", "created": now, "started_at": None, "finished_at": None,
            "session": None, "stall_count": 0, "runs": [], "result": None, "error": None,
            "commit": None, "commits": [], "diff_stat": "", "batch_notified": False,
            **({"read_dirs": norm_read_dirs} if norm_read_dirs else {}),
            **({"notify_each": True} if eff_notify_each else {}),
            **({"routine_id": str(routine_id)} if routine_id else {}),
            **({"routine_attempt": str(routine_attempt)} if routine_attempt else {}),
            **({"silent_no_reply": True} if silent_no_reply else {}),
            **({"mutex_groups": norm_mg, "mutex_mode": norm_mm} if norm_mg else {}),
            **({"gate": norm_gate} if norm_gate else {}),
        }
        with file_lock(self.lock_path, exclusive=True):
            self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
            atomic_json(self._task_path(tid), rec)
        return copy.deepcopy(rec)

    def _get_unlocked(self, task_id):
        if not isinstance(task_id, str) or not (tid := task_id.strip()) or "/" in tid or ".." in tid:
            return None
        if isinstance(d := read_json(self._task_path(tid)), dict):
            return copy.deepcopy(d)
        if (ddir := self.root / "done").is_dir():
            for md in sorted((x for x in ddir.iterdir() if x.is_dir()), reverse=True):
                if isinstance(d := read_json(md / f"{tid}.json"), dict):
                    return copy.deepcopy(d)
        return None

    def get(self, task_id):
        if not isinstance(task_id, str) or not (tid := task_id.strip()) or "/" in tid or ".." in tid:
            return None
        with file_lock(self.lock_path, exclusive=False):
            return self._get_unlocked(tid)
        return None

    def list_tasks(self, *, statuses=None, batch_id=None, owner_role=None, routine_id=None):
        allowed = set(statuses) if statuses is not None else None
        need_done = allowed is None or not allowed.issubset(ACTIVE_STATUSES)
        with file_lock(self.lock_path, exclusive=False):
            items = [d for _, d in self._iter_active_unlocked()] + ([d for _, d in self._iter_done_unlocked()] if need_done else [])
        items = [
            d for d in items
            if (allowed is None or d.get("status") in allowed)
            and (batch_id is None or d.get("batch_id") == batch_id)
            and (owner_role is None or d.get("owner_role") == owner_role)
            and (routine_id is None or d.get("routine_id") == routine_id)
        ]
        items.sort(key=lambda d: (float(d.get("created") or 0.0), str(d.get("id") or "")))
        return [copy.deepcopy(d) for d in items]

    def list_tasks_since(self, cutoff_ts):
        cutoff = float(cutoff_ts)
        min_month = fmt_bj(cutoff, "%Y-%m")
        with file_lock(self.lock_path, exclusive=False):
            items = [d for _, d in self._iter_active_unlocked()]
            ddir = self.root / "done"
            if ddir.is_dir():
                for md in sorted(x for x in ddir.iterdir() if x.is_dir() and not x.name.startswith(".") and x.name >= min_month):
                    for p in sorted(md.glob("*.json")):
                        if p.name.startswith("."):
                            continue
                        try:
                            d = read_json(p)
                        except (OSError, ValueError):
                            continue
                        if isinstance(d, dict) and isinstance(d.get("id"), str):
                            items.append(d)
        filtered = [copy.deepcopy(d) for d in items if isinstance(d.get("created"), (int, float)) and not isinstance(d.get("created"), bool) and float(d["created"]) >= cutoff]
        filtered.sort(key=lambda d: (float(d.get("created") or 0.0), str(d.get("id") or "")))
        return filtered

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

    def claim_next(self, run_id, *, acquire_fn=None, release_fn=None):
        with file_lock(self.lock_path, exclusive=True):
            queued = sorted(((p, d) for p, d in self._iter_active_unlocked() if d.get("status") == "queued"), key=lambda x: (float(x[1].get("created") or 0.0), x[0].name))
            if not queued:
                return None
            for p, t in queued:
                acquired = False
                if (t.get("mutex_groups") or t.get("gate")) and callable(acquire_fn):
                    ok, reason = acquire_fn(t)
                    if not ok:
                        if t.get("defer_reason") != reason:
                            t = dict(t, defer_reason=reason)
                            atomic_json(p, t)
                        continue
                    acquired = True
                upd = dict(t, status="running", started_at=float(self.clock()), runs=list(dict.fromkeys([*(t.get("runs") or ()), *([run_id] if run_id else ())])))
                upd.pop("defer_reason", None)
                try:
                    atomic_json(p, upd)
                except Exception:
                    if acquired and callable(release_fn):
                        release_fn(t)
                    raise
                return copy.deepcopy(upd)
            return None

    def append_run(self, task_id, run_id):
        return self._mutate(task_id, lambda t: t.__setitem__("runs", list(dict.fromkeys([*(t.get("runs") or ()), *([run_id] if run_id else ())]))))

    def update(self, task_id, **fields):
        return self._mutate(task_id, lambda t: t.update(fields))

    def mark_stalled_requeue(self, task_id):
        return self._mutate(task_id, lambda t: t.update(status="queued", started_at=None, stall_count=int(t.get("stall_count") or 0) + 1, recovered=True))

    def set_envelope(self, task_id, envelope, *, source="task_finish"):
        from .envelope import validate_envelope
        valid, err = validate_envelope(envelope)
        if valid is None:
            raise TaskError(f"任务回执信封无效：{err}")

        def _apply(t):
            if t.get("status") not in ACTIVE_STATUSES:
                raise TaskError(f"任务 {task_id} 已处于终态（{t.get('status')}），拒绝覆写回执信封")
            t["envelope"] = valid
            t["envelope_source"] = str(source or "task_finish")

        return self._mutate(task_id, _apply)

    def complete(self, task_id, result_text, *, session=None, git_info=None):
        from .envelope import make_safe_envelope, validate_envelope

        def _apply(t):
            if t.get("status") == "cancelled":
                return
            t.update(status="done", result=str(result_text or ""), error=None, session=session or t.get("session"), finished_at=float(self.clock()))
            commit_refs = []
            has_commits = False
            if isinstance(git_info, dict):
                t.update(branch=git_info.get("branch") or t.get("branch"), commit=git_info.get("commit"),
                         commits=list(git_info.get("commits") or []), diff_stat=str(git_info.get("diff_stat") or ""))
                has_commits = bool(git_info.get("commit") or git_info.get("commits"))
                if has_commits:
                    if git_info.get("branch"):
                        commit_refs.append(str(git_info["branch"]))
                    if git_info.get("commit"):
                        commit_refs.append(str(git_info["commit"]))
                    else:
                        commit_refs.extend(str(c) for c in (git_info.get("commits") or ())[:5] if c)
            existing_env, _err = validate_envelope(t.get("envelope"))
            if existing_env is not None:
                needs_lead_eff = bool(existing_env.get("needs_lead"))
                if has_commits and not needs_lead_eff and not existing_env.get("needs_owner"):
                    needs_lead_eff = True
                t["envelope"] = make_safe_envelope(
                    status=existing_env["status"],
                    needs_lead=needs_lead_eff,
                    needs_owner=existing_env["needs_owner"],
                    summary=existing_env["summary"],
                    refs=[*(existing_env.get("refs") or ()), *commit_refs],
                )
            else:
                t["envelope"] = make_safe_envelope(
                    status="ok",
                    needs_lead=True,
                    needs_owner=False,
                    summary=f"任务 {t['id']} 未调用 dudu task finish，默认交主理复核",
                    refs=[t["id"], *commit_refs],
                )
                t["envelope_source"] = "missing_finish_fallback"
        return self._mutate(task_id, _apply)

    def fail(self, task_id, error_text, *, partial_result=None, git_info=None, envelope_status="failed"):
        from .envelope import VALID_ENVELOPE_STATUSES, make_safe_envelope

        def _apply(t):
            if t.get("status") == "cancelled":
                return
            t.update(status="failed", error=str(error_text or ""), finished_at=float(self.clock()))
            if partial_result is not None and str(partial_result).strip():
                t["partial_result"] = str(partial_result).strip()
            commit_refs = []
            if isinstance(git_info, dict):
                t.update(branch=git_info.get("branch") or t.get("branch"), commit=git_info.get("commit"),
                         commits=list(git_info.get("commits") or []), diff_stat=str(git_info.get("diff_stat") or ""))
                if git_info.get("commit"):
                    commit_refs.append(str(git_info["commit"]))
            eff_st = envelope_status if envelope_status in VALID_ENVELOPE_STATUSES else "failed"
            t["envelope"] = make_safe_envelope(
                status=eff_st,
                needs_lead=True,
                needs_owner=False,
                summary=str(error_text or "任务执行失败")[:240],
                refs=[t["id"], *commit_refs],
                fallback_summary=f"任务 {t['id']} 执行失败",
            )
            t["envelope_source"] = "system_fail"
        return self._mutate(task_id, _apply)

    def cancel(self, task_id):
        with file_lock(self.lock_path, exclusive=True):
            p = self._task_path(task_id)
            if not isinstance(d := read_json(p), dict):
                archived = self._get_unlocked(task_id)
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
            streaming = any(t.get("notify_each") for t in tasks)
            term_tasks = [t for t in tasks if t.get("status") in TERMINAL_STATUSES]
            if streaming:
                if not term_tasks:
                    continue
                pending_sib = len(tasks) - len(term_tasks)
                out_tasks = [{**t, "_streaming_batch": True, "_pending_siblings": pending_sib} for t in term_tasks]
            else:
                if len(term_tasks) != len(tasks):
                    continue
                out_tasks = tasks
            if pid := next((t.get("parent_letter_id") for t in out_tasks if t.get("parent_letter_id")), None):
                if pid in active_set:
                    continue
                if mailbox is not None and (pl := mailbox.find_any(pid)[1]) is not None and pl.get("status") in ACTIVE_STATUSES:
                    continue
            ready.append((bid, out_tasks[0]["owner_role"], next((t.get("report_to") for t in out_tasks if t.get("report_to")), None),
                          next((t.get("project") for t in out_tasks if t.get("project")), None), out_tasks))
        return ready

    def mark_batch_notified(self, batch_id, *, task_ids=None):
        allow_ids = {str(x) for x in task_ids} if task_ids is not None else None
        with file_lock(self.lock_path, exclusive=True):
            for p, t in self._iter_active_unlocked():
                if t.get("batch_id") == batch_id and not t.get("batch_notified"):
                    if allow_ids is not None and str(t.get("id") or "") not in allow_ids:
                        continue
                    upd = dict(t, batch_notified=True)
                    self._archive_file_unlocked(p, upd) if upd.get("status") in TERMINAL_STATUSES else atomic_json(p, upd)


def format_batch_summary(batch_id, tasks):
    cnt = lambda st: sum(1 for t in tasks if t.get("status") == st)
    pending_sib = max((int(t.get("_pending_siblings") or 0) for t in tasks), default=0)
    if pending_sib > 0:
        lines = [f"【任务会话阶段流式回执】（批次：{batch_id}｜本次结束 {len(tasks)} 项：完成 {cnt('done')}，失败 {cnt('failed')}，取消 {cnt('cancelled')}｜同批另有 {pending_sib} 项仍在运行）"]
    else:
        lines = [f"【任务会话全部结束汇总】（批次：{batch_id}｜共 {len(tasks)} 项：完成 {cnt('done')}，失败 {cnt('failed')}，取消 {cnt('cancelled')}）"]
    labels = {"done": "完成", "failed": "失败", "cancelled": "已取消"}
    for idx, t in enumerate(tasks, 1):
        title = f"「{t['title']}」" if t.get("title") else ""
        proj = f"｜项目：{t['project']}" if t.get("project") else ""
        tier_lbl = f"｜档位：{t.get('effective_tier') or t.get('tier')}" if (t.get("effective_tier") or t.get("tier")) else ""
        lines.append(f"\n{idx}. {t['id']}{title}｜底座：{t['backend']}{tier_lbl}｜状态：{labels.get(t['status'], t['status'])}{proj}")
        if t.get("worktree"):
            lines.extend([f"   - 工作树：{t['worktree']}", f"   - 分支：{t.get('branch') or '无'}", f"   - 提交号：{t['commit'] or '无新增提交'}"])
            if t.get("diff_stat"):
                lines.append("   - diff --stat：\n     " + "\n     ".join(t["diff_stat"].splitlines()))
        if t.get("status") == "done":
            lines.append(f"   - 结论：{t.get('result') or '（空）'}")
        else:
            lines.append(f"   - 失败原因：{t.get('error') or '未知原因'}")
            if t.get("partial_result"):
                lines.append(f"   - 阶段性输出：{t['partial_result']}")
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
    pending_sib = sum(max((int(t.get("_pending_siblings") or 0) for t in ts), default=0) for _, ts in items)
    if pending_sib > 0:
        lines = [f"【任务会话阶段流式回执】（合并 {len(items)} 个批次：{bnames}｜本次结束 {len(all_tasks)} 项：完成 {cnt('done')}，失败 {cnt('failed')}，取消 {cnt('cancelled')}｜另有 {pending_sib} 项同批任务仍在运行）"]
    else:
        lines = [f"【任务会话全部结束汇总】（短窗合并 {len(items)} 个批次：{bnames}｜共 {len(all_tasks)} 项：完成 {cnt('done')}，失败 {cnt('failed')}，取消 {cnt('cancelled')}）"]
    labels = {"done": "完成", "failed": "失败", "cancelled": "已取消"}
    for idx, (bid, t) in enumerate(all_tasks, 1):
        title = f"「{t['title']}」" if t.get("title") else ""
        proj = f"｜项目：{t['project']}" if t.get("project") else ""
        tier_lbl = f"｜档位：{t.get('effective_tier') or t.get('tier')}" if (t.get("effective_tier") or t.get("tier")) else ""
        lines.append(f"\n{idx}. {t['id']}{title}｜批次：{bid}｜底座：{t['backend']}{tier_lbl}｜状态：{labels.get(t['status'], t['status'])}{proj}")
        if t.get("worktree"):
            lines.extend([f"   - 工作树：{t['worktree']}", f"   - 分支：{t.get('branch') or '无'}", f"   - 提交号：{t['commit'] or '无新增提交'}"])
            if t.get("diff_stat"):
                lines.append("   - diff --stat：\n     " + "\n     ".join(t["diff_stat"].splitlines()))
        if t.get("status") == "done":
            lines.append(f"   - 结论：{t.get('result') or '（空）'}")
        else:
            lines.append(f"   - 失败原因：{t.get('error') or '未知原因'}")
            if t.get("partial_result"):
                lines.append(f"   - 阶段性输出：{t['partial_result']}")
    return "\n".join(lines)
