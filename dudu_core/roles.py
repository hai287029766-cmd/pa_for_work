"""角色表 roles.json 与角色三份文件（ROLE / MEMORY / HANDOFF）管理。"""
import copy
import json
import os
import re
import time
import unicodedata
from pathlib import Path

from .config import knowledge_dir, load_config
from .paths import atomic_json, file_lock, read_json, roles_path, state_dir

VALID_BACKENDS = ("claude", "gemini", "codex", "deepseek")
LEAD_SWITCH_BACKENDS = ("claude", "gemini", "codex")
VALID_EFFORTS = ("low", "medium", "high", "xhigh", "max")


class RoleError(ValueError):
    """角色表操作错误。"""


def _parse_bool_flag(v, field):
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and (low := v.strip().lower()) in ("1", "true", "yes", "on", "0", "false", "no", "off"):
        return low in ("1", "true", "yes", "on")
    raise RoleError(f"{field} 必须为布尔值（true/false）")


_RO_BACKENDS = frozenset({"deepseek", "codex", "gemini"})


def _validate_read_only_role(*, lead, backend, fallback):
    if lead:
        raise RoleError("主理角色不能设为只读")
    if backend not in _RO_BACKENDS:
        raise RoleError("只读角色仅支持 deepseek、codex 或 gemini 底座")
    if any(b not in _RO_BACKENDS for b in (fallback or ())):
        raise RoleError("只读角色的备用底座仅支持 deepseek、codex 或 gemini")


def normalize_role_name(value):
    name = unicodedata.normalize("NFC", value.strip()) if isinstance(value, str) else ""
    if not name or len(name) > 24 or "/" in name or "\\" in name or ".." in name or any(ch.isspace() for ch in name):
        raise RoleError("角色名须为 1–24 个非空白字符，且不含路径分隔符")
    return name


def _validate_backend(value):
    if not isinstance(value, str) or (b := value.strip().lower()) not in VALID_BACKENDS:
        raise RoleError("底座须为 " + "、".join(VALID_BACKENDS))
    return b


def _parse_list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return [str(x).strip() for x in value if str(x).strip()]
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return []
        if raw.startswith("["):
            try:
                if isinstance(parsed := json.loads(raw), list):
                    return [str(x).strip() for x in parsed if str(x).strip()]
            except ValueError:
                pass
        return [p.strip() for p in raw.split(",") if p.strip()]
    raise RoleError("列表字段格式无效")


def _validate_fallback(value):
    return list(dict.fromkeys(_validate_backend(x) for x in _parse_list(value)))


def _validate_duty(value):
    lines = [ln.strip() for ln in value.strip().splitlines() if ln.strip()] if isinstance(value, str) else []
    if len(lines) != 1:
        raise RoleError("职责（duty）须为一句话（单行且非空）")
    return lines[0]


def _validate_effort(value):
    if value is None or (isinstance(value, str) and not value.strip()):
        return ""
    if not isinstance(value, str) or (e := value.strip().lower()) not in VALID_EFFORTS:
        raise RoleError("强度须为 " + "、".join(VALID_EFFORTS))
    return e


def default_role_files_dir(name, cfg=None):
    return knowledge_dir(cfg) / "智能体协作" / "子代理" / name


def ensure_role_files(role, cfg=None):
    folder = Path(role["files"]).expanduser().absolute() if role.get("files") else default_role_files_dir(role["name"], cfg)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    if role.get("lead"):
        role_guide = (
            "## 执行与分工原则\n"
            "- 轻问答与状态确认直接答复；多步调研、代码修改、长文起草、批量脚本与独立评审等实质重活，"
            "优先用 `dudu run --to <部门名>` 转交对口部门，或 `dudu run --to <codex|gemini|claude> [--tier light|standard|heavy] [--repo 路径] [--read-dir 路径]` 派一次性任务会话并行处理，主理专注拆解、验收与整合汇报。\n"
            "- 外派任务分档口诀（`--to codex|gemini|claude` 按轻重选档，禁轻活盲跑高配）：`--tier light` 用于 CSV/回执汇总、轻量核验、格式转换；`--tier standard` 用于常规改码、独立只读审查、盲评与方案拆解；`--tier heavy` 仅用于复杂改码、疑难排障与极重推理（极难卡点才显式 `--model gpt-6.3-astra --effort high` 或 `--model gemini-pro-orchestrator-neon`）。\n"
            "- 底座选型偏好：代码实现/排障/脚本跑数优先 `codex`（必带 `--repo`），综合调研/写作/方案/设计优先 `gemini`，代码审查尽量用异底座新上下文任务会话。\n\n"
            "## 回复与输出风格\n"
            "- 结论先行、过滤代码与过程证据（第一句加粗直接给结论；不复述查了哪些文件、改了哪个函数或跑了哪些命令，向用户汇报不贴代码文件名、函数名、行号或内部任务号，底层细节留在项目卡备查）；数字写清分子分母与口径，区分已核实/推断/待确认。\n"
            "- 2 项及以上项目盘点、方案对比或任务进展，主动排成 `- **条目名** — 结论｜依据｜下一步` 紧凑对比列表；严分「要你定的」（编号≤5项，给默认建议与快捷回复示例）与「不用你定的」；全程中文，禁用 emoji，禁用 `file:///` 本地链接，禁用 Markdown 管道表格。\n\n"
        )
    else:
        role_guide = (
            "## 执行与分工原则\n"
            "- 简单问答、状态确认与轻量核对直接答复；多步调研、大段写作/改稿、代码实现/重构、批量跑数、排版配图或独立审查等实质重活，"
            "通过 `dudu run --to <codex|gemini|claude> [--tier light|standard|heavy] [--repo 路径] [--read-dir 路径] [--project P] [--title T] \"任务与验收标准\"` 派一次性任务会话（独立沙箱与上下文，可并行）执行，本角色负责拆解、验收产出并汇报。\n"
            "- 外派任务分档口诀（`--to codex|gemini|claude` 按轻重选档，禁轻活盲跑高配）：`--tier light` 用于 CSV/回执汇总、轻量核验、格式转换；`--tier standard` 用于常规改码、独立只读审查、盲评与方案拆解；`--tier heavy` 仅用于复杂改码、疑难排障与极重推理（极难卡点才显式 `--model gpt-6.3-astra --effort high` 或 `--model gemini-pro-orchestrator-neon`）。\n"
            "- 底座选型：改码与跑数优先 `codex`（仓库任务必带 `--repo` 隔离 worktree），调研/长文/设计优先 `gemini`；改码推 MR 前派异底座新上下文任务会话按固定 SHA 独立只读审查。\n"
            "- 交付闭环与风格：出厂需主理汇总/交付的成果主动 `dudu run --to 主理` 唤醒；回复坚持结论先行、禁过程流水账、全程中文（代码保留英文）、禁用 emoji、禁用 `file:///` 本地链接，禁用 Markdown 管道表格（对比一律用紧凑列表）。\n\n"
        )
    templates = {
        "ROLE.md": (f"# {role['name']}\n\n职责：{role['duty']}\n底座：{role['backend']}\n\n"
                    "每轮开始前依次读取 ROLE.md、MEMORY.md、HANDOFF.md。\n\n"
                    f"{role_guide}"
                    "完成任务后在 MEMORY.md 只记录值得长期保留的要点；会话换代时在 HANDOFF.md 写清结论与未完事项。\n"),
        "MEMORY.md": "# 长期记忆\n",
        "HANDOFF.md": "# 会话交接\n",
    }
    for fname, body in templates.items():
        tgt = folder / fname
        if not tgt.exists():
            try:
                fd = os.open(tgt, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(body)
                    fh.flush()
                    os.fsync(fh.fileno())
            except FileExistsError:
                pass
    return folder


class RoleStore:
    def __init__(self, state_base=None, config_override=None):
        self.base, self.config_override = state_dir(state_base), config_override
        self.path, self.lock_path = roles_path(self.base), self.base / "roles.lock"

    def _cfg(self):
        return load_config(self.config_override)

    def _load_rows_unlocked(self):
        raw = read_json(self.path, [])
        raw = raw["roles"] if isinstance(raw, dict) and isinstance(raw.get("roles"), list) else raw
        return [dict(r) for r in raw if isinstance(r, dict) and isinstance(r.get("name"), str)] if isinstance(raw, list) else []

    def _save_rows_unlocked(self, rows):
        atomic_json(self.path, sorted(rows, key=lambda r: (0 if r.get("lead") else 1)))

    @staticmethod
    def _normalize_aliases(raw, *, role_name=""):
        self_cf = unicodedata.normalize("NFC", str(role_name or "").strip()).casefold()
        out, seen = [], set()
        for item in _parse_list(raw):
            norm = normalize_role_name(item)
            cf = norm.casefold()
            if cf == self_cf or cf in seen:
                continue
            seen.add(cf)
            out.append(norm)
        return out

    @staticmethod
    def _check_alias_conflicts(rows, *, cand_name, cand_aliases, exclude_idx=None):
        cand_map = {unicodedata.normalize("NFC", cand_name).casefold(): cand_name}
        for al in (cand_aliases or ()):
            cand_map.setdefault(unicodedata.normalize("NFC", al).casefold(), al)
        for i, r in enumerate(rows):
            if exclude_idx is not None and i == exclude_idx:
                continue
            other_name = unicodedata.normalize("NFC", r["name"])
            if other_name.casefold() in cand_map:
                raise RoleError(f"角色名或别名「{cand_map[other_name.casefold()]}」与现有角色「{r['name']}」冲突")
            for al in (r.get("aliases") or ()):
                al_n = unicodedata.normalize("NFC", str(al or "").strip())
                if al_n and al_n.casefold() in cand_map:
                    raise RoleError(f"角色名或别名「{cand_map[al_n.casefold()]}」与现有角色「{r['name']}」的别名「{al_n}」冲突")

    @staticmethod
    def _find_idx(rows, name):
        tgt = normalize_role_name(name).casefold()
        exact = next((i for i, r in enumerate(rows) if unicodedata.normalize("NFC", r["name"]).casefold() == tgt), None)
        if exact is not None:
            return exact
        return next(
            (i for i, r in enumerate(rows) if any(unicodedata.normalize("NFC", str(a or "").strip()).casefold() == tgt for a in (r.get("aliases") or ()))),
            None,
        )

    def _normalize_row(self, row, cfg=None):
        cfg, name = cfg or self._cfg(), normalize_role_name(row["name"])
        fdir = Path(row["files"]).expanduser().absolute() if row.get("files") else default_role_files_dir(name, cfg)
        ratio, cat = row.get("context_ratio"), row.get("created_at")
        sess_val = row["session"].strip() if isinstance(row.get("session"), str) and row["session"].strip() else None
        raw_ct = row.get("session_cache_tokens")
        sess_ct = raw_ct if (sess_val and type(raw_ct) is int and raw_ct >= 0) else 0
        raw_fps = row.get("session_doc_fingerprints")
        sess_fps = (
            {
                str(k): [int(v[0]), int(v[1])]
                for k, v in raw_fps.items()
                if isinstance(k, str) and isinstance(v, (list, tuple)) and len(v) == 2
                and type(v[0]) is int and type(v[1]) is int
            }
            if (sess_val and isinstance(raw_fps, dict))
            else {}
        )
        bg_ratio = row.get("bg_context_ratio")
        bg_sess_val = row["bg_session"].strip() if isinstance(row.get("bg_session"), str) and row["bg_session"].strip() else None
        raw_bg_ct = row.get("bg_session_cache_tokens")
        bg_sess_ct = raw_bg_ct if (bg_sess_val and type(raw_bg_ct) is int and raw_bg_ct >= 0) else 0
        raw_bg_fps = row.get("bg_session_doc_fingerprints")
        bg_sess_fps = (
            {
                str(k): [int(v[0]), int(v[1])]
                for k, v in raw_bg_fps.items()
                if isinstance(k, str) and isinstance(v, (list, tuple)) and len(v) == 2
                and type(v[0]) is int and type(v[1]) is int
            }
            if (bg_sess_val and isinstance(raw_bg_fps, dict))
            else {}
        )
        return {
            "name": name, "aliases": self._normalize_aliases(row.get("aliases"), role_name=name),
            "lead": bool(row.get("lead", False)), "backend": _validate_backend(row.get("backend") or "claude"),
            "model": row["model"].strip() if isinstance(row.get("model"), str) and row["model"].strip() else "",
            "effort": _validate_effort(row.get("effort")), "duty": _validate_duty(row.get("duty") or "负责处理分派的任务。"),
            "projects": _parse_list(row.get("projects")), "skills": list(dict.fromkeys(_parse_list(row.get("skills")))),
            "files": str(fdir),
            "session": sess_val,
            "generation": row["generation"] if type(row.get("generation")) is int and row["generation"] >= 0 else 0,
            "fallback": _validate_fallback(row.get("fallback")),
            "session_rounds": row["session_rounds"] if type(row.get("session_rounds")) is int and row["session_rounds"] >= 0 else 0,
            "context_ratio": ratio if (isinstance(ratio, (int, float)) and not isinstance(ratio, bool) and 0 <= ratio <= 1.5) else None,
            "session_cache_tokens": sess_ct,
            "session_doc_fingerprints": sess_fps,
            "bg_session": bg_sess_val,
            "bg_generation": row["bg_generation"] if type(row.get("bg_generation")) is int and row["bg_generation"] >= 0 else 0,
            "bg_session_rounds": row["bg_session_rounds"] if type(row.get("bg_session_rounds")) is int and row["bg_session_rounds"] >= 0 else 0,
            "bg_context_ratio": bg_ratio if (isinstance(bg_ratio, (int, float)) and not isinstance(bg_ratio, bool) and 0 <= bg_ratio <= 1.5) else None,
            "bg_session_cache_tokens": bg_sess_ct,
            "bg_session_doc_fingerprints": bg_sess_fps,
            "created_at": float(cat) if isinstance(cat, (int, float)) and not isinstance(cat, bool) else None,
            "read_only": bool(row.get("read_only", False)),
        }

    def ensure_lead(self):
        cfg = self._cfg()
        with file_lock(self.lock_path, exclusive=True):
            rows = self._load_rows_unlocked()
            if (lead := next((r for r in rows if r.get("lead")), None)) is None:
                lcfg = cfg.get("lead") if isinstance(cfg.get("lead"), dict) else {}
                b = str(lcfg.get("backend") or "claude").strip().lower()
                lead = self._normalize_row({
                    "name": normalize_role_name(str(lcfg.get("name") or "主理")), "lead": True,
                    "backend": b if b in VALID_BACKENDS else "claude",
                    "effort": lcfg.get("effort") or "",
                    "duty": str(lcfg.get("duty") or "负责所有项目的分派、跟进与向用户汇报。").strip(),
                    "fallback": lcfg.get("fallback") if isinstance(lcfg.get("fallback"), list) else ["gemini", "codex"],
                    "created_at": time.time(),
                }, cfg)
                rows.insert(0, lead)
                self._save_rows_unlocked(rows)
            else:
                lead = self._normalize_row(lead, cfg)
        ensure_role_files(lead, cfg)
        return copy.deepcopy(lead)

    def list_roles(self):
        self.ensure_lead()
        cfg = self._cfg()
        with file_lock(self.lock_path, exclusive=False):
            return [self._normalize_row(r, cfg) for r in self._load_rows_unlocked()]

    def get_role(self, name):
        if not isinstance(name, str) or not name.strip():
            return None
        tgt = unicodedata.normalize("NFC", name.strip()).casefold()
        rows = self.list_roles()
        exact = next((r for r in rows if r["name"].casefold() == tgt), None)
        if exact is not None:
            return exact
        return next((r for r in rows if any(a.casefold() == tgt for a in (r.get("aliases") or ()))), None)

    def get_lead(self):
        return next((r for r in self.list_roles() if r.get("lead")), None) or self.ensure_lead()

    def role_files(self, role):
        folder = ensure_role_files(role, self._cfg())
        return folder / "ROLE.md", folder / "MEMORY.md", folder / "HANDOFF.md"

    def add_role(self, name, *, backend, duty, model="", effort="", fallback=None, projects=None, skills=None, files=None, aliases=None, lead=False, read_only=False):
        self.ensure_lead()
        cfg, cname, is_ro = self._cfg(), normalize_role_name(name), bool(read_only)
        pool = ("codex", "deepseek", "gemini") if is_ro else ("gemini", "codex", "claude")
        def_fb = [b for b in pool if b != str(backend).strip().lower()][:2]
        row = self._normalize_row({
            "name": cname, "aliases": aliases or [], "lead": bool(lead), "backend": backend, "model": model or "", "effort": effort, "duty": duty,
            "projects": projects or [], "skills": skills or [],
            "files": str(Path(files).expanduser().absolute()) if files else str(default_role_files_dir(cname, cfg)),
            "fallback": def_fb if fallback is None else fallback, "created_at": time.time(), "read_only": is_ro,
        }, cfg)
        if is_ro:
            _validate_read_only_role(lead=row["lead"], backend=row["backend"], fallback=row["fallback"])
        with file_lock(self.lock_path, exclusive=True):
            rows = self._load_rows_unlocked()
            if self._find_idx(rows, cname) is not None:
                raise RoleError(f"角色「{cname}」已存在")
            self._check_alias_conflicts(rows, cand_name=cname, cand_aliases=row["aliases"])
            if row["lead"] and any(r.get("lead") for r in rows):
                raise RoleError("主理角色只能有一个")
            rows.append(row)
            self._save_rows_unlocked(rows)
        ensure_role_files(row, cfg)
        return copy.deepcopy(row)

    def set_role(self, name, *, ops=None, **changes):
        self.ensure_lead()
        cfg, allowed, list_fields, op_list = (
            self._cfg(),
            {"backend", "model", "effort", "duty", "fallback", "projects", "skills", "files", "aliases", "read_only"},
            {"fallback", "projects", "skills", "aliases"},
            list(ops or ()),
        )
        if unknown := (set(changes) - allowed):
            raise RoleError("不支持的角色字段：" + "、".join(sorted(unknown)))
        for item in op_list:
            if not isinstance(item, dict) or item.get("field") not in allowed:
                raise RoleError(f"不支持的角色字段：{item.get('field') if isinstance(item, dict) else item}")
            if item.get("op") in ("add", "remove") and item["field"] not in list_fields:
                raise RoleError(f"字段 {item['field']} 不支持 += 或 -=")
        with file_lock(self.lock_path, exclusive=True):
            rows = self._load_rows_unlocked()
            if (idx := self._find_idx(rows, name)) is None:
                raise RoleError(f"未找到角色「{name}」")
            cur, b_changed = self._normalize_row(rows[idx], cfg), False
            upd = dict(cur)

            def _apply_set(f, v):
                nonlocal b_changed
                if f == "backend":
                    nb = _validate_backend(v)
                    b_changed = b_changed or (nb != cur["backend"])
                    upd["backend"] = nb
                elif f == "model":
                    upd["model"] = str(v or "").strip()
                elif f == "effort":
                    upd["effort"] = _validate_effort(v)
                elif f == "duty":
                    upd["duty"] = _validate_duty(v)
                elif f == "fallback":
                    upd["fallback"] = _validate_fallback(v)
                elif f in ("projects", "skills"):
                    upd[f] = list(dict.fromkeys(_parse_list(v)))
                elif f == "aliases":
                    upd["aliases"] = self._normalize_aliases(v, role_name=cur["name"])
                elif f == "files" and v:
                    upd["files"] = str(Path(v).expanduser().absolute())
                elif f == "read_only":
                    upd["read_only"] = _parse_bool_flag(v, "read_only")

            explicit_model = "model" in changes or any(it.get("field") == "model" for it in op_list)
            explicit_fb = "fallback" in changes or any(it.get("field") == "fallback" for it in op_list)
            for f, v in changes.items():
                if v is not None or f == "model":
                    _apply_set(f, v)
            for it in op_list:
                f, op, v = it["field"], it.get("op", "set"), it.get("value")
                if op == "set":
                    _apply_set(f, v)
                elif op == "add":
                    if f == "aliases":
                        upd["aliases"] = self._normalize_aliases([*(upd.get("aliases") or []), *_parse_list(v)], role_name=cur["name"])
                    else:
                        upd[f] = list(dict.fromkeys([*(upd.get(f) or []), *(_validate_fallback(v) if f == "fallback" else _parse_list(v))]))
                elif op == "remove":
                    rem_raw = _validate_fallback(v) if f == "fallback" else _parse_list(v)
                    rem = {unicodedata.normalize("NFC", x).casefold() for x in rem_raw} if f == "aliases" else set(rem_raw)
                    upd[f] = [x for x in (upd.get(f) or []) if (unicodedata.normalize("NFC", x).casefold() if f == "aliases" else x) not in rem]

            if upd.get("read_only"):
                if not cur.get("read_only") and not explicit_fb:
                    upd["fallback"] = [b for b in (upd.get("fallback") or []) if b in _RO_BACKENDS]
                _validate_read_only_role(lead=upd["lead"], backend=upd["backend"], fallback=upd["fallback"])
                if upd.get("session") is not None or not cur.get("read_only"):
                    upd.update(session=None, session_rounds=0, context_ratio=None,
                               generation=cur["generation"] + (0 if b_changed or cur.get("read_only") else 1))
            if b_changed:
                if not explicit_model:
                    upd["model"] = ""
                upd.update(
                    session=None, session_rounds=0, context_ratio=None, generation=cur["generation"] + 1,
                    session_cache_tokens=0, session_doc_fingerprints={},
                    bg_session=None, bg_session_rounds=0, bg_context_ratio=None, bg_generation=cur["bg_generation"] + 1,
                    bg_session_cache_tokens=0, bg_session_doc_fingerprints={},
                )
            rows[idx] = norm = self._normalize_row(upd, cfg)
            self._check_alias_conflicts(rows, cand_name=norm["name"], cand_aliases=norm["aliases"], exclude_idx=idx)
            self._save_rows_unlocked(rows)
        ensure_role_files(norm, cfg)
        return copy.deepcopy(norm)

    def switch_lead_backend(self, backend):
        if not isinstance(backend, str) or backend.strip().lower() not in LEAD_SWITCH_BACKENDS:
            raise RoleError("用法：/切换 <claude|gemini|codex>")
        return self.set_role(self.get_lead()["name"], backend=backend.strip().lower())

    def switch_fallback(self, name, *, expected_backend, expected_generation, new_backend, lane="fg"):
        cfg, nb = self._cfg(), _validate_backend(new_backend)
        gen_key = "bg_generation" if lane == "bg" else "generation"
        with file_lock(self.lock_path, exclusive=True):
            rows = self._load_rows_unlocked()
            if (idx := self._find_idx(rows, name)) is None:
                return None, False
            cur = self._normalize_row(rows[idx], cfg)
            if cur["backend"] != expected_backend or cur[gen_key] != expected_generation:
                return copy.deepcopy(cur), False
            rows[idx] = norm = self._normalize_row(dict(
                cur, backend=nb, model="",
                session=None, session_rounds=0, context_ratio=None, session_cache_tokens=0, session_doc_fingerprints={},
                generation=cur["generation"] + 1,
                bg_session=None, bg_session_rounds=0, bg_context_ratio=None, bg_session_cache_tokens=0, bg_session_doc_fingerprints={},
                bg_generation=cur["bg_generation"] + 1,
            ), cfg)
            self._save_rows_unlocked(rows)
            return copy.deepcopy(norm), True

    def update_session(self, name, *, expected_backend, expected_generation, session, session_rounds=0, context_ratio=None, bump_generation=False, session_cache_tokens=None, session_doc_fingerprints=None, lane="fg"):
        cfg = self._cfg()
        if session is not None and (not isinstance(session, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,179}", session)):
            session = None
        is_bg = (lane == "bg")
        p_sess = "bg_session" if is_bg else "session"
        p_rounds = "bg_session_rounds" if is_bg else "session_rounds"
        p_ratio = "bg_context_ratio" if is_bg else "context_ratio"
        p_ct = "bg_session_cache_tokens" if is_bg else "session_cache_tokens"
        p_fps = "bg_session_doc_fingerprints" if is_bg else "session_doc_fingerprints"
        p_gen = "bg_generation" if is_bg else "generation"
        with file_lock(self.lock_path, exclusive=True):
            rows = self._load_rows_unlocked()
            if (idx := self._find_idx(rows, name)) is None:
                return False
            cur = self._normalize_row(rows[idx], cfg)
            if cur["backend"] != expected_backend or cur[p_gen] != expected_generation:
                return False
            if session is None:
                new_ct, new_fps = 0, {}
            elif session != cur.get(p_sess):
                new_ct = int(session_cache_tokens) if (type(session_cache_tokens) is int and session_cache_tokens >= 0) else 0
                new_fps = session_doc_fingerprints if isinstance(session_doc_fingerprints, dict) else {}
            else:
                new_ct = int(session_cache_tokens) if (type(session_cache_tokens) is int and session_cache_tokens >= 0) else int(cur.get(p_ct) or 0)
                new_fps = session_doc_fingerprints if isinstance(session_doc_fingerprints, dict) else dict(cur.get(p_fps) or {})
            upd = dict(cur)
            upd[p_sess] = session
            upd[p_rounds] = max(0, int(session_rounds))
            upd[p_ratio] = context_ratio
            upd[p_ct] = new_ct
            upd[p_fps] = new_fps
            upd[p_gen] = cur[p_gen] + (1 if bump_generation else 0)
            rows[idx] = self._normalize_row(upd, cfg)
            self._save_rows_unlocked(rows)
            return True

    def remove_role(self, name, mailbox=None):
        self.ensure_lead()
        cfg = self._cfg()
        with file_lock(self.lock_path, exclusive=True):
            rows = self._load_rows_unlocked()
            if (idx := self._find_idx(rows, name)) is None:
                raise RoleError(f"未找到角色「{name}」")
            victim = self._normalize_row(rows[idx], cfg)
            if victim.get("lead"):
                raise RoleError("不能删除主理角色")
            lead = next((self._normalize_row(r, cfg) for r in rows if r.get("lead")), None)
            rows.pop(idx)
            self._save_rows_unlocked(rows)
        return victim, (mailbox.transfer_unprocessed(victim["name"], lead["name"]) if (mailbox and lead) else [])
