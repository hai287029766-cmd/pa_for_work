"""项目层：只读加载 project.yaml + 内核 projects.json 补充字段 + 项目卡 PROJECT.md / log + 项目总览（R1 R2 R4 R5）。"""
import copy
import hashlib
import logging
import os
import re
import time
import unicodedata
from pathlib import Path

try:
    import yaml
except ImportError as exc:
    raise RuntimeError("缺少依赖 PyYAML，请先执行：python3 -m pip install -r requirements.txt") from exc

from .config import knowledge_dir, load_config, projects_registry_dir
from .paths import atomic_json, file_lock, fmt_bj, projects_state_path, read_json, state_dir
from .roles import normalize_role_name

PROJECT_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
VALID_STATUSES = ("active", "paused", "archived")


class ProjectError(ValueError):
    """项目登记与项目卡操作错误。"""


def normalize_project_id(value):
    ident = unicodedata.normalize("NFC", value.strip()) if isinstance(value, str) else ""
    if not ident or not PROJECT_ID_RE.fullmatch(ident) or ".." in ident:
        raise ProjectError("项目编号须为 1–64 位英文、数字及 _ . -，且以字母或数字开头")
    return ident


def _safe_folder_name(name, fallback_id):
    cand = unicodedata.normalize("NFC", str(name or "").strip())
    return fallback_id if (not cand or cand in (".", "..") or any(x in cand for x in ("/", "\\", "..", "\0")) or len(cand) > 64) else cand


def _str_list(v):
    if isinstance(v, str):
        return [p.strip() for p in v.strip().split(",") if p.strip()]
    return [str(x).strip() for x in v if str(x).strip()] if isinstance(v, list) else []


def _month_str(ts=None):
    return fmt_bj(time.time() if ts is None else ts, "%Y-%m")


def _load_yaml_projects(root):
    if root is None or not root.is_dir():
        return {}
    found = {}
    for f in sorted(root.rglob("project.yaml")):
        try:
            data = yaml.safe_load(f.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            logging.warning("跳过无法读取的项目登记 %s：%s", f, exc)
            continue
        if not isinstance(data, dict) or not (ident := str(data.get("id") or "").strip()) or ident in found:
            continue
        paths, cwd, dept = _str_list(data.get("paths")), str(data.get("cwd") or "").strip(), str(data.get("department") or "").strip()
        if cwd and cwd not in paths:
            paths = [cwd, *paths]
        found[ident] = {
            "id": ident, "name": str(data.get("name") or ident).strip(), "paths": paths, "cwd": cwd,
            "department": dept, "departments": [dept] if dept else [], "doc_entry": str(data.get("doc_entry") or "").strip(),
            "test_command": _str_list(data.get("test_command")), "remotes": _str_list(data.get("remotes")),
            "manifest": str(data.get("manifest") or "").strip(), "manifest_paths": _str_list(data.get("manifest_paths")),
            "uses": _str_list(data.get("uses")), "placeholder": bool(data.get("placeholder", False)),
            "status": "active", "source": "yaml", "yaml_path": str(f),
        }
    return found


def render_project_card(project):
    depts = "\n".join(f"- {d}" for d in (project.get("departments") or [])) or "- （暂未分配）"
    return (
        f"# {project['name']}（{project['id']}）\n\n## 目标与范围\n\n（待补充）\n\n"
        "## 关键决策\n\n| 日期 | 决定 | 谁拍板 | 依据 |\n|---|---|---|---|\n\n"
        "## 当前进度\n\n- 状态：进行中\n- 本周在做：（待补充）\n- 卡点：无\n\n"
        "## 待办与排期\n\n- （待补充）\n\n"
        f"## 工具与配置\n\n- 仓库路径：{'、'.join(project.get('paths') or []) or '（待补充）'}\n"
        f"- 文档入口：{project.get('doc_entry') or '无'}\n"
        f"- 测试命令：{'；'.join(project.get('test_command') or []) or '无'}\n- （不放凭据）\n\n"
        f"## 相关部门\n\n{depts}\n"
    )


def parse_project_card(card_path):
    path = Path(card_path)
    if not path.is_file():
        return None
    try:
        text, st = path.read_text(encoding="utf-8", errors="replace"), path.stat()
    except OSError:
        return None
    sections, cur = {"_top": []}, "_top"
    for raw in text.splitlines():
        ln = raw.rstrip()
        if ln.startswith("## "):
            cur = ln[3:].strip()
            sections.setdefault(cur, [])
        else:
            sections.setdefault(cur, []).append(ln)

    summary, blocker, others = "", "无", []
    for raw in sections.get("当前进度", []):
        clean = raw.strip().lstrip("-*• ").strip()
        if not clean or clean.startswith("<!--"):
            continue
        if clean.startswith(("卡点：", "卡点:", "阻塞：", "阻塞:")):
            blocker = (clean.split("：", 1)[-1] if "：" in clean else clean.split(":", 1)[-1]).strip() or "无"
        elif clean.startswith(("本周在做：", "本周在做:", "进度：", "进度:", "最新进展：", "最新进展:")):
            val = (clean.split("：", 1)[-1] if "：" in clean else clean.split(":", 1)[-1]).strip()
            if val and val != "（待补充）":
                summary = val
        else:
            others.append(clean)
    if not summary:
        good = [ln for ln in others if "待补充" not in ln]
        summary = good[0] if good else (others[0] if others else "（暂无进度记录）")

    card_depts = list(dict.fromkeys(
        d for raw in sections.get("相关部门", [])
        if (c := raw.strip().lstrip("-*• ").strip()) and "暂未分配" not in c and "待补充" not in c
        and (d := c.split("：", 1)[0].split(":", 1)[0].split("｜", 1)[0].strip())
    ))
    updated = st.st_mtime
    if (ld := path.parent / "log").is_dir():
        for lf in ld.glob("*.md"):
            try:
                updated = max(updated, lf.stat().st_mtime)
            except OSError:
                continue
    return {
        "path": str(path), "progress": summary[:119] + "…" if len(summary) > 120 else summary,
        "blocker": blocker[:79] + "…" if len(blocker) > 80 else blocker,
        "updated_at": updated, "updated_text": fmt_bj(updated, "%Y-%m-%d %H:%M", "暂无"), "card_departments": card_depts,
    }


def snapshot_card_files(card_paths):
    snap = {}
    for raw in card_paths:
        if raw:
            p = Path(raw)
            try:
                snap[str(p)] = {"exists": True, "mtime_ns": p.stat().st_mtime_ns, "digest": hashlib.sha256(p.read_bytes()).hexdigest()}
            except OSError:
                snap[str(p)] = {"exists": False, "mtime_ns": 0, "digest": ""}
    return snap


def any_card_updated(before):
    if not before:
        return None
    for raw, prev in before.items():
        p = Path(raw)
        try:
            if not prev["exists"] or p.stat().st_mtime_ns > prev["mtime_ns"] or hashlib.sha256(p.read_bytes()).hexdigest() != prev["digest"]:
                return True
        except OSError:
            continue
    return False


def _write_new_file(path, content):
    if path.exists():
        return
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
    except FileExistsError:
        pass


class ProjectStore:
    def __init__(self, state_base=None, *, config_override=None, clock=time.time):
        self.base, self.config_override, self.clock = state_dir(state_base), config_override, clock
        self.path, self.lock_path = projects_state_path(self.base), self.base / "projects.lock"

    def _cfg(self):
        return load_config(self.config_override)

    def _load_overlay_unlocked(self):
        raw = read_json(self.path, {})
        src = raw["projects"] if (isinstance(raw, dict) and isinstance(raw.get("projects"), dict)) else (raw if isinstance(raw, dict) else {})
        return {k: copy.deepcopy(v) for k, v in src.items() if isinstance(k, str) and isinstance(v, dict)}

    def card_dir_for(self, project, cfg=None):
        root = knowledge_dir(cfg or self._cfg()) / "项目"
        by_name, by_id = root / _safe_folder_name(project.get("name"), project["id"]), root / project["id"]
        return by_name if (by_name / "PROJECT.md").is_file() else (by_id if (by_id / "PROJECT.md").is_file() else by_name)

    def card_paths_for(self, project, cfg=None, *, timestamp=None):
        folder = self.card_dir_for(project, cfg)
        return folder / "PROJECT.md", folder / "log" / f"{_month_str(self.clock() if timestamp is None else timestamp)}.md"

    def ensure_project_card(self, project, cfg=None):
        card_p, log_p = self.card_paths_for(project, cfg or self._cfg())
        card_p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        log_p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        _write_new_file(card_p, render_project_card(project))
        _write_new_file(log_p, f"# {project['name']} 进展流水（{_month_str(self.clock())}）\n\n- {fmt_bj(self.clock(), '%Y-%m-%d %H:%M')}｜系统｜初始化项目卡\n")
        return card_p, log_p

    def _merge_unlocked(self, overlays, cfg):
        merged = {}
        for ident, base in _load_yaml_projects(projects_registry_dir(cfg)).items():
            ov = overlays.get(ident) if isinstance(overlays.get(ident), dict) else {}
            item = copy.deepcopy(base)
            if ov.get("status") in VALID_STATUSES:
                item["status"] = ov["status"]
            if isinstance(ov.get("departments"), list):
                item["departments"] = list(dict.fromkeys(_str_list(ov["departments"])))
            if ov.get("name"):
                item["name"] = str(ov["name"]).strip()
            if isinstance(ov.get("paths"), list) and ov["paths"]:
                item["paths"] = list(dict.fromkeys([*item["paths"], *_str_list(ov["paths"])]))
            merged[ident] = item
        for ident, ov in overlays.items():
            if ident in merged:
                continue
            paths, depts = _str_list(ov.get("paths")), list(dict.fromkeys(_str_list(ov.get("departments"))))
            merged[ident] = {
                "id": ident, "name": str(ov.get("name") or ident).strip(), "paths": paths,
                "cwd": str(ov.get("cwd") or (paths[0] if paths else "")).strip(),
                "department": depts[0] if depts else "", "departments": depts,
                "doc_entry": str(ov.get("doc_entry") or "").strip(), "test_command": _str_list(ov.get("test_command")),
                "remotes": _str_list(ov.get("remotes")), "manifest": "", "manifest_paths": [], "uses": [],
                "placeholder": False, "status": ov["status"] if ov.get("status") in VALID_STATUSES else "active",
                "source": "kernel", "yaml_path": None,
            }
        for item in merged.values():
            cp, lp = self.card_paths_for(item, cfg)
            item.update(card_dir=str(cp.parent), card_path=str(cp), log_path=str(lp), card_exists=cp.is_file())
        return merged

    @staticmethod
    def _find_in(items, ref):
        needle = unicodedata.normalize("NFC", str(ref or "").strip()).casefold()
        return next((p for p in items if p["id"].casefold() == needle), None) or next((p for p in items if p["name"].casefold() == needle), None)

    def list_projects(self):
        cfg = self._cfg()
        with file_lock(self.lock_path, exclusive=False):
            m = self._merge_unlocked(self._load_overlay_unlocked(), cfg)
        return [copy.deepcopy(m[k]) for k in sorted(m)]

    def get_project(self, ref):
        return self._find_in(self.list_projects(), ref) if (isinstance(ref, str) and ref.strip()) else None

    def resolve_project_id(self, ref):
        proj = self.get_project(ref)
        return proj["id"] if proj is not None else (ref.strip() if isinstance(ref, str) and ref.strip() else None)

    def projects_for_role(self, role_name, role_projects=()):
        target = unicodedata.normalize("NFC", str(role_name or "").strip()).casefold()
        wanted = {unicodedata.normalize("NFC", str(p).strip()).casefold() for p in (role_projects or ()) if str(p).strip()}
        return [
            p for p in self.list_projects()
            if target in {unicodedata.normalize("NFC", d).casefold() for d in (p.get("departments") or ())}
            or p["id"].casefold() in wanted or p["name"].casefold() in wanted
        ]

    def add_project(self, ident, *, name, paths=None, cwd="", doc_entry="", test_command=None, department=None, status="active"):
        cid = normalize_project_id(ident)
        cname = unicodedata.normalize("NFC", str(name or "").strip())
        if not cname:
            raise ProjectError("项目名（--name）不能为空")
        if status not in VALID_STATUSES:
            raise ProjectError("项目状态须为：" + "、".join(VALID_STATUSES))
        cpaths = _str_list(paths)
        cdept = normalize_role_name(department) if (isinstance(department, str) and department.strip()) else None
        cfg = self._cfg()
        with file_lock(self.lock_path, exclusive=True):
            ov = self._load_overlay_unlocked()
            if cid.casefold() in {k.casefold() for k in self._merge_unlocked(ov, cfg)}:
                raise ProjectError(f"项目「{cid}」已存在")
            ov[cid] = {
                "id": cid, "name": cname, "paths": cpaths, "cwd": str(cwd or (cpaths[0] if cpaths else "")).strip(),
                "doc_entry": str(doc_entry or "").strip(), "test_command": _str_list(test_command),
                "departments": [cdept] if cdept else [], "status": status, "source": "kernel", "created_at": float(self.clock()),
            }
            atomic_json(self.path, {"projects": ov})
            created = self._merge_unlocked(ov, cfg)[cid]
        cp, lp = self.ensure_project_card(created, cfg)
        created.update(card_path=str(cp), log_path=str(lp), card_exists=True)
        return copy.deepcopy(created)

    def _mutate_dept(self, project_ref, role_name, *, add):
        crole, cfg = normalize_role_name(role_name), self._cfg()
        with file_lock(self.lock_path, exclusive=True):
            overlays = self._load_overlay_unlocked()
            proj = self._find_in(self._merge_unlocked(overlays, cfg).values(), project_ref)
            if proj is None:
                raise ProjectError(f"未找到项目「{project_ref}」")
            ident, ov = proj["id"], dict(overlays.get(proj["id"]) or {})
            depts = list(proj.get("departments") or [])
            depts = (depts + ([crole] if crole not in depts else [])) if add else [d for d in depts if d.casefold() != crole.casefold()]
            ov.update(departments=depts, status=ov.get("status") or proj.get("status") or "active")
            overlays[ident] = ov
            atomic_json(self.path, {"projects": overlays})
            updated = self._merge_unlocked(overlays, cfg)[ident]
        if add:
            self.ensure_project_card(updated, cfg)
            updated["card_exists"] = True
        return copy.deepcopy(updated)

    def link_department(self, project_ref, role_name):
        return self._mutate_dept(project_ref, role_name, add=True)

    def unlink_department(self, project_ref, role_name):
        return self._mutate_dept(project_ref, role_name, add=False)

    def unlink_role_everywhere(self, role_name):
        crole, cfg = normalize_role_name(role_name), self._cfg()
        with file_lock(self.lock_path, exclusive=True):
            overlays = self._load_overlay_unlocked()
            changed = False
            for ident, proj in self._merge_unlocked(overlays, cfg).items():
                depts = proj.get("departments") or []
                if any(d.casefold() == crole.casefold() for d in depts):
                    ov = dict(overlays.get(ident) or {})
                    ov.update(departments=[d for d in depts if d.casefold() != crole.casefold()], status=ov.get("status") or proj.get("status") or "active")
                    overlays[ident], changed = ov, True
            if changed:
                atomic_json(self.path, {"projects": overlays})

    def overview_entries(self):
        cfg, seen, entries = self._cfg(), set(), []
        for p in self.list_projects():
            if (card := parse_project_card(p["card_path"])) is None:
                continue
            seen.add(str(Path(p["card_path"]).resolve()))
            entries.append({
                "id": p["id"], "name": p["name"], "status": p.get("status", "active"),
                "progress": card["progress"], "blocker": card["blocker"], "updated_at": card["updated_at"],
                "updated_text": card["updated_text"], "card_path": p["card_path"], "log_path": p["log_path"],
                "departments": list(dict.fromkeys([*(p.get("departments") or ()), *(card.get("card_departments") or ())])),
            })
        if (kb_p := knowledge_dir(cfg) / "项目").is_dir():
            for child in sorted(kb_p.iterdir()):
                cf = child / "PROJECT.md"
                if child.is_dir() and cf.is_file() and str(cf.resolve()) not in seen and (card := parse_project_card(cf)):
                    entries.append({
                        "id": child.name, "name": child.name, "status": "active",
                        "progress": card["progress"], "blocker": card["blocker"], "updated_at": card["updated_at"],
                        "updated_text": card["updated_text"], "departments": card.get("card_departments") or [],
                        "card_path": str(cf), "log_path": str(child / "log" / f"{_month_str(self.clock())}.md"),
                    })
        return sorted(entries, key=lambda e: (-float(e.get("updated_at") or 0.0), e["id"]))

    def format_overview(self):
        entries = self.overview_entries()
        return "（暂无项目卡）" if not entries else "\n".join(
            f"- {e['name']}（{e['id']}）｜进度：{e['progress']}｜卡点：{e['blocker']}｜更新：{e['updated_text']}｜部门：{'、'.join(e['departments']) or '无'}"
            for e in entries
        )

    def format_list(self):
        rows = self.list_projects()
        if not rows:
            return "当前没有已登记项目。"
        ov = {e["id"]: e for e in self.overview_entries()}
        return "\n".join(
            f"- {p['id']}（{p['name']}）｜来源：{p['source']}｜状态：{p['status']}｜部门：{'、'.join(p.get('departments') or ()) or '无'}"
            f"｜{'已建卡' if p.get('card_exists') else '未建卡'}" + (f"｜进度：{ov[p['id']]['progress']}" if p["id"] in ov else "")
            for p in rows
        )

    def format_show(self, project_ref):
        p = self.get_project(project_ref)
        if p is None:
            raise ProjectError(f"未找到项目「{project_ref}」")
        card = parse_project_card(p["card_path"])
        lines = [
            f"项目：{p['name']}（{p['id']}）",
            f"来源：{p['source']}" + (f"（只读：{p['yaml_path']}）" if p.get("yaml_path") else ""),
            f"状态：{p['status']}", f"相关部门：{'、'.join(p.get('departments') or ()) or '无'}",
            f"路径：{'、'.join(p.get('paths') or ()) or '无'}", f"文档入口：{p.get('doc_entry') or '无'}",
            f"测试命令：{'；'.join(p.get('test_command') or ()) or '无'}",
            f"项目卡：{p['card_path']}（{'存在' if p['card_exists'] else '尚未创建'}）", f"进展流水：{p['log_path']}",
        ]
        if card is not None:
            lines.extend([f"当前进度：{card['progress']}", f"卡点：{card['blocker']}", f"最近更新：{card['updated_text']}"])
        return "\n".join(lines)
