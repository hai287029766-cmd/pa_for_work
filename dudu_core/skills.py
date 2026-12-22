"""技能登记表 skills.json：技能名 -> SKILL.md 绝对路径（底座无关，跨 CLI 复用）。"""
import re
from pathlib import Path

from .paths import atomic_json, file_lock, read_json, skills_path, state_dir

SKILL_NAME_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


class SkillError(ValueError):
    """技能登记操作错误。"""


def normalize_skill_name(value):
    if not isinstance(value, str) or not value.strip():
        raise SkillError("技能名不能为空")
    name = value.strip()
    if not SKILL_NAME_RE.fullmatch(name):
        raise SkillError("技能名须为 1–64 位英文、数字及 _ . : -")
    return name


def _normalize_skill_path(value):
    if not isinstance(value, str) or not value.strip() or "\0" in value:
        raise SkillError("SKILL.md 路径不能为空")
    path = Path(value.strip()).expanduser()
    if not path.is_absolute():
        raise SkillError(f"技能路径须为绝对路径：{value}")
    return str(path.absolute())


class SkillStore:
    def __init__(self, state_base=None):
        self.base = state_dir(state_base)
        self.path = skills_path(self.base)
        self.lock_path = self.base / "skills.lock"

    def _load_unlocked(self):
        raw = read_json(self.path, {})
        if isinstance(raw, dict) and isinstance(raw.get("skills"), dict):
            raw = raw["skills"]
        if not isinstance(raw, dict):
            return {}
        out = {}
        for k, v in raw.items():
            if isinstance(k, str) and k.strip():
                pv = v.get("path") if isinstance(v, dict) else v
                if isinstance(pv, str) and pv.strip():
                    out[k.strip()] = str(Path(pv.strip()).expanduser().absolute())
        return out

    def list_skills(self):
        with file_lock(self.lock_path, exclusive=False):
            mapping = self._load_unlocked()
        return [{"name": n, "path": p, "exists": Path(p).is_file()} for n, p in sorted(mapping.items())]

    def get_skill(self, name):
        if not isinstance(name, str) or not name.strip():
            return None
        with file_lock(self.lock_path, exclusive=False):
            path = self._load_unlocked().get(name.strip())
        return {"name": name.strip(), "path": path, "exists": Path(path).is_file()} if path else None

    def add_skill(self, name, path):
        clean_name, clean_path = normalize_skill_name(name), _normalize_skill_path(path)
        with file_lock(self.lock_path, exclusive=True):
            mapping = self._load_unlocked()
            mapping[clean_name] = clean_path
            atomic_json(self.path, dict(sorted(mapping.items())))
        return {"name": clean_name, "path": clean_path, "exists": Path(clean_path).is_file()}

    def remove_skill(self, name):
        clean_name = normalize_skill_name(name)
        with file_lock(self.lock_path, exclusive=True):
            mapping = self._load_unlocked()
            if clean_name not in mapping:
                raise SkillError(f"未找到技能「{clean_name}」")
            removed = mapping.pop(clean_name)
            atomic_json(self.path, dict(sorted(mapping.items())))
        return {"name": clean_name, "path": removed}

    def resolve_for_role(self, skill_names):
        with file_lock(self.lock_path, exclusive=False):
            mapping = self._load_unlocked()
        return [
            {
                "name": name, "path": (p := mapping.get(name) or ""),
                "exists": bool(p and Path(p).is_file()), "registered": bool(p),
            }
            for raw in (skill_names or ()) if (name := str(raw or "").strip())
        ]

    def dirs_for_role(self, skill_names):
        return list(dict.fromkeys(
            str(parent) for item in self.resolve_for_role(skill_names)
            if item["path"] and (parent := Path(item["path"]).parent).is_dir()
        ))

    def format_list(self):
        rows = self.list_skills()
        if not rows:
            return "当前没有已登记技能。"
        return "\n".join(f"- {r['name']}｜{r['path']}（{'可用' if r['exists'] else '文件不存在'}）" for r in rows)
