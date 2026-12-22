#!/usr/bin/env python3
"""dudu-core launchd 安装、预检（--check）、渲染（--render）与卸载工具。"""
import argparse
import getpass
import json
import os
import plistlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dudu_core.backends import agy as agy_backend
from dudu_core.backends import codex as codex_backend
from dudu_core.config import (
    DEFAULT_CONFIG,
    VALID_BACKENDS,
    ConfigError,
    _deep_merge,
    config_path,
    get_setting,
    knowledge_dir,
    load_config,
    validate_config,
)
from dudu_core.feishu import resolve_lark_cli
from dudu_core.pairing import is_paired
from dudu_core.paths import atomic_bytes, state_dir
from dudu_core.roles import RoleStore, ensure_role_files

SERVICE_LABEL, DEFAULT_LAUNCHCTL, DEFAULT_PYTHON = "com.dudu.core", "/bin/launchctl", "/usr/bin/python3"
PLIST_NAME, TEMPLATE_PATH = f"{SERVICE_LABEL}.plist", ROOT / "deploy" / f"{SERVICE_LABEL}.plist.template"


class InstallError(RuntimeError):
    """安装或校验错误。"""


def _is_exec(p):
    return Path(p).is_file() and os.access(str(p), os.X_OK)


def resolve_node(cfg=None, *, explicit=None):
    for raw in (explicit, str(get_setting("paths.node", "", config=cfg) or "").strip(), shutil.which("node"), "/opt/homebrew/bin/node"):
        if raw and _is_exec(cand := Path(str(raw).strip()).expanduser()) and _is_exec(real := cand.resolve()):
            return {"ok": True, "path": str(real), "detail": str(real)}
    return {"ok": False, "path": "", "detail": "未找到可用的 node（请在 paths.node 或 --node 指定）"}


def resolve_binary_check(kind, cfg):
    if kind == "lark_cli":
        found = resolve_lark_cli(cfg)
        cand = Path(found).expanduser() if "/" in found else (Path(w) if (w := shutil.which(found)) else None)
    else:
        found = (agy_backend if kind == "agy" else codex_backend).resolve_binary(cfg)
        cand = Path(found) if found else None
    if cand is not None and _is_exec(cand):
        return {"ok": True, "path": str(cand), "detail": str(cand)}
    return {"ok": False, "path": "", "detail": f"未找到可执行的 {kind}（可在配置 paths.{kind} 指定）"}


def build_runtime_path(node_path, *, home=None):
    h = Path(home) if home else Path.home()
    parts = [str(Path(node_path).parent) if node_path else "", str(h / ".local/share/npm/bin"), str(h / ".local/bin"),
             "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"]
    return ":".join(dict.fromkeys(p for p in parts if p))


def render_plist(*, node_path, config_file=None, state_base=None, runtime_path=None, home=None, user=None, template_path=None):
    if not node_path or not Path(node_path).is_absolute():
        raise InstallError(f"node 必须为绝对路径：{node_path!r}")
    tpl = Path(template_path) if template_path else TEMPLATE_PATH
    if not tpl.is_file():
        raise InstallError(f"未找到 plist 模板：{tpl}")
    hdir = Path(home).expanduser().absolute() if home else Path.home().absolute()
    vals = {
        "NODE": str(node_path), "ROOT": str(ROOT), "HOME": str(hdir), "USER": str(user or getpass.getuser()),
        "RUNTIME_PATH": str(runtime_path or build_runtime_path(node_path, home=hdir)),
        "CONFIG": str(config_path(config_file).absolute()), "STATE": str(state_dir(state_base)),
    }
    rendered = re.sub(r"@([A-Z_]+)@", lambda m: escape(vals[m.group(1)]) if m.group(1) in vals else m.group(0), tpl.read_text(encoding="utf-8"))
    if leftover := sorted(set(re.findall(r"@[A-Z_]+@", rendered))):
        raise InstallError(f"plist 模板存在未替换占位符：{', '.join(leftover)}")
    try:
        return rendered, plistlib.loads(rendered.encode("utf-8"))
    except Exception as exc:
        raise InstallError(f"渲染出的 plist 不是合法 XML：{exc}") from exc


def check_event_conflict(lark_cli_bin, *, profile="", timeout=15.0):
    if not lark_cli_bin:
        return {"ok": False, "conflict": False, "profile": profile, "apps": [], "detail": "缺少 lark-cli 路径，无法检查事件冲突"}
    cmd = [str(lark_cli_bin), *(["--profile", profile] if profile else []), "event", "status", "--current", "--json"]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "conflict": False, "profile": profile, "cmd": cmd, "apps": [], "detail": f"执行 lark-cli event status 失败：{exc}"}
    raw, err = (res.stdout or "").strip(), (res.stderr or "").strip()
    if res.returncode != 0:
        return {"ok": False, "conflict": False, "profile": profile, "cmd": cmd, "apps": [], "detail": f"lark-cli event status 退出码 {res.returncode}：{err or raw}"}
    try:
        parsed = json.loads(raw) if raw else {}
    except ValueError:
        return {"ok": False, "conflict": True, "profile": profile, "cmd": cmd, "apps": [], "detail": f"无法解析 event status JSON：{raw[:200]}"}
    apps = parsed.get("apps") if isinstance(parsed, dict) and isinstance(parsed.get("apps"), list) else []
    conflicts = [
        f"app={a.get('app_id', '?')} status={a.get('status', '?')} pid={a.get('pid', '?')}"
        for a in apps if isinstance(a, dict) and (bool(a.get("running")) or str(a.get("status") or "").lower() == "running" or int(a.get("active_consumers") or len(a.get("consumers") or ()) or 0) > 0)
    ]
    if conflicts:
        return {"ok": False, "conflict": True, "profile": profile, "cmd": cmd, "apps": apps, "detail": f"检测到事件消费冲突（profile={profile or '(default)'}）：{'; '.join(conflicts)}，请停止占用进程后再安装"}
    return {"ok": True, "conflict": False, "profile": profile, "cmd": cmd, "apps": apps, "detail": f"无事件冲突：profile={profile or '(default)'} 当前无运行中的事件消费进程"}


def _run_launchctl(bin_path, args, *, timeout=15.0):
    cmd = [str(bin_path), *args]
    cmd_text = " ".join(shlex.quote(str(x)) for x in cmd)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return {"cmd": cmd, "cmd_text": cmd_text, "returncode": int(r.returncode), "stdout": (r.stdout or "").strip(), "stderr": (r.stderr or "").strip()}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"cmd": cmd, "cmd_text": cmd_text, "returncode": 127, "stdout": "", "stderr": str(exc)}


def probe_documents_via_launchd(*, node_path, config_file=None, knowledge_path=None,
                                python_bin=DEFAULT_PYTHON, launchctl_bin=DEFAULT_LAUNCHCTL, timeout=15.0):
    label, domain, hdir = f"com.dudu.core.probe.{os.getpid()}.{uuid.uuid4().hex[:8]}", f"gui/{os.getuid()}", Path.home().absolute()
    pdir = Path(tempfile.mkdtemp(prefix="dudu-launchd-probe-", dir="/private/tmp"))
    os.chmod(pdir, 0o700)
    plist_p, res_f, out_l, err_l = pdir / f"{label}.plist", pdir / "result.json", pdir / "probe.stdout.log", pdir / "probe.stderr.log"
    pargs = ["--probe", *(["--path", str(Path(knowledge_path).expanduser().absolute())] if knowledge_path else (["--config", str(Path(config_file).expanduser().absolute())] if config_file else [])), "--result-file", str(res_f)]
    evars = {"HOME": str(hdir), "USER": getpass.getuser(), "PATH": build_runtime_path(node_path, home=hdir),
             "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1", "DUDU_PYTHON": str(python_bin or DEFAULT_PYTHON),
             **({"DUDU_CONFIG": str(Path(config_file).expanduser().absolute())} if config_file else {})}
    plist_p.write_bytes(plistlib.dumps({
        "Label": label, "ProgramArguments": [str(node_path), str(ROOT / "tools/launcher.mjs"), *pargs],
        "WorkingDirectory": str(ROOT), "EnvironmentVariables": evars, "RunAtLoad": True, "KeepAlive": False,
        "StandardOutPath": str(out_l), "StandardErrorPath": str(err_l),
    }))
    os.chmod(plist_p, 0o600)

    bs, bos, pres, out_t, err_t = None, [], None, "", ""
    try:
        bs = _run_launchctl(launchctl_bin, ["bootstrap", domain, str(plist_p)], timeout=timeout)
        if bs["returncode"] == 0:
            deadline = time.monotonic() + float(timeout)
            while time.monotonic() < deadline:
                if res_f.is_file():
                    try:
                        pres = json.loads(res_f.read_text(encoding="utf-8"))
                        break
                    except (OSError, ValueError):
                        pass
                time.sleep(0.05)
        out_t = out_l.read_text(encoding="utf-8", errors="replace").strip() if out_l.is_file() else ""
        err_t = err_l.read_text(encoding="utf-8", errors="replace").strip() if err_l.is_file() else ""
    finally:
        bo1 = _run_launchctl(launchctl_bin, ["bootout", f"{domain}/{label}"], timeout=10.0)
        bos.append(bo1)
        if bo1["returncode"] != 0 and plist_p.is_file():
            bos.append(_run_launchctl(launchctl_bin, ["bootout", domain, str(plist_p)], timeout=10.0))
        shutil.rmtree(pdir, ignore_errors=True)

    if not bs or bs["returncode"] != 0:
        ok, detail = False, f"launchctl bootstrap 失败：{bs['stderr'] if bs else ''}"
    elif pres is None:
        ok, detail = False, f"一次性 launchd 探针超时未产出结果（stdout={out_t!r} stderr={err_t!r}）"
    else:
        ok, detail = bool(pres.get("ok")), str(pres.get("message") or ("知识库读权限探针通过" if pres.get("ok") else "知识库读权限探针失败"))
    return {"ok": ok, "label": label, "domain": domain, "bootstrap": bs, "bootout": bos, "probe_result": pres, "stdout": out_t, "stderr": err_t, "detail": detail}


def init_config(*, config_file=None, profile="dudu", knowledge="~/dudu-workspace",
                projects="~/Projects", projects_registry="~/.config/dudu-core/projects",
                lead_backend=None, assistant_name=None, force=False):
    target = config_path(config_file).absolute()
    if target.exists() and not force:
        raise InstallError(f"配置文件已存在：{target}（如需覆盖请加 --force）")
    agy_ok = resolve_binary_check("agy", {})["ok"]
    codex_ok = resolve_binary_check("codex", {})["ok"]
    avail = [*(['claude', 'gemini'] if agy_ok else []), *(['codex'] if codex_ok else [])]
    advisory = ""
    if lead_backend is not None and str(lead_backend).strip():
        lb = str(lead_backend).strip().lower()
        if lb not in VALID_BACKENDS:
            raise InstallError(f"不支持的主理底座：{lb}（可选：{', '.join(sorted(VALID_BACKENDS))}）")
        pool = avail or ["claude", "gemini", "codex"]
        fallback = [b for b in pool if b != lb]
    elif agy_ok and codex_ok:
        lb, fallback = "claude", ["gemini", "codex"]
    elif agy_ok:
        lb, fallback = "claude", ["gemini"]
    elif codex_ok:
        lb, fallback = "codex", []
        advisory = (
            "当前仅检测到 codex：单用 codex 做日常主理沟通偏重长输出且节奏较慢；"
            "强烈建议安装 agy 后在私聊执行 `/切换 claude`（或 `/切换 gemini`）切换主理，把 codex 专用于「研发部」和代码任务会话。"
        )
    else:
        lb, fallback = "claude", ["gemini", "codex"]

    prof = str(profile or "dudu").strip() or "dudu"
    know = str(knowledge or "~/dudu-workspace").strip() or "~/dudu-workspace"
    proj = str(projects or "~/Projects").strip() or "~/Projects"
    reg = str(projects_registry or "~/.config/dudu-core/projects").strip() or "~/.config/dudu-core/projects"
    aname = str(assistant_name).strip() if (assistant_name is not None and str(assistant_name).strip()) else ""
    payload = {
        **({"assistant": {"name": aname}} if aname else {}),
        "feishu": {"profile": prof},
        "paths": {"knowledge": know, "projects": proj, "projects_registry": reg},
        "lead": {"backend": lb, "fallback": fallback},
    }
    try:
        validate_config(_deep_merge(DEFAULT_CONFIG, payload))
    except ConfigError as exc:
        raise InstallError(f"生成配置校验失败：{exc}") from None

    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    created_dirs = []
    for raw_d in (know, proj, reg):
        d = Path(raw_d).expanduser().absolute()
        if not d.exists():
            d.mkdir(parents=True, exist_ok=True)
            created_dirs.append(str(d))
    atomic_bytes(target, (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8"), mode=0o600)
    return {
        "ok": True,
        "config_path": str(target),
        "assistant_name": aname or "Dudu",
        "profile": prof,
        "lead_backend": lb,
        "fallback": fallback,
        "detected_cli": {"agy": agy_ok, "codex": codex_ok},
        "created_dirs": created_dirs,
        "advisory": advisory,
    }


def seed_preset_roles(*, config_file=None, state_base=None):
    """按推荐分工一键创建缺失的起手角色（研发部、内容调研），绝不覆盖已有角色与已有 ROLE.md。"""
    cfg = load_config(config_file)
    agy_ok = resolve_binary_check("agy", cfg)["ok"]
    codex_ok = resolve_binary_check("codex", cfg)["ok"]
    store = RoleStore(state_base=state_base, config_override=config_file)
    tpl_dir = ROOT / "docs" / "examples" / "role_templates"

    lcfg = cfg.get("lead") if isinstance(cfg.get("lead"), dict) else {}
    lead_name = str(lcfg.get("name") or "主理").strip() or "主理"
    lead_role_md_existed = (Path(knowledge_dir(cfg)) / "智能体协作" / "子代理" / lead_name / "ROLE.md").exists()
    lead = store.ensure_lead()
    if not lead_role_md_existed and (tpl := tpl_dir / f"{lead['name']}.ROLE.md").is_file():
        atomic_bytes(Path(lead["files"]) / "ROLE.md", tpl.read_bytes(), mode=0o600)

    presets = [
        {
            "name": "研发部",
            "backend": "codex" if codex_ok else "gemini",
            "effort": "high",
            "fallback": (["gemini", "claude"] if agy_ok else []) if codex_ok else ["claude", "codex"],
            "duty": "负责代码仓库与工程文档改动、技术排查、组织实现与跨底座独立评审。",
        },
        {
            "name": "内容调研",
            "backend": "gemini" if agy_ok else "codex",
            "effort": "high",
            "fallback": (["codex", "claude"] if codex_ok else ["claude"]) if agy_ok else [],
            "duty": "负责多源资料检索核验、方案与长文起草、信息整理与交付跟进。",
        },
    ]
    created, skipped = [], []
    for spec in presets:
        if store.get_role(spec["name"]) is not None:
            skipped.append(spec["name"])
            continue
        role_md_existed = (Path(knowledge_dir(cfg)) / "智能体协作" / "子代理" / spec["name"] / "ROLE.md").exists()
        row = store.add_role(
            spec["name"], backend=spec["backend"], duty=spec["duty"],
            effort=spec["effort"], fallback=spec["fallback"],
        )
        if not role_md_existed and (tpl := tpl_dir / f"{spec['name']}.ROLE.md").is_file():
            atomic_bytes(Path(row["files"]) / "ROLE.md", tpl.read_bytes(), mode=0o600)
            ensure_role_files(row, cfg)
        created.append(row)
    return {"ok": True, "lead": lead, "created": created, "skipped": skipped, "template_dir": str(tpl_dir)}


def check_pyyaml(python_bin=DEFAULT_PYTHON):
    py = str(python_bin or sys.executable).strip()
    if py and Path(py).is_file() and os.access(py, os.X_OK):
        try:
            r = subprocess.run([py, "-c", "import yaml"], capture_output=True, text=True, timeout=10.0)
            if r.returncode == 0:
                return {"ok": True, "detail": f"PyYAML 已安装（{py}）"}
            return {"ok": False, "detail": f"缺少 PyYAML（{py}），请先执行：python3 -m pip install -r requirements.txt"}
        except (OSError, subprocess.SubprocessError) as exc:
            return {"ok": False, "detail": f"检查 PyYAML 失败：{exc}"}
    try:
        import yaml  # noqa: F401
        return {"ok": True, "detail": f"PyYAML 已安装（{sys.executable}）"}
    except ImportError:
        return {"ok": False, "detail": "缺少 PyYAML，请先执行：python3 -m pip install -r requirements.txt"}


def run_check(*, config_file=None, state_base=None, profile_override=None, knowledge_override=None,
              node_override=None, python_bin=DEFAULT_PYTHON, launchctl_bin=DEFAULT_LAUNCHCTL, probe_timeout=15.0):
    cfg_p, st_d, checks = config_path(config_file).absolute(), state_dir(state_base), []
    if sys.platform != "darwin":
        checks.append({"name": "platform", "ok": False, "detail": f"当前系统为 {sys.platform}，仅支持 macOS（依赖 launchd、sandbox-exec 与 UNIX LOCAL_PEERPID）"})
    checks.append({"name": "pyyaml", **check_pyyaml(python_bin)})
    if not cfg_p.is_file():
        checks.append({"name": "config", "ok": False, "detail": f"配置文件不存在：{cfg_p}"})
        cfg = load_config(cfg_p)
    else:
        try:
            cfg = load_config(cfg_p, strict=True)
            validate_config(cfg)
            checks.append({"name": "config", "ok": True, "detail": f"配置校验通过：{cfg_p}（{'已配对' if is_paired(cfg) else '未配对'}）"})
        except (OSError, ValueError, ConfigError) as exc:
            checks.append({"name": "config", "ok": False, "detail": f"配置校验失败（{cfg_p}）：{exc}"})
            cfg = load_config(cfg_p)

    node = resolve_node(cfg, explicit=node_override)
    lark = resolve_binary_check("lark_cli", cfg)
    lead_backend = str(get_setting("lead.backend", "claude", config=cfg) or "claude").strip().lower()
    agy_chk, codex_chk = resolve_binary_check("agy", cfg), resolve_binary_check("codex", cfg)
    if not agy_chk["ok"] and lead_backend != "claude" and lead_backend != "gemini" and codex_chk["ok"]:
        agy_chk = {**agy_chk, "optional": True, "detail": f"{agy_chk['detail']}（未安装，作为可选备用底座跳过）"}
    elif agy_chk["ok"] and not bool(get_setting("agy.sandbox_departments", False, config=cfg)):
        agy_chk = {**agy_chk, "detail": f"{agy_chk['detail']}（注：agy.sandbox_departments=false，默认仅注入 permissions.deny；设 true 可开启 agy --sandbox）"}
    if not codex_chk["ok"] and lead_backend != "codex" and agy_chk["ok"]:
        codex_chk = {**codex_chk, "optional": True, "detail": f"{codex_chk['detail']}（未安装，作为可选备用底座跳过）"}
    checks.extend([{"name": "node", **node}, {"name": "lark_cli", **lark},
                   {"name": "agy", **agy_chk}, {"name": "codex", **codex_chk}])
    rendered = ""
    if node["ok"]:
        try:
            rendered, _ = render_plist(node_path=node["path"], config_file=cfg_p, state_base=st_d)
            checks.append({"name": "plist_render", "ok": True, "detail": "launchd plist 模板渲染与 XML 校验通过"})
        except InstallError as exc:
            checks.append({"name": "plist_render", "ok": False, "detail": str(exc)})
    else:
        checks.append({"name": "plist_render", "ok": False, "detail": "因 node 不可用，跳过 plist 渲染"})

    profile = str(profile_override if profile_override is not None else get_setting("feishu.profile", "dudu", config=cfg) or "").strip()
    checks.append({"name": "event_conflict", **check_event_conflict(lark["path"], profile=profile)})
    kb = str(Path(knowledge_override).expanduser().absolute()) if knowledge_override else str(knowledge_dir(cfg))
    checks.append(
        {"name": "documents_probe", **probe_documents_via_launchd(node_path=node["path"], config_file=cfg_p if cfg_p.is_file() else None, knowledge_path=kb, python_bin=python_bin, launchctl_bin=launchctl_bin, timeout=probe_timeout)}
        if node["ok"] else {"name": "documents_probe", "ok": False, "detail": "因 node 不可用，跳过知识库探针"}
    )
    return {"ok": all(c.get("ok") or c.get("optional") for c in checks), "config_path": str(cfg_p), "state_dir": str(st_d),
            "profile": profile, "knowledge_dir": kb, "node_path": node["path"], "rendered_plist": rendered, "checks": checks}


def install_service(*, config_file=None, state_base=None, profile_override=None, knowledge_override=None,
                    node_override=None, plist_dir=None, python_bin=DEFAULT_PYTHON, launchctl_bin=DEFAULT_LAUNCHCTL, probe_timeout=15.0):
    rep = run_check(config_file=config_file, state_base=state_base, profile_override=profile_override, knowledge_override=knowledge_override,
                    node_override=node_override, python_bin=python_bin, launchctl_bin=launchctl_bin, probe_timeout=probe_timeout)
    if not rep["ok"]:
        raise InstallError("预检未通过，已中止安装：\n- " + "\n- ".join(f"{c['name']}: {c['detail']}" for c in rep["checks"] if not c["ok"] and not c.get("optional")))
    tdir = Path(plist_dir).expanduser().absolute() if plist_dir else (Path.home() / "Library/LaunchAgents")
    tdir.mkdir(mode=0o755, parents=True, exist_ok=True)
    (Path(rep["state_dir"]) / "logs").mkdir(mode=0o700, parents=True, exist_ok=True)
    ptarget, domain = tdir / PLIST_NAME, f"gui/{os.getuid()}"
    atomic_bytes(ptarget, rep["rendered_plist"].encode("utf-8"), mode=0o600)
    prior = _run_launchctl(launchctl_bin, ["bootout", f"{domain}/{SERVICE_LABEL}"])
    boot = _run_launchctl(launchctl_bin, ["bootstrap", domain, str(ptarget)])
    if boot["returncode"] != 0:
        raise InstallError(f"launchctl bootstrap 启动失败：{boot['stderr'] or boot['stdout']}")
    return {"ok": True, "plist_path": str(ptarget), "domain": domain, "label": SERVICE_LABEL, "prior_bootout": prior, "bootstrap": boot, "check_report": rep}


def uninstall_service(*, plist_dir=None, launchctl_bin=DEFAULT_LAUNCHCTL):
    tdir = Path(plist_dir).expanduser().absolute() if plist_dir else (Path.home() / "Library/LaunchAgents")
    ptarget, domain = tdir / PLIST_NAME, f"gui/{os.getuid()}"
    bos = [_run_launchctl(launchctl_bin, ["bootout", f"{domain}/{SERVICE_LABEL}"])]
    if bos[0]["returncode"] != 0 and ptarget.is_file():
        bos.append(_run_launchctl(launchctl_bin, ["bootout", domain, str(ptarget)]))
    removed = False
    if ptarget.exists() or ptarget.is_symlink():
        ptarget.unlink()
        removed = True
    return {"ok": True, "plist_path": str(ptarget), "removed": removed, "bootout": bos}


def format_check_report(rep):
    lines = [f"dudu-core 安装前检查（配置：{rep['config_path']}｜profile：{rep['profile'] or '(default)'}）"]
    for c in rep["checks"]:
        tag = "PASS" if c["ok"] else ("WARN" if c.get("optional") else "FAIL")
        lines.append(f"[{tag}] {c['name']}: {c['detail']}")
        if c["name"] == "documents_probe":
            if isinstance(bs := c.get("bootstrap"), dict):
                lines.append(f"  bootstrap: {bs['cmd_text']} -> rc={bs['returncode']}")
            lines.extend(f"  bootout[{i}]: {b['cmd_text']} -> rc={b['returncode']}" for i, b in enumerate(c.get("bootout") or (), 1))
    lines.append("结论：全部检查通过，可进行安装。" if rep["ok"] else "结论：检查未通过，请先修复失败项后再安装。")
    return "\n".join(lines)


def main(argv=None, *, stdout=None, stderr=None):
    out, err = stdout or sys.stdout, stderr or sys.stderr
    p = argparse.ArgumentParser(description="pa_for_work（dudu-core）launchd 安装、预检与卸载工具", allow_abbrev=False)
    m = p.add_mutually_exclusive_group(required=True)
    for flag, kw in (("--init", {"action": "store_true"}), ("--seed-roles", {"action": "store_true"}),
                     ("--check", {"action": "store_true"}), ("--render", {"nargs": "?", "const": "-", "default": None}),
                     ("--install", {"action": "store_true"}), ("--uninstall", {"action": "store_true"})):
        m.add_argument(flag, **kw)
    for name, default in (("--config", None), ("--state", None), ("--profile", None), ("--name", None), ("--knowledge", None),
                          ("--projects", None), ("--lead-backend", None),
                          ("--node", None), ("--plist-dir", None), ("--launchctl", DEFAULT_LAUNCHCTL), ("--python", DEFAULT_PYTHON)):
        p.add_argument(name, default=default)
    p.add_argument("--force", action="store_true")
    a = p.parse_args(argv)
    try:
        if a.init:
            res = init_config(
                config_file=a.config, profile=a.profile or "dudu",
                knowledge=a.knowledge or "~/dudu-workspace", projects=a.projects or "~/Projects",
                lead_backend=a.lead_backend, assistant_name=a.name, force=a.force,
            )
            fb = ",".join(res["fallback"]) or "无"
            print(f"已生成初始配置：{res['config_path']}（助手：{res['assistant_name']}｜profile：{res['profile']}｜主理底座：{res['lead_backend']}｜备用：{fb}）", file=out)
            if res["created_dirs"]:
                print(f"已创建目录：{', '.join(res['created_dirs'])}", file=out)
            if res.get("advisory"):
                print(f"建议：{res['advisory']}", file=out)
            print(f"提示：请按自身 CLI 账户支持情况核对 {res['config_path']} 中的 agy / codex / dsh 模型 ID。", file=out)
            print("下一步：1) 可选执行 python3 tools/install.py --seed-roles 预置推荐部门与角色模板；2) 执行 python3 tools/install.py --check 预检；3) 执行 python3 tools/install.py --install 安装服务；4) 执行 dudu pair 生成配对码并在飞书私聊发送 /绑定 <配对码>。", file=out)
            return 0
        if a.seed_roles:
            res = seed_preset_roles(config_file=a.config, state_base=a.state)
            created_desc = "、".join(f"{r['name']}({r['backend']})" for r in res["created"]) or "无（均已存在）"
            skipped_desc = "、".join(res["skipped"]) or "无"
            print(f"角色预置完成：主理={res['lead']['name']}({res['lead']['backend']})｜新建={created_desc}｜跳过已存在={skipped_desc}", file=out)
            print(f"完整角色模板库见：{res['template_dir']}（可按需追加 设计部 / 交际花 等模板）。", file=out)
            return 0
        if a.render is not None:
            node = resolve_node(load_config(a.config), explicit=a.node)
            if not node["ok"]:
                raise InstallError(node["detail"])
            xml_t, _ = render_plist(node_path=node["path"], config_file=a.config, state_base=a.state)
            if a.render == "-":
                out.write(xml_t)
            else:
                tgt = Path(a.render).expanduser().absolute()
                atomic_bytes(tgt, xml_t.encode("utf-8"), mode=0o600)
                print(f"已渲染并校验 plist：{tgt}", file=out)
            return 0
        if a.check:
            rep = run_check(config_file=a.config, state_base=a.state, profile_override=a.profile, knowledge_override=a.knowledge, node_override=a.node, python_bin=a.python, launchctl_bin=a.launchctl)
            print(format_check_report(rep), file=out)
            return 0 if rep["ok"] else 1
        if a.install:
            res = install_service(config_file=a.config, state_base=a.state, profile_override=a.profile, knowledge_override=a.knowledge, node_override=a.node, plist_dir=a.plist_dir, python_bin=a.python, launchctl_bin=a.launchctl)
            print(format_check_report(res["check_report"]), file=out)
            print(f"已安装并启动：{res['plist_path']}", file=out)
            return 0
        res = uninstall_service(plist_dir=a.plist_dir, launchctl_bin=a.launchctl)
        print(f"已卸载 {SERVICE_LABEL}（{'已删除 plist' if res['removed'] else 'plist 不存在'}：{res['plist_path']}）", file=out)
        return 0
    except InstallError as exc:
        print(f"错误：{exc}", file=err)
        return 1


if __name__ == "__main__":
    sys.exit(main())
