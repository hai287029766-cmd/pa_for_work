#!/usr/bin/env python3
"""代码仓纯只读受控查询入口（status / log / diff / show / rev-parse / branch-list / worktree-list）。"""
import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dudu_core.paths import has_forbidden_char  # noqa: E402
from dudu_core.permissions import resolved  # noqa: E402
from dudu_core.worktree import _base_git_env, unsafe_local_git_config  # noqa: E402
from plugins.common import PluginError, scrub_text  # noqa: E402

_ALLOWED_ACTIONS = ("status", "log", "diff", "show", "rev-parse", "branch-list", "worktree-list")
_FORBIDDEN_FLAGS = frozenset({"-c", "--exec-path", "--git-dir", "--work-tree", "--config-env", "--output", "-o"})


def _check_safe_ref(val, label):
    s = str(val or "").strip()
    if not s:
        return ""
    if s.startswith("-") or "\0" in s or has_forbidden_char(s):
        raise PluginError(f"参数 {label} 非法（禁止以 - 开头或含控制字符）：{val!r}")
    if label == "--path" and (".." in s.replace("\\", "/").split("/") or s.startswith("/")):
        raise PluginError(f"参数 --path 非法（仅允许仓库内无穿越相对路径）：{val!r}")
    return s


def _run_git(repo_root, git_args, *, timeout=25):
    git = "/usr/bin/git" if Path("/usr/bin/git").is_file() else (shutil.which("git") or "git")
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_OPTIONAL_LOCKS="0",
        GIT_TERMINAL_PROMPT="0",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_PAGER="cat",
    )
    cmd = [
        git,
        "-c", "core.hooksPath=" + os.devnull,
        "-c", "core.fsmonitor=false",
        "-c", "core.pager=cat",
        "-c", "diff.external=false",
        "-c", "filter.lfs.smudge=",
        "-c", "filter.lfs.clean=",
        "-c", "filter.lfs.process=",
        "-c", "filter.lfs.required=false",
        *git_args,
    ]
    proc = subprocess.run(cmd, cwd=str(repo_root), env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise PluginError(f"git 只读查询失败：{scrub_text(proc.stderr or proc.stdout, limit=300)}")
    return proc.stdout


def run_git_readonly(args):
    action = str(args.action or "").strip().lower()
    if action not in _ALLOWED_ACTIONS:
        raise PluginError(f"不支持的只读动作：{action}（可选：{', '.join(_ALLOWED_ACTIONS)}）")
    raw_repo = str(args.repo or "").strip()
    if not raw_repo or not Path(raw_repo).expanduser().is_dir():
        raise PluginError(f"仓库目录不存在：{raw_repo}")
    repo_p = resolved(Path(raw_repo).expanduser())
    top = _run_git(repo_p, ["rev-parse", "--show-toplevel"]).strip()
    repo_root = resolved(Path(top))
    if unsafe_local_git_config(repo_root, _base_git_env(repo_root)):
        raise PluginError("硬红线拦截：仓库存在未经核准的本地 Git filter 配置，拒绝只读扫描")
    limit = max(1, min(100, int(args.limit or 20)))
    ref = _check_safe_ref(args.ref, "--ref")
    base = _check_safe_ref(args.base, "--base")
    head = _check_safe_ref(args.head, "--head")
    rel_path = _check_safe_ref(args.path, "--path")

    if action == "status":
        out = _run_git(repo_root, ["status", "--short", "--branch"])
    elif action == "log":
        git_cmd = ["log", f"-n{limit}", "--oneline", "--decorate"]
        if ref:
            git_cmd.append(ref)
        if rel_path:
            git_cmd += ["--", rel_path]
        out = _run_git(repo_root, git_cmd)
    elif action == "diff":
        git_cmd = ["diff", "--no-ext-diff", "--no-textconv", "--no-color"]
        if args.stat:
            git_cmd.append("--stat")
        if base and head:
            git_cmd.append(f"{base}..{head}")
        elif ref:
            git_cmd.append(ref)
        if rel_path:
            git_cmd += ["--", rel_path]
        out = _run_git(repo_root, git_cmd)
    elif action == "show":
        target = ref or "HEAD"
        git_cmd = ["show", "--no-ext-diff", "--no-textconv", "--no-color"]
        if args.stat:
            git_cmd.append("--stat")
        git_cmd.append(target)
        if rel_path:
            git_cmd += ["--", rel_path]
        out = _run_git(repo_root, git_cmd)
    elif action == "rev-parse":
        target = ref or "HEAD"
        out = _run_git(repo_root, ["rev-parse", "--verify", "--end-of-options", target])
    elif action == "branch-list":
        out = _run_git(repo_root, ["branch", "--list", "--no-color", "-vv"])
    else:  # worktree-list
        out = _run_git(repo_root, ["worktree", "list", "--porcelain"])

    clipped = out[:16000]
    return {
        "ok": True,
        "action": action,
        "repo": str(repo_root),
        "truncated": len(out) > 16000,
        "output": clipped,
    }


def build_parser():
    p = argparse.ArgumentParser(description="dudu-core 代码仓纯只读受控查询入口", allow_abbrev=False)
    p.add_argument("pos_action", nargs="?", choices=_ALLOWED_ACTIONS, help="只读动作")
    p.add_argument("--action", "-a", default="", choices=("", *_ALLOWED_ACTIONS))
    p.add_argument("--repo", required=True, help="本地仓库或工作树路径")
    p.add_argument("--ref", default="", help="分支/提交/标签")
    p.add_argument("--base", default="", help="diff 起始引用")
    p.add_argument("--head", default="", help="diff 结束引用")
    p.add_argument("--path", default="", help="限定相对路径")
    p.add_argument("--limit", type=int, default=20, help="log 条数（1–100）")
    p.add_argument("--stat", action="store_true", help="仅输出统计")
    p.add_argument("--json", action="store_true", dest="as_json")
    return p


def main(argv=None):
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        for tok in raw_argv:
            fn = str(tok or "").strip().split("=", 1)[0]
            if fn in _FORBIDDEN_FLAGS:
                raise PluginError(f"硬红线拦截：git-readonly 禁止参数 {fn}")
        _value_flags = frozenset({"--ref", "--base", "--head", "--path", "--repo"})
        for i, tok in enumerate(raw_argv):
            if tok in _value_flags and i + 1 < len(raw_argv):
                nxt = str(raw_argv[i + 1] or "")
                if nxt.startswith("-"):
                    raise PluginError(f"参数 {tok} 非法（禁止以 - 开头）：{nxt!r}")
        args = build_parser().parse_args(raw_argv)
        if args.action and args.pos_action and args.action != args.pos_action:
            raise PluginError(f"位置动作（{args.pos_action}）与 --action（{args.action}）冲突")
        args.action = args.action or args.pos_action or ""
        if not args.action:
            raise PluginError(f"必须指定只读动作（{', '.join(_ALLOWED_ACTIONS)}）")
        res = run_git_readonly(args)
    except Exception as exc:
        print(scrub_text(f"git 只读查询失败：{exc}"), file=sys.stderr)
        return 1
    if args.as_json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(res["output"], end="" if res["output"].endswith("\n") else "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
