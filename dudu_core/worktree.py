"""任务会话独立 git worktree 准备、安全检查、本地提交收集与无提交清理（S3）。"""
import logging
import os
import re
import shutil
import subprocess
from pathlib import Path

from .config import config_path, projects_dir
from .paths import ROOT, state_dir
from .permissions import resolved

PROTECTED_PARTS = frozenset({".git", ".claude", ".codex", ".agents", ".aws", ".mcp.json"})
SAFE_LFS_KEYS = frozenset({"filter.lfs.smudge", "filter.lfs.clean", "filter.lfs.process", "filter.lfs.required"})
SAFE_LFS_CMD = re.compile(r"^git-lfs\s+(?:smudge|clean|filter-process)(?:\s+--skip)?(?:\s+--\s+%f)?$")
NO_LFS_ARGS = ("-c", "filter.lfs.process=", "-c", "filter.lfs.clean=", "-c", "filter.lfs.smudge=", "-c", "filter.lfs.required=false")


def _run_git(cwd, *args, env=None, checked=True):
    git = "/usr/bin/git" if Path("/usr/bin/git").is_file() else (shutil.which("git") or "git")
    cmd = [git, "-c", "core.hooksPath=" + os.devnull, "-c", "core.fsmonitor=false", "-c", "commit.gpgSign=false", "-c", "submodule.recurse=false", *NO_LFS_ARGS, *args]
    return subprocess.run(cmd, cwd=str(cwd), env=env, check=checked, capture_output=True, timeout=30)


def _base_git_env(cwd):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") or k.startswith(("GIT_AUTHOR_", "GIT_COMMITTER_"))}
    env.update(GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1")
    for field, fb in (("name", "dudu-core"), ("email", "dudu-core@local")):
        r = _run_git(cwd, "config", "--get", "user." + field, env=env, checked=False)
        chosen = (r.stdout.decode("utf-8", "replace").strip() if r.returncode == 0 else "") or fb
        env.setdefault(f"GIT_AUTHOR_{field.upper()}", chosen)
        env.setdefault(f"GIT_COMMITTER_{field.upper()}", chosen)
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    return env


def unsafe_local_git_config(repo_root, env):
    res = _run_git(repo_root, "config", "--local", "-z", "--get-regexp", r"^filter\.", env=env, checked=False)
    if res.returncode not in (0, 1):
        return True
    for raw in res.stdout.decode("utf-8", "replace").split("\0"):
        if not raw:
            continue
        k, _, val = raw.partition("\n")
        v = val.strip()
        if "\n" in val or k not in SAFE_LFS_KEYS or (k == "filter.lfs.required" and v.lower() not in ("true", "false")) or (k != "filter.lfs.required" and v and not SAFE_LFS_CMD.fullmatch(v)):
            return True
    return False


def prepare_worktree(repo_path, task_id, *, cfg=None, state_base=None, config_override=None):
    if not isinstance(repo_path, str) or not repo_path.strip() or "\0" in repo_path:
        raise ValueError("仓库路径无效")
    target = Path(repo_path.strip()).expanduser()
    if not target.is_dir():
        raise ValueError(f"仓库目录不存在：{repo_path}")
    real_t = resolved(target)
    if real_t.is_relative_to(resolved(state_dir(state_base))) or real_t.is_relative_to(resolved(config_path(config_override).parent)):
        raise ValueError("不能对内核状态或配置目录创建工作树")
    env = _base_git_env(real_t)
    top = _run_git(real_t, "rev-parse", "--show-toplevel", env=env, checked=False)
    if top.returncode != 0:
        raise ValueError(f"指定目录不是有效的 git 仓库：{repo_path}")
    repo_root = resolved(os.fsdecode(top.stdout.rstrip(b"\n")))
    if unsafe_local_git_config(repo_root, env):
        raise ValueError("仓库存在未经核准的本地 Git filter 配置")
    head = _run_git(repo_root, "rev-parse", "--verify", "--end-of-options", "HEAD^{commit}", env=env, checked=False)
    if head.returncode != 0:
        raise ValueError("目标仓库尚未有有效提交（HEAD 不存在），无法创建 worktree")
    base_sha = head.stdout.decode("utf-8", "replace").strip()
    sym = _run_git(repo_root, "rev-parse", "--symbolic-full-name", "--verify", "HEAD", env=env, checked=False)
    base_branch = sym.stdout.decode("utf-8", "replace").strip().removeprefix("refs/heads/") if (sym.returncode == 0 and sym.stdout.startswith(b"refs/heads/")) else None

    cand = resolved(projects_dir(cfg) / ".dudu-worktrees")
    parent = cand if (not cand.is_relative_to(repo_root) and not repo_root.is_relative_to(cand)) else resolved(Path(f"/private/tmp/dudu-worktrees-{os.getuid()}"))
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tree = parent / task_id
    if tree.exists() or tree.is_symlink() or resolved(tree) != tree:
        raise ValueError(f"工作树路径已占用或存在符号链接：{tree}")
    branch = f"dudu/{task_id}"
    add = _run_git(repo_root, "worktree", "add", "-b", branch, str(tree), base_sha, env=env, checked=False)
    if add.returncode != 0:
        raise ValueError(f"创建 worktree 失败：{add.stderr.decode('utf-8', 'replace').strip() or 'git worktree add 失败'}")
    return {"repo_root": str(repo_root), "worktree": str(tree), "branch": branch, "base_sha": base_sha, "base_branch": base_branch}


def _path_safe(tree, relative, *, repo_root, state_base=None, config_override=None):
    if "\n" in relative or "\r" in relative or (cand := tree / relative).is_symlink():
        return False
    try:
        real = cand.resolve()
    except OSError:
        return False
    forbidden = [resolved(state_dir(state_base)), resolved(config_path(config_override).parent), *([resolved(ROOT)] if resolved(repo_root) != resolved(ROOT) else ())]
    if not real.is_relative_to(tree) or any(real.is_relative_to(r) for r in forbidden):
        return False
    return not any(p in PROTECTED_PARTS or p == ".env" or p.startswith(".env.") for p in cand.relative_to(tree).parts)


def collect_worktree(info, *, commit_message=None, allow_commit=True, state_base=None, config_override=None):
    tree, branch, base_sha, repo_root = Path(info["worktree"]), info["branch"], info["base_sha"], info["repo_root"]
    if not tree.is_dir() or tree.is_symlink() or resolved(tree) != tree:
        raise ValueError("工作树不存在或路径异常")
    env = _base_git_env(tree)
    sym = _run_git(tree, "symbolic-ref", "HEAD", env=env, checked=False)
    if sym.returncode != 0 or sym.stdout.decode("utf-8", "replace").strip() != f"refs/heads/{branch}":
        raise ValueError("工作树分支已改变，拒绝提交")
    res = _run_git(tree, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--no-renames", "--ignore-submodules=none", env=env)
    dirty = {os.fsdecode(f[3:]): f[:2].decode("ascii", "replace") for f in res.stdout.split(b"\0") if f}
    if any(not _path_safe(tree, rel, repo_root=repo_root, state_base=state_base, config_override=config_override) for rel in dirty):
        raise ValueError("改动涉及受保护路径或符号链接")
    if dirty and allow_commit:
        _run_git(tree, "--literal-pathspecs", "add", "-A", "--", ".", env=env)
        _run_git(tree, "commit", "-m", (commit_message or f"dudu 任务提交（{branch}）").strip(), env=env)
    head_sha = _run_git(tree, "rev-parse", "HEAD", env=env).stdout.decode("utf-8", "replace").strip()
    commits = [ln.strip() for ln in _run_git(tree, "rev-list", "--reverse", f"{base_sha}..{head_sha}", env=env).stdout.decode("utf-8", "replace").splitlines() if ln.strip()]
    diff_stat = _run_git(tree, "diff", "--stat", "--no-ext-diff", f"{base_sha}..{head_sha}", env=env).stdout.decode("utf-8", "replace").strip()
    return {"branch": branch, "worktree": str(tree), "base_sha": base_sha, "head": head_sha, "commit": head_sha if commits else None, "commits": commits, "diff_stat": diff_stat}


def remove_worktree(repo_root, worktree_path, *, branch=None):
    if not worktree_path:
        return False
    tree = Path(worktree_path)
    try:
        if repo_root and Path(repo_root).is_dir():
            env = _base_git_env(repo_root)
            _run_git(repo_root, "worktree", "remove", "--force", str(tree), env=env, checked=False)
            _run_git(repo_root, "worktree", "prune", env=env, checked=False)
            if branch and str(branch).startswith("dudu/"):
                _run_git(repo_root, "branch", "-D", str(branch), env=env, checked=False)
        if tree.exists():
            shutil.rmtree(tree, ignore_errors=True)
        return True
    except (OSError, subprocess.SubprocessError) as exc:
        logging.warning("清理临时 worktree 失败（%s）：%s", worktree_path, exc)
        return False
