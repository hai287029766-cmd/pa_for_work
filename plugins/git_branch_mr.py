#!/usr/bin/env python3
"""代码仓受控分支提交、推送非保护特性分支与开/更新 MR 入口（commit / push / mr-create / mr-update）。

硬红线：
1. 硬排除内核自身仓库（dudu-core / pa_for_work / authz.kernel_repos）。
2. 硬禁 --force / --force-with-lease / +refspec / 直推或提交保护分支（含动态 origin/HEAD）。
3. 硬禁自动 merge / approve / state_event=merge。
4. push 前强制校验异底座独立只读审查任务记录（status=done、非作者、含 HEAD SHA、异底座）。
5. MR 创建/更新幂等执行并强制读回核验（readback_verified=True）。
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dudu_core.authz import _parse_remote_slug, resolve_git_repo_identity  # noqa: E402
from dudu_core.paths import append_jsonl, has_forbidden_char, read_jsonl, state_dir  # noqa: E402
from dudu_core.permissions import resolved  # noqa: E402
from dudu_core.roles import RoleStore  # noqa: E402
from dudu_core.tasks import TaskStore  # noqa: E402
from dudu_core.worktree import _base_git_env, _path_safe, unsafe_local_git_config  # noqa: E402
from plugins.common import PluginError, gitlab_api_json, load_plugin_config, scrub_text  # noqa: E402

_ALLOWED_ACTIONS = ("commit", "push", "mr-create", "mr-update")
_PROTECTED_EXACT = frozenset({
    "main", "master", "develop", "development", "verify", "production", "prod", "staging", "head", "release",
})
_PROTECTED_PREFIXES = ("release/", "hotfix/")
_FORBIDDEN_RAW_FLAGS = frozenset({
    "--force", "-f", "--force-with-lease", "--force-if-includes", "--delete", "-d",
    "--mirror", "--all", "--tags", "--merge", "--auto-merge", "--state-event",
    "--approve", "--remove-source-branch", "--squash-before-merge",
})
_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]{1,120}$")
_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_BLOCK_UNRESOLVED_RE = re.compile(
    r"(阻断未解决|存在阻断|阻断(?:项|数)?\s*[:：]?\s*[1-9]\d*|[1-9]\d*\s*[个处项]\s*阻断|"
    r"未通过|不通过|不(?:予|能|可|得|宜|准|建议)?放行|不要放行|无法放行|禁止放行|未(?:获)?放行|拒绝放行|不可批准|"
    r"严禁合入|驳回|暂缓|有条件放行|修复后(?:再)?放行|NOT\s+APPROVED|NOT\s+LGTM|NO\s+LGTM|"
    r"DO\s+NOT\s+MERGE|REQUEST_CHANGES|\bBLOCKED\b)",
    re.I,
)
_PASS_MARKER_RE = re.compile(r"(0\s*阻断|零阻断|无阻断|放行|审核通过|评审通过|审查通过|APPROVED|LGTM)", re.I)
_VALUE_SKIP_FLAGS = frozenset({"-m", "--message", "--title", "--description", "--repo", "--gitlab-repo"})


def _reject_forbidden_argv(argv):
    skip_next = False
    for tok in argv:
        if skip_next:
            skip_next = False
            continue
        raw_s = str(tok or "").strip()
        low = raw_s.lower()
        fn = low.split("=", 1)[0]
        if fn in _FORBIDDEN_RAW_FLAGS or (raw_s.startswith("-") and ("force" in fn or fn.endswith("merge"))):
            raise PluginError(f"硬红线拦截：git-branch-mr 禁止强推、删分支或自动合并参数：{tok}")
        if fn in _VALUE_SKIP_FLAGS and "=" not in raw_s:
            skip_next = True
            continue
        if low in ("merge", "auto-merge", "force-push"):
            raise PluginError(f"硬红线拦截：git-branch-mr 禁止动作：{tok}")


def _run_git(cwd, *args, env=None, checked=True, timeout=45):
    git = "/usr/bin/git" if Path("/usr/bin/git").is_file() else (shutil.which("git") or "git")
    cmd = [
        git,
        "-c", "core.hooksPath=" + os.devnull,
        "-c", "core.fsmonitor=false",
        "-c", "commit.gpgSign=false",
        "-c", "submodule.recurse=false",
        "-c", "filter.lfs.smudge=",
        "-c", "filter.lfs.clean=",
        "-c", "filter.lfs.process=",
        "-c", "filter.lfs.required=false",
        *args,
    ]
    proc = subprocess.run(cmd, cwd=str(cwd), env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    if checked and proc.returncode != 0:
        raise PluginError(f"git 操作失败：{scrub_text(proc.stderr or proc.stdout, limit=400)}")
    return proc


def _validate_branch_name(raw, *, allow_protected=False, default_branch=""):
    b = str(raw or "").strip()
    if not b or b.startswith("+") or b.startswith("-") or b.endswith("/") or ".." in b or "//" in b or not _BRANCH_RE.fullmatch(b):
        raise PluginError(f"分支名无效或包含非法字符（严禁 + 强推前缀）：{raw!r}")
    if b.lower().startswith("refs/heads/"):
        b = b[len("refs/heads/"):]
    if b.lower().startswith("refs/"):
        raise PluginError(f"分支名禁止以 refs/ 开头：{raw!r}")
    low = b.lower()
    if not allow_protected:
        if low in _PROTECTED_EXACT or any(low.startswith(p) for p in _PROTECTED_PREFIXES) or (default_branch and low == default_branch.lower()):
            raise PluginError(f"硬红线拦截：禁止直接操作或推送保护分支「{b}」，请使用隔离特性分支")
    return b


def _origin_default_branch(repo_root, env):
    p = _run_git(repo_root, "symbolic-ref", "--short", "refs/remotes/origin/HEAD", env=env, checked=False)
    if p.returncode == 0 and p.stdout.strip():
        return p.stdout.strip().removeprefix("origin/")
    return ""


def _resolve_authorized_repo(raw_repo, *, cfg, state_base=None, config_override=None):
    ident = resolve_git_repo_identity(raw_repo, cfg=cfg, state_base=state_base, config_override=config_override)
    if ident["is_kernel_repo"]:
        raise PluginError(f"硬红线拦截：git-branch-mr 禁止修改内核自身仓库（{raw_repo}）")
    if not ident["is_local"] or not ident["worktree_root"]:
        raise PluginError(f"仓库本地目录不存在或不是有效 git 工作树：{raw_repo}")
    return ident


def _current_branch(repo_root, env):
    p = _run_git(repo_root, "symbolic-ref", "--short", "HEAD", env=env, checked=False)
    if p.returncode != 0 or not p.stdout.strip():
        raise PluginError("当前处于游离 HEAD（detached HEAD），请先切换到隔离特性分支")
    return p.stdout.strip()


def _verify_cross_backend_review(*, review_task_id, head_sha, repo_root="", author_task_id="", state_base=None, caller_role=""):
    del caller_role  # 严禁回退角色默认底座冒充作者底座
    rtid = str(review_task_id or "").strip()
    if not rtid:
        raise PluginError("推前独审校验失败：push 必须提供 --review-task-id（异底座独立只读审查任务编号）")
    if not _SHA_RE.fullmatch(head_sha):
        raise PluginError(f"HEAD SHA 无效：{head_sha!r}")
    tstore = TaskStore(state_base)
    rev_task = tstore.get(rtid)
    if rev_task is None:
        raise PluginError(f"推前独审校验失败：未找到审查任务记录 {rtid}")
    if rev_task.get("status") != "done":
        raise PluginError(f"推前独审校验失败：审查任务 {rtid} 尚未完成（当前状态：{rev_task.get('status')}）")
    if author_task_id and rtid == str(author_task_id).strip():
        raise PluginError("推前独审校验失败：审查任务不能与作者实现任务相同")
    if rev_task.get("commit") or rev_task.get("commits") or rev_task.get("worktree"):
        raise PluginError(f"推前独审校验失败：任务 {rtid} 绑定了可写工作树或产生了提交，不能充当独立只读审查")
    if rev_task.get("repo") and repo_root:
        if resolved(rev_task["repo"]) != resolved(repo_root):
            raise PluginError(f"推前独审校验失败：审查任务 {rtid} 绑定仓库与当前待推仓库不一致")

    res_txt = str(rev_task.get("result") or "").strip()
    if not res_txt:
        raise PluginError(f"推前独审校验失败：审查任务 {rtid} 结论为空")

    # 仅校验审查结论自身是否明确引用当前待推 SHA（至少前 12 位，含十六进制词边界）
    sha_low = head_sha.lower()
    sha_match = re.search(rf"(?<![0-9a-f]){re.escape(sha_low[:12])}[0-9a-f]*(?![0-9a-f])", res_txt.lower())
    if sha_match is None or not sha_low.startswith(sha_match.group(0)):
        raise PluginError(f"推前独审校验失败：审查任务 {rtid} 结论中未准确引用当前待推 SHA（{sha_low[:12]}）")

    # 先拒绝任何未解除阻断/不通过/驳回/暂缓字样，再要求明确命中放行标记
    if _BLOCK_UNRESOLVED_RE.search(res_txt):
        raise PluginError(f"推前独审校验失败：审查任务 {rtid} 结论含未解除阻断/不通过/驳回标记")
    if not _PASS_MARKER_RE.search(res_txt):
        raise PluginError(f"推前独审校验失败：审查任务 {rtid} 结论缺少明确放行标记（如 0 阻断 / 放行 / 审查通过）")

    # 确定作者底座：收集所有产生该 HEAD SHA 的任务与受控 commit 记账记录；显式 --author-task-id 须确实绑定 head_sha
    sha_backends = set()
    author_backend = ""
    for cand in tstore.list_tasks(statuses=("done", "running", "failed", "cancelled")):
        if cand.get("id") == rtid:
            continue
        c_shas = {str(cand.get("commit") or "").lower(), *(str(c).lower() for c in (cand.get("commits") or ()))}
        c_shas.discard("")
        if sha_low in c_shas:
            cb = str(cand.get("backend") or "").strip().lower()
            if cb:
                sha_backends.add(cb)
                if not author_backend:
                    author_backend = cb
    if state_base is not None or os.environ.get("DUDU_STATE"):
        for row in read_jsonl(state_dir(state_base) / "git_branch_mr_commits.jsonl"):
            if str(row.get("commit_sha") or "").lower() == sha_low and str(row.get("author_backend") or "").strip():
                ab = str(row["author_backend"]).strip().lower()
                sha_backends.add(ab)
                if not author_backend:
                    author_backend = ab
    if author_task_id:
        atask = tstore.get(str(author_task_id).strip())
        if atask is None:
            raise PluginError(f"推前独审校验失败：未找到作者任务 {author_task_id}")
        a_shas = {str(atask.get("commit") or "").lower(), *(str(c).lower() for c in (atask.get("commits") or ()))}
        a_shas.discard("")
        if sha_low not in a_shas:
            raise PluginError(f"推前独审校验失败：作者任务 {author_task_id} 的提交记录不包含当前待推 SHA（{sha_low[:12]}）")
        ab = str(atask.get("backend") or "").strip().lower()
        if ab:
            sha_backends.add(ab)
            author_backend = ab
    if not sha_backends:
        raise PluginError("推前独审校验失败：无法确认作者底座（请传绑定了当前 SHA 的 --author-task-id 或通过受控 commit 记账）")

    rev_backend = str(rev_task.get("backend") or "").strip().lower()
    if not rev_backend or rev_backend in sha_backends:
        raise PluginError(f"推前独审校验失败：审查底座（{rev_backend or '未知'}）与作者底座集合（{', '.join(sorted(sha_backends))}）重叠，必须使用异底座独立审查")
    return {
        "review_task_id": rtid,
        "review_backend": rev_backend,
        "author_backend": author_backend,
        "head_sha": head_sha,
    }


def _resolve_gitlab_project(raw_gitlab_repo, repo_ident):
    origin_slug = repo_ident.get("remote_slug") or ""
    if not origin_slug:
        raise PluginError("硬红线拦截：本地仓库缺少有效的 origin 远端地址，拒绝执行 MR 操作")
    explicit = str(raw_gitlab_repo or "").strip().strip("/")
    if explicit.lower().endswith(".git"):
        explicit = explicit[:-4]
    if explicit and explicit.casefold() != origin_slug.casefold():
        raise PluginError(f"硬红线拦截：--gitlab-repo（{explicit}）与本地仓库 origin（{origin_slug}）不一致，拒绝跨仓操作")
    slug = explicit or origin_slug
    if not slug or "/" not in slug or ".." in slug.split("/"):
        raise PluginError(f"无法解析合法的 GitLab 仓库路径（group/project）：{slug!r}")
    return slug


def _fetch_mr_readback(cfg, slug, iid, opener=None):
    enc = quote(slug, safe="")
    mr, _ = gitlab_api_json(cfg, f"/api/v4/projects/{enc}/merge_requests/{int(iid)}", method="GET", opener=opener, timeout=15)
    if not isinstance(mr, dict) or not mr.get("iid"):
        raise PluginError(f"MR 读回失败：{slug} !{iid}")
    return mr


def run_git_branch_mr(args, *, cfg=None, opener=None):
    in_kernel = os.environ.get("DUDU_KERNEL_PROXIED") == "1" or ("DUDU_CALLER_ROLE" in os.environ)
    if in_kernel and (args.config or args.state_dir or args.caller_role):
        raise PluginError("硬红线拦截：内核代理调用禁止通过命令行覆盖 --config / --state-dir / --caller-role")
    eff_cfg_path = os.environ.get("DUDU_CONFIG") if in_kernel else args.config
    cfg = cfg if isinstance(cfg, dict) else load_plugin_config(eff_cfg_path)
    sbase = state_dir((os.environ.get("DUDU_STATE") if in_kernel else args.state_dir) or os.environ.get("DUDU_STATE") or None)
    caller_role = str((os.environ.get("DUDU_CALLER_ROLE") if in_kernel else args.caller_role) or os.environ.get("DUDU_CALLER_ROLE") or "").strip()
    action = str(args.action or "").strip().lower()
    if action not in _ALLOWED_ACTIONS:
        raise PluginError(f"不支持的动作：{action}（可选：{', '.join(_ALLOWED_ACTIONS)}）")

    ident = _resolve_authorized_repo(args.repo, cfg=cfg, state_base=sbase, config_override=eff_cfg_path)
    repo_root = Path(ident["worktree_root"])
    env = _base_git_env(repo_root)
    if unsafe_local_git_config(repo_root, env):
        raise PluginError("硬红线拦截：仓库存在未经核准的本地 Git filter 配置")
    def_branch = _origin_default_branch(repo_root, env)

    if action == "commit":
        msg = str(args.message or "").strip()
        if not msg or has_forbidden_char(msg, allow_ws=True):
            raise PluginError("提交说明（--message）不能为空且不含非法控制字符")
        create_b = str(args.create_branch or "").strip()
        if create_b:
            branch = _validate_branch_name(create_b, default_branch=def_branch)
        else:
            branch = _validate_branch_name(_current_branch(repo_root, env), default_branch=def_branch)
        res = _run_git(repo_root, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--no-renames", env=env)
        dirty = [os.fsdecode(f[3:]) for f in res.stdout.split("\0") if f]
        if not dirty:
            raise PluginError("工作树无待提交改动")
        for rel in dirty:
            if not _path_safe(repo_root, rel, repo_root=ident["canonical_repo_root"] or str(repo_root), state_base=sbase, config_override=eff_cfg_path):
                raise PluginError(f"硬红线拦截：改动包含受保护路径或符号链接：{rel}")
        if args.dry_run:
            return {"ok": True, "dry_run": True, "action": "commit", "repo": str(repo_root), "branch": branch, "files": dirty[:50]}
        if create_b:
            _run_git(repo_root, "checkout", "-b", branch, env=env)
        _run_git(repo_root, "--literal-pathspecs", "add", "-A", "--", ".", env=env)
        _run_git(repo_root, "commit", "-m", msg, env=env)
        sha = _run_git(repo_root, "rev-parse", "HEAD", env=env).stdout.strip()
        caller_tid = str(os.environ.get("DUDU_CALLER_TASK_ID") or "").strip()
        c_backend = ""
        if caller_tid:
            ct = TaskStore(sbase).get(caller_tid)
            c_backend = str((ct or {}).get("backend") or "").strip().lower()
        if not c_backend and caller_role and caller_role != "user":
            cr = RoleStore(sbase).get_role(caller_role)
            c_backend = str((cr or {}).get("backend") or "").strip().lower()
        if c_backend:
            append_jsonl(
                sbase / "git_branch_mr_commits.jsonl",
                {
                    "commit_sha": sha.lower(),
                    "repo": str(ident["canonical_repo_root"] or repo_root),
                    "branch": branch,
                    "caller_role": caller_role,
                    "task_id": caller_tid,
                    "author_backend": c_backend,
                    "time": time.time(),
                },
            )
        return {"ok": True, "action": "commit", "repo": str(repo_root), "branch": branch, "commit_sha": sha, "files_count": len(dirty)}

    if action == "push":
        raw_b = str(args.branch or "").strip() or _current_branch(repo_root, env)
        branch = _validate_branch_name(raw_b, default_branch=def_branch)
        head_sha = _run_git(repo_root, "rev-parse", "--verify", "--end-of-options", f"refs/heads/{branch}^{{commit}}", env=env).stdout.strip()
        review_info = _verify_cross_backend_review(
            review_task_id=args.review_task_id, head_sha=head_sha,
            repo_root=str(ident["canonical_repo_root"] or repo_root),
            author_task_id=args.author_task_id, state_base=sbase, caller_role=caller_role,
        )
        remote = str(args.remote or "origin").strip()
        if remote != "origin":
            raise PluginError("受控推送仅允许推送至 origin 远端")
        if args.dry_run:
            return {"ok": True, "dry_run": True, "action": "push", "repo": str(repo_root), "branch": branch, "head_sha": head_sha, "review": review_info}
        _run_git(repo_root, "push", "origin", "--", f"refs/heads/{branch}:refs/heads/{branch}", env=env, timeout=60)
        return {"ok": True, "action": "push", "repo": str(repo_root), "branch": branch, "head_sha": head_sha, "review": review_info}

    # mr-create / mr-update
    slug = _resolve_gitlab_project(args.gitlab_repo, ident)
    enc = quote(slug, safe="")
    if action == "mr-create":
        src_b = _validate_branch_name(args.source_branch or _current_branch(repo_root, env), default_branch=def_branch)
        tgt_b = _validate_branch_name(args.target_branch or def_branch or "main", allow_protected=True)
        if src_b == tgt_b:
            raise PluginError("源分支与目标分支不能相同")
        title = str(args.title or "").strip()
        if not title:
            raise PluginError("创建 MR 必须提供 --title")
        if args.draft and not title.lower().startswith(("draft:", "wip:")):
            title = f"Draft: {title}"
        desc = str(args.description or "").strip()
        if args.dry_run:
            return {"ok": True, "dry_run": True, "action": "mr-create", "gitlab_repo": slug, "source_branch": src_b, "target_branch": tgt_b, "title": title, "readback_verified": False}
        existing, _ = gitlab_api_json(
            cfg,
            f"/api/v4/projects/{enc}/merge_requests?state=opened&source_branch={quote(src_b, safe='')}&target_branch={quote(tgt_b, safe='')}",
            method="GET", opener=opener, timeout=15,
        )
        if isinstance(existing, list) and existing:
            ex_iid = existing[0].get("iid") if isinstance(existing[0], dict) else None
            if not ex_iid:
                raise PluginError("查询既有 MR 缺少有效 iid，无法完成读回核验")
            mr = _fetch_mr_readback(cfg, slug, ex_iid, opener=opener)
            return {"ok": True, "action": "mr-create", "already_exists": True, "gitlab_repo": slug, "iid": mr["iid"], "web_url": mr.get("web_url"), "state": mr.get("state"), "source_branch": mr.get("source_branch"), "target_branch": mr.get("target_branch"), "readback_verified": True}
        created, _ = gitlab_api_json(
            cfg,
            f"/api/v4/projects/{enc}/merge_requests",
            method="POST",
            body={"source_branch": src_b, "target_branch": tgt_b, "title": title, "description": desc, "remove_source_branch": False},
            opener=opener, timeout=15,
        )
        if not isinstance(created, dict) or not created.get("iid"):
            raise PluginError("创建 MR 未返回有效 iid，无法完成读回核验")
        mr = _fetch_mr_readback(cfg, slug, created["iid"], opener=opener)
        return {"ok": True, "action": "mr-create", "already_exists": False, "gitlab_repo": slug, "iid": mr["iid"], "web_url": mr.get("web_url"), "state": mr.get("state"), "source_branch": mr.get("source_branch"), "target_branch": mr.get("target_branch"), "readback_verified": True}

    # mr-update
    iid = str(args.iid or "").strip()
    if not iid.isdigit():
        raise PluginError("更新 MR 必须提供纯数字 --iid")
    body = {}
    if args.title:
        title = str(args.title).strip()
        if args.draft and not title.lower().startswith(("draft:", "wip:")):
            title = f"Draft: {title}"
        body["title"] = title
    if args.description is not None and args.description != "":
        body["description"] = str(args.description)
    if args.target_branch:
        body["target_branch"] = _validate_branch_name(args.target_branch, allow_protected=True)
    if not body:
        raise PluginError("更新 MR 至少需要提供 --title、--description 或 --target-branch 之一")
    if args.dry_run:
        return {"ok": True, "dry_run": True, "action": "mr-update", "gitlab_repo": slug, "iid": int(iid), "updates": sorted(body), "readback_verified": False}
    gitlab_api_json(cfg, f"/api/v4/projects/{enc}/merge_requests/{int(iid)}", method="PUT", body=body, opener=opener, timeout=15)
    mr = _fetch_mr_readback(cfg, slug, int(iid), opener=opener)
    return {"ok": True, "action": "mr-update", "gitlab_repo": slug, "iid": mr["iid"], "web_url": mr.get("web_url"), "state": mr.get("state"), "title": mr.get("title"), "readback_verified": True}


def build_parser():
    p = argparse.ArgumentParser(description="dudu-core 代码仓受控提交、推分支与开/更新 MR 入口", allow_abbrev=False)
    p.add_argument("pos_action", nargs="?", choices=_ALLOWED_ACTIONS, help="动作")
    p.add_argument("--action", "-a", default="", choices=("", *_ALLOWED_ACTIONS))
    p.add_argument("--repo", required=True, help="本地仓库或隔离工作树路径")
    p.add_argument("--create-branch", default="", dest="create_branch", help="commit 前新建并切到隔离特性分支")
    p.add_argument("--branch", default="", help="push 目标特性分支")
    p.add_argument("--remote", default="origin", help="远端名（仅允许 origin）")
    p.add_argument("--message", "-m", default="", help="commit 提交说明")
    p.add_argument("--review-task-id", default="", dest="review_task_id", help="push 必传：异底座独立审查任务 ID")
    p.add_argument("--author-task-id", default="", dest="author_task_id", help="可选：作者实现任务 ID")
    p.add_argument("--caller-role", default="", dest="caller_role", help="内部注入：调用方角色")
    p.add_argument("--state-dir", default="", dest="state_dir", help="内部注入：状态目录")
    p.add_argument("--gitlab-repo", default="", dest="gitlab_repo", help="GitLab 仓库路径（group/project，须与 origin 一致）")
    p.add_argument("--source-branch", default="", dest="source_branch", help="MR 源特性分支")
    p.add_argument("--target-branch", default="", dest="target_branch", help="MR 目标分支")
    p.add_argument("--iid", default="", help="mr-update 的 MR 编号")
    p.add_argument("--title", default="", help="MR 标题")
    p.add_argument("--description", default="", help="MR 描述")
    p.add_argument("--draft", action="store_true", help="创建/标记 Draft MR")
    p.add_argument("--dry-run", action="store_true", dest="dry_run")
    p.add_argument("--config", default=None)
    p.add_argument("--json", action="store_true", dest="as_json")
    return p


def main(argv=None):
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        _reject_forbidden_argv(raw_argv)
        args = build_parser().parse_args(raw_argv)
        if args.action and args.pos_action and args.action != args.pos_action:
            raise PluginError(f"位置动作（{args.pos_action}）与 --action（{args.action}）冲突")
        args.action = args.action or args.pos_action or ""
        if not args.action:
            raise PluginError(f"必须指定动作（{', '.join(_ALLOWED_ACTIONS)}）")
        out = run_git_branch_mr(args)
    except Exception as exc:
        print(scrub_text(f"git 分支/MR 操作失败：{exc}"), file=sys.stderr)
        return 1
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
