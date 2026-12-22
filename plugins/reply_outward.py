#!/usr/bin/env python3
"""外发回帖插件工具：gitlab-reply 与 meego-reply，配合 tools.json outward 与 R9 按类长期授权。"""
import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plugins.common import (  # noqa: E402
    PluginError, gitlab_api_json, gitlab_base_url, load_plugin_config, scrub_text,
)
from plugins.triage_meego import MeegleCLI, meego_item_url  # noqa: E402

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+$")
_SPACE_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_DIGITS_RE = re.compile(r"^[0-9]+$")
MAX_BODY_CHARS = 4000


def _validate_body(raw):
    body = str(raw or "").strip()
    if not body:
        raise PluginError("回复正文（--body）不能为空")
    if "\0" in body:
        raise PluginError("回复正文包含非法空字节")
    if len(body) > MAX_BODY_CHARS:
        raise PluginError(f"回复正文超过上限（最多 {MAX_BODY_CHARS} 字）")
    return body


def _validate_repo(raw):
    repo = str(raw or "").strip().strip("/")
    if not _REPO_RE.fullmatch(repo) or set(repo.split("/")) & {".", ".."}:
        raise PluginError(f"GitLab 仓库路径无效（须形如 group/project，不允许 ..）：{raw!r}")
    return repo


def _validate_digits(raw, label):
    val = str(raw or "").strip()
    if not _DIGITS_RE.fullmatch(val):
        raise PluginError(f"{label} 必须为纯数字：{raw!r}")
    return val


def _validate_space(raw):
    space = str(raw or "").strip()
    if not _SPACE_RE.fullmatch(space):
        raise PluginError(f"Meego 空间标识无效：{raw!r}")
    return space


def run_gitlab_reply(*, repo, iid, body, dry_run=False, config_path=None, opener=None):
    clean_repo = _validate_repo(repo)
    clean_iid = _validate_digits(iid, "MR 编号（--iid）")
    clean_body = _validate_body(body)
    cfg = load_plugin_config(config_path)
    base = gitlab_base_url(cfg)
    mr_url = f"{base}/{quote(clean_repo, safe='/')}/-/merge_requests/{clean_iid}" if base else ""
    api_path = f"/api/v4/projects/{quote(clean_repo, safe='')}/merge_requests/{clean_iid}/notes"
    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "target": "gitlab",
            "repo": clean_repo,
            "iid": clean_iid,
            "api_path": api_path,
            "url": mr_url,
            "body": clean_body,
        }
    resp, _ = gitlab_api_json(cfg, api_path, method="POST", body={"body": clean_body}, opener=opener, timeout=15)
    note_id = resp.get("id") if isinstance(resp, dict) else None
    note_url = f"{mr_url}#note_{note_id}" if (mr_url and note_id) else mr_url
    return {
        "ok": True,
        "dry_run": False,
        "target": "gitlab",
        "repo": clean_repo,
        "iid": clean_iid,
        "note_id": note_id,
        "url": note_url,
        "body": clean_body,
    }


def run_meego_reply(*, space, work_item_id, body, dry_run=False, config_path=None, meegle_bin=None, cli=None):
    clean_space = _validate_space(space)
    clean_wid = _validate_digits(work_item_id, "工单号（--work-item-id）")
    clean_body = _validate_body(body)
    cfg = load_plugin_config(config_path)
    url = meego_item_url(cfg, clean_space, clean_wid)
    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "target": "meego",
            "space": clean_space,
            "work_item_id": clean_wid,
            "url": url,
            "body": clean_body,
        }
    client = cli if cli is not None else MeegleCLI(cfg, binary=meegle_bin)
    client.check_auth()
    resp = client.add_comment(clean_space, clean_wid, clean_body)
    return {
        "ok": True,
        "dry_run": False,
        "target": "meego",
        "space": clean_space,
        "work_item_id": clean_wid,
        "url": url,
        "body": clean_body,
        "response": resp,
    }


def build_parser():
    parser = argparse.ArgumentParser(description="dudu-core 外发回帖插件工具（GitLab / Meego）", allow_abbrev=False)
    sub = parser.add_subparsers(dest="subcmd", required=True)

    gl = sub.add_parser("gitlab-reply", help="向 GitLab MR 发表评论", allow_abbrev=False)
    gl.add_argument("--repo", required=True, help="仓库完整路径（如 org/design）")
    gl.add_argument("--iid", required=True, help="MR 编号（纯数字）")
    gl.add_argument("--body", required=True, help="评论正文")
    gl.add_argument("--dry-run", action="store_true", help="仅本地预览，不发送真实写入请求")
    gl.add_argument("--config", default=None, help="配置文件路径（默认读取 DUDU_CONFIG）")

    mg = sub.add_parser("meego-reply", help="向 Meego 工单发表评论", allow_abbrev=False)
    mg.add_argument("--space", required=True, help="Meego 空间 key")
    mg.add_argument("--work-item-id", required=True, dest="work_item_id", help="工单号（纯数字）")
    mg.add_argument("--body", required=True, help="评论正文")
    mg.add_argument("--dry-run", action="store_true", help="仅本地预览，不执行真实写入")
    mg.add_argument("--config", default=None, help="配置文件路径（默认读取 DUDU_CONFIG）")
    mg.add_argument("--meegle-bin", default=None, dest="meegle_bin", help="指定 meegle CLI 路径")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.subcmd == "gitlab-reply":
            res = run_gitlab_reply(
                repo=args.repo, iid=args.iid, body=args.body,
                dry_run=args.dry_run, config_path=args.config,
            )
        else:
            res = run_meego_reply(
                space=args.space, work_item_id=args.work_item_id, body=args.body,
                dry_run=args.dry_run, config_path=args.config, meegle_bin=args.meegle_bin,
            )
    except Exception as exc:
        print(f"外发回帖失败：{scrub_text(exc, limit=300)}", file=sys.stderr)
        return 1
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
