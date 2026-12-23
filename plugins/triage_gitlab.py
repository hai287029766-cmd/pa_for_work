#!/usr/bin/env python3
"""GitLab 分诊插件：拉取本人 pending todos，过滤终态与本人发言，游标去重，摘要与草稿推私聊。"""
import argparse
import json
import re
import sys
import time
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plugins.common import (  # noqa: E402
    PluginError, TriageStateStore, VALID_TRIAGE_MODES, build_reminder_summary, build_triage_card,
    deliver_triage_dm, format_triage_dm, gitlab_api_json,
    gitlab_base_url, load_plugin_config, load_project_scopes, owner_gitlab_identities,
    read_gitlab_pat, resolve_triage_notify_mode, scrub_text, short_text, summarize_with_deepseek, timestamp_ms,
)

TERMINAL_STATES = frozenset({"merged", "closed"})
ACTION_KIND = {
    "directly_addressed": ("gitlab.mentioned", "@你"),
    "mentioned": ("gitlab.mentioned", "@你"),
    "review_requested": ("gitlab.review_requested", "请你评审"),
    "assigned": ("gitlab.assigned", "新待办"),
    "commented": ("gitlab.mr_commented", "新评论"),
    "new_note": ("gitlab.mr_commented", "新评论"),
}
_TARGET_PATH_RE = re.compile(r"/([A-Za-z0-9_.\-/]+)/-/(merge_requests|issues)/([0-9]+)$")
_NOTE_FRAG_RE = re.compile(r"note_[0-9]+$")


def _is_owner(actor, owners):
    if not owners:
        return False
    if isinstance(actor, dict):
        return any(
            isinstance(actor.get(k), str) and actor[k].strip().casefold() in owners
            for k in ("username", "name", "display_name")
        )
    return isinstance(actor, str) and actor.strip().casefold() in owners


def fetch_pending_todos(cfg, *, token=None, opener=None, max_pages=100):
    tok = token if token is not None else read_gitlab_pat(cfg)
    rows = []
    page = 1
    while page <= max_pages:
        qs = urlencode({"state": "pending", "per_page": 100, "page": page})
        data, headers = gitlab_api_json(cfg, f"/api/v4/todos?{qs}", token=tok, opener=opener)
        if not isinstance(data, list) or any(not isinstance(r, dict) for r in data):
            raise PluginError("GitLab 待办接口返回格式无效")
        rows.extend(data)
        next_page = str(headers.get("X-Next-Page") or headers.get("x-next-page") or "").strip()
        if not next_page:
            if len(data) < 100:
                return rows
            page += 1
            continue
        if not next_page.isdecimal() or int(next_page) != page + 1:
            raise PluginError(f"GitLab 分页游标异常：{next_page!r}")
        page = int(next_page)
    return rows


def _enrich_mr(cfg, repo, iid, *, token=None, opener=None):
    info, notes = {}, []
    ep = f"/api/v4/projects/{quote(repo, safe='')}/merge_requests/{iid}"
    try:
        raw, _ = gitlab_api_json(cfg, ep, token=token, opener=opener, timeout=8)
        if isinstance(raw, dict):
            info = raw
    except PluginError:
        pass
    try:
        q = "/notes?activity_filter=only_comments&sort=desc&order_by=created_at&per_page=5"
        raw_notes, _ = gitlab_api_json(cfg, ep + q, token=token, opener=opener, timeout=8)
        if isinstance(raw_notes, list):
            notes = [n for n in raw_notes if isinstance(n, dict) and not n.get("system")]
    except PluginError:
        pass
    return info, notes


def should_ignore_todo(item, owners):
    state = str(item.get("status") or "").strip().casefold()
    if state in TERMINAL_STATES or item.get("merged_at"):
        return True, "终态已过滤"
    if _is_owner(item.get("author_obj") or item.get("author"), owners):
        return True, "本人发言已过滤"
    if item.get("is_comment"):
        return False, ""
    todo_ms = timestamp_ms(item.get("created_at"))
    recent = item.get("recent_comments") or []
    if todo_ms is not None and recent:
        latest = recent[0]
        latest_ms = timestamp_ms(latest.get("created_at"))
        if latest_ms is not None and latest_ms >= todo_ms and _is_owner(latest.get("author_obj") or latest.get("author"), owners):
            return True, "本人已回复该待办"
    return False, ""


def normalize_todo(row, cfg, *, token="", scopes=None):
    todo_id = row.get("id")
    if type(todo_id) is not int or todo_id <= 0:
        return None
    project = row.get("project") if isinstance(row.get("project"), dict) else {}
    author = row.get("author") if isinstance(row.get("author"), dict) else {}
    target = row.get("target") if isinstance(row.get("target"), dict) else {}
    repo = str(project.get("path_with_namespace") or "").strip()
    raw_url = str(row.get("target_url") or target.get("web_url") or "").strip()
    parsed = urlsplit(raw_url)
    m = _TARGET_PATH_RE.match(parsed.path or "")
    target_kind = m.group(2) if m else ("merge_requests" if row.get("target_type") == "MergeRequest" else "")
    iid = m.group(3) if m else str(target.get("iid") or "")
    if not repo and m:
        repo = m.group(1)

    action_raw = str(row.get("action_name") or "").strip()
    has_note = bool(_NOTE_FRAG_RE.match(parsed.fragment or "") or isinstance(row.get("note"), dict))
    if action_raw in ACTION_KIND:
        event_type, action_label = ACTION_KIND[action_raw]
    elif target_kind == "merge_requests" and has_note:
        event_type, action_label = "gitlab.mr_commented", "新评论"
    else:
        event_type, action_label = "gitlab.todo", "待办更新"

    body_raw = row.get("body")
    if not body_raw and isinstance(row.get("note"), dict):
        body_raw = row["note"].get("body")
    base = gitlab_base_url(cfg)
    if raw_url:
        direct_url = raw_url
    elif base and repo and iid and target_kind:
        direct_url = f"{base}/{quote(repo, safe='/')}/-/{target_kind}/{iid}"
    else:
        direct_url = ""

    is_mr = target_kind == "merge_requests"
    ref = f"!{iid}" if (is_mr and iid) else (f"#{iid}" if iid else f"todo-{todo_id}")
    scope = (scopes or {}).get(repo.casefold(), "") if repo else ""
    return {
        "todo_id": todo_id,
        "event_key": f"gitlab:todo:{todo_id}",
        "event_type": event_type,
        "source": "gitlab",
        "action": action_label,
        "action_raw": action_raw,
        "is_comment": event_type in ("gitlab.mentioned", "gitlab.mr_commented"),
        "is_mr": is_mr,
        "repo": repo,
        "space_or_repo": repo or scope or "GitLab",
        "scope": scope,
        "iid": iid,
        "ref": f"{repo} {ref}".strip() if repo else ref,
        "target": ["gitlab", repo, iid] if (is_mr and repo and iid) else None,
        "title": short_text(scrub_text(target.get("title") or row.get("title") or f"GitLab 待办 #{todo_id}", token), 100),
        "status": str(target.get("state") or row.get("state") or "").strip(),
        "merged_at": target.get("merged_at"),
        "author": str(author.get("name") or author.get("username") or "").strip(),
        "author_obj": author,
        "body": scrub_text(body_raw, token, limit=900).strip(),
        "created_at": row.get("created_at"),
        "url": direct_url,
        "recent_comments": [],
    }


def run_triage(*, config_path=None, state_base=None, dry_run=False, advance_cursor=False,
               init_baseline=False, limit=20, clock=time.time, opener=None, llm_opener=None, lark=None,
               notify_mode=None, reminder_only=None):
    cfg = load_plugin_config(config_path)
    eff_mode = resolve_triage_notify_mode("gitlab", cfg, mode=notify_mode, reminder_only=reminder_only)
    is_reminder = eff_mode == "reminder"
    store = TriageStateStore(state_base, clock=clock)
    token = read_gitlab_pat(cfg)
    owners = owner_gitlab_identities(cfg)
    scopes = load_project_scopes(cfg)
    raw_todos = fetch_pending_todos(cfg, token=token, opener=opener)

    state_snap = store.read()
    seen = dict(state_snap.get("seen") or {})
    next_id_preview = max(1, int(state_snap.get("next_inbox_id") or 1))

    if init_baseline:
        now = float(clock())
        keys = [f"gitlab:todo:{r['id']}" for r in raw_todos if isinstance(r.get("id"), int) and r["id"] > 0]
        store.mutate(lambda st, t: (st["seen"].update({k: t for k in keys}), st["cursors"]["gitlab"].update(initialized=True, last_sync=t)))
        return {"source": "gitlab", "notify_mode": eff_mode, "fetched": len(raw_todos), "baseline_marked": len(keys), "filtered": 0, "skipped_seen": 0, "items": []}

    filtered_out, skipped_seen, mr_cache, results = [], [], {}, []
    for row in raw_todos:
        item = normalize_todo(row, cfg, token=token, scopes=scopes)
        if item is None:
            continue
        if item["event_key"] in seen:
            skipped_seen.append(item["event_key"])
            continue
        ignore, reason = should_ignore_todo(item, owners)
        if ignore:
            filtered_out.append({"event_key": item["event_key"], "reason": reason, "title": item["title"]})
            continue
        if item["is_mr"] and item["repo"] and item["iid"]:
            ck = (item["repo"], item["iid"])
            if ck not in mr_cache:
                mr_cache[ck] = _enrich_mr(cfg, item["repo"], item["iid"], token=token, opener=opener)
            mr_info, notes = mr_cache[ck]
            if mr_info.get("state"):
                item["status"] = str(mr_info["state"])
            if mr_info.get("merged_at"):
                item["merged_at"] = mr_info["merged_at"]
            item["recent_comments"] = [
                {
                    "author": str((n.get("author") or {}).get("name") or (n.get("author") or {}).get("username") or ""),
                    "author_obj": n.get("author") or {},
                    "text": scrub_text(n.get("body"), token, limit=300),
                    "created_at": n.get("created_at"),
                }
                for n in notes[:3]
            ]
            ignore, reason = should_ignore_todo(item, owners)
            if ignore:
                filtered_out.append({"event_key": item["event_key"], "reason": reason, "title": item["title"]})
                continue

        if len(results) >= max(1, int(limit)):
            break

        ai = build_reminder_summary(item, exclude_authors=owners) if is_reminder else summarize_with_deepseek(item, cfg, opener=llm_opener)
        reply_hint = ""
        if (not is_reminder) and item["is_mr"] and item["repo"] and item["iid"]:
            reply_hint = f'dudu tool gitlab-reply --repo {item["repo"]} --iid {item["iid"]} --body "{ai["draft"]}"'

        persist_now = (not dry_run) or advance_cursor
        if persist_now:
            def _register(st, now, it=item, s=ai, rh=reply_hint, nm=eff_mode, rm=is_reminder):
                iid_str = store.allocate_inbox_id(st)
                rec = {
                    "id": iid_str,
                    "source": "gitlab",
                    "event_key": it["event_key"],
                    "event_type": it["event_type"],
                    "target": it["target"],
                    "repo": it["repo"],
                    "iid": it["iid"],
                    "title": it["title"],
                    "action": it["action"],
                    "author": it["author"],
                    "status": it["status"],
                    "url": it["url"],
                    "summary": s["summary"],
                    "suggestion": s["suggestion"],
                    "draft": s["draft"],
                    "degraded": s["degraded"],
                    "notify_mode": nm,
                    "reminder_only": rm,
                    "reply_hint": rh,
                    "created_at": now,
                    "updated_at": now,
                }
                st["items"][iid_str] = rec
                return iid_str
            inbox_id = store.mutate(_register)
        else:
            inbox_id = f"I{next_id_preview}"
            next_id_preview += 1

        entry = {
            "inbox_id": inbox_id,
            "source": "gitlab",
            "event_key": item["event_key"],
            "event_type": item["event_type"],
            "space_or_repo": item["space_or_repo"],
            "repo": item["repo"],
            "iid": item["iid"],
            "ref": item["ref"],
            "title": item["title"],
            "action": item["action"],
            "author": item["author"],
            "status": item["status"],
            "url": item["url"],
            "summary": ai["summary"],
            "suggestion": ai["suggestion"],
            "draft": ai["draft"],
            "degraded": ai["degraded"],
            "degrade_reason": ai["degrade_reason"],
            "provider": ai["provider"],
            "notify_mode": eff_mode,
            "reminder_only": is_reminder,
            "reply_hint": reply_hint,
        }
        entry["dm_text"] = format_triage_dm(entry)
        entry["dm_card"] = build_triage_card(entry)
        entry["sent"] = False

        if not dry_run:
            res = deliver_triage_dm(
                cfg, state_base, f"triage-gitlab-{item['todo_id']}", entry,
                config_path=config_path, lark=lark, store=store,
            )
            entry["sent"] = bool(res.get("sent"))
            store.mutate(lambda st, now, k=item["event_key"]: (
                st["seen"].__setitem__(k, now),
                st["cursors"]["gitlab"].update(initialized=True, last_sync=now),
            ))
        elif advance_cursor:
            store.mutate(lambda st, now, k=item["event_key"]: (
                st["seen"].__setitem__(k, now),
                st["cursors"]["gitlab"].update(initialized=True, last_sync=now),
            ))

        seen[item["event_key"]] = float(clock())
        results.append(entry)

    if (not dry_run) or advance_cursor:
        store.mutate(lambda st, now: st["cursors"]["gitlab"].update(initialized=True, last_sync=now))

    return {
        "source": "gitlab",
        "notify_mode": eff_mode,
        "dry_run": bool(dry_run),
        "fetched": len(raw_todos),
        "filtered": len(filtered_out),
        "filtered_items": filtered_out,
        "skipped_seen": len(skipped_seen),
        "count": len(results),
        "items": results,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="GitLab 待办分诊插件", allow_abbrev=False)
    parser.add_argument("--config", default=None, help="配置文件路径（默认读取 DUDU_CONFIG）")
    parser.add_argument("--state", default=None, help="状态目录路径（默认读取 DUDU_STATE）")
    parser.add_argument("--mode", choices=VALID_TRIAGE_MODES, default=None, help="通知模式：reminder（纯提醒，不生成建议与草稿）或 full（完整模式）")
    mode_grp = parser.add_mutually_exclusive_group()
    mode_grp.add_argument("--reminder-only", dest="reminder_only", action="store_true", default=None, help="开启纯提醒模式（仅保留基础信息与客观摘录）")
    mode_grp.add_argument("--full", dest="reminder_only", action="store_false", help="开启完整分诊模式（调用轻量模型生成建议与回复草稿）")
    parser.add_argument("--dry-run", action="store_true", help="只预览不发送飞书（默认不推进游标）")
    parser.add_argument("--advance-cursor", action="store_true", help="配合 --dry-run 使用时同步写入游标去重状态")
    parser.add_argument("--init-baseline", action="store_true", help="将当前全部待办记为已见基线，不推送")
    parser.add_argument("--json", action="store_true", dest="as_json", help="输出结构化 JSON")
    parser.add_argument("--limit", type=int, default=20, help="单次最多分诊条数（默认 20）")
    args = parser.parse_args(argv)
    try:
        report = run_triage(
            config_path=args.config,
            state_base=args.state,
            dry_run=args.dry_run,
            advance_cursor=args.advance_cursor,
            init_baseline=args.init_baseline,
            limit=args.limit,
            notify_mode=args.mode,
            reminder_only=args.reminder_only,
        )
    except Exception as exc:
        print(f"GitLab 分诊失败：{scrub_text(exc, limit=300)}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    if args.init_baseline:
        print(f"GitLab 基线已初始化：拉取 {report['fetched']} 条，已登记基线 {report['baseline_marked']} 条。")
        return 0

    mode_lbl = "预览模式（--dry-run）" if args.dry_run else "推送模式"
    notify_lbl = "纯提醒" if report.get("notify_mode") == "reminder" else "完整模式"
    print(f"GitLab 分诊完成（{mode_lbl}｜{notify_lbl}）：拉取 {report['fetched']} 条，过滤 {report['filtered']} 条，游标跳过 {report['skipped_seen']} 条，新增分诊 {report['count']} 条。")
    for it in report["items"]:
        print("\n" + "-" * 48)
        print(it["dm_text"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
