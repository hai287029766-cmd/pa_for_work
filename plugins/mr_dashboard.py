#!/usr/bin/env python3
"""MR 纯展示总览卡插件：汇总本人进行中 MR 与近 N 天已合并 MR，输出无按钮纯展示飞书卡片或纯文字。"""
import argparse
import datetime as dt
import json
import math
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dudu_core.config import get_setting  # noqa: E402
from plugins.common import (  # noqa: E402
    PluginError, deliver_dm_card, deliver_dm_text, fmt_time_bj, gitlab_api_json,
    gitlab_base_url, gitlab_host, load_plugin_config, md_escape,
    owner_gitlab_identities, read_gitlab_pat, scrub_text, short_text,
)

DEFAULT_WATCHER_CACHE = Path.home() / ".cache" / "gitlab_mr_review"
MAX_OPENED = 20
MAX_FINISHED = 15
MERGE_BLOCKED = frozenset({"conflict", "draft_status", "not_open", "cannot_be_merged"})

_REVIEW_ACTOR = re.compile(r"^(?:(?:ai|code|mr)[-_ ]?)?review(?:er|[-_ ]?bot)$", re.I)
_COUNT_PREFIX = re.compile(
    r"(?<![0-9.-])([0-9]+)(?![0-9.])[ \t]*(?:项|个)?[ \t]*致命(?:问题)?[ \t，、,；;|·/]*"
    r"([0-9]+)(?![0-9.])[ \t]*(?:项|个)?[ \t]*严重"
)
_COUNT_LABEL = re.compile(
    r"致命(?:问题)?(?:[ \t]*[:：=][ \t]*|[ \t]+)([0-9]+)(?![0-9.])(?:[ \t]*(?:项|个))?"
    r"[ \t，、,；;|·/]*严重(?:问题)?(?:[ \t]*[:：=][ \t]*|[ \t]+)([0-9]+)(?![0-9.])(?:[ \t]*(?:项|个))?"
)
_BLOCK_VERDICT = re.compile(
    r"(?:建议修改|评审未通过|暂不通过|不通过|不能合并|不可合并|请勿合并|需达到|"
    r"要求[^。\n]{0,16}(?:0[ \t]*(?:项|个)?[ \t]*致命|致命[^。\n]{0,8}0))"
)


def _pid_alive(pid):
    if type(pid) is not int or pid <= 1:
        return False
    try:
        os.kill(pid, 0)
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _read_alive_files(directory, pattern, now, *, mr=None, repo_level=False):
    watchers = []
    if not directory.is_dir():
        return watchers
    for path in sorted(directory.glob(pattern)):
        try:
            hb = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(hb, dict):
            continue
        ts = hb.get("ts")
        if type(ts) not in (int, float) or not math.isfinite(float(ts)):
            continue
        try:
            iv = float(hb.get("interval", 60))
            ttl = 3 * iv + 30 if (math.isfinite(iv) and iv >= 0) else 210.0
        except (TypeError, ValueError):
            ttl = 210.0
        if now - float(ts) >= ttl or not _pid_alive(hb.get("pid")):
            continue
        if repo_level:
            if hb.get("initializing"):
                continue
            af, bf = hb.get("author"), hb.get("target_branch")
            if (af or bf) and not mr:
                continue
            if af:
                ma = str((mr.get("author") or {}).get("username") or "").lower() if isinstance(mr.get("author"), dict) else ""
                if ma != str(af).lower():
                    continue
            if bf and mr.get("target_branch") != bf:
                continue
        prefix = "repo-watch.alive" if repo_level else "watch.alive"
        suffix = path.name[len(prefix) :].lstrip(".")
        watchers.append(suffix or ("repo-watch" if repo_level else "mr-watch"))
    return watchers


def detect_watchers(project, iid, *, host, mr=None, cache_root=None, now=None):
    now = time.time() if now is None else float(now)
    iid_s = str(iid or "")
    if not (isinstance(project, str) and project and ".." not in project.split("/") and iid_s.isdecimal() and host):
        return []
    root = Path(cache_root) if cache_root else DEFAULT_WATCHER_CACHE
    repo_dir = root / host / project.replace("/", "__")
    found = [
        *_read_alive_files(repo_dir / iid_s, "watch.alive*", now, mr=mr, repo_level=False),
        *_read_alive_files(repo_dir, "repo-watch.alive*", now, mr=mr, repo_level=True),
    ]
    return list(dict.fromkeys(found))


def parse_review_counts(words):
    lines = [ln for ln in str(words or "")[:6000].splitlines() if not ln.lstrip().startswith(">")]
    cleaned = re.sub(r"[\*`]", "", "\n".join(lines))
    matches = []
    for pat in (_COUNT_PREFIX, _COUNT_LABEL):
        for m in pat.finditer(cleaned):
            matches.append((m.start(), int(m.group(1)), int(m.group(2))))
    if not matches:
        return None, None
    matches.sort(key=lambda x: x[0])
    nonzero = [(f, s) for _, f, s in matches if f > 0 or s > 0]
    return nonzero[-1] if nonzero else (matches[-1][1], matches[-1][2])


def _has_block_verdict(words):
    lines = [ln for ln in str(words or "")[:6000].splitlines() if not ln.lstrip().startswith(">")]
    cleaned = re.sub(r"[\*`]", "", "\n".join(lines))
    return bool(_BLOCK_VERDICT.search(cleaned))


def _project_and_iid(row):
    refs = row.get("references")
    ref = str(refs.get("full") or "").strip() if isinstance(refs, dict) else ""
    if "!" in ref:
        proj, _, iid = ref.rpartition("!")
        if proj and iid.isdecimal():
            return proj, iid
    url = str(row.get("web_url") or "")
    m = re.match(r"https?://[^/]+/([A-Za-z0-9_.\-/]+)/-/merge_requests/([0-9]+)", url)
    if m:
        return m.group(1), m.group(2)
    return None, None


def _summarize_notes(notes, owners, *, review_bots=()):
    bot_set = {str(x).strip().casefold() for x in (review_bots or ()) if str(x).strip()}
    review, latest_ext = None, None
    for note in notes or ():
        if not isinstance(note, dict) or note.get("system"):
            continue
        author = note.get("author") if isinstance(note.get("author"), dict) else {}
        name, uname = str(author.get("name") or "").strip(), str(author.get("username") or "").strip()
        body = str(note.get("body") or "")[:6000].strip()
        is_rev = any(v and (_REVIEW_ACTOR.fullmatch(v) or v.casefold() in bot_set) for v in (name, uname))
        if review is None and is_rev and body:
            fatal, serious = parse_review_counts(body)
            review = {
                "id": note.get("id"),
                "fatal": fatal,
                "serious": serious,
                "passed": bool(fatal == 0 and serious == 0 and not _has_block_verdict(body)),
            }
        if latest_ext is None and body and not any(v and v.casefold() in owners for v in (name, uname)):
            latest_ext = {
                "author": (name or uname or ("评审机器人" if is_rev else "同事")),
                "text": short_text(body, 90),
                "created_at": note.get("created_at"),
            }
        if review is not None and latest_ext is not None:
            break
    return review, latest_ext


def _status_label(mr, review, merge_blocked):
    if mr.get("draft") or mr.get("work_in_progress"):
        return "草稿"
    if review is not None:
        if review["passed"]:
            if merge_blocked:
                return f"评审通过（{mr.get('detailed_merge_status') or '存在合并阻塞'}）"
            return "0 致命 0 严重 · 可合并"
        f, s = review["fatal"], review["serious"]
        if f is not None and s is not None:
            parts = [*([f"致命 {f}"] if f else ()), *([f"严重 {s}"] if s else ())]
            return ("评审未通过：" + "、".join(parts)) if parts else "评审未通过（存在阻塞意见）"
        return "评审机器人已评论"
    if merge_blocked:
        return f"存在合并阻塞（{mr.get('detailed_merge_status') or mr.get('merge_status') or 'blocked'}）"
    return "待评审"


def collect_mr_data(*, days=7, config_path=None, watcher_cache_dir=None, now=None, opener=None, token=None):
    days = max(1, min(90, int(days or 7)))
    now_ts = time.time() if now is None else float(now)
    cfg = load_plugin_config(config_path)
    tok = token if token is not None else read_gitlab_pat(cfg)
    owners = owner_gitlab_identities(cfg)
    raw_bots = get_setting("gitlab.review_bots", [], config=cfg)
    review_bots = tuple(raw_bots) if isinstance(raw_bots, (list, tuple)) else ()
    base = gitlab_base_url(cfg)
    host = gitlab_host(cfg)
    cutoff_iso = dt.datetime.fromtimestamp(now_ts - days * 86400, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    opened_created, _ = gitlab_api_json(
        cfg, "/api/v4/merge_requests?scope=created_by_me&state=opened&per_page=50&order_by=updated_at&sort=desc",
        token=tok, opener=opener, timeout=10,
    )
    opened_assigned, _ = gitlab_api_json(
        cfg, "/api/v4/merge_requests?scope=assigned_to_me&state=opened&per_page=50&order_by=updated_at&sort=desc",
        token=tok, opener=opener, timeout=10,
    )
    recent_all, _ = gitlab_api_json(
        cfg,
        f"/api/v4/merge_requests?scope=created_by_me&state=all&updated_after={quote(cutoff_iso, safe='')}"
        "&per_page=50&order_by=updated_at&sort=desc",
        token=tok, opener=opener, timeout=10,
    )

    by_key = {}
    for batch in (recent_all, opened_assigned, opened_created):
        for row in (batch if isinstance(batch, list) else ()):
            if not isinstance(row, dict):
                continue
            proj, iid = _project_and_iid(row)
            if not proj or not iid:
                continue
            mk = f"{proj}!{iid}"
            prev = by_key.get(mk)
            if prev is None or str(row.get("updated_at") or "") >= str(prev[2].get("updated_at") or ""):
                by_key[mk] = (proj, iid, row)

    opened, finished = [], []
    for mk, (proj, iid, row) in by_key.items():
        st = str(row.get("state") or "").casefold()
        if st in ("merged", "closed") or row.get("merged_at"):
            stamp = str(row.get("merged_at") or row.get("updated_at") or "")
            if not stamp or stamp >= cutoff_iso:
                finished.append((mk, proj, iid, row))
        else:
            opened.append((mk, proj, iid, row))

    opened.sort(key=lambda x: str(x[3].get("updated_at") or ""), reverse=True)
    finished.sort(key=lambda x: str(x[3].get("merged_at") or x[3].get("updated_at") or ""), reverse=True)
    opened = opened[:MAX_OPENED]

    notes_map = {}
    if opened:
        def _load_notes(entry):
            mk, proj, iid, _ = entry
            path = (
                f"/api/v4/projects/{quote(proj, safe='')}/merge_requests/{iid}/notes"
                "?activity_filter=only_comments&per_page=8&sort=desc&order_by=created_at"
            )
            try:
                rows, _ = gitlab_api_json(cfg, path, token=tok, opener=opener, timeout=8)
                return mk, rows if isinstance(rows, list) else []
            except PluginError:
                return mk, []

        with ThreadPoolExecutor(max_workers=4) as pool:
            for mk, rows in pool.map(_load_notes, opened):
                notes_map[mk] = rows

    mergeable, action_needed, watched = [], [], []
    for mk, proj, iid, row in opened:
        review, latest_ext = _summarize_notes(notes_map.get(mk), owners, review_bots=review_bots)
        ms = row.get("detailed_merge_status") or row.get("merge_status")
        merge_blocked = bool(
            row.get("draft") or row.get("work_in_progress")
            or ms in MERGE_BLOCKED or row.get("merge_status") == "cannot_be_merged"
        )
        review_pass = bool(review and review["passed"] and not merge_blocked)
        watchers = detect_watchers(proj, iid, host=host, mr=row, cache_root=watcher_cache_dir, now=now_ts)
        group = "mergeable" if review_pass else ("watched" if watchers else "action_needed")
        web_url = str(row.get("web_url") or (f"{base}/{quote(proj, safe='/')}/-/merge_requests/{iid}" if base else ""))
        item = {
            "group": group,
            "mr_key": mk,
            "project": proj,
            "repo": proj.rsplit("/", 1)[-1],
            "iid": iid,
            "title": short_text(row.get("title"), 64, f"!{iid}"),
            "url": web_url,
            "status_label": _status_label(row, review, merge_blocked),
            "review_pass": review_pass,
            "merge_blocked": merge_blocked,
            "fatal": review["fatal"] if review else None,
            "serious": review["serious"] if review else None,
            "watchers": watchers,
            "latest_comment": latest_ext,
            "updated_at": str(row.get("updated_at") or ""),
        }
        (mergeable if group == "mergeable" else (watched if group == "watched" else action_needed)).append(item)

    finished_items = []
    for mk, proj, iid, row in finished[:MAX_FINISHED]:
        st_lbl = "已合并" if (row.get("merged_at") or str(row.get("state") or "").casefold() == "merged") else "已关闭"
        web_url = str(row.get("web_url") or (f"{base}/{quote(proj, safe='/')}/-/merge_requests/{iid}" if base else ""))
        finished_items.append({
            "mr_key": mk,
            "project": proj,
            "repo": proj.rsplit("/", 1)[-1],
            "iid": iid,
            "title": short_text(row.get("title"), 64, f"!{iid}"),
            "state": st_lbl,
            "url": web_url,
            "updated_at": str(row.get("merged_at") or row.get("updated_at") or ""),
        })

    return {
        "days": days,
        "generated_at": now_ts,
        "generated_text": fmt_time_bj(now_ts),
        "overview_url": f"{base}/dashboard/merge_requests" if base else "",
        "counts": {
            "mergeable": len(mergeable),
            "action_needed": len(action_needed),
            "watched": len(watched),
            "active": len(mergeable) + len(action_needed) + len(watched),
            "finished": len(finished_items),
        },
        "items": [*mergeable, *action_needed, *watched],
        "finished": finished_items,
    }


def build_mr_card(data):
    """构建纯展示飞书卡片 JSON（严禁包含任何 action 按钮或交互表单）。"""
    c = data["counts"]
    days = data["days"]
    theme = "green" if (c["mergeable"] > 0 and c["action_needed"] == 0) else ("red" if c["action_needed"] > 0 else "blue")
    elements = [
        {
            "tag": "div",
            "text": {
                "tag": "lark_md",
                "content": (
                    f"**汇总**：可合并 **{c['mergeable']}**｜需处理 **{c['action_needed']}**｜"
                    f"托管中 **{c['watched']}**｜近 {days} 天已完结 **{c['finished']}**\n"
                    f"更新时间：{data['generated_text']}"
                ),
            },
        },
        {"tag": "hr"},
    ]

    if not data["items"]:
        elements.append({"tag": "div", "text": {"tag": "lark_md", "content": f"近 {days} 天暂无进行中的 MR。"}})
    else:
        lines = ["**进行中 MR**"]
        for it in data["items"]:
            if it["group"] == "mergeable":
                tag = "[可合并]"
            elif it["group"] == "watched":
                tag = f"[托管中：{'、'.join(it['watchers'])}]"
            else:
                tag = "[需处理]"
            title_md = f"[{md_escape(it['title'])}]({it['url']})" if it.get("url") else md_escape(it["title"])
            line = f"- **{md_escape(it['repo'])} !{it['iid']}** {title_md}｜{tag}｜{md_escape(it['status_label'])}"
            if lc := it.get("latest_comment"):
                line += f"\n  最近评论（{md_escape(lc['author'])}）：{md_escape(lc['text'])}"
            lines.append(line)
        elements.append({"tag": "div", "text": {"tag": "lark_md", "content": "\n".join(lines)}})

    if data["finished"]:
        elements.append({"tag": "hr"})
        fin_lines = [f"**近 {days} 天已合并 / 已关闭（{len(data['finished'])} 条）**"]
        for fin in data["finished"]:
            title_md = f"[{md_escape(fin['title'])}]({fin['url']})" if fin.get("url") else md_escape(fin["title"])
            fin_lines.append(f"- **{md_escape(fin['repo'])} !{fin['iid']}** {title_md}｜{fin['state']}")
        elements.append({"tag": "div", "text": {"tag": "lark_md", "content": "\n".join(fin_lines)}})

    footer = "刷新发 `/mr` 或 `/mr 14`；纯文字发 `/mr --text`"
    if data.get("overview_url"):
        footer += f"｜[打开 GitLab MR 列表]({data['overview_url']})"
    elements.extend([{"tag": "hr"}, {"tag": "div", "text": {"tag": "lark_md", "content": footer}}])

    return {
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {"title": {"tag": "plain_text", "content": f"MR 进度总览（近 {days} 天）"}, "template": theme},
        "elements": elements,
    }


def format_mr_text(data):
    c = data["counts"]
    lines = [
        f"MR 进度总览（近 {data['days']} 天｜更新：{data['generated_text']}）",
        f"汇总：可合并 {c['mergeable']}｜需处理 {c['action_needed']}｜托管中 {c['watched']}｜已完结 {c['finished']}",
    ]
    if data["items"]:
        lines.append("\n进行中 MR：")
        for it in data["items"]:
            grp = "可合并" if it["group"] == "mergeable" else (f"托管中({','.join(it['watchers'])})" if it["group"] == "watched" else "需处理")
            row = f"- [{grp}] {it['project']} !{it['iid']} {it['title']}｜{it['status_label']}"
            if it.get("url"):
                row += f"｜{it['url']}"
            lines.append(row)
            if lc := it.get("latest_comment"):
                lines.append(f"  最近评论（{lc['author']}）：{lc['text']}")
    else:
        lines.append("\n暂无进行中的 MR。")
    if data["finished"]:
        lines.append(f"\n近 {data['days']} 天已合并 / 已关闭：")
        for fin in data["finished"]:
            lines.append(f"- [{fin['state']}] {fin['project']} !{fin['iid']} {fin['title']}" + (f"｜{fin['url']}" if fin.get("url") else ""))
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description="GitLab MR 纯展示总览卡插件", allow_abbrev=False)
    parser.add_argument("--days", type=int, default=7, help="回看近 N 天已合并 MR（默认 7，支持 7 / 14）")
    parser.add_argument("--text", action="store_true", help="输出纯文字格式")
    parser.add_argument("--json", action="store_true", dest="as_json", help="输出结构化汇总 JSON")
    parser.add_argument("--dry-run", action="store_true", help="只预览输出，不向飞书发送")
    parser.add_argument("--send", action="store_true", help="非 --dry-run 时直接通过内核 Lark 发至本人私聊")
    parser.add_argument("--config", default=None, help="配置文件路径")
    parser.add_argument("--state", default=None, help="状态目录路径")
    parser.add_argument("--watcher-cache-dir", default=None, help="外部 watcher 心跳目录（默认 ~/.cache/gitlab_mr_review）")
    args = parser.parse_args(argv)
    try:
        data = collect_mr_data(days=args.days, config_path=args.config, watcher_cache_dir=args.watcher_cache_dir)
        card = build_mr_card(data)
        text = format_mr_text(data)
        if args.send and not args.dry_run:
            cfg = load_plugin_config(args.config)
            dkey = f"mr-dash-{int(data['generated_at'])}-{args.days}d"
            if args.text:
                deliver_dm_text(cfg, args.state, dkey, text, config_path=args.config)
            else:
                deliver_dm_card(cfg, args.state, dkey, card, config_path=args.config)
    except Exception as exc:
        print(f"MR 总览失败：{scrub_text(exc, limit=300)}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    elif args.text:
        print(text)
    else:
        print(json.dumps(card, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
