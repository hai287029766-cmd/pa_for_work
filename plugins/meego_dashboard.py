#!/usr/bin/env python3
"""Meego 纯展示总览卡插件：汇总未完结与近期更新的 Meego 事项，输出无按钮纯展示飞书卡片或纯文字。"""
import argparse
import json
import sys
import time
from collections import defaultdict
from heapq import nlargest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dudu_core.config import get_setting  # noqa: E402
from plugins.common import (  # noqa: E402
    PluginError, TriageStateStore, deliver_dm_card, deliver_dm_text, fmt_time_bj,
    load_plugin_config, md_escape, owner_meego_identity, scrub_text, short_text,
)
from plugins.triage_meego import (  # noqa: E402
    MeegleCLI, actor_of, brief_value, event_time_ms, extract_numeric_user_keys, first_val, ident_val,
    is_mentioned, is_terminal_status, meego_item_url, replace_user_keys_in_text, resolve_meego_entities,
)

MAX_ITEMS = 30


def collect_meego_data(*, days=7, config_path=None, state_base=None, meegle_bin=None, now=None, cli=None):
    days = max(1, min(90, int(days or 7)))
    now_ts = time.time() if now is None else float(now)
    cutoff_ts = now_ts - days * 86400.0
    cfg = load_plugin_config(config_path)
    owner_key, owner_name = owner_meego_identity(cfg)
    client = cli if cli is not None else MeegleCLI(cfg, binary=meegle_bin)
    client.check_auth()

    store = TriageStateStore(state_base)
    cached_items = (store.read().get("meego_items") or {}) if store.path.is_file() else {}

    rows_by_key = {}
    for row in client.todos():
        nested = row.get("work_item") or row.get("workItem") or row.get("work_item_info") or {}
        if not isinstance(nested, dict):
            nested = {}
        space = ident_val(row, "project_key", "projectKey", "space_key") or ident_val(nested, "project_key", "projectKey", "space_key")
        wid = ident_val(row, "work_item_id", "workItemId") or ident_val(nested, "id", "work_item_id")
        if not space or not wid:
            continue
        state_info = row.get("state_info") if isinstance(row.get("state_info"), dict) else {}
        status = brief_value(
            first_val(state_info, "start_state_key_name", "name")
            or first_val(row, "status", "state")
            or first_val(nested, "work_item_status", "status", "state")
        ) or ""
        title = brief_value(first_val(row, "title", "name", "work_item_name") or first_val(nested, "work_item_name", "name")) or f"#{wid}"
        occ_ms = event_time_ms(row)
        wk = f"{space}:{wid}"
        rows_by_key[wk] = {
            "wid_key": wk,
            "space": space,
            "wid": wid,
            "title": title,
            "status": status,
            "terminal": is_terminal_status(status),
            "url": meego_item_url(cfg, space, wid),
            "action": "待办",
            "attention": False,
            "updated_at": (occ_ms / 1000.0) if occ_ms else now_ts,
            "latest_comment": None,
        }

    for wk, cached in cached_items.items():
        if not isinstance(cached, dict) or cached.get("terminal"):
            continue
        if float(cached.get("updated_at") or 0.0) < cutoff_ts:
            continue
        space, wid = str(cached.get("space") or ""), str(cached.get("wid") or "")
        if not space or not wid:
            continue
        if wk not in rows_by_key:
            rows_by_key[wk] = {
                "wid_key": wk,
                "space": space,
                "wid": wid,
                "title": str(cached.get("title") or f"#{wid}"),
                "status": str(cached.get("status") or "处理中"),
                "terminal": is_terminal_status(cached.get("status"), bool(cached.get("terminal"))),
                "url": str(cached.get("url") or meego_item_url(cfg, space, wid)),
                "action": str(cached.get("action") or "近期更新"),
                "attention": "@你" in str(cached.get("action") or ""),
                "updated_at": float(cached.get("updated_at") or now_ts),
                "latest_comment": cached.get("latest_comment"),
            }
        else:
            if cached.get("action") == "@你":
                rows_by_key[wk]["attention"] = True
                rows_by_key[wk]["action"] = "@你"

    by_space = defaultdict(set)
    for item in rows_by_key.values():
        by_space[item["space"]].add(item["wid"])
    meta_map = client.batch_work_items(by_space) if by_space else {}

    active = []
    for wk, item in rows_by_key.items():
        meta = meta_map.get((item["space"], item["wid"])) or {}
        if meta.get("title"):
            item["title"] = meta["title"]
        if meta.get("status"):
            item["status"] = meta["status"]
        if meta.get("terminal"):
            item["terminal"] = True
        if is_terminal_status(item["status"], item["terminal"]):
            continue
        try:
            c_rows = client.comments(item["space"], item["wid"], 0)
        except PluginError:
            c_rows = []
        if c_rows:
            latest = nlargest(1, c_rows, key=lambda r: event_time_ms(r) or 0)[0]
            ak, an = actor_of(latest)
            raw_body = first_val(latest, "content", "text", "comment_content") or ""
            body = raw_body if isinstance(raw_body, str) else json.dumps(raw_body, ensure_ascii=False)
            c_ms = event_time_ms(latest)
            if c_ms:
                item["updated_at"] = max(float(item["updated_at"] or 0.0), c_ms / 1000.0)
            if is_mentioned(latest, owner_key, owner_name, body):
                item["attention"] = True
                item["action"] = "@你"
            item["latest_comment"] = {
                "author": an or ak or "同事",
                "text": short_text(body, 90),
            }
        item["status"] = item["status"] or "处理中"
        item["updated_text"] = fmt_time_bj(item["updated_at"])
        active.append(item)

    raw_ukeys = []
    for it in active:
        if lc := it.get("latest_comment"):
            raw_ukeys.append(lc.get("author"))
            raw_ukeys.extend(extract_numeric_user_keys(lc.get("text")))
    space_map, user_map = resolve_meego_entities(
        client, store, spaces=[it["space"] for it in active], user_keys=raw_ukeys, persist=False,
    )
    for it in active:
        it["space_name"] = space_map.get(it["space"]) or it["space"]
        if lc := it.get("latest_comment"):
            lc["author"] = user_map.get(str(lc.get("author") or "")) or lc.get("author") or "同事"
            lc["text"] = replace_user_keys_in_text(lc.get("text") or "", user_map)

    active.sort(key=lambda x: (0 if x.get("attention") else 1, -float(x.get("updated_at") or 0.0), x["wid"]))
    active = active[:MAX_ITEMS]
    urgent_n = sum(1 for it in active if it.get("attention"))
    return {
        "days": days,
        "generated_at": now_ts,
        "generated_text": fmt_time_bj(now_ts),
        "overview_url": str(get_setting("meego.overview_url", "", config=cfg) or "").strip(),
        "counts": {"total": len(active), "urgent": urgent_n, "normal": len(active) - urgent_n},
        "items": active,
    }


def build_meego_card(data):
    """构建纯展示 Meego 总览飞书卡片 JSON（严禁包含任何 action 按钮或交互表单）。"""
    c = data["counts"]
    theme = "red" if c["urgent"] > 0 else ("orange" if c["total"] > 0 else "green")
    elements = [
        {
            "tag": "div",
            "text": {
                "tag": "lark_md",
                "content": (
                    f"**汇总**：未完结 / 近期更新共 **{c['total']}** 条"
                    f"（@你/高优 **{c['urgent']}**｜一般 **{c['normal']}**）\n"
                    f"更新时间：{data['generated_text']}"
                ),
            },
        },
        {"tag": "hr"},
    ]

    if not data["items"]:
        elements.append({"tag": "div", "text": {"tag": "lark_md", "content": "当前没有未完结的 Meego 待办事项。"}})
    else:
        lines = ["**待处理与近期更新事项**"]
        for it in data["items"]:
            badge = f"[{it['action']}]"
            title_md = f"[{md_escape(it['title'])}]({it['url']})" if it.get("url") else md_escape(it["title"])
            row = f"- **#{md_escape(it['wid'])}** {title_md}｜{badge}｜空间：{md_escape(it.get('space_name') or it['space'])}｜状态：{md_escape(it['status'])}"
            if lc := it.get("latest_comment"):
                row += f"\n  最新评论（{md_escape(lc['author'])}）：{md_escape(lc['text'])}"
            lines.append(row)
        elements.append({"tag": "div", "text": {"tag": "lark_md", "content": "\n".join(lines)}})

    footer = "刷新发 `/meego`；纯文字发 `/meego --text`"
    if data.get("overview_url"):
        footer += f"｜[打开 Meego 总览]({data['overview_url']})"
    elements.extend([{"tag": "hr"}, {"tag": "div", "text": {"tag": "lark_md", "content": footer}}])

    return {
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {"title": {"tag": "plain_text", "content": f"Meego 事项总览（{data['generated_text']}）"}, "template": theme},
        "elements": elements,
    }


def format_meego_text(data):
    c = data["counts"]
    lines = [
        f"Meego 事项总览（更新：{data['generated_text']}）",
        f"汇总：共 {c['total']} 条（@你/高优 {c['urgent']}｜一般 {c['normal']}）",
    ]
    if not data["items"]:
        lines.append("\n当前没有未完结的 Meego 待办事项。")
    else:
        lines.append("")
        for it in data["items"]:
            row = f"- [{it['action']}] #{it['wid']} {it['title']}｜空间：{it.get('space_name') or it['space']}｜状态：{it['status']}"
            if it.get("url"):
                row += f"｜{it['url']}"
            lines.append(row)
            if lc := it.get("latest_comment"):
                lines.append(f"  最新评论（{lc['author']}）：{lc['text']}")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Meego 纯展示总览卡插件", allow_abbrev=False)
    parser.add_argument("--days", type=int, default=7, help="回看近 N 天更新事项（默认 7）")
    parser.add_argument("--text", action="store_true", help="输出纯文字格式")
    parser.add_argument("--json", action="store_true", dest="as_json", help="输出结构化汇总 JSON")
    parser.add_argument("--dry-run", action="store_true", help="只预览输出，不向飞书发送")
    parser.add_argument("--send", action="store_true", help="非 --dry-run 时直接通过内核 Lark 发至本人私聊")
    parser.add_argument("--config", default=None, help="配置文件路径")
    parser.add_argument("--state", default=None, help="状态目录路径")
    parser.add_argument("--meegle-bin", default=None, help="指定 meegle CLI 路径")
    args = parser.parse_args(argv)
    try:
        data = collect_meego_data(
            days=args.days, config_path=args.config, state_base=args.state, meegle_bin=args.meegle_bin,
        )
        card = build_meego_card(data)
        text = format_meego_text(data)
        if args.send and not args.dry_run:
            cfg = load_plugin_config(args.config)
            dkey = f"meego-dash-{int(data['generated_at'])}"
            if args.text:
                deliver_dm_text(cfg, args.state, dkey, text, config_path=args.config)
            else:
                deliver_dm_card(cfg, args.state, dkey, card, config_path=args.config)
    except Exception as exc:
        print(f"Meego 总览失败：{scrub_text(exc, limit=300)}", file=sys.stderr)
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
