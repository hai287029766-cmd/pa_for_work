#!/usr/bin/env python3
"""Meego 实时只读查询插件（仅查，不写）：支持按负责人/空间/类型/状态/优先级/关键词统计与查单条详情。"""
import argparse
import datetime as dt
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dudu_core.paths import BEIJING  # noqa: E402
from plugins.common import PluginError, TriageStateStore, load_plugin_config, scrub_text, short_text, triage_state_path  # noqa: E402
from plugins.triage_meego import (  # noqa: E402
    MeegleCLI, _extract_projects_rows, _extract_users_rows, extract_numeric_user_keys,
    first_val, ident_val, meego_host, replace_user_keys_in_text, resolve_meego_entities,
)

_TYPE_ALIASES = {
    "issue": ("issue", "缺陷", "缺陷名称"),
    "缺陷": ("issue", "缺陷", "缺陷名称"),
    "bug": ("issue", "缺陷", "缺陷名称"),
    "story": ("story", "需求", "名称"),
    "需求": ("story", "需求", "名称"),
    "feature": ("story", "需求", "名称"),
    "sub_task": ("sub_task", "子任务", "名称"),
    "子任务": ("sub_task", "子任务", "名称"),
}
_ROLE_FIELD = {
    "current": ("当前负责人", "in"),
    "operator": ("__经办人", "="),
    "reporter": ("__报告人", "="),
    "owner": ("创建者", "="),
}


def _mql_escape_val(val):
    s = "".join(ch for ch in str(val or "") if ch >= " ")
    return s.replace("\\", "\\\\").replace("'", "\\'")


def _mql_escape_like(val):
    return _mql_escape_val(val).replace("%", "\\%").replace("_", "\\_")


def _mql_escape_ident(val):
    s = "".join(ch for ch in str(val or "") if ch >= " ")
    return s.replace("`", "").strip()


def _item_url(cfg, slug, type_key, wid):
    if not slug or not str(wid or "").isdecimal():
        return ""
    seg = "story" if type_key == "story" else "issue"
    return f"https://{meego_host(cfg)}/{slug}/{seg}/detail/{wid}"


def _resolve_space(cli, raw_space=""):
    target = str(raw_space or "").strip()
    params = {"project_key": target} if target else {}
    rows = _extract_projects_rows(cli.call(("project", "search"), params))
    if not rows and target:
        rows = _extract_projects_rows(cli.call(("project", "search"), {}))
    if not rows:
        raise PluginError("未查到可访问的 Meego 项目空间")
    if target:
        tl = target.lower()
        for r in rows:
            pk = ident_val(r, "project_key", "projectKey", "key") or ""
            nm = ident_val(r, "name", "project_name") or ""
            sn = ident_val(r, "simple_name", "simpleName") or ""
            if target == pk or tl in (nm.lower(), sn.lower()):
                return {"project_key": pk, "name": nm or sn or pk, "simple_name": sn or pk}
        for r in rows:
            nm = ident_val(r, "name", "project_name") or ""
            if target in nm:
                pk = ident_val(r, "project_key", "projectKey", "key") or ""
                sn = ident_val(r, "simple_name", "simpleName") or ""
                return {"project_key": pk, "name": nm, "simple_name": sn or pk}
        raise PluginError(f"未找到匹配的 Meego 空间「{target}」")
    r = rows[0]
    pk = ident_val(r, "project_key", "projectKey", "key") or ""
    nm = ident_val(r, "name", "project_name") or pk
    sn = ident_val(r, "simple_name", "simpleName") or pk
    return {"project_key": pk, "name": nm, "simple_name": sn}


def _resolve_type(cli, pk, raw_type=""):
    rt = str(raw_type or "缺陷").strip()
    if rt.lower() in _TYPE_ALIASES:
        return _TYPE_ALIASES[rt.lower()]
    if rt in _TYPE_ALIASES:
        return _TYPE_ALIASES[rt]
    types_payload = cli.call(("workitem", "meta-types"), {"project_key": pk})
    trows = types_payload.get("list") if isinstance(types_payload, dict) else (types_payload if isinstance(types_payload, list) else [])
    for row in (trows or ()):
        if not isinstance(row, dict):
            continue
        tk = ident_val(row, "type_key", "api_name") or ""
        tn = ident_val(row, "name") or ""
        if rt in (tk, tn):
            title_field = "名称"
            try:
                fpayload = cli.call(("workitem", "meta-fields"), {"project_key": pk, "work_item_type": tk})
                frows = fpayload.get("list") if isinstance(fpayload, dict) else []
                for f in (frows or ()):
                    if isinstance(f, dict) and f.get("field_key") == "name" and f.get("field_name"):
                        title_field = str(f["field_name"]).strip()
                        break
            except PluginError:
                pass
            return (tk, tn or rt, title_field)
    raise PluginError(f"空间内不支持的工作项类型「{rt}」")


def _resolve_assignee(cli, pk, raw_assignee):
    q = str(raw_assignee or "").strip()
    if not q:
        return None
    if q.isdigit() and 15 <= len(q) <= 22:
        return {"user_key": q, "name": q}
    payload = cli.call(("user", "search"), {"project_key": pk, "user_keys": [q]})
    rows = _extract_users_rows(payload)
    if not rows:
        raise PluginError(f"Meego 中未找到用户「{q}」（请确认中文名或邮箱）")
    uniq = {}
    for r in rows:
        uk = ident_val(r, "user_key", "userKey", "key", "id")
        if not uk:
            continue
        nm = ident_val(r, "name_cn", "name", "display_name", "name_en") or uk
        em = ident_val(r, "email") or ""
        uniq[uk] = {"user_key": uk, "name": nm, "email": em}
    cands = list(uniq.values())
    if not cands:
        raise PluginError(f"Meego 中未找到用户「{q}」")
    if len(cands) == 1:
        return cands[0]
    exact = [c for c in cands if q in (c["name"], c["email"], c["user_key"])]
    if len(exact) == 1:
        return exact[0]
    desc = "、".join(f"{c['name']}" + (f"({c['email']})" if c["email"] else f"({c['user_key']})") for c in cands[:6])
    raise PluginError(f"「{q}」命中多位候选人，请明确：{desc}")


def _extract_moql_value(field_obj):
    if not isinstance(field_obj, dict):
        return ""
    val = field_obj.get("value")
    if not isinstance(val, dict):
        return short_text(val, 100) if val is not None else ""
    vtype = str(field_obj.get("value_type") or "").strip()
    if "string_value" in val and val["string_value"] is not None:
        return short_text(val["string_value"], 120)
    if "long_value" in val and val["long_value"] is not None:
        return str(val["long_value"])
    if "bool_value" in val and val["bool_value"] is not None:
        return "是" if val["bool_value"] else "否"
    if "timestamp" in val and val["timestamp"] is not None:
        try:
            ts = float(val["timestamp"])
            if ts > 1e12:
                ts /= 1000.0
            return dt.datetime.fromtimestamp(ts, BEIJING).strftime("%Y-%m-%d %H:%M")
        except (TypeError, ValueError, OSError):
            return str(val["timestamp"])
    if "key_label_value" in val and isinstance(val["key_label_value"], dict):
        kl = val["key_label_value"]
        return str(kl.get("label") or kl.get("key") or "").strip()
    if "key_label_value_list" in val and isinstance(val["key_label_value_list"], list):
        items = [str(x.get("label") or x.get("key") or "").strip() for x in val["key_label_value_list"] if isinstance(x, dict)]
        return "、".join(x for x in items if x)
    if "user_value_list" in val and isinstance(val["user_value_list"], list):
        names = [str(u.get("name_cn") or u.get("name_en") or u.get("user_key") or "").strip() for u in val["user_value_list"] if isinstance(u, dict)]
        return "、".join(x for x in names if x)
    if vtype and vtype in val:
        return short_text(val[vtype], 100)
    return short_text(val, 100)


def action_query(args, *, cfg, cli=None):
    cli = cli or MeegleCLI(cfg, timeout=20)
    space = _resolve_space(cli, args.space)
    type_key, type_name, title_field = _resolve_type(cli, space["project_key"], args.type)
    role = str(args.role or "current").strip().lower()
    if role not in _ROLE_FIELD:
        raise PluginError(f"不支持的筛选角色「{role}」（可选：current、operator、reporter、owner）")

    conds = []
    filters_desc = []
    if not args.all:
        conds.append("`是否完成` = false")
        filters_desc.append("仅未完成")
    else:
        filters_desc.append("含已完成")

    if args.assignee:
        user = _resolve_assignee(cli, space["project_key"], args.assignee)
        f_name, op = _ROLE_FIELD[role]
        uid = _mql_escape_val(user["user_key"])
        if op == "in":
            conds.append(f"`{f_name}` in ('<id:{uid}>')")
        else:
            conds.append(f"`{f_name}` = '<id:{uid}>'")
        filters_desc.append(f"{f_name}={user['name']}")

    if args.status:
        st = _mql_escape_val(args.status.strip())
        conds.append(f"`状态` = '{st}'")
        filters_desc.append(f"状态={args.status.strip()}")

    if args.priority:
        pr = str(args.priority).strip().upper()
        conds.append(f"`优先级` = '{_mql_escape_val(pr)}'")
        filters_desc.append(f"优先级={pr}")

    if args.keyword:
        kw = _mql_escape_like(args.keyword.strip())
        conds.append(f"`{title_field}` like '%{kw}%'")
        filters_desc.append(f"关键词={args.keyword.strip()}")

    limit = max(1, min(50, int(args.limit or 15)))
    select_cols = ", ".join(f"`{_mql_escape_ident(c)}`" for c in ("工作项id", title_field, "状态", "优先级", "当前负责人", "更新时间"))
    where_sql = f" WHERE {' AND '.join(conds)}" if conds else ""
    mql = f"SELECT {select_cols} FROM `{_mql_escape_ident(space['name'])}`.`{_mql_escape_ident(type_name)}`{where_sql} ORDER BY `更新时间` DESC LIMIT {limit}"

    payload = cli.call(("workitem", "query"), {"project_key": space["project_key"], "mql": mql})
    glist = payload.get("list") if isinstance(payload, dict) else []
    total_count = int((glist[0] or {}).get("count") or 0) if isinstance(glist, list) and glist and isinstance(glist[0], dict) else 0
    raw_rows = ((payload.get("data") or {}).get("1") or []) if isinstance(payload.get("data"), dict) else []

    items = []
    for row in raw_rows[:limit]:
        fmap = {str(f.get("key") or ""): _extract_moql_value(f) for f in (row.get("moql_field_list") or ()) if isinstance(f, dict)}
        wid = fmap.get("work_item_id") or ""
        items.append({
            "work_item_id": wid,
            "title": (fmap.get("name") or "").replace("\n", " ").strip()[:100],
            "status": fmap.get("work_item_status") or "",
            "priority": fmap.get("priority") or "",
            "assignees": fmap.get("current_status_operator") or "",
            "updated_at": fmap.get("updated_at") or "",
            "url": _item_url(cfg, space["simple_name"], type_key, wid),
        })

    out = {
        "ok": True,
        "action": "query",
        "space": space["name"],
        "project_key": space["project_key"],
        "type": type_name,
        "filters": filters_desc,
        "total_count": total_count or len(items),
        "returned": len(items),
        "items": items,
    }
    lines = [
        f"Meego 查询（空间：{space['name']}｜类型：{type_name}｜条件：{'；'.join(filters_desc)}）：共 {out['total_count']} 条"
        + (f"（展示前 {len(items)} 条，按更新时间倒序）" if out["total_count"] > len(items) else "")
    ]
    if not items:
        lines.append("（无匹配工作项）")
    else:
        for idx, it in enumerate(items, 1):
            meta = "｜".join(x for x in (it["status"], it["priority"], it["assignees"] and f"负责人:{it['assignees']}", it["updated_at"]) if x)
            lines.append(f"{idx}. #{it['work_item_id']} {it['title']}（{meta}）" + (f"\n   链接：{it['url']}" if it["url"] else ""))
    return out, "\n".join(lines)


def action_detail(args, *, cfg, cli=None):
    wid = str(args.id or "").strip().lstrip("#")
    if not wid.isdigit():
        raise PluginError("查工单详情请提供数字工作项 ID（--id 100001）")
    cli = cli or MeegleCLI(cfg, timeout=20)
    space = _resolve_space(cli, args.space)
    payload = cli.call(
        ("workitem", "get"),
        flags=("--project-key", space["project_key"], "--work-item-id", wid, "--fields", "description,current_status_operator,work_item_status,priority,archiving_status"),
    )
    attr = payload.get("work_item_attribute") if isinstance(payload.get("work_item_attribute"), dict) else payload
    fields = {r.get("field_key"): r.get("value") for r in (payload.get("work_item_fields") or ()) if isinstance(r, dict)}
    title = short_text(first_val(attr, "work_item_name", "name", "title") or wid, 120)
    status_raw = first_val(attr, "work_item_status", "status") or fields.get("work_item_status")
    status = short_text(first_val(status_raw, "label", "name", "state_name", "key") if isinstance(status_raw, dict) else status_raw, 40)
    prio_raw = fields.get("priority") or attr.get("priority")
    prio = short_text(first_val(prio_raw, "label", "name", "key") if isinstance(prio_raw, dict) else prio_raw, 20)
    desc = short_text(fields.get("description") or first_val(attr, "description", "desc") or "", 800)

    roles_summary = []
    for rm in (attr.get("role_members") or ()):
        if isinstance(rm, dict) and rm.get("members"):
            mnames = [str(m.get("name") or m.get("key") or "").strip() for m in rm["members"] if isinstance(m, dict)]
            if mnames:
                roles_summary.append(f"{rm.get('name') or rm.get('key')}: {'、'.join(mnames)}")

    comments_raw = []
    try:
        comments_raw = cli.comments(space["project_key"], wid)
    except PluginError:
        comments_raw = []

    raw_keys = extract_numeric_user_keys(" ".join([desc, *(str(c) for c in comments_raw[-5:])]))
    store = None
    try:
        store = TriageStateStore()
    except Exception:
        store = None
    _, user_map = resolve_meego_entities(cli, store, spaces=(), user_keys=raw_keys, persist=False)

    desc = replace_user_keys_in_text(desc, user_map)
    comments = []
    for c in comments_raw[-5:]:
        if not isinstance(c, dict):
            continue
        who = ident_val(c, "operator", "user_key", "creator", "author") or ""
        who_name = user_map.get(who, who)
        body = replace_user_keys_in_text(short_text(first_val(c, "content", "comment", "text") or "", 240), user_map)
        if body:
            comments.append(f"{who_name or '匿名'}: {body}")

    owned = attr.get("owned_project") if isinstance(attr.get("owned_project"), dict) else {}
    slug = ident_val(owned, "simple_name") or space["simple_name"]
    sp_name = ident_val(owned, "name") or space["name"]
    type_key = ident_val(attr, "work_item_type_key") or "issue"
    url = _item_url(cfg, slug, type_key, wid)

    out = {
        "ok": True,
        "action": "detail",
        "work_item_id": wid,
        "space": sp_name,
        "title": title,
        "status": status,
        "priority": prio,
        "roles": roles_summary,
        "description": desc,
        "comments": comments,
        "url": url,
    }
    lines = [f"Meego 工单 #{wid}：{title}", f"- 空间：{sp_name}｜状态：{status or '未知'}｜优先级：{prio or '未标'}"]
    if roles_summary:
        lines.append(f"- 角色成员：{'；'.join(roles_summary)}")
    if attr.get("update_time"):
        lines.append(f"- 更新时间：{attr['update_time']}")
    if desc:
        lines.append(f"- 描述：{desc}")
    if comments:
        lines.append("- 最近评论：\n  " + "\n  ".join(comments))
    if url:
        lines.append(f"- 链接：{url}")
    return out, "\n".join(lines)


def action_spaces(args, *, cfg, cli=None):
    cli = cli or MeegleCLI(cfg, timeout=20)
    rows = _extract_projects_rows(cli.call(("project", "search"), {}))
    spaces = [{"name": ident_val(r, "name", "project_name") or "", "project_key": ident_val(r, "project_key", "key") or "", "simple_name": ident_val(r, "simple_name") or ""} for r in rows]
    out = {"ok": True, "action": "spaces", "count": len(spaces), "spaces": spaces}
    lines = [f"可访问 Meego 空间（共 {len(spaces)} 个）："] + [f"- {s['name']}（key: {s['project_key']}｜slug: {s['simple_name']}）" for s in spaces]
    return out, "\n".join(lines)


def action_users(args, *, cfg, cli=None):
    q = str(args.name or args.assignee or "").strip()
    if not q:
        raise PluginError("查用户请指定 --name 姓名或邮箱")
    cli = cli or MeegleCLI(cfg, timeout=20)
    space = _resolve_space(cli, args.space)
    rows = _extract_users_rows(cli.call(("user", "search"), {"project_key": space["project_key"], "user_keys": [q]}))
    users = [{"name": ident_val(r, "name_cn", "name", "name_en") or "", "user_key": ident_val(r, "user_key", "key", "id") or "", "email": ident_val(r, "email") or ""} for r in rows]
    out = {"ok": True, "action": "users", "query": q, "users": users}
    lines = [f"Meego 用户搜索「{q}」（共 {len(users)} 条）："] + [f"- {u['name']}（key: {u['user_key']}｜email: {u['email'] or '无'}）" for u in users]
    return out, "\n".join(lines)


_ACTIONS = {"query": action_query, "detail": action_detail, "spaces": action_spaces, "users": action_users}


def build_parser():
    p = argparse.ArgumentParser(description="dudu-core Meego 实时只读查询插件", allow_abbrev=False)
    p.add_argument("--action", "-a", default="query", choices=sorted(_ACTIONS.keys()), help="查询动作（默认 query）")
    p.add_argument("--space", "-s", default="", help="空间名称、simpleName 或 project_key（不传自动选最近空间）")
    p.add_argument("--type", "-t", default="缺陷", help="工作项类型（默认 缺陷；可选 需求/story/子任务 等）")
    p.add_argument("--assignee", "--user", default="", help="负责人姓名、邮箱或 user_key")
    p.add_argument("--role", default="current", choices=sorted(_ROLE_FIELD.keys()), help="人员字段口径（默认 current=当前负责人）")
    p.add_argument("--all", action="store_true", help="包含已完成工作项（默认仅查未完成）")
    p.add_argument("--status", default="", help="按状态筛选（如 开始/待修复/验证中）")
    p.add_argument("--priority", default="", help="按优先级筛选（如 P0/P1/P2）")
    p.add_argument("--keyword", "-k", default="", help="标题模糊关键词")
    p.add_argument("--limit", "-n", type=int, default=15, help="最多返回明细条数（1–50，默认 15）")
    p.add_argument("--id", default="", help="工作项 ID（--action detail 时必填）")
    p.add_argument("--name", default="", help="用户搜索姓名（--action users 时使用）")
    p.add_argument("--config", default=None, help="自定义 config.json 路径（测试用）")
    p.add_argument("--json", action="store_true", dest="as_json", help="输出 JSON")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    cfg = load_plugin_config(args.config)
    try:
        out, text = _ACTIONS[args.action](args, cfg=cfg)
    except Exception as exc:
        print(scrub_text(f"Meego 查询失败：{exc}"), file=sys.stderr)
        return 1
    if args.as_json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(text[:4000])
    return 0


if __name__ == "__main__":
    sys.exit(main())
