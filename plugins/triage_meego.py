#!/usr/bin/env python3
"""Meego 分诊插件：经 meegle CLI 拉取本人待办与工单评论，过滤终态与本人发言，摘要与草稿推私聊。"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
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
    AuthError, PluginError, TriageStateStore, VALID_TRIAGE_MODES, build_reminder_summary,
    build_triage_card, deliver_triage_dm, format_triage_dm,
    load_plugin_config, owner_meego_identity, resolve_triage_notify_mode, scrub_text, short_text,
    summarize_with_deepseek, timestamp_ms,
)

DEFAULT_HOST = "project.feishu.cn"
PAGE_LIMIT = 100
OVERLAP_MS = 300_000
NEW_WATCH_LOOKBACK_MS = 3_600_000
BATCH_LIMIT = 20
CLOSED_TERMINAL = frozenset({
    "关闭", "完成", "拒绝", "已关闭", "已完成", "已拒绝", "不是问题", "不再修复",
    "closed", "done", "rejected", "wontfix", "已验证", "verified",
})
ACTOR_FIELDS = ("user_key", "userKey", "key", "id", "name_cn", "name", "display_name", "name_en")
_AUTH_ERR_RE = re.compile(
    r"not logged in|not authenticated|unauthorized|auth(?:entication)?[_ -]expired|"
    r"invalid.token|token.{0,18}expired|(?:http|status|code)\D{0,8}401|未登录|登录.{0,6}过期",
    re.I,
)


def extract_numeric_user_keys(text):
    if not text:
        return []
    return list(dict.fromkeys(re.findall(r"(?<!\d)\d{15,22}(?!\d)", str(text))))


def replace_user_keys_in_text(text, user_map):
    raw = str(text or "")
    if not raw or not user_map:
        return raw
    return re.sub(r"(?<!\d)(\d{15,22})(?!\d)", lambda m: user_map.get(m.group(1), m.group(1)), raw)


def _extract_projects_rows(payload):
    if isinstance(payload, list):
        return [r for r in payload if isinstance(r, dict)]
    if isinstance(payload, dict):
        data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
        rows = first_val(data, "projects", "items", "list") or first_val(payload, "projects", "items", "list")
        if isinstance(rows, list):
            return [r for r in rows if isinstance(r, dict)]
    return []


def _extract_users_rows(payload):
    if isinstance(payload, list):
        return [r for r in payload if isinstance(r, dict)]
    if isinstance(payload, dict):
        data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
        rows = first_val(data, "users", "items", "list") or first_val(payload, "users", "items", "list")
        if isinstance(rows, list):
            return [r for r in rows if isinstance(r, dict)]
    return []


def resolve_meego_entities(client, store, *, spaces=(), user_keys=(), persist=True):
    snap = store.read() if (store is not None and store.path.is_file()) else {}
    ent = snap.get("meego_entities") if isinstance(snap.get("meego_entities"), dict) else {}
    cached_spaces = dict(ent.get("spaces") or {}) if isinstance(ent.get("spaces"), dict) else {}
    cached_users = dict(ent.get("users") or {}) if isinstance(ent.get("users"), dict) else {}

    space_map = client.resolve_spaces(spaces, cache=cached_spaces) if spaces else cached_spaces
    user_map = client.resolve_users(user_keys, cache=cached_users) if user_keys else cached_users

    if persist and store is not None:
        new_sp = {k: v for k, v in space_map.items() if k not in cached_spaces and v}
        new_us = {k: v for k, v in user_map.items() if k not in cached_users and v}
        if new_sp or new_us:
            def _save(st, _now):
                me = st.setdefault("meego_entities", {"spaces": {}, "users": {}})
                me.setdefault("spaces", {}).update(new_sp)
                me.setdefault("users", {}).update(new_us)
            store.mutate(_save)
    return space_map, user_map


def first_val(row, *keys):
    return next((row[k] for k in keys if row.get(k) is not None), None)


def ident_val(row, *keys):
    val = first_val(row, *keys)
    return str(val).strip() if type(val) in (int, str) and str(val).strip() != "" else None


def brief_value(value, limit=120):
    if isinstance(value, dict):
        value = first_val(value, "name", "display_name", "label", "state_name", "user_key", "id", "value")
    if isinstance(value, list):
        value = "、".join(filter(None, (brief_value(it, 40) for it in value[:4])))
    return str(value)[:limit] if type(value) in (str, int) else None


def extract_rows(payload, names):
    env = payload if isinstance(payload, dict) else {}
    data = env.get("data", payload)
    if isinstance(data, list) and all(isinstance(r, dict) for r in data):
        return data, env
    if isinstance(data, dict):
        rows = first_val(data, *names)
        if isinstance(rows, list) and all(isinstance(r, dict) for r in rows):
            return rows, {**env, **data}
    raise PluginError("Meego 响应缺少记录列表")


def has_more_pages(meta, rows, count):
    pmeta = meta.get("pagination") if isinstance(meta.get("pagination"), dict) else {}
    hm = first_val(pmeta, "has_more", "hasMore")
    if hm is None:
        hm = first_val(meta, "has_more", "hasMore")
    total = first_val(pmeta, "total", "total_count")
    if total is None:
        total = first_val(meta, "total", "total_count")
    if type(hm) is bool:
        return hm
    if type(total) is int:
        return count < total
    return len(rows) >= 50


def resolve_meegle_bin(cfg=None, explicit=None):
    for cand in (
        explicit,
        os.environ.get("DUDU_MEEGLE_CLI"),
        os.environ.get("DUDU_MEEGLE"),
        get_setting("paths.meegle", "", config=cfg),
        get_setting("meego.cli", "", config=cfg),
    ):
        if isinstance(cand, str) and cand.strip():
            return str(Path(cand.strip()).expanduser())
    found = shutil.which("meegle")
    if found:
        return found
    for fallback in ("~/.local/share/npm/bin/meegle", "~/.local/bin/meegle", "/opt/homebrew/bin/meegle"):
        fp = Path(fallback).expanduser()
        if fp.is_file():
            return str(fp)
    return "meegle"


def meego_host(cfg=None):
    raw = str(get_setting("meego.host", DEFAULT_HOST, config=cfg) or DEFAULT_HOST).strip()
    return raw.removeprefix("https://").removeprefix("http://").split("/", 1)[0].rstrip("/.").lower() or DEFAULT_HOST


def meego_item_url(cfg, space, wid):
    host = meego_host(cfg)
    slug = str(get_setting("meego.space_slug", "", config=cfg) or "").strip() or str(space or "").strip()
    if not slug or not str(wid or "").isdecimal():
        return ""
    return f"https://{host}/{slug}/issue/detail/{wid}"


class MeegleCLI:
    def __init__(self, cfg=None, *, binary=None, profile=None, timeout=15):
        self.cfg = cfg or {}
        self.program = resolve_meegle_bin(cfg, explicit=binary)
        self.profile = (
            profile
            if profile is not None
            else (os.environ.get("DUDU_MEEGO_PROFILE") or str(get_setting("meego.profile", "", config=cfg) or "").strip())
        )
        self.timeout = timeout

    def call(self, command, params=None, *, flags=()):
        argv = [self.program, *command, *flags, "--format", "json"]
        if self.profile:
            argv += ["--profile", self.profile]
        if params is not None:
            argv += ["--params", json.dumps(params, ensure_ascii=False)]
        env = dict(os.environ)
        extra_bins = [str(Path("~/.local/bin").expanduser()), "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"]
        cur_path = env.get("PATH") or ""
        env["PATH"] = os.pathsep.join([p for p in (*extra_bins, cur_path) if p])
        if not bool(get_setting("meego.use_proxy", False, config=self.cfg)):
            for pk in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
                env.pop(pk, None)
        try:
            res = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=self.timeout, env=env)
        except FileNotFoundError:
            raise PluginError(f"未找到 meegle CLI：{self.program}（可通过环境变量 MEEGLE_BIN 或 --meegle-bin 指定路径）") from None
        except subprocess.TimeoutExpired:
            raise PluginError(f"meegle {' '.join(command)} 执行超时") from None
        except OSError as exc:
            raise PluginError(f"启动 meegle 失败：{exc}") from None

        payload = None
        if res.stdout.strip():
            try:
                payload = json.loads(res.stdout)
            except ValueError:
                payload = None
        if res.returncode != 0 or (isinstance(payload, dict) and (payload.get("ok") is False or payload.get("error"))):
            combined = (res.stderr or "") + "\n" + (res.stdout or "")
            if _AUTH_ERR_RE.search(combined):
                raise AuthError("Meego 登录已失效，请重新登录 meegle")
            raise PluginError(f"meegle {' '.join(command)} 失败：{scrub_text(combined, limit=200)}")
        if payload is None:
            raise PluginError(f"meegle {' '.join(command)} 未返回合法 JSON")
        return payload

    def check_auth(self):
        status = self.call(("auth", "status"))
        if status.get("authenticated") is not True:
            raise AuthError("Meego 登录已失效")
        expected = meego_host(self.cfg)
        actual = str(status.get("host") or "").lower().rstrip(".")
        if actual and actual != expected:
            raise PluginError(f"Meego 登录站点不符（当前：{actual}，期望：{expected}）")
        return status

    def pages(self, command, names, params):
        session, seen, count = None, set(), 0
        for page in range(1, PAGE_LIMIT + 1):
            req = {**params, "page_num": page}
            if session and command == ("mywork", "todo"):
                req["session_id"] = session
            rows, meta = extract_rows(self.call(command, req), names)
            sig = json.dumps(rows, sort_keys=True, ensure_ascii=False)
            if rows and sig in seen:
                raise PluginError("Meego 分页返回重复页")
            seen.add(sig)
            yield from rows
            count += len(rows)
            if not has_more_pages(meta, rows, count) or not rows:
                return
            session = meta.get("session_id") or session
        raise PluginError("Meego 分页超出上限")

    def todos(self):
        return list(self.pages(
            ("mywork", "todo"),
            ("list", "items", "data", "todos", "todo_list", "work_items"),
            {"action": "todo", "todo_scope": "all"},
        ))

    def comments(self, space, wid, since_ms=0):
        return list(self.pages(
            ("comment", "list"),
            ("list", "items", "data", "comments", "comment_list"),
            {"project_key": space, "work_item_id": wid, "start_time": int(since_ms)},
        ))

    def batch_work_items(self, by_space):
        result = {}
        for space, wids in sorted(by_space.items()):
            uniq = sorted(set(wids))
            for i in range(0, len(uniq), BATCH_LIMIT):
                chunk = uniq[i : i + BATCH_LIMIT]
                try:
                    payload = self.call(
                        ("workitem", "+batch-get"),
                        flags=("--project-key", space, "--work-item-ids", ",".join(chunk),
                               "--fields", "current_status_operator,description"),
                    )
                except PluginError:
                    continue
                if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
                    continue
                for entry in payload["results"]:
                    if not isinstance(entry, dict) or not isinstance(entry.get("data"), dict):
                        continue
                    detail = entry["data"]
                    attr = detail.get("work_item_attribute") if isinstance(detail.get("work_item_attribute"), dict) else detail
                    wid = ident_val(entry, "work_item_id") or ident_val(attr, "work_item_id")
                    if wid not in chunk:
                        continue
                    fields = {r.get("field_key"): r.get("value") for r in (detail.get("work_item_fields") or []) if isinstance(r, dict)}
                    title = first_val(attr, "work_item_name", "name", "title")
                    status = first_val(attr, "work_item_status", "status", "state") or fields.get("status")
                    desc = brief_value(fields.get("description") or first_val(attr, "description", "desc"), 600)
                    terminal = first_val(attr, "is_closed", "is_completed", "terminal")
                    status_lbl = brief_value(status)
                    if isinstance(status, dict):
                        terminal = first_val(status, "is_closed", "is_completed", "terminal") or terminal
                        lbl = first_val(status, "name", "state_name", "status", "state_key", "key")
                        if lbl:
                            status_lbl = brief_value(lbl)
                    result[(space, wid)] = {
                        "title": brief_value(title),
                        "status": status_lbl,
                        "description": desc,
                        "assignees": brief_value(fields.get("current_status_operator")),
                        "terminal": bool(terminal is True),
                        **operation_detail(detail),
                        **operation_detail(attr),
                    }
        return result

    def add_comment(self, space, wid, body):
        return self.call(("comment", "add"), {"project_key": space, "work_item_id": wid, "content": body})

    def resolve_spaces(self, space_keys, *, cache=None):
        mapping = dict(cache or {})
        missing = [str(k).strip() for k in dict.fromkeys(space_keys or ()) if str(k or "").strip() and str(k).strip() not in mapping]
        if not missing:
            return mapping
        try:
            for row in _extract_projects_rows(self.call(("project", "search"), {})):
                pk = ident_val(row, "project_key", "projectKey", "key")
                name = ident_val(row, "name", "project_name", "simple_name")
                if pk and name:
                    mapping[pk] = name
        except PluginError:
            pass
        for sk in [k for k in missing if k not in mapping]:
            try:
                for row in _extract_projects_rows(self.call(("project", "search"), {"project_key": sk})):
                    pk = ident_val(row, "project_key", "projectKey", "key") or sk
                    name = ident_val(row, "name", "project_name", "simple_name")
                    if name:
                        mapping[pk] = name
            except PluginError:
                continue
        return mapping

    def resolve_users(self, user_keys, *, cache=None):
        mapping = dict(cache or {})
        missing = [
            k for k in dict.fromkeys(str(x or "").strip() for x in (user_keys or ()))
            if k and k.isdecimal() and len(k) >= 10 and k not in mapping
        ]
        for i in range(0, len(missing), 50):
            batch = missing[i : i + 50]
            try:
                payload = self.call(("user", "search"), {"user_keys": batch})
            except PluginError:
                continue
            for row in _extract_users_rows(payload):
                uk = ident_val(row, "user_key", "userKey", "key", "id", "username")
                name = ident_val(row, "name_cn", "name", "display_name", "name_en")
                if uk and name:
                    mapping[uk] = name
        return mapping


def actor_of(row):
    author = first_val(row, "creator", "author", "created_by")
    key = ident_val(row, "creator_key", "user_key", "creator_id", "author_key")
    if isinstance(author, dict):
        key = ident_val(author, "user_key", "userKey", "key", "id") or key
        name = ident_val(author, "name_cn", "name", "display_name", "name_en")
    else:
        txt = str(author).strip() if type(author) in (str, int) else ""
        if txt.isdecimal() or re.fullmatch(r"(?:ou|ouid|user)_[A-Za-z0-9_-]+", txt):
            return key or txt, None
        name = txt if txt and txt != key else None
    return key, name


def operation_detail(row):
    if not isinstance(row, dict):
        return {}
    if isinstance(row.get("operation_detail"), dict):
        row = {**row["operation_detail"], **row}
    vals = {
        "operator": first_val(row, "operator", "status_operator", "last_operator", "updated_by", "update_user"),
        "operator_key": first_val(row, "operator_key", "operator_id", "updated_by_key", "updated_by_id"),
        "operator_name": first_val(row, "operator_name", "updated_by_name"),
    }
    return {k: v for k, v in vals.items() if v is not None}


def event_time_ms(row):
    return timestamp_ms(first_val(row, "occurred_at", "create_time", "created_at", "createdAt", "created_time"))


def is_terminal_status(status, terminal_flag=False):
    if terminal_flag:
        return True
    s = str(status or "").strip().casefold()
    return s in CLOSED_TERMINAL or s == "closed_terminal"


def is_owner_value(value, owners):
    if not owners or value is None:
        return False
    if isinstance(value, dict):
        return any(is_owner_value(value.get(k), owners) for k in ACTOR_FIELDS)
    return type(value) in (int, str) and str(value).strip().casefold() in owners


def is_mentioned(row, owner_key, owner_name, body):
    targets = {x.casefold() for x in (owner_key, owner_name) if x}
    if not targets:
        return False

    def _hit(val):
        if isinstance(val, list):
            return any(_hit(x) for x in val)
        if isinstance(val, dict):
            return any(_hit(val.get(k)) for k in ("user_key", "userKey", "id", "name", "user"))
        return val is not None and str(val).strip().casefold() in targets

    for field in ("mentions", "mentioned_users", "mentioned_user_keys", "at_users"):
        if _hit(row.get(field)):
            return True
    pats = [re.escape(x) for x in (owner_key, owner_name) if x]
    return bool(pats and re.search(r"(?:^|\W)@[ \t]*(?:" + "|".join(pats) + r")(?![\w-])", str(body or ""), re.I))


def _extract_comment_body(crow):
    body_raw = first_val(crow, "content", "text", "comment_content") or ""
    body = body_raw if isinstance(body_raw, str) else json.dumps(body_raw, ensure_ascii=False)
    has_img = bool(re.search(r"<img\b|!\[[^\]]*\]\(", body, re.I))
    plain = re.sub(r"<[^>]+>", " ", body) if "<" in body and ">" in body else body
    if not scrub_text(plain, limit=900).strip():
        att = first_val(crow, "file_url", "file_urls", "attachments", "files", "images")
        if has_img or (att is not None and att != "" and att != [] and att != {}):
            return "[图片/附件评论]"
        return ""
    return scrub_text(body, limit=900).strip()


def _collect_user_keys(obj, out):
    if isinstance(obj, dict):
        for k in ("user_key", "userKey", "key", "id", "operator_key", "operator_id", "updated_by_key", "updated_by_id"):
            v = obj.get(k)
            if type(v) in (str, int) and str(v).strip().isdecimal():
                out.append(str(v).strip())
        if "operator" in obj:
            _collect_user_keys(obj["operator"], out)
    elif type(obj) in (str, int):
        s = str(obj).strip()
        if s.isdecimal():
            out.append(s)


def _merge_work_item_candidates(group, meta, user_map, owners):
    todos = [x for x in group if not x.get("is_comment")]
    comments = sorted(
        (x for x in group if x.get("is_comment")),
        key=lambda x: (x.get("occurred_at_ms") or 0, x.get("event_key") or ""),
    )
    if not todos:
        comments = [x for x in comments if not x.get("_enrich_todo_only")]
        if not comments:
            return None

    all_event_keys = list(dict.fromkeys(x["event_key"] for x in [*todos, *comments]))
    deferred_cids = [x["comment_id"] for x in comments if x.get("comment_id")]
    mentioned = [x for x in comments if x.get("action") == "@你"]

    if mentioned:
        m = dict(todos[-1] if todos else mentioned[-1])
        m["action"] = "@你"
        m["event_type"] = "meego.mentioned"
        m["event_key"] = mentioned[-1]["event_key"]
    elif todos:
        m = dict(todos[-1])
        m["action"] = "新待办"
        m["event_type"] = "meego.todo_added"
        m["event_key"] = todos[-1]["event_key"]
    else:
        m = dict(comments[-1])
        m["action"] = "新评论"
        m["event_type"] = "meego.commented"
        m["event_key"] = comments[-1]["event_key"]

    if comments:
        lead = mentioned[-1] if mentioned else comments[-1]
        m["author"] = lead.get("author") or next((x["author"] for x in reversed(comments) if x.get("author")), m.get("author") or "")
        m["author_key"] = lead.get("author_key") or m.get("author_key") or ""
        m["occurred_at_ms"] = max(x.get("occurred_at_ms") or 0 for x in [*todos, *comments]) or m.get("occurred_at_ms")
        if len(comments) == 1:
            m["body"] = comments[0].get("body") or ""
        else:
            tail = comments[-3:]
            distinct_authors = {str(x.get("author") or "").strip() for x in tail if str(x.get("author") or "").strip()}
            lines = []
            for x in tail:
                btxt = str(x.get("body") or "").strip()
                if not btxt:
                    continue
                auth = str(x.get("author") or "").strip()
                lines.append(f"{auth}：{btxt}" if auth and (len(distinct_authors) > 1 or todos) else btxt)
            merged_body = "\n".join(lines)
            if len(comments) > 3:
                merged_body = f"（本轮新增 {len(comments)} 条评论）\n{merged_body}"
            m["body"] = scrub_text(merged_body, limit=900).strip()
    else:
        if not m.get("author"):
            op_detail = operation_detail(m)
            op_name = op_detail.get("operator_name")
            op_key = op_detail.get("operator_key")
            op_raw = op_detail.get("operator")
            cand_author = ""
            if isinstance(op_name, str) and op_name.strip() and not is_owner_value(op_name, owners):
                cand_author = user_map.get(op_name.strip()) or op_name.strip()
            if not cand_author and op_key is not None:
                ok_str = str(op_key).strip()
                if ok_str and not is_owner_value(ok_str, owners):
                    cand_author = user_map.get(ok_str) or ok_str
            if not cand_author and op_raw is not None:
                if isinstance(op_raw, dict):
                    rk, rn = actor_of({"creator": op_raw})
                    if not is_owner_value(op_raw, owners):
                        cand_author = user_map.get(str(rk or "")) or rn or rk or ""
                elif type(op_raw) in (str, int):
                    rs = str(op_raw).strip()
                    if rs and not is_owner_value(rs, owners):
                        cand_author = user_map.get(rs) or rs
            if not cand_author:
                recent = m.get("recent_comments") or []
                if recent and not is_owner_value(recent[0].get("author"), owners) and not is_owner_value(recent[0].get("author_key"), owners):
                    cand_author = str(recent[0].get("author") or "").strip()
            if cand_author:
                m["author"] = cand_author
        if not m.get("body"):
            recent = m.get("recent_comments") or []
            if recent and not is_owner_value(recent[0].get("author"), owners) and not is_owner_value(recent[0].get("author_key"), owners) and str(recent[0].get("text") or "").strip():
                m["body"] = str(recent[0]["text"]).strip()
            elif meta.get("description"):
                m["body"] = replace_user_keys_in_text(scrub_text(meta.get("description") or "", limit=600).strip(), user_map)

    m["all_event_keys"] = all_event_keys
    m["_comment_ids"] = deferred_cids
    return m


def should_ignore_item(item, owners):
    if is_terminal_status(item.get("status"), bool(item.get("terminal"))):
        return True, "终态已过滤"
    if is_owner_value(item.get("author"), owners) or is_owner_value(item.get("author_key"), owners):
        return True, "本人发言已过滤"
    for op_val in operation_detail(item).values():
        if is_owner_value(op_val, owners):
            return True, "本人操作已过滤"
    if item.get("is_comment") and not str(item.get("body") or "").strip():
        return True, "空评论已过滤"
    occ = item.get("occurred_at_ms")
    if occ is not None:
        recent = item.get("recent_comments") or []
        if recent:
            latest = max(recent, key=lambda c: c.get("created_at_ms") or 0)
            latest_ms = latest.get("created_at_ms") or 0
            latest_is_owner = (
                is_owner_value(latest.get("author"), owners)
                or is_owner_value(latest.get("author_key"), owners)
            )
            if not item.get("is_comment") and latest_ms >= occ and latest_is_owner:
                return True, "本人已回复该待办"
            if item.get("is_comment") and latest_ms > occ and latest_is_owner:
                return True, "本人已回复该评论"
    return False, ""


def _stable_event_key(kind, space, wid, item_id):
    return f"meego:{kind}:{space}:{wid}:{item_id}"


def run_triage(*, config_path=None, state_base=None, meegle_bin=None, dry_run=False,
               advance_cursor=False, init_baseline=False, limit=20, clock=time.time,
               cli=None, llm_opener=None, lark=None, notify_mode=None, reminder_only=None):
    cfg = load_plugin_config(config_path)
    eff_mode = resolve_triage_notify_mode("meego", cfg, mode=notify_mode, reminder_only=reminder_only)
    is_reminder = eff_mode == "reminder"
    store = TriageStateStore(state_base, clock=clock)
    client = cli if cli is not None else MeegleCLI(cfg, binary=meegle_bin)
    client.check_auth()

    owner_key, owner_name = owner_meego_identity(cfg)
    owners = {x.casefold() for x in (owner_key, owner_name) if x}
    now_sec = float(clock())
    now_ms = int(now_sec * 1000)

    state_snap = store.read()
    seen = dict(state_snap.get("seen") or {})
    meego_cur = (state_snap.get("cursors") or {}).get("meego") or {}
    comment_cursors = dict(meego_cur.get("comments") or {})
    is_initialized = bool(meego_cur.get("initialized")) and (not init_baseline)
    last_sync_sec = float(meego_cur.get("last_sync") or 0.0)
    last_sync_ms = int(last_sync_sec * 1000) if (is_initialized and last_sync_sec > 0) else 0
    next_id_preview = max(1, int(state_snap.get("next_inbox_id") or 1))

    raw_todos = client.todos()
    candidates = []
    watched_items = set()
    unseen_todo_items = set()

    for row in raw_todos:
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
        todo_id = ident_val(row, "todo_id", "todoId", "task_id", "id") or ident_val(row, "node_id", "nodeId")
        if not todo_id:
            node = (row.get("node_info") or {}).get("node_state_key") if isinstance(row.get("node_info"), dict) else ""
            todo_id = f"{wid}|{node or ''}|{status}"
        title = brief_value(first_val(row, "title", "name", "work_item_name") or first_val(nested, "work_item_name", "name")) or f"#{wid}"
        watched_items.add((space, wid))
        todo_event_key = _stable_event_key("todo", space, wid, todo_id)
        if todo_event_key not in seen and not is_terminal_status(status):
            unseen_todo_items.add((space, wid))
        candidates.append({
            "event_key": todo_event_key,
            "event_type": "meego.todo_added",
            "source": "meego",
            "action": "新待办",
            "is_comment": False,
            "space": space,
            "space_or_repo": space,
            "wid": wid,
            "ref": f"#{wid}",
            "target": ["meego", space, wid],
            "title": title,
            "status": status,
            "terminal": is_terminal_status(status),
            "author": "",
            "author_key": "",
            "body": "",
            "occurred_at_ms": event_time_ms(row),
            "url": meego_item_url(cfg, space, wid),
            **operation_detail(nested),
            **operation_detail(row),
            **operation_detail(state_info),
        })

    for watch_entry in (get_setting("meego.watch", [], config=cfg) or ()):
        if isinstance(watch_entry, dict) and watch_entry.get("project_key") and watch_entry.get("work_item_id"):
            watched_items.add((str(watch_entry["project_key"]), str(watch_entry["work_item_id"])))
    for ck in comment_cursors:
        try:
            sp, wi = json.loads(ck)
            watched_items.add((str(sp), str(wi)))
        except (ValueError, TypeError):
            continue

    comments_by_item = {}
    new_comment_cursors = dict(comment_cursors)
    item_since_map = {}
    item_base_seen = {}
    skipped_seen = []
    for space, wid in sorted(watched_items):
        ck = json.dumps([space, wid], ensure_ascii=False)
        prev = comment_cursors.get(ck) if isinstance(comment_cursors.get(ck), dict) else None
        if prev is not None:
            since_ms = max(int(prev.get("floor") or 0), int(prev.get("until") or 0) - OVERLAP_MS)
            standalone_floor_ms = since_ms
        elif last_sync_ms > 0:
            standalone_floor_ms = max(0, last_sync_ms - OVERLAP_MS)
            since_ms = max(0, last_sync_ms - NEW_WATCH_LOOKBACK_MS) if (space, wid) in unseen_todo_items else standalone_floor_ms
        else:
            since_ms = 0
            standalone_floor_ms = 0
        try:
            c_rows = client.comments(space, wid, since_ms)
        except PluginError:
            c_rows = []
        comments_by_item[(space, wid)] = c_rows
        base_seen_c = dict(prev.get("seen") or {}) if prev else {}
        seen_c = dict(base_seen_c)
        item_since_map[(space, wid)] = since_ms
        item_base_seen[(space, wid)] = dict(base_seen_c)
        for crow in c_rows:
            cid = ident_val(crow, "comment_id", "commentId", "id")
            if not cid:
                continue
            at_ms = event_time_ms(crow) or now_ms
            if prev and cid in (prev.get("seen") or {}):
                skipped_seen.append(_stable_event_key("comment", space, wid, cid))
                seen_c[cid] = at_ms
                continue
            if since_ms > 0 and at_ms < since_ms:
                continue
            body = _extract_comment_body(crow)
            akey, aname = actor_of(crow)
            seen_c[cid] = at_ms
            at_me = is_mentioned(crow, owner_key, owner_name, body)
            candidates.append({
                "event_key": _stable_event_key("comment", space, wid, cid),
                "comment_id": cid,
                "_enrich_todo_only": bool(prev is None and standalone_floor_ms > 0 and at_ms < standalone_floor_ms),
                "event_type": "meego.mentioned" if at_me else "meego.commented",
                "source": "meego",
                "action": "@你" if at_me else "新评论",
                "is_comment": True,
                "space": space,
                "space_or_repo": space,
                "wid": wid,
                "ref": f"#{wid}",
                "target": ["meego", space, wid],
                "title": "",
                "status": "",
                "terminal": False,
                "author": aname or akey or "",
                "author_key": akey or "",
                "body": body,
                "occurred_at_ms": at_ms,
                "url": meego_item_url(cfg, space, wid),
            })
        floor_ms = int(prev.get("floor") or (since_ms if since_ms > 0 else now_ms)) if prev else (since_ms if since_ms > 0 else now_ms)
        new_comment_cursors[ck] = {"floor": floor_ms, "until": now_ms, "seen": seen_c}

    if init_baseline:
        all_keys = [c["event_key"] for c in candidates]
        store.mutate(lambda st, now: (
            st["seen"].update({k: now for k in all_keys}),
            st["cursors"]["meego"].update(initialized=True, last_sync=now, comments=new_comment_cursors),
        ))
        return {"source": "meego", "notify_mode": eff_mode, "fetched": len(candidates), "baseline_marked": len(all_keys), "filtered": 0, "skipped_seen": 0, "items": []}

    by_space = defaultdict(set)
    for c in candidates:
        by_space[c["space"]].add(c["wid"])
    item_meta = client.batch_work_items(by_space) if by_space else {}

    persist_now = (not dry_run) or advance_cursor
    raw_ukeys = []
    for c in candidates:
        for uk in (c.get("author_key"), c.get("author")):
            if uk:
                raw_ukeys.append(uk)
        _collect_user_keys(c.get("operator_key"), raw_ukeys)
        _collect_user_keys(c.get("operator"), raw_ukeys)
        raw_ukeys.extend(extract_numeric_user_keys(c.get("body")))
        for rc in comments_by_item.get((c["space"], c["wid"])) or ():
            ak, an = actor_of(rc)
            if ak:
                raw_ukeys.append(ak)
            if an:
                raw_ukeys.append(an)
            raw_ukeys.extend(extract_numeric_user_keys(first_val(rc, "content", "text", "comment_content")))
    for meta in item_meta.values():
        _collect_user_keys(meta.get("operator_key"), raw_ukeys)
        _collect_user_keys(meta.get("operator"), raw_ukeys)
    space_map, user_map = resolve_meego_entities(
        client, store, spaces=[c["space"] for c in candidates], user_keys=raw_ukeys, persist=persist_now,
    )

    filtered_out, results = [], []
    meego_cache_updates = {}
    grouped_candidates = {}

    for c in candidates:
        meta = item_meta.get((c["space"], c["wid"])) or {}
        if meta.get("title"):
            c["title"] = meta["title"]
        elif not c["title"]:
            c["title"] = f"Meego #{c['wid']}"
        if meta.get("status"):
            c["status"] = meta["status"]
        if meta.get("terminal"):
            c["terminal"] = True
        if c["event_type"] == "meego.todo_added" and not operation_detail(c):
            for k in ("operator", "operator_key", "operator_name"):
                if k in meta:
                    c[k] = meta[k]

        space_label = space_map.get(c["space"]) or c["space"]
        c["space_name"] = space_label
        if not c.get("author_key") and c.get("author") and str(c["author"]).isdecimal():
            c["author_key"] = str(c["author"])
        resolved_author = user_map.get(str(c.get("author_key") or "")) or user_map.get(str(c.get("author") or ""))
        if resolved_author:
            c["author"] = resolved_author
        if c.get("body"):
            c["body"] = replace_user_keys_in_text(c["body"], user_map)

        raw_c = comments_by_item.get((c["space"], c["wid"])) or []
        top_c = nlargest(3, raw_c, key=lambda r: event_time_ms(r) or 0)
        c["recent_comments"] = []
        for rc in top_c:
            ak, an = actor_of(rc)
            c_author = user_map.get(str(ak or "")) or an or ak or ""
            c_text = replace_user_keys_in_text(short_text(first_val(rc, "content", "text", "comment_content") or "", 160), user_map)
            c["recent_comments"].append({
                "author": c_author,
                "author_key": ak or "",
                "text": c_text,
                "created_at_ms": event_time_ms(rc),
            })

        wid_key = f"{c['space']}:{c['wid']}"
        meego_cache_updates[wid_key] = {
            "wid_key": wid_key,
            "space": c["space"],
            "space_name": space_label,
            "wid": c["wid"],
            "title": c["title"],
            "status": c["status"] or "处理中",
            "terminal": is_terminal_status(c["status"], c["terminal"]),
            "url": c["url"],
            "action": c["action"],
            "author": c["author"],
            "latest_comment": c["recent_comments"][0] if c["recent_comments"] else None,
            "updated_at": now_sec,
        }

        if c["event_key"] in seen:
            skipped_seen.append(c["event_key"])
            continue
        ignore, reason = should_ignore_item(c, owners)
        if ignore:
            filtered_out.append({"event_key": c["event_key"], "reason": reason, "title": c["title"]})
            if c.get("comment_id"):
                item_base_seen.setdefault((c["space"], c["wid"]), {})[c["comment_id"]] = c.get("occurred_at_ms") or now_ms
            continue
        grouped_candidates.setdefault((c["space"], c["wid"]), []).append(c)

    merged_list = []
    for item_key, group in grouped_candidates.items():
        merged = _merge_work_item_candidates(group, item_meta.get(item_key) or {}, user_map, owners)
        if merged is None:
            continue
        wid_key = f"{item_key[0]}:{item_key[1]}"
        if wid_key in meego_cache_updates:
            meego_cache_updates[wid_key].update(action=merged["action"], author=merged["author"])
        merged_list.append(merged)

    cap = max(1, int(limit))
    selected = merged_list[:cap]
    deferred = merged_list[cap:]
    for c in deferred:
        sp, wi = c["space"], c["wid"]
        ck = json.dumps([sp, wi], ensure_ascii=False)
        if ck in comment_cursors:
            new_comment_cursors[ck] = comment_cursors[ck]
        else:
            f_ms = item_since_map.get((sp, wi), 0)
            new_comment_cursors[ck] = {"floor": f_ms, "until": f_ms, "seen": item_base_seen.get((sp, wi), {})}

    for c in selected:
        wid_key = f"{c['space']}:{c['wid']}"
        seen_keys = c.get("all_event_keys") or [c["event_key"]]
        ai = build_reminder_summary(c, exclude_authors=owners) if is_reminder else summarize_with_deepseek(c, cfg, opener=llm_opener)
        ai["summary"] = replace_user_keys_in_text(ai["summary"], user_map)
        reply_hint = "" if is_reminder else f'dudu tool meego-reply --space {c["space"]} --work-item-id {c["wid"]} --body "{ai["draft"]}"'
        meego_cache_updates[wid_key].update(summary=ai["summary"], draft=ai["draft"])

        if persist_now:
            def _register(st, now, it=c, s=ai, rh=reply_hint, sk=seen_keys, nm=eff_mode, rm=is_reminder):
                iid_str = store.allocate_inbox_id(st)
                st["items"][iid_str] = {
                    "id": iid_str,
                    "source": "meego",
                    "event_key": it["event_key"],
                    "merged_event_keys": list(sk),
                    "event_type": it["event_type"],
                    "target": it["target"],
                    "space": it["space"],
                    "wid": it["wid"],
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
                return iid_str
            inbox_id = store.mutate(_register)
        else:
            inbox_id = f"I{next_id_preview}"
            next_id_preview += 1

        entry = {
            "inbox_id": inbox_id,
            "source": "meego",
            "event_key": c["event_key"],
            "event_type": c["event_type"],
            "space_or_repo": c.get("space_name") or c["space"],
            "space": c["space"],
            "wid": c["wid"],
            "ref": f"#{c['wid']}",
            "title": c["title"],
            "action": c["action"],
            "author": c["author"],
            "status": c["status"],
            "url": c["url"],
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
            dkey = "triage-meego-" + hashlib.sha256(c["event_key"].encode("utf-8")).hexdigest()[:20]
            res = deliver_triage_dm(cfg, state_base, dkey, entry, config_path=config_path, lark=lark, store=store)
            entry["sent"] = bool(res.get("sent"))
            store.mutate(lambda st, now, ks=seen_keys: st["seen"].update({k: now for k in ks}))
        elif advance_cursor:
            store.mutate(lambda st, now, ks=seen_keys: st["seen"].update({k: now for k in ks}))

        for k in seen_keys:
            seen[k] = now_sec
        results.append(entry)

    if (not dry_run) or advance_cursor:
        store.mutate(lambda st, now: (
            st["meego_items"].update(meego_cache_updates),
            st["cursors"]["meego"].update(initialized=True, last_sync=now, comments=new_comment_cursors),
        ))

    return {
        "source": "meego",
        "notify_mode": eff_mode,
        "dry_run": bool(dry_run),
        "fetched": len(candidates),
        "filtered": len(filtered_out),
        "filtered_items": filtered_out,
        "skipped_seen": len(skipped_seen),
        "count": len(results),
        "items": results,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Meego 待办与评论分诊插件", allow_abbrev=False)
    parser.add_argument("--config", default=None, help="配置文件路径（默认读取 DUDU_CONFIG）")
    parser.add_argument("--state", default=None, help="状态目录路径（默认读取 DUDU_STATE）")
    parser.add_argument("--meegle-bin", default=None, help="指定 meegle CLI 路径（覆盖环境变量与默认查找）")
    parser.add_argument("--mode", choices=VALID_TRIAGE_MODES, default=None, help="通知模式：reminder（纯提醒，不生成建议与草稿）或 full（完整模式）")
    mode_grp = parser.add_mutually_exclusive_group()
    mode_grp.add_argument("--reminder-only", dest="reminder_only", action="store_true", default=None, help="开启纯提醒模式（仅保留基础信息与客观摘录）")
    mode_grp.add_argument("--full", dest="reminder_only", action="store_false", help="开启完整分诊模式（调用轻量模型生成建议与回复草稿）")
    parser.add_argument("--dry-run", action="store_true", help="只预览不发送飞书（默认不推进游标）")
    parser.add_argument("--advance-cursor", action="store_true", help="配合 --dry-run 使用时同步写入游标去重状态")
    parser.add_argument("--init-baseline", action="store_true", help="将当前全部待办与评论记为基线，不推送")
    parser.add_argument("--json", action="store_true", dest="as_json", help="输出结构化 JSON")
    parser.add_argument("--limit", type=int, default=20, help="单次最多分诊条数（默认 20）")
    args = parser.parse_args(argv)
    try:
        report = run_triage(
            config_path=args.config,
            state_base=args.state,
            meegle_bin=args.meegle_bin,
            dry_run=args.dry_run,
            advance_cursor=args.advance_cursor,
            init_baseline=args.init_baseline,
            limit=args.limit,
            notify_mode=args.mode,
            reminder_only=args.reminder_only,
        )
    except Exception as exc:
        print(f"Meego 分诊失败：{scrub_text(exc, limit=300)}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    if args.init_baseline:
        print(f"Meego 基线已初始化：拉取 {report['fetched']} 条，已登记基线 {report['baseline_marked']} 条。")
        return 0

    mode_lbl = "预览模式（--dry-run）" if args.dry_run else "推送模式"
    notify_lbl = "纯提醒" if report.get("notify_mode") == "reminder" else "完整模式"
    print(f"Meego 分诊完成（{mode_lbl}｜{notify_lbl}）：采集 {report['fetched']} 条，过滤 {report['filtered']} 条，游标跳过 {report['skipped_seen']} 条，新增分诊 {report['count']} 条。")
    for it in report["items"]:
        print("\n" + "-" * 48)
        print(it["dm_text"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
