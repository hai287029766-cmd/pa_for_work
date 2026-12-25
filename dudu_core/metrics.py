"""与 12-25 慢根因复盘同口径的 5 项核心指标计算与上线前后对比工具。"""
import datetime as dt
import json
import math
from pathlib import Path

from .paths import BEIJING, fmt_bj, mailbox_root, read_json, read_jsonl, roles_path, state_dir, usage_root


def percentile_linear(values, q):
    """线性插值分位数（与 numpy 默认口径一致）；空样本返回 None。"""
    nums = sorted(float(v) for v in values if v is not None and math.isfinite(float(v)))
    if not nums:
        return None
    if len(nums) == 1:
        return round(nums[0], 1)
    pos = max(0.0, min(1.0, float(q))) * (len(nums) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return round(nums[lo], 1)
    frac = pos - lo
    return round(nums[lo] + (nums[hi] - nums[lo]) * frac, 1)


def parse_time_bound(raw, *, end_of_day=False):
    if raw is None or raw == "":
        return None
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return float(raw)
    s = str(raw).strip()
    try:
        return float(s)
    except ValueError:
        pass
    if len(s) == 10 and s[4] == "-" and s[7] == "-":
        d = dt.date.fromisoformat(s)
        if end_of_day:
            return dt.datetime.combine(d + dt.timedelta(days=1), dt.time(0, 0, 0), tzinfo=BEIJING).timestamp()
        return dt.datetime.combine(d, dt.time(0, 0, 0), tzinfo=BEIJING).timestamp()
    parsed = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=BEIJING)
    return parsed.timestamp()


def _detect_lead_name(base):
    rows = read_json(roles_path(base), [])
    if isinstance(rows, list):
        for r in rows:
            if isinstance(r, dict) and r.get("lead") and r.get("name"):
                return str(r["name"])
    return "主理"


def _load_lead_letters(base, lead_name):
    out = []
    mdir = mailbox_root(base) / lead_name
    if not mdir.is_dir():
        return out
    for p in mdir.rglob("*.json"):
        if p.name.startswith("."):
            continue
        try:
            d = read_json(p)
        except (OSError, ValueError):
            continue
        if isinstance(d, dict) and isinstance(d.get("id"), str):
            out.append(d)
    return out


def _is_exact_no_reply(text):
    t = str(text or "").strip().strip("`").strip()
    return t.upper() == "[NO_REPLY]"


def _is_fg_letter(lt):
    ex = lt.get("executed_lane")
    if ex in ("fg", "bg"):
        return ex == "fg"
    lane = lt.get("lane")
    if lane == "bg":
        return False
    if lane == "fg":
        return True
    return True  # 历史单道运行信件（无 lane/executed_lane 字段）均发生在前台道


def _is_needs_owner_letter(lt):
    env = lt.get("envelope")
    return isinstance(env, dict) and env.get("needs_owner") is True


def compute_metrics(state_base=None, *, date_str=None, since=None, until=None, lead_name=None):
    base = state_dir(state_base)
    lname = lead_name or _detect_lead_name(base)
    if date_str:
        t_start = parse_time_bound(date_str, end_of_day=False)
        t_end = parse_time_bound(date_str, end_of_day=True)
    else:
        t_start = parse_time_bound(since, end_of_day=False)
        t_end = parse_time_bound(until, end_of_day=True)

    all_letters = _load_lead_letters(base, lname)
    by_id = {d["id"]: d for d in all_letters}
    feishu_state = read_json(base / "feishu_state.json", {})
    seen_map = (feishu_state.get("seen") or {}) if isinstance(feishu_state, dict) else {}
    deliv_map = (feishu_state.get("deliveries") or {}) if isinstance(feishu_state, dict) else {}

    def _in_win(ts):
        if ts is None:
            return False
        v = float(ts)
        if t_start is not None and v < t_start:
            return False
        if t_end is not None and v >= t_end:
            return False
        return True

    user_queue = []
    user_e2e_seen = []
    user_e2e_created = []
    le_60s = 0
    fg_bg_intervals = []
    fg_anchors = []
    bg_anchors = []

    for d in all_letters:
        fin = d.get("finished_at")
        st = d.get("started_at")
        is_anchor = not d.get("bundled_into")
        if is_anchor and st is not None and fin is not None and _is_fg_letter(d):
            if d.get("from") != "user":
                fg_bg_intervals.append((float(st), float(fin), d["id"]))

    user_blocked_by_bg = 0
    for d in all_letters:
        fin = d.get("finished_at")
        if d.get("status") not in ("done", "failed") or not _in_win(fin):
            continue
        is_anchor = not d.get("bundled_into")
        anchor = by_id.get(d.get("bundled_into"), d) if d.get("bundled_into") else d
        if d.get("status") == "done" and d.get("from") == "user":
            cr = d.get("created")
            st = anchor.get("started_at") if anchor.get("started_at") is not None else d.get("started_at")
            if cr is not None and st is not None:
                user_queue.append(max(0.0, float(st) - float(cr)))
                if any(iv_s <= float(cr) < iv_e and iv_id != anchor.get("id") for iv_s, iv_e, iv_id in fg_bg_intervals):
                    user_blocked_by_bg += 1
            rec = deliv_map.get(f"reply-{anchor['id']}")
            sent_at = rec.get("sent_at") if isinstance(rec, dict) else None
            if sent_at is not None and cr is not None:
                e2e_c = max(0.0, float(sent_at) - float(cr))
                user_e2e_created.append(e2e_c)
                if e2e_c <= 60.0:
                    le_60s += 1
            mid = d.get("source_message_id")
            if sent_at is not None and mid and mid in seen_map:
                try:
                    seen_s = float(seen_map[mid]) / 1000.0
                    user_e2e_seen.append(max(0.0, float(sent_at) - seen_s))
                except (TypeError, ValueError):
                    pass
        if is_anchor:
            if _is_fg_letter(d):
                fg_anchors.append(d)
            else:
                bg_anchors.append(d)

    fg_no_reply = sum(1 for d in fg_anchors if _is_exact_no_reply(d.get("result")))
    fg_bg_wakeups = sum(1 for d in fg_anchors if d.get("from") != "user" and not _is_needs_owner_letter(d))
    fg_owner_escalations = sum(1 for d in fg_anchors if d.get("from") != "user" and _is_needs_owner_letter(d))

    handoffs = 0
    udir = usage_root(base)
    if udir.is_dir():
        for jp in sorted(udir.glob("*.jsonl")):
            for row in read_jsonl(jp):
                if (
                    isinstance(row, dict)
                    and row.get("role") == lname
                    and row.get("status") in ("handoff", "handoff_failed")
                    and _in_win(row.get("time"))
                ):
                    handoffs += 1

    eff_days = 1.0
    if t_start is not None and t_end is not None and t_end > t_start:
        eff_days = max(1.0 / 24.0, (t_end - t_start) / 86400.0)
    else:
        times = [float(d["finished_at"]) for d in all_letters if d.get("finished_at") is not None and _in_win(d.get("finished_at"))]
        if len(times) >= 2:
            eff_days = max(1.0 / 24.0, (max(times) - min(times)) / 86400.0)

    fg_total = len(fg_anchors)
    return {
        "lead_name": lname,
        "window": {
            "date": date_str,
            "since": fmt_bj(t_start, "%Y-%m-%d %H:%M:%S") if t_start is not None else None,
            "until": fmt_bj(t_end, "%Y-%m-%d %H:%M:%S") if t_end is not None else None,
            "days": round(eff_days, 3),
        },
        "user_count_created": len(user_e2e_created),
        "user_count_seen": len(user_e2e_seen),
        "user_queue_p50_s": percentile_linear(user_queue, 0.50),
        "user_queue_p90_s": percentile_linear(user_queue, 0.90),
        "user_queue_max_s": round(max(user_queue), 1) if user_queue else None,
        "user_blocked_by_bg_count": user_blocked_by_bg,
        "user_e2e_seen_p50_s": percentile_linear(user_e2e_seen, 0.50),
        "user_e2e_seen_p90_s": percentile_linear(user_e2e_seen, 0.90),
        "user_e2e_created_p50_s": percentile_linear(user_e2e_created, 0.50),
        "user_e2e_created_p90_s": percentile_linear(user_e2e_created, 0.90),
        "user_le_60s_count": le_60s,
        "user_le_60s_ratio": round(le_60s / len(user_e2e_created), 4) if user_e2e_created else None,
        "fg_total_rounds": fg_total,
        "fg_no_reply_rounds": fg_no_reply,
        "fg_no_reply_ratio": round(fg_no_reply / fg_total, 4) if fg_total else None,
        "fg_bg_wakeups": fg_bg_wakeups,
        "fg_bg_wakeups_per_day": round(fg_bg_wakeups / eff_days, 2),
        "fg_owner_escalations": fg_owner_escalations,
        "bg_lane_rounds": len(bg_anchors),
        "handoff_count": handoffs,
        "handoff_per_day": round(handoffs / eff_days, 2),
    }


def compare_windows(cur, prev, *, check_queue_sla=False):
    """对比当前与基线窗口的 5 项指标，输出是否变差（rollback_recommended）。"""
    checks = []

    def _cmp(key, label, *, higher_is_worse=True, rel_tol=0.0, hard_max=None):
        cv, pv = cur.get(key), prev.get(key)
        regressed = False
        if cv is not None and hard_max is not None and cv > hard_max:
            regressed = True
        elif cv is not None and pv is not None:
            if higher_is_worse:
                threshold = pv * (1.0 + rel_tol) if pv > 0 else 0.0
                regressed = cv > threshold
            else:
                threshold = pv * (1.0 - rel_tol)
                regressed = cv < threshold
        checks.append({"metric": key, "label": label, "current": cv, "baseline": pv, "regressed": regressed})

    _cmp("user_queue_p90_s", "老板消息排队等待 p90（秒）", hard_max=10.0 if check_queue_sla else None)
    _cmp("user_e2e_seen_p90_s", "老板端到端回复 p90（秒）", rel_tol=0.15 if (cur.get("user_count_seen") or 0) >= 10 else 0.25)
    _cmp("fg_no_reply_ratio", "前台道 [NO_REPLY] 占比")
    _cmp("fg_bg_wakeups_per_day", "每天唤醒前台道的后台回执数")
    _cmp("handoff_per_day", "每天换代次数")
    return {
        "checks": checks,
        "regressed_metrics": [c["metric"] for c in checks if c["regressed"]],
        "rollback_recommended": any(c["regressed"] for c in checks),
    }


def format_metrics_report(cur, *, prev=None, comparison=None):
    def _v(val, suf=""):
        return "暂无" if val is None else f"{val}{suf}"

    nr_pct = f"{cur['fg_no_reply_ratio'] * 100:.1f}%" if cur["fg_no_reply_ratio"] is not None else "暂无"
    le60 = f"{cur['user_le_60s_count']}/{cur['user_count_created']} ({cur['user_le_60s_ratio'] * 100:.1f}%)" if cur["user_le_60s_ratio"] is not None else "暂无"
    lines = [
        f"Dudu 5 项核心指标（角色：{cur['lead_name']}｜窗口：{cur['window'].get('date') or (str(cur['window'].get('since')) + ' ~ ' + str(cur['window'].get('until')))}｜天数：{cur['window']['days']}）",
        f"1. 老板消息排队等待：p50={_v(cur['user_queue_p50_s'], 's')} / p90={_v(cur['user_queue_p90_s'], 's')} / max={_v(cur['user_queue_max_s'], 's')}｜被后台轮次堵住={cur['user_blocked_by_bg_count']} 条",
        f"2. 老板端到端回复：seen p50={_v(cur['user_e2e_seen_p50_s'], 's')} / p90={_v(cur['user_e2e_seen_p90_s'], 's')}（n={cur['user_count_seen']}）｜created p50={_v(cur['user_e2e_created_p50_s'], 's')} / p90={_v(cur['user_e2e_created_p90_s'], 's')}｜<=60s={le60}",
        f"3. 前台道 [NO_REPLY] 轮次：{cur['fg_no_reply_rounds']}/{cur['fg_total_rounds']}（{nr_pct}）",
        f"4. 后台回执唤醒前台道：{cur['fg_bg_wakeups']} 次（折合 {cur['fg_bg_wakeups_per_day']}/天）｜needs_owner 升级={cur['fg_owner_escalations']}｜后台道轮次={cur['bg_lane_rounds']}",
        f"5. 换代次数：{cur['handoff_count']} 次（折合 {cur['handoff_per_day']}/天）",
    ]
    if prev is not None and comparison is not None:
        lines.append("对比基线结果：" + ("存在变差项，建议回滚" if comparison["rollback_recommended"] else "全部未变差"))
        for c in comparison["checks"]:
            flag = "变差" if c["regressed"] else "正常"
            lines.append(f"- {c['label']}：{c['baseline']} -> {c['current']}（{flag}）")
    return "\n".join(lines)
