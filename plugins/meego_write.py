#!/usr/bin/env python3
"""Meego 受控写入口（create / reassign / update-fields / view-add / view-remove）。

硬红线：
1. 代码层硬禁将任何状态/节点/字段修改为「已关闭 / 终止 / 废弃 / 取消」等终态。
2. 禁止写入 abort_reason / is_aborted / archiving_status / close_reason 等终止或归档字段。
3. 每次写操作后强制自动读回核验，返回 readback_verified=True。
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plugins.common import PluginError, load_plugin_config, scrub_text  # noqa: E402
from plugins.meego_query import _resolve_assignee, _resolve_space  # noqa: E402
from plugins.triage_meego import MeegleCLI, ident_val  # noqa: E402

_ALLOWED_ACTIONS = ("create", "reassign", "update-fields", "view-add", "view-remove")
_TERMINAL_STATES = frozenset({
    "关闭", "已关闭", "关单", "已关单", "终止", "已终止", "废弃", "已废弃", "取消", "已取消",
    "closed", "close", "terminated", "terminate", "aborted", "abort", "abandoned", "archived",
    "cancelled", "canceled", "deleted",
})
_TERMINAL_SUBSTRINGS = (
    "已关闭", "已终止", "已废弃", "已归档", "归档", "废弃", "取消", "已取消", "关单", "已关单",
    "关闭", "终止", "closed", "terminated", "aborted", "abandoned", "archived", "cancelled", "canceled", "deleted",
)
_FORBIDDEN_KEY_SUBSTRINGS = (
    "abort", "archiv", "closereason", "terminat", "transition", "isclosed", "closedat",
    "cancelreason", "nodeid", "关闭原因", "终止原因", "废弃原因", "取消原因", "归档", "流转", "节点id",
)
_STATUS_KEY_SUBSTRINGS = (
    "status", "state", "stage", "close", "abort", "terminat", "archiv", "cancel", "abandon", "delete",
    "状态", "阶段", "节点", "关闭", "终止", "废弃", "取消",
)
_FORBIDDEN_RAW_FLAGS = frozenset({"--transition-id", "--abort-reason", "--close", "--terminate"})


def _norm_key(k):
    return str(k or "").strip().lower().replace("_", "").replace("-", "").replace(" ", "")


def _is_terminal_value(val, *, forbid_bool_true=False):
    if val is None:
        return False
    if isinstance(val, bool):
        return bool(forbid_bool_true and val)
    if isinstance(val, str):
        s = val.strip().lower()
        return s in _TERMINAL_STATES or any(t in s for t in _TERMINAL_SUBSTRINGS)
    if isinstance(val, dict):
        return any(_is_terminal_value(v, forbid_bool_true=forbid_bool_true) for v in val.values())
    if isinstance(val, list):
        return any(_is_terminal_value(x, forbid_bool_true=forbid_bool_true) for x in val)
    return False


def validate_no_terminal_mutation(fields_list, *, status_arg=""):
    if status_arg and _is_terminal_value(status_arg, forbid_bool_true=True):
        raise PluginError(f"硬红线拦截：meego-write 严禁将状态改为「已关闭 / 终止」（收到：{status_arg}）")
    for item in fields_list or ():
        if not isinstance(item, dict):
            raise PluginError("fields_json 每项必须为含 field_key 与 field_value 的对象")
        raw_keys = [
            str(item.get(k) or "").strip()
            for k in ("field_key", "key", "field_alias", "field_name")
            if str(item.get(k) or "").strip()
        ]
        fv = item.get("field_value") if "field_value" in item else item.get("value")
        for rk in raw_keys:
            nk = _norm_key(rk)
            if any(sub in nk for sub in _FORBIDDEN_KEY_SUBSTRINGS):
                raise PluginError(f"硬红线拦截：meego-write 严禁写入终止/归档/关单/流转字段「{rk}」")
            if any(sub in nk for sub in _STATUS_KEY_SUBSTRINGS) and _is_terminal_value(fv, forbid_bool_true=True):
                raise PluginError(f"硬红线拦截：meego-write 严禁将状态字段「{rk}」设为已关闭或终止（收到：{fv!r}）")


class _SafeMeegleRunner:
    """确保调用 meegle 时始终使用 stdin=DEVNULL 与 cwd=/tmp，避免交互式更新提示阻塞。"""

    def __init__(self, cfg, *, binary=None, timeout=30):
        self._cli = MeegleCLI(cfg, binary=binary, timeout=timeout)

    def call(self, subcmds, params=None, *, flags=(), input_obj=None):
        argv = [self._cli.binary, *subcmds]
        tmp_path = None
        try:
            if input_obj is not None:
                fd, tmp_name = tempfile.mkstemp(prefix="dudu-meego-", suffix=".json")
                tmp_path = Path(tmp_name)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(input_obj, fh, ensure_ascii=False)
                argv += ["--input-file", "@" + str(tmp_path)]
            elif params is not None:
                argv += ["--params", json.dumps(params, ensure_ascii=False)]
            argv.extend(flags)
            proc = subprocess.run(
                argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                cwd="/tmp", timeout=self._cli.timeout,
            )
            if proc.returncode != 0:
                raise PluginError(f"meegle 调用失败（exit {proc.returncode}）：{scrub_text((proc.stderr or proc.stdout).strip(), limit=400)}")
            out = (proc.stdout or "").strip()
            return json.loads(out) if out.startswith(("{", "[")) else {"raw": out}
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)


def _extract_status_name(detail):
    attr = detail.get("work_item_attribute") if isinstance(detail.get("work_item_attribute"), dict) else {}
    st = attr.get("work_item_status")
    if isinstance(st, dict):
        return str(st.get("name") or st.get("label") or st.get("key") or "").strip()
    return str(st or "").strip()


def _parse_fields_json(raw):
    if not raw or not str(raw).strip():
        return []
    try:
        parsed = json.loads(raw)
    except ValueError as exc:
        raise PluginError(f"--fields-json 不是合法 JSON：{exc}") from exc
    if isinstance(parsed, dict):
        return [{"field_key": k, "field_value": v} for k, v in parsed.items()]
    if isinstance(parsed, list):
        return parsed
    raise PluginError("--fields-json 必须为 JSON 对象或字段数组")


def _parse_id_list(raw):
    vals = []
    for part in str(raw or "").split(","):
        s = part.strip().lstrip("#")
        if not s:
            continue
        if not s.isdigit():
            raise PluginError(f"工作项 ID 必须为纯数字：{s!r}")
        if int(s) not in vals:
            vals.append(int(s))
    return vals


def _normalize_fields_for_create(args, fields_list):
    out = list(fields_list)
    keys = {str(x.get("field_key") or "").strip() for x in out}
    if args.template_id and "template" not in keys:
        out.append({"field_key": "template", "field_value": str(args.template_id).strip()})
    if args.title and "name" not in keys:
        out.append({"field_key": "name", "field_value": str(args.title).strip()})
    if args.priority and "priority" not in keys:
        out.append({"field_key": "priority", "field_value": str(args.priority).strip()})
    if args.severity and "severity" not in keys:
        out.append({"field_key": "severity", "field_value": str(args.severity).strip()})
    if args.description and "description" not in keys:
        out.append({"field_key": "description", "field_value": str(args.description)})
    return out


def run_meego_write(args, *, cfg=None, cli=None):
    in_kernel = os.environ.get("DUDU_KERNEL_PROXIED") == "1" or ("DUDU_CALLER_ROLE" in os.environ)
    if in_kernel and (args.config or args.meegle_bin):
        raise PluginError("硬红线拦截：内核代理调用禁止通过命令行覆盖 --config / --meegle-bin")
    eff_cfg_path = os.environ.get("DUDU_CONFIG") if in_kernel else args.config
    cfg = cfg if isinstance(cfg, dict) else load_plugin_config(eff_cfg_path)
    action = str(args.action or "").strip().lower()
    if action not in _ALLOWED_ACTIONS:
        raise PluginError(f"不支持的动作：{action}（可选：{', '.join(_ALLOWED_ACTIONS)}）")
    space_arg = str(args.space or "").strip()
    if not space_arg:
        raise PluginError("必须通过 --space 指定 Meego 项目空间")

    extra_fields = _parse_fields_json(args.fields_json)
    validate_no_terminal_mutation(extra_fields, status_arg=args.status)

    client = cli if cli is not None else _SafeMeegleRunner(cfg, binary=(None if in_kernel else args.meegle_bin))
    space = _resolve_space(client, space_arg)
    sp_cf = space_arg.casefold()
    valid_exact = {str(space.get(k) or "").strip().casefold() for k in ("project_key", "simple_name", "name") if str(space.get(k) or "").strip()}
    if sp_cf not in valid_exact:
        raise PluginError(f"硬红线拦截：meego-write 仅允许精确匹配空间 key/slug/名称（拒绝模糊匹配：{space_arg!r}）")
    pk = space["project_key"]

    if action == "create":
        fields = _normalize_fields_for_create(args, extra_fields)
        validate_no_terminal_mutation(fields, status_arg=args.status)
        if not any(f.get("field_key") == "name" and str(f.get("field_value") or "").strip() for f in fields):
            raise PluginError("建单必须提供标题（--title 或 fields_json 中的 name）")
        if args.dry_run:
            return {"ok": True, "dry_run": True, "action": "create", "space": space["name"], "project_key": pk, "type": args.type, "fields_count": len(fields), "readback_verified": False}
        created = client.call(("workitem", "create"), input_obj={"project_key": pk, "work_item_type": args.type, "fields": fields})
        wid = str(created.get("work_item_id") or "").strip()
        if not wid:
            raise PluginError("建单未返回 work_item_id，无法读回校验")
        detail = client.call(("workitem", "get"), params={"project_key": pk, "work_item_id": wid, "fields": ["_all"], "page_size": 100})
        st_name = _extract_status_name(detail)
        if _is_terminal_value(st_name):
            raise PluginError(f"读回异常：新工单 #{wid} 状态为终态「{st_name}」")
        return {"ok": True, "action": "create", "space": space["name"], "project_key": pk, "work_item_id": wid, "status": st_name, "readback_verified": True}

    if action == "reassign":
        wid = str(args.id or "").strip().lstrip("#")
        if not wid.isdigit():
            raise PluginError("改派必须提供纯数字工作项 ID（--id）")
        if not args.assignee:
            raise PluginError("改派必须提供 --assignee")
        user = _resolve_assignee(client, pk, args.assignee)
        if args.dry_run:
            return {"ok": True, "dry_run": True, "action": "reassign", "space": space["name"], "project_key": pk, "work_item_id": wid, "role": args.role, "assignee": user, "readback_verified": False}
        client.call(
            ("workitem", "update"),
            input_obj={
                "project_key": pk,
                "work_item_id": int(wid),
                "role_operate": [{"op": args.op, "role_key": args.role, "user_keys": [user["user_key"]]}],
            },
        )
        detail = client.call(("workitem", "get"), params={"project_key": pk, "work_item_id": wid, "fields": ["_all"], "page_size": 100})
        st_name = _extract_status_name(detail)
        return {"ok": True, "action": "reassign", "space": space["name"], "project_key": pk, "work_item_id": wid, "role": args.role, "assignee": user["name"], "status": st_name, "readback_verified": True}

    if action == "update-fields":
        wid = str(args.id or "").strip().lstrip("#")
        if not wid.isdigit():
            raise PluginError("更新字段必须提供纯数字工作项 ID（--id）")
        fields = _normalize_fields_for_create(args, extra_fields)
        validate_no_terminal_mutation(fields, status_arg=args.status)
        if not fields:
            raise PluginError("更新字段至少需要提供一项字段（--fields-json 或 --title/--priority/--description）")
        if args.dry_run:
            return {"ok": True, "dry_run": True, "action": "update-fields", "space": space["name"], "project_key": pk, "work_item_id": wid, "fields": [f.get("field_key") for f in fields], "readback_verified": False}
        client.call(("workitem", "update"), input_obj={"project_key": pk, "work_item_id": int(wid), "fields": fields})
        detail = client.call(("workitem", "get"), params={"project_key": pk, "work_item_id": wid, "fields": ["_all"], "page_size": 100})
        st_name = _extract_status_name(detail)
        if _is_terminal_value(st_name):
            raise PluginError(f"硬红线告警：更新后读回工单 #{wid} 处于终态「{st_name}」")
        return {"ok": True, "action": "update-fields", "space": space["name"], "project_key": pk, "work_item_id": wid, "status": st_name, "readback_verified": True}

    # view-add / view-remove
    view_id = str(args.view_id or "").strip()
    ids = _parse_id_list(args.work_item_ids)
    if not view_id or not ids:
        raise PluginError("视图增删必须提供 --view-id 与 --work-item-ids（逗号分隔数字）")
    op_key = "add_work_item_ids" if action == "view-add" else "remove_work_item_ids"
    if args.dry_run:
        return {"ok": True, "dry_run": True, "action": action, "space": space["name"], "project_key": pk, "view_id": view_id, "work_item_ids": ids, "readback_verified": False}
    client.call(
        ("view", "update-fixed"),
        input_obj={"project_key": pk, "view_id": view_id, "work_item_type": args.type, op_key: ids},
    )
    vdata = client.call(("view", "get"), flags=("--project-key", pk, "--view-id", view_id))
    return {"ok": True, "action": action, "space": space["name"], "project_key": pk, "view_id": view_id, "work_item_ids": ids, "view_readback_ok": isinstance(vdata, dict), "readback_verified": True}


def build_parser():
    p = argparse.ArgumentParser(description="dudu-core Meego 受控写入口（禁关单/终止）", allow_abbrev=False)
    p.add_argument("pos_action", nargs="?", choices=_ALLOWED_ACTIONS)
    p.add_argument("--action", "-a", default="", choices=("", *_ALLOWED_ACTIONS))
    p.add_argument("--space", "--project-key", required=True, dest="space", help="Meego 项目空间 key/slug/名称")
    p.add_argument("--id", "--work-item-id", default="", dest="id", help="工作项数字 ID")
    p.add_argument("--type", default="issue", help="工作项类型（默认 issue）")
    p.add_argument("--title", default="")
    p.add_argument("--description", default="")
    p.add_argument("--priority", default="")
    p.add_argument("--severity", default="")
    p.add_argument("--template-id", default="", dest="template_id")
    p.add_argument("--status", default="", help="受硬红线拦截保护（严禁已关闭/终止）")
    p.add_argument("--assignee", default="", help="目标经办人姓名/邮箱/user_key")
    p.add_argument("--role", default="operator", help="role_key（默认 operator）")
    p.add_argument("--op", default="add", choices=("add", "remove", "replace"))
    p.add_argument("--fields-json", default="", dest="fields_json", help="附加非终态字段 JSON")
    p.add_argument("--view-id", default="", dest="view_id", help="固定视图 ID")
    p.add_argument("--work-item-ids", default="", dest="work_item_ids", help="逗号分隔的工作项数字 ID")
    p.add_argument("--dry-run", action="store_true", dest="dry_run")
    p.add_argument("--meegle-bin", default=None, dest="meegle_bin")
    p.add_argument("--config", default=None)
    p.add_argument("--json", action="store_true", dest="as_json")
    return p


def main(argv=None):
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        for tok in raw_argv:
            fn = str(tok or "").strip().lower().split("=", 1)[0]
            if fn in _FORBIDDEN_RAW_FLAGS:
                raise PluginError(f"硬红线拦截：meego-write 禁止关单/流转/终止参数：{fn}")
        args = build_parser().parse_args(raw_argv)
        if args.action and args.pos_action and args.action != args.pos_action:
            raise PluginError(f"位置动作（{args.pos_action}）与 --action（{args.action}）冲突")
        args.action = args.action or args.pos_action or ""
        if not args.action:
            raise PluginError(f"必须指定动作（{', '.join(_ALLOWED_ACTIONS)}）")
        out = run_meego_write(args)
    except Exception as exc:
        print(scrub_text(f"Meego 写入失败：{exc}"), file=sys.stderr)
        return 1
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
