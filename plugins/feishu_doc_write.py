#!/usr/bin/env python3
"""私人飞书云文档受控写入口（create / update / insert-image / readback）。

硬红线：
1. 写操作强制 --as user（使用用户态云文档 profile，禁止切换为 bot 或外部身份）；仅在跨应用核验 owner 身份时允许通过 feishu.profile 只读查询通讯录 union_id。
2. 仅允许操作个人云空间文档（拒绝 Wiki/团队知识空间与非本人所有文档）。
3. 硬禁修改权限、添加协作者、转移所有权或开启外部分享。
4. 每次写操作后自动读回核验，返回 readback_verified=True。
"""
import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dudu_core.config import config_path, get_setting  # noqa: E402
from dudu_core.paths import state_dir  # noqa: E402
from dudu_core.permissions import READ_REL, protected_paths, resolved  # noqa: E402
from dudu_core.tools_reg import _is_under_folded  # noqa: E402
from plugins.common import AuthError, PluginError, load_plugin_config, scrub_text  # noqa: E402
from plugins.feishu_doc_read import (  # noqa: E402
    LarkApiError, _TOKEN_RE, _extract_doc_text, _inspect_doc, _run_lark_json, resolve_lark_cli, validate_doc_locator,
)

_ACTION_ALIASES = {
    "create": "create",
    "update": "update",
    "insert-image": "insert-image",
    "insert-media": "insert-image",
    "readback": "readback",
    "fetch": "readback",
}
_ALLOWED_UPDATE_COMMANDS = frozenset({
    "append", "str_replace", "block_insert_after", "block_replace", "block_delete", "overwrite",
})
_ALLOWED_IMAGE_EXTS = frozenset({".png", ".jpg", ".jpeg", ".gif", ".webp"})
_MAX_IMAGE_BYTES = 20 * 1024 * 1024
_FORBIDDEN_RAW_FLAGS = frozenset({
    "--as", "--identity", "--profile", "--perm", "--permission", "--permissions",
    "--share", "--public", "--external-access", "--member", "--members",
    "--collaborator", "--collaborators", "--acl", "--transfer", "--transfer-owner",
    "--wiki-space", "--space-id",
})
_FORBIDDEN_RAW_KEYWORDS = (
    "permission", "collaborator", "public_share", "external_share", "transfer_owner",
)


def _reject_forbidden_argv(argv):
    for tok in argv:
        low = str(tok or "").strip().lower()
        flag_name = low.split("=", 1)[0]
        if flag_name in _FORBIDDEN_RAW_FLAGS:
            raise PluginError(f"硬红线拦截：feishu-doc-write 禁止传入参数 {flag_name}（禁改身份、权限、协作者或外分享）")
        if any(k in flag_name for k in _FORBIDDEN_RAW_KEYWORDS):
            raise PluginError(f"硬红线拦截：feishu-doc-write 禁止权限/分享相关参数：{tok}")


def _write_profile(cfg):
    # 严禁回落到 feishu.profile（机器人身份）或隐式 default；必须显式配置独立用户态 profile
    bot_p = str(get_setting("feishu.profile", "", config=cfg) or "").strip()
    wp = str(get_setting("feishu_docs.write_profile", "", config=cfg) or "").strip()
    cand = wp or str(get_setting("feishu_docs.profile", "", config=cfg) or "").strip()
    if not cand or cand.casefold() == "default" or (bot_p and cand.casefold() == bot_p.casefold()):
        raise AuthError("硬红线拦截：feishu-doc-write 必须显式配置独立的用户态 feishu_docs.write_profile / feishu_docs.profile（禁止为空、default 或复用机器人 profile）")
    return cand


def _is_wiki_locator(val):
    s = str(val or "")
    for _ in range(3):
        if "/wiki/" in s.lower():
            return True
        dec = unquote(s)
        if dec == s:
            break
        s = dec
    return "/wiki/" in s.lower()


def _assert_not_in_wiki(cli_bin, token, *, obj_type, profile, label):
    try:
        data = _run_lark_json(
            cli_bin,
            [
                "api", "GET", "/open-apis/wiki/v2/spaces/get_node",
                "--params", json.dumps({"token": token, "obj_type": obj_type}),
                "--as", "user",
            ],
            profile=profile,
        )
    except AuthError:
        raise
    except LarkApiError as exc:
        if exc.code == 131005:
            return
        raise AuthError(f"硬红线拦截：未能确认{label}是否属于 Wiki/知识库空间（fail-closed，code={exc.code}）：{exc}") from exc
    except PluginError as exc:
        raise AuthError(f"硬红线拦截：未能确认{label}是否属于 Wiki/知识库空间（fail-closed）：{exc}") from exc
    node = data.get("node") if isinstance(data.get("node"), dict) else (data if isinstance(data, dict) else {})
    if node.get("space_id") or node.get("node_token"):
        raise AuthError(f"硬红线拦截：{label}属于 Wiki/知识库空间，feishu-doc-write 仅允许写入个人云空间")
    raise AuthError(f"硬红线拦截：未能确认{label}是否属于 Wiki/知识库空间（fail-closed）")


def _fetch_drive_doc_meta(cli_bin, token, *, doc_type, profile, label, expected_types):
    data = _run_lark_json(
        cli_bin,
        [
            "api", "POST", "/open-apis/drive/v1/metas/batch_query",
            "--params", json.dumps({"user_id_type": "open_id"}),
            "--data", json.dumps({"request_docs": [{"doc_token": token, "doc_type": doc_type}], "with_url": True}),
            "--as", "user",
        ],
        profile=profile,
    )
    if data.get("failed_list"):
        raise AuthError(f"硬红线拦截：未能从 {label} 元信息核实所有者身份（metas/batch_query 存在失败项）")
    metas = data.get("metas") if isinstance(data.get("metas"), list) else []
    m0 = next((m for m in metas if isinstance(m, dict) and str(m.get("doc_token") or "").strip() == token), None)
    if m0 is None:
        raise AuthError(f"硬红线拦截：未能从 {label} 元信息核实所有者身份（未返回匹配文档元信息）")
    actual_type = str(m0.get("doc_type") or "").strip().lower()
    if expected_types and actual_type not in expected_types:
        raise AuthError(f"硬红线拦截：{label}类型不匹配（实际 {actual_type or '未知'}，预期 {'/'.join(expected_types)}）")
    if _is_wiki_locator(m0.get("url")):
        raise AuthError(f"硬红线拦截：{label}属于 Wiki/知识库空间，feishu-doc-write 仅允许写入个人云空间")
    return m0


def _resolve_verified_write_owner_open_id(cli_bin, *, profile, cfg, owner_oid):
    if not re.fullmatch(r"[A-Za-z0-9_-]{3,128}", owner_oid):
        raise AuthError("硬红线拦截：owner.open_id 格式非法，无法核实写入身份")
    owner_uid_cfg = str(get_setting("owner.union_id", "", config=cfg) or "").strip()
    bot_profile = str(get_setting("feishu.profile", "", config=cfg) or "").strip()
    uinfo = _run_lark_json(cli_bin, ["api", "GET", "/open-apis/authen/v1/user_info", "--as", "user"], profile=profile)
    write_oid = str(uinfo.get("open_id") or "").strip()
    write_uid = str(uinfo.get("union_id") or "").strip()
    if not write_oid:
        raise AuthError("硬红线拦截：未能获取写入 profile 当前用户的 open_id")
    if owner_uid_cfg:
        if not write_uid or write_uid != owner_uid_cfg:
            raise AuthError("硬红线拦截：写入 profile 登录身份与 owner.union_id 不一致，拒绝写入")
        return write_oid
    if write_oid == owner_oid:
        return write_oid
    if bot_profile and bot_profile.casefold() != str(profile).casefold():
        bdata = _run_lark_json(
            cli_bin,
            [
                "api", "GET", f"/open-apis/contact/v3/users/{owner_oid}",
                "--params", json.dumps({"user_id_type": "open_id"}),
                "--as", "bot",
            ],
            profile=bot_profile,
        )
        buser = bdata.get("user") if isinstance(bdata.get("user"), dict) else {}
        bot_owner_oid = str(buser.get("open_id") or "").strip()
        bot_owner_uid = str(buser.get("union_id") or "").strip()
        if bot_owner_oid and bot_owner_oid != owner_oid:
            raise AuthError("硬红线拦截：机器人侧 owner.open_id 核验不一致，拒绝写入")
        if not write_uid or not bot_owner_uid or write_uid != bot_owner_uid:
            raise AuthError("硬红线拦截：写入 profile 登录身份与老板 union_id 不一致，拒绝写入")
        return write_oid
    raise AuthError("硬红线拦截：跨应用写入身份无法核实（请配置 owner.union_id 或 feishu.profile）")


def _assert_personal_doc(info, cfg, *, label="目标文档", raw_locator="", cli_bin="", profile="", expected_types=("docx", "doc")):
    raw = info.get("raw") if isinstance(info.get("raw"), dict) else {}
    doc_type = str(info.get("type") or info.get("obj_type") or raw.get("obj_type") or raw.get("type") or "").strip().lower()
    if (
        _is_wiki_locator(raw_locator)
        or _is_wiki_locator(info.get("url"))
        or _is_wiki_locator(raw.get("url"))
        or doc_type == "wiki"
        or isinstance(raw.get("wiki_node"), dict)
        or isinstance(raw.get("node"), dict)
    ):
        raise AuthError(f"硬红线拦截：{label}属于 Wiki/知识库空间，feishu-doc-write 仅允许写入个人云空间")
    if str(info.get("space_id") or "").strip():
        raise AuthError(f"硬红线拦截：{label}属于 Wiki/知识库空间（space_id={info['space_id']}），feishu-doc-write 仅允许写入个人云空间")
    if expected_types and doc_type and doc_type not in expected_types:
        raise AuthError(f"硬红线拦截：{label}类型不匹配（实际 {doc_type}，预期 {'/'.join(expected_types)}）")
    owner_oid = str(get_setting("owner.open_id", "", config=cfg) or "").strip()
    if not owner_oid:
        raise AuthError("硬红线拦截：未配置 owner.open_id，无法确认文档归属本人，拒绝写入")
    docs_owner_oid = str(get_setting("feishu_docs.owner_open_id", "", config=cfg) or "").strip()
    allowed_direct_oids = {x for x in (owner_oid, docs_owner_oid) if x}
    doc_owner = str(raw.get("owner_id") or "").strip()
    if not doc_owner and isinstance(raw.get("meta"), dict):
        doc_owner = str(raw["meta"].get("owner_id") or "").strip()
    tok = str(info.get("token") or "").strip()
    eff_type = doc_type or (expected_types[0] if expected_types else "docx")
    if cli_bin and profile and eff_type in ("docx", "doc"):
        if not tok or not _TOKEN_RE.fullmatch(tok):
            raise AuthError(f"硬红线拦截：未能从 {label} 获取合法文档 token，拒绝写入")
        _assert_not_in_wiki(cli_bin, tok, obj_type=eff_type, profile=profile, label=label)
    has_server_type = bool(str(raw.get("obj_type") or raw.get("type") or "").strip())
    if doc_owner and (has_server_type or not expected_types or not (cli_bin and profile)):
        if doc_owner in allowed_direct_oids:
            return
        if cli_bin and profile:
            verified_write_oid = _resolve_verified_write_owner_open_id(cli_bin, profile=profile, cfg=cfg, owner_oid=owner_oid)
            if doc_owner == verified_write_oid:
                return
        raise AuthError(f"硬红线拦截：{label}所有者并非本人，拒绝写入")
    if not cli_bin or not profile:
        raise AuthError(f"硬红线拦截：未能从 {label} 元信息核实所有者身份（fail-closed），拒绝写入")
    if not tok or not _TOKEN_RE.fullmatch(tok):
        raise AuthError(f"硬红线拦截：未能从 {label} 获取合法文档 token，拒绝写入")
    m0 = _fetch_drive_doc_meta(cli_bin, tok, doc_type=eff_type, profile=profile, label=label, expected_types=expected_types)
    if not info.get("url") and m0.get("url"):
        info["url"] = str(m0["url"]).strip()
    if not info.get("title") and m0.get("title"):
        info["title"] = str(m0["title"]).strip()
    meta_owner = str(m0.get("owner_id") or "").strip()
    if doc_owner and meta_owner and doc_owner != meta_owner:
        raise AuthError(f"硬红线拦截：{label}元信息所有者不一致（fail-closed），拒绝写入")
    doc_owner = meta_owner
    if not doc_owner:
        raise AuthError(f"硬红线拦截：未能从 {label} 元信息核实所有者身份（fail-closed），拒绝写入")
    if doc_owner in allowed_direct_oids:
        return
    verified_write_oid = _resolve_verified_write_owner_open_id(cli_bin, profile=profile, cfg=cfg, owner_oid=owner_oid)
    if doc_owner != verified_write_oid:
        raise AuthError(f"硬红线拦截：{label}所有者并非本人，拒绝写入")


def _assert_safe_host_file(raw_path, *, config_override=None, label="文件"):
    raw_s = str(raw_path or "").strip()
    if not raw_s:
        raise PluginError(f"{label}路径不能为空")
    rp = resolved(Path(raw_s).expanduser())
    home = Path.home()
    wp, rd = protected_paths(config_override=config_override)
    forbidden = [
        resolved(state_dir()),
        resolved(home / ".local" / "state" / "dudu-core"),
        resolved(config_path(config_override).parent),
        resolved("/etc"),
        resolved("/private/etc"),
        *(resolved(home / rel) for rel in READ_REL),
        *(resolved(x) for x in (*wp, *rd) if x),
    ]
    nm = rp.name.casefold()
    if _is_under_folded(rp, forbidden) or nm in (".env", "owner.key") or nm.startswith(".env."):
        raise PluginError(f"硬红线拦截：禁止读取或上传受保护目录/敏感{label}")
    return rp


def _validate_image_file(raw_path, *, config_override=None):
    rp = _assert_safe_host_file(raw_path, config_override=config_override, label="图片文件")
    if not rp.is_file():
        raise PluginError(f"图片文件不存在或不可读：{raw_path}")
    if rp.suffix.lower() not in _ALLOWED_IMAGE_EXTS:
        raise PluginError(f"仅支持上传图片格式（{', '.join(sorted(_ALLOWED_IMAGE_EXTS))}），收到：{rp.suffix}")
    sz = rp.stat().st_size
    if sz <= 0 or sz > _MAX_IMAGE_BYTES:
        raise PluginError(f"图片大小须在 1 字节至 20MB 之间（当前 {sz} 字节）")
    return rp


def _load_content_text(content, content_file, *, config_override=None):
    if content_file:
        rp = _assert_safe_host_file(content_file, config_override=config_override, label="内容文件")
        if not rp.is_file():
            raise PluginError(f"内容文件不存在：{content_file}")
        return rp.read_text(encoding="utf-8")
    return str(content or "")


def _readback_doc(cli_bin, doc_ref, *, profile="", max_chars=2000):
    data = _run_lark_json(
        cli_bin,
        ["docs", "+fetch", "--doc", doc_ref, "--doc-format", "markdown", "--scope", "full", "--as", "user"],
        profile=profile,
    )
    body = _extract_doc_text(data)
    return {
        "verified": True,
        "preview": body[:max_chars],
        "total_chars": len(body),
    }


def _extract_doc_id_and_url(data, fallback_doc=""):
    doc = data.get("document") if isinstance(data.get("document"), dict) else data
    doc_id = str(doc.get("document_id") or doc.get("doc_id") or data.get("document_id") or fallback_doc or "").strip()
    url = str(doc.get("url") or data.get("url") or "").strip()
    rev = doc.get("revision_id") if isinstance(doc, dict) else None
    return doc_id, url, rev


def run_feishu_doc_write(args, *, cfg=None, cli_bin=None, runner=None):
    del runner  # 保留参数位兼容外部测试注入；常规走 _run_lark_json
    in_kernel = os.environ.get("DUDU_KERNEL_PROXIED") == "1" or ("DUDU_CALLER_ROLE" in os.environ)
    if in_kernel and args.config:
        raise PluginError("硬红线拦截：内核代理调用禁止通过 --config 覆盖配置文件")
    eff_cfg_path = os.environ.get("DUDU_CONFIG") if in_kernel else args.config
    cfg = cfg if isinstance(cfg, dict) else load_plugin_config(eff_cfg_path)
    action = _ACTION_ALIASES.get(str(args.action or "").strip().lower())
    if not action:
        raise PluginError(f"不支持的动作：{args.action}")
    profile = _write_profile(cfg)
    cli_bin = cli_bin or resolve_lark_cli(cfg)
    doc_format = str(args.doc_format or "markdown").strip().lower()
    if doc_format not in ("markdown", "xml"):
        raise PluginError(f"不支持的文档格式：{doc_format}（可选：markdown、xml）")

    req_dtype = str(getattr(args, "doc_type", "") or "").strip().lower()
    if req_dtype not in ("", "docx", "doc"):
        raise PluginError(f"不支持的文档类型：{req_dtype}（可选：docx、doc）")
    expected_doc_types = (req_dtype,) if req_dtype else ("docx", "doc")

    if action == "readback":
        locator, is_url = validate_doc_locator(args.doc)
        inspect_dtype = req_dtype or ("" if is_url else "docx")
        info = _inspect_doc(cli_bin, locator, is_url=is_url, doc_type=inspect_dtype, profile=profile, identity="user")
        _assert_personal_doc(info, cfg, label="目标文档", raw_locator=locator, cli_bin=cli_bin, profile=profile, expected_types=expected_doc_types)
        rb = _readback_doc(cli_bin, info["token"] or locator, profile=profile, max_chars=max(200, min(8000, int(args.max_chars or 2000))))
        return {"ok": True, "action": "readback", "document_id": info["token"], "title": info["title"], "space_id": info["space_id"], "readback_verified": True, "readback_preview": rb["preview"], "total_chars": rb["total_chars"]}

    if action == "create":
        parent_tok = str(args.parent_token or "").strip()
        if parent_tok:
            p_loc, p_is_url = validate_doc_locator(parent_tok)
            pinfo = _inspect_doc(cli_bin, p_loc, is_url=p_is_url, doc_type=("" if p_is_url else "folder"), profile=profile, identity="user")
            _assert_personal_doc(pinfo, cfg, label="父目录", raw_locator=p_loc, cli_bin=cli_bin, profile=profile, expected_types=("folder",))
            parent_tok = pinfo["token"] or p_loc
        title = str(args.title or "").strip()
        body = _load_content_text(args.content, args.content_file, config_override=eff_cfg_path)
        if not title and not body.strip():
            raise PluginError("新建文档至少需要提供 --title 或 --content / --content-file")
        if args.dry_run:
            return {"ok": True, "dry_run": True, "action": "create", "identity": "user", "space": "personal", "title": title, "parent_position": "" if parent_tok else "my_library", "content_chars": len(body), "readback_verified": False}
        tmp_path = None
        try:
            cmd = ["docs", "+create", "--doc-format", doc_format, "--as", "user"]
            if title:
                cmd += ["--title", title]
            if parent_tok:
                cmd += ["--parent-token", parent_tok]
            else:
                cmd += ["--parent-position", "my_library"]
            if body:
                fd, tmp_name = tempfile.mkstemp(prefix="dudu-fdoc-", suffix=".md" if doc_format == "markdown" else ".xml")
                tmp_path = Path(tmp_name)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(body)
                cmd += ["--content", f"@{tmp_path}"]
            data = _run_lark_json(cli_bin, cmd, profile=profile, timeout=40)
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)
        doc_id, url, rev = _extract_doc_id_and_url(data)
        if not doc_id:
            raise PluginError("创建飞书文档未返回 document_id，无法完成自动读回")
        rb = _readback_doc(cli_bin, doc_id, profile=profile)
        return {
            "ok": True, "action": "create", "identity": "user", "space": "personal",
            "document_id": doc_id, "url": url, "revision_id": rev, "title": title,
            "readback_verified": rb["verified"], "readback_preview": rb["preview"], "total_chars": rb["total_chars"],
        }

    # update / insert-image：强制先核个人云空间与所有者
    locator, is_url = validate_doc_locator(args.doc)
    inspect_dtype = req_dtype or ("" if is_url else "docx")
    info = _inspect_doc(cli_bin, locator, is_url=is_url, doc_type=inspect_dtype, profile=profile, identity="user")
    _assert_personal_doc(info, cfg, label="目标文档", raw_locator=locator, cli_bin=cli_bin, profile=profile, expected_types=expected_doc_types)
    target_ref = info["token"] or locator

    if action == "update":
        upd_cmd = str(args.command or "append").strip().lower()
        if upd_cmd not in _ALLOWED_UPDATE_COMMANDS:
            raise PluginError(f"硬红线拦截：不支持的更新指令「{upd_cmd}」（仅允许：{', '.join(sorted(_ALLOWED_UPDATE_COMMANDS))}）")
        body = _load_content_text(args.content, args.content_file, config_override=eff_cfg_path)
        if upd_cmd != "block_delete" and not body and upd_cmd != "str_replace":
            raise PluginError("更新文档内容不能为空（--content 或 --content-file）")
        if upd_cmd == "str_replace" and not str(args.pattern or ""):
            raise PluginError("str_replace 指令必须提供 --pattern")
        if args.dry_run:
            return {"ok": True, "dry_run": True, "action": "update", "identity": "user", "document_id": target_ref, "command": upd_cmd, "content_chars": len(body), "readback_verified": False}
        tmp_path = None
        try:
            cmd = ["docs", "+update", "--doc", target_ref, "--command", upd_cmd, "--doc-format", doc_format, "--as", "user"]
            if args.pattern:
                cmd += ["--pattern", args.pattern]
            if args.block_id:
                cmd += ["--block-id", args.block_id]
            if upd_cmd != "block_delete":
                fd, tmp_name = tempfile.mkstemp(prefix="dudu-fdoc-", suffix=".md" if doc_format == "markdown" else ".xml")
                tmp_path = Path(tmp_name)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(body)
                cmd += ["--content", f"@{tmp_path}"]
            data = _run_lark_json(cli_bin, cmd, profile=profile, timeout=40)
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)
        doc_id, url, rev = _extract_doc_id_and_url(data, fallback_doc=target_ref)
        rb = _readback_doc(cli_bin, doc_id, profile=profile)
        return {
            "ok": True, "action": "update", "identity": "user", "space": "personal",
            "document_id": doc_id, "url": url or info.get("url") or "", "revision_id": rev, "command": upd_cmd,
            "readback_verified": rb["verified"], "readback_preview": rb["preview"], "total_chars": rb["total_chars"],
        }

    # insert-image
    img_path = _validate_image_file(args.file, config_override=eff_cfg_path)
    if args.dry_run:
        return {"ok": True, "dry_run": True, "action": "insert-image", "identity": "user", "document_id": target_ref, "file": str(img_path), "readback_verified": False}
    cmd = ["docs", "+media-insert", "--doc", target_ref, "--file", str(img_path), "--type", "image", "--as", "user"]
    if args.caption:
        cmd += ["--caption", str(args.caption).strip()[:200]]
    if args.align in ("left", "center", "right"):
        cmd += ["--align", args.align]
    data = _run_lark_json(cli_bin, cmd, profile=profile, timeout=45)
    rb = _readback_doc(cli_bin, target_ref, profile=profile)
    return {
        "ok": True, "action": "insert-image", "identity": "user", "space": "personal",
        "document_id": target_ref, "block_id": data.get("block_id"), "file_token": data.get("file_token"),
        "readback_verified": rb["verified"], "readback_preview": rb["preview"], "total_chars": rb["total_chars"],
    }


def build_parser():
    p = argparse.ArgumentParser(description="dudu-core 私人飞书云文档受控写入口", allow_abbrev=False)
    p.add_argument("pos_action", nargs="?", choices=tuple(_ACTION_ALIASES), help="动作：create|update|insert-image|readback")
    p.add_argument("--action", "-a", default="", choices=("", *_ACTION_ALIASES), help="动作")
    p.add_argument("--doc", "--url", "-u", default="", help="目标文档 URL 或 token")
    p.add_argument("--title", default="", help="新建文档标题")
    p.add_argument("--content", default="", help="正文内容")
    p.add_argument("--content-file", default="", dest="content_file", help="从本地文件读取正文")
    p.add_argument("--doc-format", default="markdown", dest="doc_format", choices=("markdown", "xml"))
    p.add_argument("--doc-type", default="", dest="doc_type", choices=("", "docx", "doc"), help="可选：裸 token 时指定文档类型（默认 docx）")
    p.add_argument("--parent-token", default="", dest="parent_token", help="个人云盘父文件夹 token（禁止 Wiki）")
    p.add_argument("--command", default="append", help="update 指令：append|str_replace|block_insert_after|block_replace|block_delete|overwrite")
    p.add_argument("--pattern", default="", help="str_replace 匹配文本")
    p.add_argument("--block-id", default="", dest="block_id", help="目标 block ID")
    p.add_argument("--file", default="", help="insert-image 本地图片路径")
    p.add_argument("--caption", default="", help="图片说明")
    p.add_argument("--align", default="center", choices=("left", "center", "right"))
    p.add_argument("--max-chars", type=int, default=2000, dest="max_chars")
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
            raise PluginError("必须指定动作（create / update / insert-image / readback）")
        out = run_feishu_doc_write(args)
    except Exception as exc:
        print(scrub_text(f"飞书文档写入失败：{exc}"), file=sys.stderr)
        return 1
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
