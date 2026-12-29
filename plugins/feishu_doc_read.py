#!/usr/bin/env python3
"""飞书云文档/知识库/表格只读读取插件（仅按明确链接/token 读取，不提供云盘搜索或写操作）。"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dudu_core.config import get_setting  # noqa: E402
from plugins.common import AuthError, PluginError, load_plugin_config, scrub_text  # noqa: E402


class LarkApiError(PluginError):
    """lark-cli 返回的结构化 API 业务错误（保留原始数字错误码）。"""

    def __init__(self, message, *, code=None):
        super().__init__(message)
        self.code = code

_ALLOWED_HOST_SUFFIXES = ("feishu.cn", "larkoffice.com", "larksuite.com", "doubao.com")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
_AUTH_ERR_RE = re.compile(
    r"not logged in|not authenticated|unauthorized|token.{0,18}expired|needs_login|"
    r"permission|forbid|no_permission|9999166|9999167|未授权|无权限|登录",
    re.I,
)


def resolve_lark_cli(cfg=None, explicit=None):
    for cand in (
        explicit,
        os.environ.get("DUDU_LARK_CLI"),
        get_setting("feishu_docs.lark_cli", "", config=cfg),
        get_setting("paths.lark_cli", "", config=cfg),
    ):
        if isinstance(cand, str) and cand.strip():
            return str(Path(cand.strip()).expanduser())
    found = shutil.which("lark-cli")
    if found:
        return found
    for fallback in ("~/.local/share/npm/bin/lark-cli", "~/.local/bin/lark-cli", "/opt/homebrew/bin/lark-cli"):
        fp = Path(fallback).expanduser()
        if fp.is_file():
            return str(fp)
    return "lark-cli"


def validate_doc_locator(raw_url):
    target = str(raw_url or "").strip()
    if not target:
        raise PluginError("请提供飞书文档链接或 token（--url）")
    if "://" in target:
        parts = urlsplit(target)
        host = (parts.hostname or "").strip().lower().rstrip(".")
        if parts.scheme not in ("http", "https") or not host:
            raise PluginError(f"文档链接格式无效：{target}")
        if not any(host == suf or host.endswith("." + suf) for suf in _ALLOWED_HOST_SUFFIXES):
            raise PluginError(f"仅允许读取飞书或豆包文档链接，拒绝访问：{host}")
        return target, True
    if not _TOKEN_RE.fullmatch(target):
        raise PluginError("文档 token 格式无效")
    return target, False


def _run_lark_json(cli_bin, args_list, *, profile="", timeout=25):
    argv = [cli_bin]
    if profile:
        argv += ["--profile", profile]
    argv += [*args_list, "--json"]
    env = dict(os.environ)
    extra_bins = [str(Path("~/.local/bin").expanduser()), "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"]
    cur_path = env.get("PATH") or ""
    env["PATH"] = os.pathsep.join([p for p in (*extra_bins, cur_path) if p])
    try:
        proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, env=env)
    except FileNotFoundError:
        raise PluginError(f"未找到 lark-cli：{cli_bin}（可在 config.json 配置 paths.lark_cli 或 feishu_docs.lark_cli 指定路径）") from None
    except subprocess.TimeoutExpired:
        raise PluginError("读取飞书文档超时，请稍后重试") from None
    except OSError as exc:
        raise PluginError(f"启动 lark-cli 失败：{exc}") from None

    payload = None
    if proc.stdout.strip():
        try:
            payload = json.loads(proc.stdout)
        except ValueError:
            payload = None
    if proc.returncode != 0 or (isinstance(payload, dict) and payload.get("ok") is False):
        err_payload = payload if isinstance(payload, dict) else None
        if err_payload is None and proc.stderr.strip():
            try:
                cand = json.loads(proc.stderr)
            except ValueError:
                cand = None
            if isinstance(cand, dict):
                err_payload = cand
        err = (err_payload or {}).get("error") if (isinstance(err_payload, dict) and err_payload.get("ok") is False) else None
        msg = ""
        err_code = None
        if isinstance(err, dict):
            raw_code = err.get("code")
            if isinstance(raw_code, int) and not isinstance(raw_code, bool):
                err_code = raw_code
            elif isinstance(raw_code, str):
                cs = raw_code.strip()
                if cs and len(cs) <= 20 and cs.isascii() and cs.isdigit():
                    err_code = int(cs)
            msg = str(err.get("message") or err.get("hint") or json.dumps(err, ensure_ascii=False))
        else:
            msg = (proc.stderr or proc.stdout or "").strip()
        clean = scrub_text(msg, limit=240)
        if _AUTH_ERR_RE.search(clean):
            raise AuthError(f"飞书文档鉴权或权限不足：{clean}")
        raise LarkApiError(f"飞书文档读取失败：{clean or '未知错误'}", code=err_code)
    if not isinstance(payload, dict):
        raise PluginError("lark-cli 未返回合法 JSON")
    return payload.get("data") if isinstance(payload.get("data"), dict) else payload


def _inspect_doc(cli_bin, locator, *, is_url, doc_type="", profile="", identity="user"):
    cmd = ["drive", "+inspect", "--url", locator, "--as", identity]
    if not is_url and doc_type:
        cmd += ["--type", doc_type]
    raw = _run_lark_json(cli_bin, cmd, profile=profile)
    # 兼容不同版本返回结构（新版 Wiki 在 data.wiki_node）
    node = raw.get("wiki_node") if isinstance(raw.get("wiki_node"), dict) else (raw.get("node") if isinstance(raw.get("node"), dict) else {})
    return {
        "title": str(raw.get("title") or node.get("title") or "").strip(),
        "type": str(raw.get("obj_type") or raw.get("type") or node.get("obj_type") or doc_type or "").strip().lower(),
        "token": str(raw.get("obj_token") or raw.get("token") or node.get("obj_token") or ("" if is_url else locator)).strip(),
        "space_id": str(raw.get("space_id") or node.get("space_id") or "").strip(),
        "url": locator if is_url else str(raw.get("url") or "").strip(),
        "raw": raw,
    }


def _check_wiki_whitelist(info, allowed_spaces):
    wl = [str(s).strip() for s in (allowed_spaces or ()) if str(s).strip()]
    if not wl:
        return
    sp = str(info.get("space_id") or "").strip()
    if not sp or sp not in wl:
        raise AuthError(f"该文档不在允许读取的 Wiki 空间白名单内（space_id={sp or '非Wiki/未知'}）")


def _extract_doc_text(data):
    for key in ("markdown", "content", "text", "body"):
        v = data.get(key)
        if isinstance(v, str) and v.strip():
            return v.strip()
    doc = data.get("document")
    if isinstance(doc, dict):
        for key in ("markdown", "content", "text"):
            v = doc.get(key)
            if isinstance(v, str) and v.strip():
                return v.strip()
    return json.dumps(data, ensure_ascii=False, indent=2)


def _fetch_sheet_preview(cli_bin, token, *, profile="", identity="user", max_chars=8000):
    wb = _run_lark_json(cli_bin, ["sheets", "+workbook-info", "--spreadsheet-token", token, "--as", identity], profile=profile)
    sheets = wb.get("sheets") or wb.get("items") or []
    if not sheets:
        return "（电子表格为空或无可见工作表）", []
    visible = [s for s in sheets if isinstance(s, dict) and not s.get("hidden")] or [s for s in sheets if isinstance(s, dict)]
    target = visible[0]
    sid = str(target.get("sheet_id") or target.get("sheetId") or "").strip()
    stitle = str(target.get("title") or sid).strip()
    csv_d = _run_lark_json(
        cli_bin,
        ["sheets", "+csv-get", "--spreadsheet-token", token, "--sheet-id", sid, "--range", "A1:Z50", "--max-chars", str(max_chars), "--as", identity],
        profile=profile,
    )
    csv_txt = str(csv_d.get("annotated_csv") or csv_d.get("csv") or csv_d.get("text") or csv_d.get("content") or json.dumps(csv_d, ensure_ascii=False)).strip()
    sheet_names = [str(s.get("title") or s.get("sheet_id") or "") for s in sheets if isinstance(s, dict)]
    return f"[工作表：{stitle}（共 {len(sheets)} 个表：{'、'.join(sheet_names[:8])}），范围 A1:Z50]\n{csv_txt}", sheet_names


def read_feishu_doc(*, url, action="fetch", scope="full", keyword="", doc_type="", max_chars=None,
                    allowed_wiki_spaces=(), cfg=None, cli_bin=None):
    locator, is_url = validate_doc_locator(url)
    cfg = cfg or {}
    profile = str(get_setting("feishu_docs.profile", "", config=cfg) or "").strip()
    identity = str(get_setting("feishu_docs.identity", "bot", config=cfg) or "bot").strip()
    cap = max(500, min(12000, int(max_chars or get_setting("feishu_docs.max_chars", 8000, config=cfg) or 8000)))
    cli_bin = cli_bin or resolve_lark_cli(cfg)

    info = _inspect_doc(cli_bin, locator, is_url=is_url, doc_type=doc_type, profile=profile, identity=identity)
    _check_wiki_whitelist(info, allowed_wiki_spaces)
    if action == "inspect":
        out = {"ok": True, "action": "inspect", **{k: v for k, v in info.items() if k != "raw"}}
        txt = f"文档信息：{info['title'] or '（无标题）'}\n- 类型：{info['type'] or '未知'}｜token：{info['token'] or '未知'}" + (f"｜Wiki space_id：{info['space_id']}" if info["space_id"] else "")
        return out, txt

    dtype = info["type"]
    if dtype == "sheet" and info["token"]:
        body, _ = _fetch_sheet_preview(cli_bin, info["token"], profile=profile, identity=identity, max_chars=cap)
    elif dtype in ("docx", "doc", "wiki", ""):
        doc_ref = info["token"] if (dtype in ("docx", "doc") and info["token"]) else locator
        cmd = ["docs", "+fetch", "--doc", doc_ref, "--doc-format", "markdown", "--scope", scope, "--as", identity]
        if scope == "keyword" and str(keyword or "").strip():
            cmd += ["--keyword", str(keyword).strip()]
        data = _run_lark_json(cli_bin, cmd, profile=profile)
        body = _extract_doc_text(data)
    else:
        body = f"（当前类型「{dtype}」暂仅支持查看标题与元信息，暂不支持全文提取；目前已支持 Docx / Wiki / 电子表格全文只读。）"

    truncated = False
    total_len = len(body)
    if total_len > cap:
        body = body[:cap].rstrip() + f"\n\n[已截断：原文共 {total_len} 字，仅显示前 {cap} 字；可用 `--scope outline` 看目录或 `--scope keyword --keyword 关键词` 精查]"
        truncated = True

    out = {
        "ok": True, "action": "fetch", "title": info["title"], "type": dtype,
        "token": info["token"], "space_id": info["space_id"], "truncated": truncated,
        "total_chars": total_len, "content": body,
    }
    header = f"飞书文档《{info['title'] or '未命名文档'}》（类型：{dtype or 'doc'}" + (f"｜space_id：{info['space_id']}" if info["space_id"] else "") + "）"
    return out, f"{header}\n\n{body}"


def build_parser():
    p = argparse.ArgumentParser(description="dudu-core 飞书云文档/知识库/表格只读读取插件", allow_abbrev=False)
    p.add_argument("--action", "-a", default="fetch", choices=("fetch", "inspect"), help="读取正文（fetch）或仅查元信息（inspect）")
    p.add_argument("--url", "--doc", "-u", required=True, help="飞书/豆包文档链接或文档 token")
    p.add_argument("--doc-type", default="", help="传入裸 token 时可指定类型（docx|wiki|sheet|bitable）")
    p.add_argument("--scope", default="full", choices=("full", "outline", "keyword"), help="读取范围（full|outline|keyword）")
    p.add_argument("--keyword", "-k", default="", help="关键词搜索（配合 --scope keyword）")
    p.add_argument("--max-chars", type=int, default=0, help="最多返回字符数（默认取配置 8000，最大 12000）")
    p.add_argument("--allowed-wiki-spaces", default="", help="内部注入：允许访问的 Wiki space_id 逗号分隔白名单")
    p.add_argument("--config", default=None, help="自定义 config.json 路径（测试用）")
    p.add_argument("--json", action="store_true", dest="as_json", help="输出 JSON")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    cfg = load_plugin_config(args.config)
    wl = [s.strip() for s in str(args.allowed_wiki_spaces or "").split(",") if s.strip()]
    try:
        out, text = read_feishu_doc(
            url=args.url, action=args.action, scope=args.scope, keyword=args.keyword,
            doc_type=args.doc_type, max_chars=args.max_chars or None,
            allowed_wiki_spaces=wl, cfg=cfg,
        )
    except Exception as exc:
        print(scrub_text(f"飞书文档读取失败：{exc}"), file=sys.stderr)
        return 1
    if args.as_json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(text[:12500])
    return 0


if __name__ == "__main__":
    sys.exit(main())
