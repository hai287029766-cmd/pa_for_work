#!/usr/bin/env python3
"""Memecub 表情包只读检索插件（纯标准库，支持中文/英文情绪搜图、随机挑图与密钥脱敏）。"""
import argparse
import json
import os
import random
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plugins.common import MAX_HTTP_BYTES, PluginError, _NoRedirect, load_plugin_config, scrub_text  # noqa: E402

_ALLOWED_FORMATS = frozenset({"gif", "png", "jpg", "jpeg", "webp"})
_DIRECT_IMAGE_HOSTS = ("memecub.com", "gpic.code-nav.cn")


def _resolve_memecub_key(cfg):
    mcfg = (cfg or {}).get("memecub") or {}
    kfile = str(mcfg.get("api_key_file") or "").strip()
    if kfile:
        try:
            val = Path(kfile).expanduser().read_text(encoding="utf-8").strip()
            if val:
                return val
        except OSError:
            pass
    kenv = str(mcfg.get("api_key_env") or "MEMECUB_API_KEY").strip()
    for cand in dict.fromkeys(x for x in (kenv, "MEMECUB_API_KEY") if x):
        if val := str(os.environ.get(cand) or "").strip():
            return val
    return ""


def search_memes(query, *, limit=5, min_size=150, cfg=None, timeout=10.0):
    q = str(query or "").strip()
    if not q:
        raise PluginError("表情包搜索关键词不能为空")
    cfg = cfg if isinstance(cfg, dict) else load_plugin_config()
    mcfg = cfg.get("memecub") or {}
    base_url = str(mcfg.get("base_url") or "https://memecub.com").strip().rstrip("/")
    key = _resolve_memecub_key(cfg)
    lim = max(1, min(15, int(limit or 5)))
    qs = urllib.parse.urlencode({"q": q, "limit": str(lim), "min_size": str(int(min_size or 150))})
    url = f"{base_url}/api/v1/search?{qs}"

    headers = {"Accept": "application/json", "User-Agent": "dudu-core-meme/1.0"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    proxy = str(cfg.get("proxy") or "").strip()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}), _NoRedirect()) if proxy else urllib.request.build_opener(_NoRedirect())
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with opener.open(req, timeout=float(timeout)) as resp:
            raw = resp.read(MAX_HTTP_BYTES).decode("utf-8", errors="replace")
        payload = json.loads(raw)
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(400).decode("utf-8", errors="replace")
        except Exception:
            pass
        raise PluginError(f"Memecub 接口失败（HTTP {exc.code}）：{scrub_text(body or exc.reason, key)}") from None
    except (OSError, urllib.error.URLError, TimeoutError, ValueError) as exc:
        raise PluginError(f"Memecub 搜索请求失败：{scrub_text(exc, key)}") from None

    rows = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        return []
    results = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        img_url = str(row.get("url") or row.get("preview_url") or "").strip()
        fmt = str(row.get("format") or row.get("kind") or "").strip().lower()
        if not fmt and "." in img_url:
            fmt = img_url.rsplit(".", 1)[-1].split("?", 1)[0].lower()
        if not img_url.startswith("https://"):
            continue
        if fmt and fmt not in _ALLOWED_FORMATS:
            continue
        results.append({
            "id": str(row.get("id") or "").strip(),
            "title": str(row.get("title_zh") or row.get("title") or "").strip(),
            "url": img_url,
            "format": fmt or "gif",
            "tags": list(row.get("tags_zh") or row.get("tags") or ())[:6],
            "description": str(row.get("description") or "").strip()[:120],
        })
    return results


def _is_direct_meme_url(raw):
    s = str(raw or "").strip()
    if not s.startswith("https://"):
        return False
    host = (urllib.parse.urlsplit(s).hostname or "").strip().lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in _DIRECT_IMAGE_HOSTS)


def pick_meme_url(query_or_url, *, cfg=None, rng=None):
    raw = str(query_or_url or "").strip()
    if not raw:
        return ""
    if _is_direct_meme_url(raw):
        return raw
    items = search_memes(raw, limit=5, cfg=cfg)
    if not items:
        return ""
    pool = items[:3]
    chooser = rng.choice if rng is not None else random.choice
    return chooser(pool)["url"]


def build_parser():
    p = argparse.ArgumentParser(description="dudu-core Memecub 表情包只读搜索插件", allow_abbrev=False)
    p.add_argument("--query", "-q", required=True, help="表情关键词（中文或英文情绪）")
    p.add_argument("--limit", "-n", type=int, default=5, help="返回条数（1–15，默认 5）")
    p.add_argument("--min-size", type=int, default=150, help="最小像素边长（默认 150）")
    p.add_argument("--config", default=None, help="自定义 config.json 路径（测试用）")
    p.add_argument("--json", action="store_true", dest="as_json", help="输出 JSON")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    cfg = load_plugin_config(args.config)
    try:
        items = search_memes(args.query, limit=args.limit, min_size=args.min_size, cfg=cfg)
    except Exception as exc:
        print(f"表情包搜索失败：{exc}", file=sys.stderr)
        return 1
    out = {"ok": True, "query": args.query, "count": len(items), "results": items}
    if args.as_json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    if not items:
        print(f"未搜到「{args.query}」相关表情包。")
        return 0
    lines = [f"表情包搜索「{args.query}」（共 {len(items)} 张）："]
    for idx, it in enumerate(items, 1):
        lines.append(f"{idx}. [{it['format']}] {it['title'] or it['id']}｜{it['url']}")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
