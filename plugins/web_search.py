#!/usr/bin/env python3
"""只读公开网页搜索插件（支持百度主用、必应中文兜底，纯标准库零外部依赖）。"""
import argparse
import html
import http.cookiejar
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

MAX_SEARCH_BYTES = 2 * 1024 * 1024
UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)


def _strip_tags(raw):
    txt = re.sub(r"<[^>]+>", " ", str(raw or ""))
    return re.sub(r"\s+", " ", html.unescape(txt)).strip()


def _opener():
    cj = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    op.addheaders = [("User-Agent", UA), ("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")]
    return op


def search_baidu(query, limit=6, timeout=12):
    op = _opener()
    try:
        op.open("https://www.baidu.com/", timeout=timeout).read(4096)
        url = "https://www.baidu.com/s?" + urllib.parse.urlencode({"wd": query, "rn": str(max(limit, 5))})
        page = op.open(url, timeout=timeout).read(MAX_SEARCH_BYTES).decode("utf-8", errors="replace")
    except (OSError, urllib.error.URLError, TimeoutError):
        return []
    if "百度安全验证" in page or len(page) < 2000:
        return []
    blocks = re.findall(r'<h3[^>]*>(.*?)</h3>(.*?)(?=<h3|<div id="page"|$)', page, flags=re.S | re.I)
    results = []
    for h3_inner, tail in blocks:
        m = re.search(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', h3_inner, flags=re.S | re.I)
        if not m:
            continue
        href, title = html.unescape(m.group(1)).strip(), _strip_tags(m.group(2))
        if not title or not href.startswith(("http://", "https://")):
            continue
        snip = _strip_tags(tail[:2200])
        if snip.startswith(title):
            snip = snip[len(title):].strip()
        results.append({"title": title[:120], "url": href, "snippet": snip[:220]})
        if len(results) >= limit:
            break
    return results


def search_bing(query, limit=6, timeout=12):
    op = _opener()
    try:
        op.open("https://cn.bing.com/", timeout=timeout).read(4096)
        url = "https://cn.bing.com/search?" + urllib.parse.urlencode({"q": query, "count": str(max(limit, 5)), "setlang": "zh-CN", "mkt": "zh-CN"})
        page = op.open(url, timeout=timeout).read(MAX_SEARCH_BYTES).decode("utf-8", errors="replace")
    except (OSError, urllib.error.URLError, TimeoutError):
        return []
    items = re.findall(r'<li class="b_algo"[^>]*>(.*?)</li>', page, flags=re.S | re.I)
    results = []
    for blk in items:
        m = re.search(r'<h2[^>]*>.*?<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', blk, flags=re.S | re.I)
        if not m:
            continue
        href, title = html.unescape(m.group(1)).strip(), _strip_tags(m.group(2))
        sm = re.search(r'<p[^>]*>(.*?)</p>', blk, flags=re.S | re.I)
        snip = _strip_tags(sm.group(1)) if sm else _strip_tags(blk)[:220]
        if title and href.startswith(("http://", "https://")):
            results.append({"title": title[:120], "url": href, "snippet": snip[:220]})
        if len(results) >= limit:
            break
    return results


def run_search(query, *, limit=6, engine="auto", timeout=12):
    q = str(query or "").strip()
    if not q:
        raise ValueError("搜索关键词不能为空")
    lim = max(1, min(10, int(limit or 6)))
    if engine == "bing":
        rows, used = search_bing(q, lim, timeout=timeout), "bing"
    elif engine == "baidu":
        rows, used = search_baidu(q, lim, timeout=timeout), "baidu"
    else:
        rows = search_baidu(q, lim, timeout=timeout)
        used = "baidu" if rows else "bing"
        if not rows:
            rows = search_bing(q, lim, timeout=timeout)
    return {"ok": True, "query": q, "engine": used, "count": len(rows), "results": rows}


def build_parser():
    p = argparse.ArgumentParser(description="dudu-core 只读网页搜索插件", allow_abbrev=False)
    p.add_argument("--query", "-q", required=True, help="搜索关键词")
    p.add_argument("--limit", "-n", type=int, default=6, help="返回条数（1–10，默认 6）")
    p.add_argument("--engine", choices=("auto", "baidu", "bing"), default="auto", help="搜索引擎")
    p.add_argument("--json", action="store_true", dest="as_json", help="输出 JSON")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        res = run_search(args.query, limit=args.limit, engine=args.engine)
    except Exception as exc:
        print(f"搜索失败：{exc}", file=sys.stderr)
        return 1
    if args.as_json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    if not res["results"]:
        print(f"未搜到「{res['query']}」的有效公开结果（引擎：{res['engine']}）。")
        return 0
    lines = [f"搜索「{res['query']}」（引擎：{res['engine']}，共 {res['count']} 条）："]
    for idx, r in enumerate(res["results"], 1):
        lines.append(f"{idx}. {r['title']}\n   链接：{r['url']}\n   摘要：{r['snippet'] or '无'}")
    print("\n".join(lines)[:4000])
    return 0


if __name__ == "__main__":
    sys.exit(main())
