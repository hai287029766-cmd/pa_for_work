#!/usr/bin/env python3
"""GitLab MR、仓库文件与设计预览页免扫码只读插件（复用本机 gitlab.pat_file）。"""
import argparse
import base64
import html
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dudu_core.config import get_setting  # noqa: E402
from plugins.common import MAX_HTTP_BYTES, PluginError, _NoRedirect, gitlab_pat_file, load_plugin_config, scrub_text  # noqa: E402

DEFAULT_MAX_CHARS = 12000
DEFAULT_DESIGN_REPOS = ("org/design-docs",)


def _resolve_design_repos(cfg=None, repos=None):
    if repos:
        vals = [str(r).strip().strip("/") for r in repos if str(r).strip().strip("/")]
        if vals:
            return tuple(vals)
    cfg_repos = get_setting("gitlab.design_repos", [], config=cfg) if cfg is not None else []
    if isinstance(cfg_repos, (list, tuple)):
        vals = [str(r).strip().strip("/") for r in cfg_repos if isinstance(r, str) and r.strip().strip("/")]
        if vals:
            return tuple(vals)
    env_raw = str(os.environ.get("DUDU_GITLAB_DESIGN_REPOS") or "").strip()
    if env_raw:
        vals = [r.strip().strip("/") for r in env_raw.split(",") if r.strip().strip("/")]
        if vals:
            return tuple(vals)
    return DEFAULT_DESIGN_REPOS


class _HtmlTextExtractor(HTMLParser):
    _SKIP = frozenset({"script", "style", "noscript", "svg"})
    _BLOCKS = frozenset({"p", "div", "section", "article", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "br", "hr", "pre"})

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._chunks = []

    def handle_starttag(self, tag, attrs):
        t = tag.lower()
        if t in self._SKIP:
            self._skip_depth += 1
        elif self._skip_depth == 0 and t in self._BLOCKS:
            self._chunks.append("\n")

    def handle_endtag(self, tag):
        t = tag.lower()
        if t in self._SKIP and self._skip_depth > 0:
            self._skip_depth -= 1
        elif self._skip_depth == 0 and t in self._BLOCKS:
            self._chunks.append("\n")

    def handle_data(self, data):
        if self._skip_depth == 0 and data:
            self._chunks.append(data)

    def get_text(self):
        raw = html.unescape("".join(self._chunks))
        lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in raw.splitlines()]
        out = []
        for ln in lines:
            if ln:
                out.append(ln)
            elif out and out[-1] != "":
                out.append("")
        return "\n".join(out).strip()


def extract_html_text(raw_html):
    parser = _HtmlTextExtractor()
    parser.feed(str(raw_html or ""))
    parser.close()
    return parser.get_text()


def _normalize_host(raw_host):
    h = str(raw_host or "").strip().rstrip("/")
    if not h:
        return ""
    if not h.startswith(("http://", "https://")):
        return "https://" + h
    return h


def _resolve_gitlab_auth(cfg, *, pat_file_override=None):
    host = _normalize_host(get_setting("gitlab.host", "", config=cfg) or os.environ.get("GITLAB_HOST") or "https://gitlab.example.com")
    explicit_pf = str(pat_file_override or get_setting("gitlab.pat_file", "", config=cfg) or os.environ.get("GITLAB_PAT_FILE") or "").strip()
    candidates = []
    if explicit_pf:
        candidates.append(Path(explicit_pf).expanduser())
    else:
        candidates.append(Path("~/.config/gitlab/pat").expanduser())
        common_pf = gitlab_pat_file(cfg)
        if common_pf is not None and common_pf not in candidates:
            candidates.append(common_pf)
    pat = str(os.environ.get("GITLAB_TOKEN") or os.environ.get("GITLAB_PRIVATE_TOKEN") or "").strip()
    if not pat:
        for p in candidates:
            if p.is_file():
                try:
                    pat = p.read_text(encoding="utf-8").strip()
                except OSError as exc:
                    raise PluginError(f"读取 GitLab 凭据文件失败：{scrub_text(exc, limit=120)}") from None
                if pat:
                    break
    if not pat:
        raise PluginError("未配置或未找到可用的 GitLab PAT，无法免登录读取 GitLab（请联系管理员确认 gitlab.pat_file）")
    return host, pat


def _scrub_pat(text, pat=""):
    s = str(text or "")
    if pat:
        s = s.replace(pat, "[REDACTED]")
    return scrub_text(s, limit=400)


def _api_get(host, pat, path, *, timeout=12.0):
    url = f"{host.rstrip('/')}/api/v4{path}"
    req = urllib.request.Request(url, headers={"PRIVATE-TOKEN": pat, "Accept": "application/json"}, method="GET")
    try:
        opener = urllib.request.build_opener(_NoRedirect())
        with opener.open(req, timeout=float(timeout)) as resp:
            return json.loads(resp.read(MAX_HTTP_BYTES).decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        body = ""
        try:
            body = exc.read(4096).decode("utf-8", errors="replace")
        except OSError:
            pass
        raise PluginError(f"GitLab API 请求失败（HTTP {exc.code}）：{_scrub_pat(body or exc.reason, pat)}") from None
    except (OSError, urllib.error.URLError, TimeoutError, ValueError) as exc:
        raise PluginError(f"GitLab API 访问失败：{_scrub_pat(exc, pat)}") from None


def parse_gitlab_or_design_url(raw_url, *, configured_host="", preview_host="", preview_prefix="", cfg=None):
    u = str(raw_url or "").strip()
    if not u:
        return {"kind": "empty"}
    parsed = urllib.parse.urlsplit(u)
    host = (parsed.hostname or "").strip().lower()
    path = parsed.path or ""
    cfg_host = (urllib.parse.urlsplit(_normalize_host(configured_host)).hostname or "").strip().lower()
    raw_ph = preview_host or (get_setting("gitlab.design_preview_host", "", config=cfg) if cfg is not None else "") or os.environ.get("DUDU_GITLAB_DESIGN_PREVIEW_HOST") or ""
    p_host = (urllib.parse.urlsplit(_normalize_host(raw_ph)).hostname or "").strip().lower()
    p_pref = str(preview_prefix if preview_prefix else ((get_setting("gitlab.design_preview_prefix", "", config=cfg) if cfg is not None else "") or os.environ.get("DUDU_GITLAB_DESIGN_PREVIEW_PREFIX") or "")).strip()

    if p_host and host == p_host and path.strip("/"):
        if p_pref:
            norm_pref = "/" + p_pref.strip("/") + "/"
            if norm_pref in path:
                sub = path.split(norm_pref, 1)[1].lstrip("/")
            else:
                return {"kind": "unsupported", "url": u}
        else:
            parts = path.lstrip("/").split("/", 1)
            sub = parts[1].lstrip("/") if len(parts) == 2 else parts[0]
        if sub:
            return {"kind": "design_preview", "subpath": urllib.parse.unquote(sub), "url": u}

    is_gl_host = (host and cfg_host and host == cfg_host) or ("gitlab" in host)
    if is_gl_host:
        if m := re.match(r"^/(.+?)/-/merge_requests/(\d+)(?:/.*)?$", path):
            return {"kind": "mr", "repo": urllib.parse.unquote(m.group(1)).strip("/"), "iid": int(m.group(2)), "url": u}
        if m := re.match(r"^/(.+?)/-/(?:blob|raw)/([^/]+)/(.+)$", path):
            return {"kind": "file", "repo": urllib.parse.unquote(m.group(1)).strip("/"), "ref": urllib.parse.unquote(m.group(2)), "file_path": urllib.parse.unquote(m.group(3)), "url": u}
    return {"kind": "unsupported", "url": u}


def _decode_repo_file(file_obj):
    if not isinstance(file_obj, dict) or "content" not in file_obj:
        return None
    raw = str(file_obj.get("content") or "")
    enc = str(file_obj.get("encoding") or "").lower()
    if enc == "base64":
        text = base64.b64decode(raw).decode("utf-8", errors="replace")
    else:
        text = raw
    fpath = str(file_obj.get("file_path") or "")
    if fpath.lower().endswith((".html", ".htm")):
        return extract_html_text(text)
    return text


def _fetch_repo_file(host, pat, repo, file_path, ref):
    enc_repo = urllib.parse.quote(str(repo), safe="")
    enc_file = urllib.parse.quote(str(file_path).lstrip("/"), safe="")
    enc_ref = urllib.parse.quote(str(ref), safe="")
    obj = _api_get(host, pat, f"/projects/{enc_repo}/repository/files/{enc_file}?ref={enc_ref}")
    return _decode_repo_file(obj) if obj else None


def _design_candidate_paths(subpath):
    clean = str(subpath or "").strip().lstrip("/")
    if not clean:
        return []
    p = Path(clean)
    stem = p.stem
    parent = "" if str(p.parent) in ("", ".") else (str(p.parent) + "/")
    cands = []
    if stem.endswith("_latest"):
        base_stem = stem[:-7]
        cands.extend([f"{parent}{base_stem}.md", f"{parent}{base_stem}.html"])
    if p.suffix.lower() in (".html", ".htm"):
        cands.append(f"{parent}{stem}.md")
    cands.append(clean)
    if not clean.lower().endswith(".md"):
        cands.append(f"{parent}{stem}.md")
    return list(dict.fromkeys(cands))


def read_design_preview(host, pat, subpath, *, max_chars=DEFAULT_MAX_CHARS, repos=None, cfg=None):
    cands = _design_candidate_paths(subpath)
    if not cands:
        raise PluginError("无效的设计预览路径")
    stem_tokens = [t for t in re.split(r"[^a-z0-9]+", Path(subpath).stem.lower()) if t and t != "latest"]
    target_repos = _resolve_design_repos(cfg=cfg, repos=repos)

    for repo in target_repos:
        enc_repo = urllib.parse.quote(repo, safe="")
        proj = _api_get(host, pat, f"/projects/{enc_repo}")
        if not isinstance(proj, dict):
            continue
        def_branch = str(proj.get("default_branch") or "main")
        for cand in cands:
            if content := _fetch_repo_file(host, pat, repo, cand, def_branch):
                return {
                    "ok": True, "kind": "design_preview", "repo": repo, "ref": def_branch,
                    "file_path": cand, "mr": None,
                    "text": _truncate_output(f"【设计预览源稿】\n仓库：{repo}（分支：{def_branch}）\n文件：{cand}\n\n{content}", max_chars),
                }
        mrs = _api_get(host, pat, f"/projects/{enc_repo}/merge_requests?state=opened&order_by=updated_at&sort=desc&per_page=20")
        if not isinstance(mrs, list):
            continue
        def _score(mr):
            blob = f"{mr.get('source_branch') or ''} {mr.get('title') or ''}".lower()
            return sum(1 for tok in stem_tokens if tok in blob)
        for mr in sorted(mrs, key=_score, reverse=True):
            sbranch = str(mr.get("source_branch") or "").strip()
            if not sbranch:
                continue
            for cand in cands:
                if content := _fetch_repo_file(host, pat, repo, cand, sbranch):
                    iid = mr.get("iid")
                    title = mr.get("title") or ""
                    header = f"【设计预览源稿（来自进行中 MR）】\n仓库：{repo}｜关联 MR：!{iid} {title}\n分支：{sbranch}｜文件：{cand}\nMR 链接：{mr.get('web_url') or ''}\n\n"
                    return {
                        "ok": True, "kind": "design_preview", "repo": repo, "ref": sbranch,
                        "file_path": cand, "mr": {"iid": iid, "title": title, "web_url": mr.get("web_url")},
                        "text": _truncate_output(header + content, max_chars),
                    }
    raise PluginError(f"在已配置的设计仓库中未找到 {subpath} 对应源稿；若是其他静态站点，请改用 web-read 扫码读取")


def read_merge_request(host, pat, repo, iid, *, max_chars=DEFAULT_MAX_CHARS):
    enc_repo = urllib.parse.quote(str(repo), safe="")
    mr = _api_get(host, pat, f"/projects/{enc_repo}/merge_requests/{int(iid)}")
    if not isinstance(mr, dict):
        raise PluginError(f"未找到 {repo} !{iid}（或无访问权限）")
    changes = _api_get(host, pat, f"/projects/{enc_repo}/merge_requests/{int(iid)}/changes") or {}
    notes = _api_get(host, pat, f"/projects/{enc_repo}/merge_requests/{int(iid)}/notes?per_page=25&sort=desc") or []

    author = ((mr.get("author") or {}).get("name") or (mr.get("author") or {}).get("username") or "未知")
    src_b, tgt_b = str(mr.get("source_branch") or ""), str(mr.get("target_branch") or "")
    lines = [
        f"【GitLab MR 详情】{repo} !{mr.get('iid')}",
        f"标题：{mr.get('title') or ''}",
        f"状态：{mr.get('state') or ''}｜作者：{author}｜分支：{src_b} -> {tgt_b}",
        f"链接：{mr.get('web_url') or ''}",
    ]
    if desc := str(mr.get("description") or "").strip():
        lines.extend(["", "【MR 描述】", desc[:3000]])

    ch_list = changes.get("changes") if isinstance(changes.get("changes"), list) else []
    if ch_list:
        lines.extend(["", f"【变更文件（共 {len(ch_list)} 个）】"])
        for c in ch_list[:20]:
            np = str(c.get("new_path") or c.get("old_path") or "")
            lines.append(f"- {np}")
        doc_loaded = False
        for c in ch_list:
            np = str(c.get("new_path") or "")
            if np.lower().endswith(".md") and src_b and not doc_loaded:
                if doc_txt := _fetch_repo_file(host, pat, repo, np, src_b):
                    lines.extend(["", f"【变更文档全文摘录：{np}（分支 {src_b}）】", doc_txt[:4500]])
                    doc_loaded = True
        diff_chunks = []
        for c in ch_list[:8]:
            np = str(c.get("new_path") or "")
            df = str(c.get("diff") or "").strip()
            if df:
                diff_chunks.append(f"--- {np}\n{df[:1200]}")
        if diff_chunks:
            lines.extend(["", "【关键 Diff 节选】", "\n".join(diff_chunks)[:3500]])

    user_notes = [n for n in notes if isinstance(n, dict) and not n.get("system") and str(n.get("body") or "").strip()]
    if user_notes:
        lines.extend(["", "【最近评论】"])
        for n in reversed(user_notes[:8]):
            who = ((n.get("author") or {}).get("name") or (n.get("author") or {}).get("username") or "成员")
            body = re.sub(r"\s+", " ", str(n.get("body") or "")).strip()[:400]
            lines.append(f"- {who}：{body}")

    return {
        "ok": True, "kind": "mr", "repo": repo, "iid": int(iid),
        "title": mr.get("title") or "", "state": mr.get("state") or "",
        "text": _truncate_output("\n".join(lines), max_chars),
    }


def read_repo_file_direct(host, pat, repo, file_path, ref="main", *, max_chars=DEFAULT_MAX_CHARS):
    content = _fetch_repo_file(host, pat, repo, file_path, ref)
    if content is None:
        raise PluginError(f"未在 {repo}（分支 {ref}）找到文件：{file_path}")
    return {
        "ok": True, "kind": "file", "repo": repo, "ref": ref, "file_path": file_path,
        "text": _truncate_output(f"【GitLab 文件】{repo}（{ref}）：{file_path}\n\n{content}", max_chars),
    }


def _truncate_output(text, max_chars):
    s = str(text or "").strip()
    lim = max(500, int(max_chars or DEFAULT_MAX_CHARS))
    if len(s) <= lim:
        return s
    return s[:lim].rstrip() + f"\n\n...（内容已按 {lim} 字截断，原文共 {len(s)} 字）"


def main(argv=None):
    p = argparse.ArgumentParser(description="dudu-core GitLab MR / 文件与设计预览页免登录只读插件", allow_abbrev=False)
    p.add_argument("--url", default="")
    p.add_argument("--repo", default="")
    p.add_argument("--mr", type=int, default=0)
    p.add_argument("--file", default="")
    p.add_argument("--ref", default="main")
    p.add_argument("--max-chars", type=int, default=DEFAULT_MAX_CHARS)
    p.add_argument("--config", default=None)
    p.add_argument("--pat-file", default=None)
    p.add_argument("--json", action="store_true", dest="as_json")
    a = p.parse_args(argv)
    try:
        cfg = load_plugin_config(a.config)
        host, pat = _resolve_gitlab_auth(cfg, pat_file_override=a.pat_file)
        if a.url:
            spec = parse_gitlab_or_design_url(a.url, configured_host=host, cfg=cfg)
            if spec["kind"] == "design_preview":
                res = read_design_preview(host, pat, spec["subpath"], max_chars=a.max_chars, cfg=cfg)
            elif spec["kind"] == "mr":
                res = read_merge_request(host, pat, spec["repo"], spec["iid"], max_chars=a.max_chars)
            elif spec["kind"] == "file":
                res = read_repo_file_direct(host, pat, spec["repo"], spec["file_path"], spec["ref"], max_chars=a.max_chars)
            else:
                raise PluginError("仅支持已配置的 GitLab MR/仓库文件或设计预览站点链接；其他网页请使用 web-read")
        elif a.repo and a.mr:
            res = read_merge_request(host, pat, a.repo, a.mr, max_chars=a.max_chars)
        elif a.repo and a.file:
            res = read_repo_file_direct(host, pat, a.repo, a.file, a.ref or "main", max_chars=a.max_chars)
        else:
            raise PluginError("请传入 --url <链接>，或 --repo <仓> --mr <iid> / --file <路径>")

        if a.as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(res["text"])
        return 0
    except PluginError as exc:
        if a.as_json:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        else:
            print(f"读取失败：{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
