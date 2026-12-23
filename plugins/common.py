"""M4b 插件公共模块：配置/凭据读取、DeepSeek 摘要与规则降级、30 天滚动状态库与飞书私聊发信。"""
import copy
import datetime as dt
import hashlib
import json
import logging
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dudu_core.backends.dsh import _load_api_key as _load_dsh_api_key  # noqa: E402
from dudu_core.config import get_setting, load_config  # noqa: E402
from dudu_core.feishu import CHUNK_LIMIT, Lark, split_chunks  # noqa: E402
from dudu_core.paths import BEIJING, atomic_json, file_lock, fmt_bj, read_json, state_dir  # noqa: E402

RETENTION_SECONDS = 30 * 86400.0
MAX_HTTP_BYTES = 2 * 1024 * 1024
VALID_TRIAGE_MODES = ("reminder", "full")
_URL_CRED_RE = re.compile(r"(?i)\b((?:https?|ssh|git)://)[^/@\s\"'<>]+:[^/@\s\"'<>]*@")
_TOKEN_RE = re.compile(
    r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"
    r"|\b(?:glpat|gldt|glrt|glptt|glcbt|gloas|sk)-[A-Za-z0-9._-]{8,}"
)
_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class PluginError(RuntimeError):
    """插件可预期运行错误。"""


class AuthError(PluginError):
    """外部平台凭据缺失或认证失败。"""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise PluginError(f"外部请求发生未授权重定向（HTTP {code}）")


def load_plugin_config(config_path=None):
    return load_config(config_path)


def plugin_state_dir(state_base=None):
    d = state_dir(state_base) / "plugins"
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    return d


def triage_state_path(state_base=None):
    return plugin_state_dir(state_base) / "triage_state.json"


def scrub_text(text, *secrets, limit=None):
    s = str(text or "")
    for sec in secrets:
        if isinstance(sec, str) and sec:
            s = s.replace(sec, "[已脱敏]")
            enc = quote(sec, safe="")
            if enc and enc != sec:
                s = s.replace(enc, "[已脱敏]")
    s = _URL_CRED_RE.sub(r"\1[已脱敏]@", s)
    s = _TOKEN_RE.sub("[已脱敏]", s)
    s = "".join(ch for ch in s if ch >= " " or ch in "\n\t")
    if limit is not None and len(s) > limit:
        s = s[: max(1, limit - 1)] + "…"
    return s


def short_text(text, limit=80, default=""):
    raw = " ".join(scrub_text(text).split())
    if not raw:
        return default
    return raw if len(raw) <= limit else (raw[: max(1, limit - 1)] + "…")


def md_escape(text):
    s = str(text or "")
    for ch in ("\\", "[", "]", "(", ")", "*", "`"):
        s = s.replace(ch, "\\" + ch)
    return s


def timestamp_ms(stamp):
    if isinstance(stamp, bool) or stamp is None:
        return None
    if isinstance(stamp, (int, float)):
        v = int(stamp)
        return v * 1000 if 1_000_000_000 <= v < 10_000_000_000 else v
    if isinstance(stamp, str):
        s = stamp.strip()
        if not s:
            return None
        if s.isdecimal():
            v = int(s)
            return v * 1000 if 1_000_000_000 <= v < 10_000_000_000 else v
        try:
            parsed = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=BEIJING)
            return int(parsed.timestamp() * 1000)
        except (ValueError, OSError, OverflowError):
            return None
    return None


def http_opener(cfg=None, *, target_url="", use_proxy=False):
    proxy = str(get_setting("proxy", "", config=cfg) or "").strip() if use_proxy else ""
    host = (urlsplit(target_url).hostname or "").lower() if target_url else ""
    if proxy and host not in _LOCAL_HOSTS:
        if "://" not in proxy:
            proxy = "http://" + proxy
        handler = ProxyHandler({"http": proxy, "https": proxy})
    else:
        handler = ProxyHandler({})
    return build_opener(handler, _NoRedirect())


def gitlab_base_url(cfg=None):
    raw_base = (os.environ.get("DUDU_GITLAB_BASE_URL") or str(get_setting("gitlab.base_url", "", config=cfg) or "")).strip().rstrip("/")
    if raw_base:
        return raw_base
    host = gitlab_host(cfg)
    return f"https://{host}" if host else ""


def gitlab_host(cfg=None):
    raw = (os.environ.get("DUDU_GITLAB_HOST") or str(get_setting("gitlab.host", "", config=cfg) or "")).strip()
    if not raw:
        raw_base = (os.environ.get("DUDU_GITLAB_BASE_URL") or str(get_setting("gitlab.base_url", "", config=cfg) or "")).strip()
        if raw_base:
            return urlsplit(raw_base).netloc.lower()
        return ""
    if "://" in raw:
        return urlsplit(raw).netloc.lower()
    return raw.split("/", 1)[0].strip().rstrip("/").lower()


def gitlab_pat_file(cfg=None, host=None):
    raw = (os.environ.get("DUDU_GITLAB_PAT_FILE") or str(get_setting("gitlab.pat_file", "", config=cfg) or "")).strip()
    if raw:
        return Path(raw).expanduser()
    resolved_host = (host or gitlab_host(cfg)).strip()
    if not resolved_host:
        return None
    return Path.home() / ".config/gitlab" / f"{resolved_host}.pat"


def read_gitlab_pat(cfg=None):
    for env_key in ("DUDU_GITLAB_PAT", "GITLAB_PAT", "GITLAB_TOKEN"):
        if val := (os.environ.get(env_key) or "").strip():
            if any(ch.isspace() for ch in val):
                raise AuthError(f"环境变量 {env_key} 中的 GitLab 令牌格式无效")
            return val
    pat_path = gitlab_pat_file(cfg)
    if pat_path is None:
        raise AuthError("未配置 GitLab 凭据路径（gitlab.pat_file 或 gitlab.host）")
    try:
        token = pat_path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise AuthError(f"无法读取 GitLab PAT 文件（{pat_path}）：{exc}") from None
    if not token or any(ch.isspace() for ch in token):
        raise AuthError(f"GitLab PAT 文件内容无效：{pat_path}")
    return token


def gitlab_api_json(cfg, path, *, method="GET", body=None, token=None, opener=None, timeout=15):
    base = gitlab_base_url(cfg)
    if not base:
        raise PluginError("未配置 GitLab 地址（gitlab.host 或 gitlab.base_url）")
    tok = token if token is not None else read_gitlab_pat(cfg)
    url = base + (path if path.startswith("/") else "/" + path)
    headers = {"PRIVATE-TOKEN": tok, "Accept": "application/json"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = Request(url, data=data, method=method, headers=headers)
    op = opener or http_opener(cfg, target_url=url, use_proxy=bool(get_setting("gitlab.use_proxy", False, config=cfg)))
    try:
        with op.open(req, timeout=timeout) as resp:
            raw = resp.read(MAX_HTTP_BYTES + 1)
            if len(raw) > MAX_HTTP_BYTES:
                raise PluginError("GitLab API 响应体超过上限")
            parsed = json.loads(raw.decode("utf-8", errors="replace")) if raw else {}
            return parsed, dict(resp.headers.items())
    except HTTPError as exc:
        detail = ""
        try:
            detail = scrub_text(exc.read(512).decode("utf-8", errors="replace"), tok, limit=180)
        except OSError:
            pass
        err_cls = AuthError if exc.code in (401, 403) else PluginError
        raise err_cls(f"GitLab API {method} {path} HTTP {exc.code}" + (f"：{detail}" if detail else "")) from None
    except (URLError, OSError, ValueError) as exc:
        raise PluginError(f"GitLab API {method} {path} 失败：{scrub_text(exc, tok, limit=180)}") from None


def owner_gitlab_identities(cfg=None):
    identities = set()
    name = str(get_setting("owner.name", "", config=cfg) or "").strip()
    if name:
        identities.add(name.casefold())
    for key in ("owner.gitlab_usernames", "gitlab.owner_usernames", "gitlab.owner_names"):
        val = get_setting(key, [], config=cfg)
        if isinstance(val, str) and val.strip():
            identities.add(val.strip().casefold())
        elif isinstance(val, (list, tuple, set)):
            identities.update(str(v).strip().casefold() for v in val if isinstance(v, str) and v.strip())
    return identities


def owner_meego_identity(cfg=None):
    key = str(get_setting("owner.meego_user_key", "", config=cfg) or get_setting("meego.owner_key", "", config=cfg) or "").strip()
    name = str(get_setting("owner.name", "", config=cfg) or get_setting("meego.owner_name", "", config=cfg) or "").strip()
    return key, name


def load_project_scopes(cfg=None):
    """只读读取 paths.projects_registry 下的 project.yaml，建立仓库路径到项目名的映射。"""
    raw_dir = str(get_setting("paths.projects_registry", "", config=cfg) or "").strip()
    if not raw_dir:
        return {}
    root = Path(raw_dir).expanduser()
    if not root.is_dir():
        return {}
    try:
        import yaml
    except ImportError:
        return {}
    mapping = {}
    for yf in sorted(root.rglob("project.yaml")):
        try:
            data = yaml.safe_load(yf.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError):
            continue
        if not isinstance(data, dict):
            continue
        label = str(data.get("id") or data.get("name") or "").strip()
        if not label:
            continue
        for rem in data.get("remotes") or ():
            if isinstance(rem, str) and rem.strip():
                mapping[rem.strip().strip("/").casefold()] = label
    return mapping


def _resolve_deepseek_endpoint(cfg=None):
    api_key_env = str(get_setting("dsh.api_key_env", "DEEPSEEK_API_KEY", config=cfg) or "DEEPSEEK_API_KEY").strip()
    api_key = ""
    for env_name in dict.fromkeys(x for x in (api_key_env, "DEEPSEEK_API_KEY", "RELAY_API_KEY") if x):
        if val := (os.environ.get(env_name) or "").strip():
            api_key = val
            break
    if not api_key:
        key_file = str(get_setting("dsh.api_key_file", "", config=cfg) or "").strip()
        if key_file:
            try:
                api_key = Path(key_file).expanduser().read_text(encoding="utf-8").strip()
            except OSError:
                api_key = ""
    if not api_key:
        api_key = _load_dsh_api_key(cfg)
    base_url = (
        (os.environ.get("DUDU_DSH_BASE_URL") or "").strip()
        or str(get_setting("dsh.base_url", "", config=cfg) or "").strip()
        or str(get_setting("relay.base_url", "", config=cfg) or "").strip()
        or (os.environ.get("DEEPSEEK_BASE_URL") or "").strip()
        or "https://api.deepseek.com/v1"
    ).rstrip("/")
    model = (
        (os.environ.get("DUDU_DSH_MODEL") or "").strip()
        or str(get_setting("dsh.model", "", config=cfg) or "").strip()
        or "deepseek-chat"
    )
    endpoint = base_url if base_url.endswith("/chat/completions") else (base_url + "/chat/completions")
    return endpoint, api_key, model


def _clean_summary_snippet(raw, limit=180):
    text = str(raw or "")
    text = re.sub(r"<!--.*?-->", " ", text, flags=re.S)
    text = re.sub(r"(?:^|\n)[ \t]*#{1,6}[ \t]*", "\n", text)
    text = re.sub(r"\s#{1,6}\s+", " ", text)
    text = re.sub(r"\*\*|__|`+", "", text)
    return short_text(text, limit)


def resolve_triage_notify_mode(source, cfg=None, *, mode=None, reminder_only=None):
    """解析分诊通知模式（reminder 纯提醒 / full 完整），CLI 参数 > 配置 reminder_only > 配置 notify_mode > 默认值。"""
    src = str(source or "").strip().lower()
    exp_mode = None
    if mode is not None:
        if not isinstance(mode, str) or not mode.strip():
            raise PluginError(f"无效的分诊通知模式：{mode!r}（可选：reminder、full）")
        cand = mode.strip().lower()
        if cand not in VALID_TRIAGE_MODES:
            raise PluginError(f"无效的分诊通知模式：{mode!r}（可选：reminder、full）")
        exp_mode = cand
    if reminder_only is not None:
        if not isinstance(reminder_only, bool):
            raise PluginError(f"无效的纯提醒开关：{reminder_only!r}（须为布尔值 true/false）")
        flag_mode = "reminder" if reminder_only else "full"
        if exp_mode is not None and exp_mode != flag_mode:
            raise PluginError(f"分诊参数冲突：--mode {exp_mode} 与纯提醒开关（{flag_mode}）不一致")
        return flag_mode
    if exp_mode is not None:
        return exp_mode
    src_cfg = cfg.get(src) if (isinstance(cfg, dict) and isinstance(cfg.get(src), dict)) else {}
    if "reminder_only" in src_cfg and src_cfg["reminder_only"] is not None:
        if not isinstance(src_cfg["reminder_only"], bool):
            raise PluginError(f"配置项 {src}.reminder_only 必须为布尔值（true/false），当前为：{src_cfg['reminder_only']!r}")
        return "reminder" if src_cfg["reminder_only"] else "full"
    raw_cfg_mode = str(src_cfg.get("notify_mode") or "").strip().lower()
    if raw_cfg_mode:
        if raw_cfg_mode not in VALID_TRIAGE_MODES:
            raise PluginError(f"配置项 {src}.notify_mode 无效：{raw_cfg_mode!r}（可选：reminder、full）")
        return raw_cfg_mode
    return "reminder" if src == "meego" else "full"


def _is_excluded_comment(comment, exclude_set):
    if not exclude_set:
        return False
    for val in (comment.get("author"), comment.get("author_key")):
        if isinstance(val, str) and val.strip().casefold() in exclude_set:
            return True
    obj = comment.get("author_obj")
    if isinstance(obj, dict):
        for k in ("username", "name", "display_name", "user_key", "name_cn"):
            val = obj.get(k)
            if isinstance(val, str) and val.strip().casefold() in exclude_set:
                return True
    return False


def build_reminder_summary(item, *, exclude_authors=None):
    """纯提醒模式：零 LLM 调用，仅从原文提取客观摘要或原评论摘录，不生成建议与回复草稿。"""
    source = str(item.get("source") or "external")
    action = str(item.get("action") or "有更新").strip()
    actor = short_text(item.get("author") or "", 24)
    status = short_text(item.get("status") or "", 24)
    body = _clean_summary_snippet(item.get("body") or "", 240)
    summary_actor = actor
    if not body:
        exclude_set = {str(x).strip().casefold() for x in (exclude_authors or ()) if str(x or "").strip()}
        rc0 = next(
            (
                c for c in (item.get("recent_comments") or ())
                if isinstance(c, dict)
                and not _is_excluded_comment(c, exclude_set)
                and _clean_summary_snippet(c.get("text") or "", 240)
            ),
            None,
        )
        if rc0 is not None:
            body = _clean_summary_snippet(rc0.get("text") or "", 240)
            summary_actor = short_text(rc0.get("author") or "", 24)
    if body:
        if summary_actor:
            if body.startswith(f"{summary_actor}："):
                summary = body
            elif body.startswith(f"{summary_actor}:"):
                summary = f"{summary_actor}：{body[len(summary_actor) + 1:].lstrip()}"
            else:
                summary = f"{summary_actor}：{body}"
        else:
            summary = body
    else:
        st_part = f"（状态：{status}）" if status else ""
        summary = (
            f"{actor} 触发「{action}」{st_part}，请打开原链查看详情。"
            if actor
            else f"新增「{action}」{st_part}，请打开原链查看详情。"
        )
    return {
        "summary": summary,
        "suggestion": "",
        "draft": "",
        "degraded": False,
        "degrade_reason": "",
        "provider": "excerpt",
        "source": source,
        "reminder_only": True,
    }


def fallback_triage_summary(item, *, reason="规则降级"):
    """无 DeepSeek Key、网络超时或接口异常时的结构化规则摘要，绝不阻断分诊推送。"""
    source = str(item.get("source") or "external")
    action = str(item.get("action") or "有更新")
    actor = short_text(item.get("author") or "对方", 24, "对方")
    title = short_text(item.get("title") or item.get("ref") or "未命名事项", 60, "未命名事项")
    status = short_text(item.get("status") or "", 24)
    body = _clean_summary_snippet(item.get("body") or "", 180)

    if body:
        summary = f"{actor}：{body}"
    else:
        st_part = f"（状态：{status}）" if status else ""
        summary = f"{actor} 触发「{action}」{st_part}，请打开原链确认详情。"

    if action == "请你评审":
        suggestion = "请查看变更与关键改动，给出评审结论或修改意见"
        draft = f"收到，我这边看下「{short_text(title, 36)}」的改动，评审完同步意见。"
    elif action == "@你":
        suggestion = "请阅读上下文并针对对方提及的问题给出答复"
        draft = f"收到，我确认下「{short_text(title, 36)}」相关细节后回复你。"
    elif action == "新待办":
        suggestion = "请核对责任归属、优先级与当前处理进展"
        draft = f"收到待办，我这边先核对「{short_text(title, 36)}」现状，有进展及时同步。"
    else:
        suggestion = "请查看最新评论并在需要时回复跟进"
        draft = f"收到更新，我跟进一下「{short_text(title, 36)}」的最新情况。"

    return {
        "summary": summary,
        "suggestion": suggestion,
        "draft": draft,
        "degraded": True,
        "degrade_reason": str(reason or "规则降级"),
        "provider": "rule",
        "source": source,
    }


def _extract_json_dict(raw_text):
    text = str(raw_text or "").strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except ValueError:
        pass
    for m in re.finditer(r"```(?:json)?\s*([\s\S]*?)```", text, re.I):
        try:
            parsed = json.loads(m.group(1).strip())
            if isinstance(parsed, dict):
                return parsed
        except ValueError:
            continue
    start, end = text.find("{"), text.rfind("}")
    if start >= 0 and end > start:
        try:
            parsed = json.loads(text[start : end + 1])
            if isinstance(parsed, dict):
                return parsed
        except ValueError:
            pass
    return None


def summarize_with_deepseek(item, cfg=None, *, opener=None, timeout=15):
    """调用 DeepSeek 生成中文摘要、处理建议与回复草稿；异常时自动降级为结构化规则摘要。"""
    endpoint, api_key, model = _resolve_deepseek_endpoint(cfg)
    if not api_key:
        return fallback_triage_summary(item, reason="未配置 DeepSeek API Key")

    prompt_payload = {
        "source": item.get("source"),
        "action": item.get("action"),
        "ref": item.get("ref"),
        "title": short_text(item.get("title"), 120),
        "status": short_text(item.get("status"), 30),
        "author": short_text(item.get("author"), 40),
        "body": scrub_text(item.get("body"), limit=900),
        "recent_comments": [
            {"author": short_text(c.get("author"), 30), "text": scrub_text(c.get("text"), limit=200)}
            for c in (item.get("recent_comments") or [])[:3] if isinstance(c, dict)
        ],
    }
    req_body = {
        "model": model,
        "temperature": 0.2,
        "messages": [
            {
                "role": "system",
                "content": (
                    "你是中文工程协同分诊助手。请阅读下面一条外部通知，输出严格 JSON 对象，仅包含三个字符串字段："
                    "summary（一句到两句简洁中文摘要，不超过 120 字）、"
                    "suggestion（一句处理建议，不超过 60 字）、"
                    "draft（可直接发给对方的简短礼貌中文回复草稿，不超过 160 字）。"
                    "不要输出 JSON 以外的解释文字。"
                ),
            },
            {"role": "user", "content": json.dumps(prompt_payload, ensure_ascii=False)},
        ],
    }
    req = Request(
        endpoint,
        data=json.dumps(req_body, ensure_ascii=False).encode("utf-8"),
        method="POST",
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json", "User-Agent": "dudu-core-triage/1.0"},
    )
    op = opener or http_opener(cfg, target_url=endpoint, use_proxy=True)
    try:
        with op.open(req, timeout=timeout) as resp:
            raw = resp.read(MAX_HTTP_BYTES)
        data = json.loads(raw.decode("utf-8", errors="replace"))
        choices = data.get("choices") if isinstance(data, dict) else None
        content = ""
        if isinstance(choices, list) and choices and isinstance(choices[0], dict):
            msg = choices[0].get("message")
            content = str(msg.get("content") or "") if isinstance(msg, dict) else ""
        parsed = _extract_json_dict(content)
        if not isinstance(parsed, dict):
            return fallback_triage_summary(item, reason="DeepSeek 返回非合法 JSON")
        summary = short_text(scrub_text(parsed.get("summary"), api_key), 180)
        suggestion = short_text(scrub_text(parsed.get("suggestion"), api_key), 100)
        draft = scrub_text(parsed.get("draft"), api_key, limit=400).strip()
        if not summary:
            return fallback_triage_summary(item, reason="DeepSeek 返回摘要为空")
        return {
            "summary": summary,
            "suggestion": suggestion or "请查看详情并跟进处理",
            "draft": draft or fallback_triage_summary(item)["draft"],
            "degraded": False,
            "degrade_reason": "",
            "provider": "deepseek",
            "source": str(item.get("source") or "external"),
        }
    except HTTPError as exc:
        return fallback_triage_summary(item, reason=f"DeepSeek 接口 HTTP {exc.code}")
    except (URLError, TimeoutError, OSError, ValueError, KeyError, PluginError) as exc:
        return fallback_triage_summary(item, reason=f"DeepSeek 调用异常（{type(exc).__name__}）")


def _empty_state():
    return {
        "next_inbox_id": 1,
        "seen": {},
        "delivered": {},
        "items": {},
        "meego_items": {},
        "meego_entities": {"spaces": {}, "users": {}},
        "cursors": {"gitlab": {}, "meego": {"comments": {}}},
    }


def _to_epoch_sec(val, default):
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        f = float(val)
        return f / 1000.0 if f > 1e11 else f
    return float(default)


class TriageStateStore:
    """分诊状态与游标库（<state_dir>/plugins/triage_state.json，文件锁 + 原子写 + 30 天滚动清理）。"""

    def __init__(self, state_base=None, *, clock=time.time, retention_seconds=RETENTION_SECONDS):
        self.base = state_dir(state_base)
        self.path = triage_state_path(self.base)
        self.lock_path = self.path.with_suffix(".lock")
        self.clock = clock
        self.retention_seconds = float(retention_seconds)

    def _load_unlocked(self):
        raw = read_json(self.path, None)
        st = copy.deepcopy(raw) if isinstance(raw, dict) else _empty_state()
        st.setdefault("next_inbox_id", 1)
        for k in ("seen", "delivered", "items", "meego_items"):
            if not isinstance(st.get(k), dict):
                st[k] = {}
        ent = st.get("meego_entities")
        if not isinstance(ent, dict):
            ent = st["meego_entities"] = {"spaces": {}, "users": {}}
        for subk in ("spaces", "users"):
            if not isinstance(ent.get(subk), dict):
                ent[subk] = {}
        if not isinstance(st.get("cursors"), dict):
            st["cursors"] = {}
        st["cursors"].setdefault("gitlab", {})
        if not isinstance(st["cursors"].get("meego"), dict):
            st["cursors"]["meego"] = {}
        if not isinstance(st["cursors"]["meego"].get("comments"), dict):
            st["cursors"]["meego"]["comments"] = {}
        return st

    def _prune_unlocked(self, st, now):
        cutoff = float(now) - self.retention_seconds
        cutoff_ms = int(cutoff * 1000)
        st["seen"] = {k: v for k, v in st["seen"].items() if _to_epoch_sec(v, now) >= cutoff}
        st["delivered"] = {k: v for k, v in st["delivered"].items() if _to_epoch_sec(v, now) >= cutoff}
        st["items"] = {
            k: v for k, v in st["items"].items()
            if isinstance(v, dict) and _to_epoch_sec(v.get("updated_at") or v.get("created_at"), now) >= cutoff
        }
        st["meego_items"] = {
            k: v for k, v in st["meego_items"].items()
            if isinstance(v, dict) and _to_epoch_sec(v.get("updated_at") or v.get("created_at"), now) >= cutoff
        }
        comments_cur = st["cursors"]["meego"].get("comments") or {}
        cleaned_comments = {}
        for item_key, rec in comments_cur.items():
            if not isinstance(rec, dict):
                continue
            until_ms = int(rec.get("until") or 0)
            seen_map = rec.get("seen") if isinstance(rec.get("seen"), dict) else {}
            kept_seen = {cid: ts for cid, ts in seen_map.items() if _to_epoch_sec(ts, now) >= cutoff}
            if until_ms >= cutoff_ms or kept_seen:
                cleaned_comments[item_key] = {**rec, "seen": kept_seen}
        st["cursors"]["meego"]["comments"] = cleaned_comments
        st["_pruned_at"] = float(now)

    def read(self):
        with file_lock(self.lock_path, exclusive=False):
            return copy.deepcopy(self._load_unlocked())

    def mutate(self, fn):
        now = float(self.clock())
        with file_lock(self.lock_path, exclusive=True):
            st = self._load_unlocked()
            res = fn(st, now)
            self._prune_unlocked(st, now)
            atomic_json(self.path, st, mode=0o600)
            return res

    def prune(self, now=None):
        ts = float(self.clock() if now is None else now)
        with file_lock(self.lock_path, exclusive=True):
            st = self._load_unlocked()
            self._prune_unlocked(st, ts)
            atomic_json(self.path, st, mode=0o600)
            return copy.deepcopy(st)

    @staticmethod
    def allocate_inbox_id(st):
        num = max(1, int(st.get("next_inbox_id") or 1))
        while f"I{num}" in st["items"]:
            num += 1
        st["next_inbox_id"] = num + 1
        return f"I{num}"


def deliver_dm_text(cfg, state_base, delivery_key, text, *, config_path=None, lark=None, store=None):
    """通过内核 Lark 向本人私聊发送分诊文本，按 delivery_key 幂等去重。"""
    st_store = store or TriageStateStore(state_base)
    snap = st_store.read()
    if delivery_key in snap.get("delivered", {}):
        return {"sent": False, "duplicate": True, "key": delivery_key}
    chat_id = str(get_setting("feishu.dm_chat_id", "", config=cfg) or "").strip()
    if not chat_id:
        raise PluginError("未配置飞书私聊会话号（feishu.dm_chat_id），无法推送分诊消息")
    client = lark if lark is not None else Lark(state_base, config_override=config_path)
    chunks = list(split_chunks(text, CHUNK_LIMIT)) or [str(text or "")]
    dig = hashlib.sha256(f"{chat_id}:{delivery_key}".encode("utf-8")).hexdigest()[:20]
    msg_ids = []
    for idx, chunk in enumerate(chunks, 1):
        body = chunk if len(chunks) == 1 else f"（{idx}/{len(chunks)}）\n{chunk}"
        reply = client.send_text(chat_id, body, f"dudu-plg-{dig}-{idx}")
        msg_ids.append((reply or {}).get("message_id") or f"sent-{dig}-{idx}")
    st_store.mutate(lambda st, now: st["delivered"].__setitem__(delivery_key, now))
    return {"sent": True, "duplicate": False, "key": delivery_key, "message_ids": msg_ids}


def deliver_dm_card(cfg, state_base, delivery_key, card, *, config_path=None, lark=None, store=None):
    """通过内核 Lark 向本人私聊发送纯展示飞书卡片，按 delivery_key 幂等去重。"""
    st_store = store or TriageStateStore(state_base)
    snap = st_store.read()
    if delivery_key in snap.get("delivered", {}):
        return {"sent": False, "duplicate": True, "key": delivery_key}
    chat_id = str(get_setting("feishu.dm_chat_id", "", config=cfg) or "").strip()
    if not chat_id:
        raise PluginError("未配置飞书私聊会话号（feishu.dm_chat_id），无法发送飞书卡片")
    client = lark if lark is not None else Lark(state_base, config_override=config_path)
    dig = hashlib.sha256(f"{chat_id}:card:{delivery_key}".encode("utf-8")).hexdigest()[:20]
    reply = client.send_card(chat_id, card, f"dudu-pcard-{dig}")
    st_store.mutate(lambda st, now: st["delivered"].__setitem__(delivery_key, now))
    return {"sent": True, "duplicate": False, "key": delivery_key, "message_id": (reply or {}).get("message_id") or f"sent-{dig}"}


def _md_code_span(text):
    s = str(text or "").strip()
    runs = [len(m.group(0)) for m in re.finditer(r"`+", s)]
    fence = "`" * (max(runs, default=0) + 1)
    return f"{fence} {s} {fence}" if "`" in s else f"{fence}{s}{fence}"


def _is_reminder_entry(entry):
    return bool(entry.get("reminder_only")) or str(entry.get("notify_mode") or "").strip().lower() == "reminder"


def _is_comment_like_entry(entry):
    if str(entry.get("summary") or "").endswith("请打开原链查看详情。"):
        return False
    return (
        entry.get("event_type") in ("meego.mentioned", "meego.commented", "gitlab.mr_commented")
        or entry.get("action") == "新评论"
        or (entry.get("source") == "meego" and entry.get("action") == "@你")
    )


def build_triage_card(entry):
    """构建 GitLab / Meego 分诊纯展示飞书卡片（色带分级 + 可点击标题 + 分区排版）。"""
    src_label = "GitLab" if entry.get("source") == "gitlab" else "Meego"
    action = str(entry.get("action") or "有更新").strip()
    is_reminder = _is_reminder_entry(entry)
    template = "orange" if action in ("@你", "请你评审") else ("blue" if action == "新待办" else "turquoise")
    title_raw = str(entry.get("title") or entry.get("ref") or "未命名事项").strip()
    header_title = f"[{entry['inbox_id']}] {src_label} · {action}｜{short_text(title_raw, 48)}"

    safe_title = title_raw.replace("[", "【").replace("]", "】")
    top_lines = [f"**[{safe_title}]({entry['url']})**" if entry.get("url") else f"**{safe_title}**"]
    meta = []
    if entry.get("space_or_repo"):
        meta.append(f"**{'仓库' if entry.get('source') == 'gitlab' else '空间'}**：{entry['space_or_repo']}")
    if entry.get("ref"):
        meta.append(f"**编号**：{entry['ref']}")
    if entry.get("author"):
        meta.append(f"**触发人**：{entry['author']}")
    if entry.get("status"):
        meta.append(f"**状态**：{entry['status']}")
    if meta:
        top_lines.append("　｜　".join(meta))

    if is_reminder:
        sum_hdr = "**原评论摘录**" if _is_comment_like_entry(entry) else "**客观摘要**"
        act_lines = []
    else:
        sum_hdr = "**核心摘要（规则摘要）**" if entry.get("degraded") else "**核心摘要**"
        act_lines = []
        if entry.get("suggestion"):
            act_lines.append(f"**建议**：{entry['suggestion']}")
        if entry.get("draft"):
            draft_clean = str(entry["draft"]).strip().replace("\n", " ")
            act_lines.append(f"**回复草稿**：\n> {draft_clean}")
        if entry.get("reply_hint"):
            act_lines.append(f"**外发命令**：{_md_code_span(entry['reply_hint'])}")
    sum_body = _clean_summary_snippet(entry.get("summary") or "", 260) or str(entry.get("summary") or "")

    elements = [
        {"tag": "div", "text": {"tag": "lark_md", "content": "\n".join(top_lines)}},
        {"tag": "hr"},
        {"tag": "div", "text": {"tag": "lark_md", "content": f"{sum_hdr}\n{sum_body}"}},
    ]
    if act_lines:
        elements.extend([{"tag": "hr"}, {"tag": "div", "text": {"tag": "lark_md", "content": "\n".join(act_lines)}}])
    return {
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {"title": {"tag": "plain_text", "content": header_title}, "template": template},
        "elements": elements,
    }


def deliver_triage_dm(cfg, state_base, delivery_key, entry, *, config_path=None, lark=None, store=None):
    """优先发送纯展示飞书卡片，发送异常时降级为排版清晰的纯文本。"""
    chat_id = str(get_setting("feishu.dm_chat_id", "", config=cfg) or "").strip()
    if not chat_id:
        raise PluginError("未配置飞书私聊会话号（feishu.dm_chat_id），无法推送分诊消息")
    try:
        return deliver_dm_card(
            cfg, state_base, delivery_key, entry.get("dm_card") or build_triage_card(entry),
            config_path=config_path, lark=lark, store=store,
        )
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        logging.warning("分诊卡片发送失败（%s），降级为纯文本：%s", delivery_key, exc)
        return deliver_dm_text(
            cfg, state_base, delivery_key, entry.get("dm_text") or format_triage_dm(entry),
            config_path=config_path, lark=lark, store=store,
        )


def format_triage_dm(entry):
    """统一格式化 GitLab / Meego 分诊私聊纯文本提醒（预览与卡片降级兜底）。"""
    src_label = "GitLab" if entry.get("source") == "gitlab" else "Meego"
    is_reminder = _is_reminder_entry(entry)
    blocks = [f"【{entry['inbox_id']}｜{src_label}｜{entry['action']}】{entry['title']}"]
    meta = []
    if entry.get("space_or_repo"):
        meta.append(f"{'仓库' if entry.get('source') == 'gitlab' else '空间'}：{entry['space_or_repo']}")
    if entry.get("ref"):
        meta.append(f"编号：{entry['ref']}")
    if entry.get("author"):
        meta.append(f"触发人：{entry['author']}")
    if entry.get("status"):
        meta.append(f"状态：{entry['status']}")
    sec1 = [*([ "｜".join(meta) ] if meta else ()), *([f"直达链接：{entry['url']}"] if entry.get("url") else ())]
    if sec1:
        blocks.append("\n".join(sec1))
    if is_reminder:
        tag = "原评论摘录" if _is_comment_like_entry(entry) else "客观摘要"
        blocks.append(f"{tag}：{_clean_summary_snippet(entry.get('summary') or '', 260) or entry['summary']}")
        return "\n\n".join(blocks)
    tag = "摘要（规则摘要）" if entry.get("degraded") else "DeepSeek 摘要"
    blocks.append(f"{tag}：{_clean_summary_snippet(entry.get('summary') or '', 260) or entry['summary']}")
    sec3 = [
        *([f"建议：{entry['suggestion']}"] if entry.get("suggestion") else ()),
        *([f"建议回复草稿：{entry['draft']}"] if entry.get("draft") else ()),
        *([f"外发命令参考：{entry['reply_hint']}"] if entry.get("reply_hint") else ()),
    ]
    if sec3:
        blocks.append("\n".join(sec3))
    return "\n\n".join(blocks)


def fmt_time_bj(ts):
    return fmt_bj(ts, "%Y-%m-%d %H:%M")
