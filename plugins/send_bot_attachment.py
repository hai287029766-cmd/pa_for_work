#!/usr/bin/env python3
"""受控飞书附件发送插件：以当前机器人身份向指定原话题发送本地 TXT 文件与 PNG 原图。

能力与硬边界：
- 严格使用当前机器人身份（--as bot + feishu.profile），禁止切 user 身份；
- 目录白名单 + 真实路径解析（防 .. 与软链接逃逸）+ 敏感目录/后缀黑名单；
- 文件格式真伪校验（.txt 合法 UTF-8 且无 NUL；.png 魔数校验）与大小上限；
- 发送前先查目标原消息，核验会话/话题/消息号白名单与未删除状态，群聊默认 reply_in_thread=True；
- 30 天文件锁幂等去重（<= 50 字符飞书幂等键）；
- 发送后读回送达核验（chat_id / msg_type / 原话题锚点 / file_key 或 image_key），核验失败仍留存已发 ID 防重试刷屏。
"""
import argparse
import copy
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dudu_core.config import config_path as resolve_config_path, get_setting  # noqa: E402
from dudu_core.feishu import IM_PATH, Lark, resolve_lark_cli  # noqa: E402
from dudu_core.paths import (  # noqa: E402
    atomic_json, file_lock, fmt_bj, has_forbidden_char, read_json, state_dir,
)
from plugins.common import PluginError, load_plugin_config, plugin_state_dir, scrub_text  # noqa: E402

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
RETENTION_SECONDS = 30 * 86400.0
DEFAULT_MAX_BYTES = 10 * 1024 * 1024
MAX_IDEM_KEY_CHARS = 128
MAX_LARK_IDEM_CHARS = 50
VERIFY_RETRY_DELAY = 0.5

MSG_ID_RE = re.compile(r"^om_[A-Za-z0-9_-]{6,80}$")
CHAT_ID_RE = re.compile(r"^oc_[A-Za-z0-9_-]{4,80}$")
THREAD_ID_RE = re.compile(r"^omt_[A-Za-z0-9_-]{4,80}$")
PROFILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")

_SENSITIVE_NAMES = frozenset({"owner.key", "id_rsa", "id_ed25519", "id_ecdsa", "credentials", "credentials.json"})
_SENSITIVE_SUFFIXES = (".pat", ".pem", ".key", ".p12", ".pfx", ".keystore")
_SENSITIVE_DIR_PARTS = (
    Path.home() / ".ssh",
    Path.home() / ".lark-cli",
    Path.home() / ".config/dudu-core",
    Path.home() / ".local/state/dudu-core",
)


def attachment_state_path(state_base=None):
    return plugin_state_dir(state_base) / "send_bot_attachment_state.json"


def _lark_env():
    env = dict(os.environ)
    env.setdefault("LARKSUITE_CLI_NO_UPDATE_NOTIFIER", "1")
    env.setdefault("LARKSUITE_CLI_NO_SKILLS_NOTIFIER", "1")
    return env


def _parse_json_obj(raw):
    text = (raw or "").strip()
    if not text:
        return None
    try:
        val = json.loads(text)
        return val if isinstance(val, dict) else None
    except ValueError:
        pass
    decoder = json.JSONDecoder()
    for idx in reversed([i for i, ch in enumerate(text) if ch == "{"]):
        try:
            val, _ = decoder.raw_decode(text, idx)
            if isinstance(val, dict):
                return val
        except ValueError:
            continue
    return None


def _to_epoch_sec(val, default):
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        f = float(val)
        return f / 1000.0 if f > 1e11 else f
    return float(default)


def _is_within_dir(target, root):
    try:
        return os.path.commonpath([str(target), str(root)]) == str(root)
    except ValueError:
        return False


def _has_dotdot(raw):
    return ".." in str(raw or "").replace("\\", "/").split("/")


def resolve_bot_profile(explicit_profile=None, cfg=None):
    raw = explicit_profile if explicit_profile is not None else str(get_setting("feishu.profile", "dudu", config=cfg) or "").strip()
    raw = str(raw or "").strip()
    if not raw or raw == "default":
        return ""
    if not PROFILE_RE.fullmatch(raw):
        raise PluginError(f"机器人 lark-cli 配置档名称无效：{raw!r}")
    return raw


def _validate_id(raw, regex, label, *, required=False):
    val = str(raw or "").strip()
    if not val:
        if required:
            raise PluginError(f"缺少必填参数 {label}")
        return ""
    if "\0" in val or has_forbidden_char(val) or not regex.fullmatch(val):
        raise PluginError(f"{label} 格式无效：{val!r}")
    return val


def _validate_idempotency_key(raw):
    val = str(raw or "").strip()
    if not val:
        return ""
    if "\0" in val or has_forbidden_char(val):
        raise PluginError("--idempotency-key 包含非法控制字符")
    if len(val) > MAX_IDEM_KEY_CHARS:
        raise PluginError(f"--idempotency-key 超过长度上限（最多 {MAX_IDEM_KEY_CHARS} 字符）")
    return val


def _resolve_allowed_dirs(cfg):
    raw_dirs = get_setting("bot_attachment.allowed_dirs", [], config=cfg) or []
    candidates = [str(x).strip() for x in raw_dirs if str(x or "").strip()]
    if not candidates:
        kb = str(get_setting("paths.knowledge", "", config=cfg) or "").strip()
        if kb:
            candidates = [kb]
    resolved = []
    for item in candidates:
        if "\0" in item or has_forbidden_char(item) or _has_dotdot(item):
            continue
        try:
            p = Path(item).expanduser().resolve(strict=False)
        except OSError:
            continue
        if p.is_absolute() and p not in resolved and str(p) != "/":
            resolved.append(p)
    if not resolved:
        raise PluginError("未配置合法的附件目录白名单（bot_attachment.allowed_dirs 或 paths.knowledge）")
    return resolved


def validate_and_inspect_file(raw_file, *, kind="", cfg=None, cfg_override=None, state_base=None):
    """校验文件路径、白名单、敏感黑名单、体积与内容真伪，返回完整元数据字典。"""
    s = str(raw_file or "").strip()
    if not s or "\0" in s or has_forbidden_char(s):
        raise PluginError("附件路径（--file）为空或包含非法控制字符")
    if _has_dotdot(s):
        raise PluginError(f"附件路径禁止包含 .. 路径穿越：{s!r}")

    try:
        resolved = Path(s).expanduser().resolve(strict=True)
    except FileNotFoundError:
        raise PluginError(f"附件文件不存在：{s}") from None
    except OSError as exc:
        raise PluginError(f"附件路径无法访问：{exc}") from None

    try:
        st = resolved.stat()
    except OSError as exc:
        raise PluginError(f"读取附件状态失败：{exc}") from None
    if not stat.S_ISREG(st.st_mode):
        raise PluginError(f"附件必须是普通文件（拒绝目录/管道/设备文件）：{resolved}")

    fname_low = resolved.name.lower()
    if fname_low in _SENSITIVE_NAMES or fname_low.endswith(_SENSITIVE_SUFFIXES):
        raise PluginError(f"出于安全策略，禁止发送敏感文件：{resolved.name}")
    dyn_sensitive = [
        *_SENSITIVE_DIR_PARTS,
        resolve_config_path(cfg_override).expanduser().parent,
        state_dir(state_base),
    ]
    for sdir in dyn_sensitive:
        try:
            s_res = sdir.expanduser().resolve(strict=False)
        except OSError:
            continue
        if _is_within_dir(resolved, s_res):
            raise PluginError(f"出于安全策略，禁止从敏感目录读取附件：{resolved}")

    allowed_dirs = _resolve_allowed_dirs(cfg)
    if not any(_is_within_dir(resolved, ad) for ad in allowed_dirs):
        raise PluginError(
            "附件不在允许发送的目录白名单内（含软链接真实路径校验）："
            f"{resolved}；当前白名单：{', '.join(str(x) for x in allowed_dirs)}"
        )

    ext = resolved.suffix.lower()
    if ext not in (".txt", ".png"):
        raise PluginError(f"仅支持发送本地 TXT（.txt）或 PNG（.png）文件，当前后缀：{ext or '（无后缀）'}")
    inferred_kind = ext[1:]
    req_kind = str(kind or "").strip().lower()
    if req_kind:
        if req_kind not in ("txt", "png"):
            raise PluginError(f"--kind 仅支持 txt 或 png，收到：{kind!r}")
        if req_kind != inferred_kind:
            raise PluginError(f"--kind ({req_kind}) 与文件后缀 ({ext}) 不一致")
    eff_kind = req_kind or inferred_kind

    max_key = "bot_attachment.max_txt_bytes" if eff_kind == "txt" else "bot_attachment.max_png_bytes"
    max_bytes = int(get_setting(max_key, DEFAULT_MAX_BYTES, config=cfg) or DEFAULT_MAX_BYTES)
    if st.st_size <= 0:
        raise PluginError(f"附件文件为空（0 字节），拒绝发送：{resolved.name}")
    if st.st_size > max_bytes:
        raise PluginError(f"附件体积超过上限（{st.st_size} > {max_bytes} 字节）：{resolved.name}")

    raw_bytes = resolved.read_bytes()
    if not raw_bytes:
        raise PluginError(f"附件文件为空（0 字节），拒绝发送：{resolved.name}")
    if eff_kind == "png":
        if not raw_bytes.startswith(PNG_MAGIC):
            raise PluginError(f"文件内容不是合法 PNG 图片（缺少 PNG 文件头）：{resolved.name}")
    else:
        if b"\x00" in raw_bytes:
            raise PluginError(f"TXT 文件包含 NUL 字节，疑似二进制文件：{resolved.name}")
        try:
            raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PluginError(f"TXT 文件不是合法 UTF-8 编码：{resolved.name}（{exc}）") from None

    return {
        "path": str(resolved),
        "dir": str(resolved.parent),
        "name": resolved.name,
        "kind": eff_kind,
        "msg_type": "file" if eff_kind == "txt" else "image",
        "size": len(raw_bytes),
        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
    }


def _extract_msg_obj(data):
    if not isinstance(data, dict):
        return None
    items = data.get("items")
    if isinstance(items, list) and items and isinstance(items[0], dict):
        return items[0]
    msg = data.get("message")
    if isinstance(msg, dict):
        return msg
    if data.get("message_id"):
        return data
    return None


def _resolve_allowed_chats(cfg):
    explicit = [str(x).strip() for x in (get_setting("bot_attachment.allowed_chat_ids", [], config=cfg) or ()) if str(x or "").strip()]
    if explicit:
        return set(explicit)
    out = set()
    team_cid = str(get_setting("feishu.team_chat_id", "", config=cfg) or "").strip()
    if team_cid:
        out.add(team_cid)
    if bool(get_setting("bot_attachment.allow_dm", True, config=cfg)):
        dm_cid = str(get_setting("feishu.dm_chat_id", "", config=cfg) or "").strip()
        if dm_cid:
            out.add(dm_cid)
    return out


def validate_target_anchor(target_msg, *, reply_to, expected_chat_id="", expected_thread_id="", cfg=None):
    """核验目标原消息存在、未删、落在允许会话与话题内，并决定是否 reply_in_thread。"""
    if not isinstance(target_msg, dict) or not target_msg:
        raise PluginError(f"未查到目标原消息（{reply_to}），拒绝发送附件")
    if target_msg.get("deleted"):
        raise PluginError(f"目标原消息（{reply_to}）已撤回或删除，拒绝发送附件")

    actual_chat = str(target_msg.get("chat_id") or "").strip()
    if not actual_chat:
        raise PluginError(f"目标原消息（{reply_to}）缺少 chat_id，拒绝发送附件")

    social_groups = get_setting("feishu.social_groups", {}, config=cfg) or {}
    explicit_chats = {str(x).strip() for x in (get_setting("bot_attachment.allowed_chat_ids", [], config=cfg) or ()) if str(x or "").strip()}
    if isinstance(social_groups, dict) and actual_chat in social_groups and actual_chat not in explicit_chats:
        raise PluginError(f"拒绝向外部普通群（{actual_chat}）发送受控附件（除非已在 bot_attachment.allowed_chat_ids 显式放行）")

    allowed_chats = _resolve_allowed_chats(cfg)
    if not allowed_chats:
        raise PluginError("未配置允许发送附件的会话（bot_attachment.allowed_chat_ids / feishu.team_chat_id / feishu.dm_chat_id）")
    if actual_chat not in allowed_chats:
        raise PluginError(f"目标会话（{actual_chat}）不在允许发送附件的会话白名单内")
    if expected_chat_id and actual_chat != expected_chat_id:
        raise PluginError(f"--chat-id ({expected_chat_id}) 与原消息真实会话 ({actual_chat}) 不一致，已拦截")

    actual_root = str(target_msg.get("root_id") or "").strip()
    actual_thread = str(target_msg.get("thread_id") or "").strip()
    eff_root = actual_root or reply_to

    allowed_reply_tos = {str(x).strip() for x in (get_setting("bot_attachment.allowed_reply_to_ids", [], config=cfg) or ()) if str(x or "").strip()}
    if allowed_reply_tos and reply_to not in allowed_reply_tos and eff_root not in allowed_reply_tos:
        raise PluginError(f"目标消息（{reply_to} / 根 {eff_root}）不在 bot_attachment.allowed_reply_to_ids 白名单内")

    allowed_threads = {str(x).strip() for x in (get_setting("bot_attachment.allowed_thread_ids", [], config=cfg) or ()) if str(x or "").strip()}
    if allowed_threads and actual_thread not in allowed_threads:
        raise PluginError(f"目标话题（{actual_thread or '无话题'}）不在 bot_attachment.allowed_thread_ids 白名单内")
    if expected_thread_id and actual_thread != expected_thread_id:
        raise PluginError(f"--thread-id ({expected_thread_id}) 与原消息真实话题 ({actual_thread or '无话题'}) 不一致，已拦截")

    dm_cid = str(get_setting("feishu.dm_chat_id", "", config=cfg) or "").strip()
    is_dm = bool(dm_cid and actual_chat == dm_cid and not actual_thread)
    require_thread = bool(get_setting("bot_attachment.require_thread_in_group", True, config=cfg))
    reply_in_thread = False if is_dm else require_thread

    return {
        "chat_id": actual_chat,
        "reply_to": reply_to,
        "root_id": eff_root,
        "thread_id": actual_thread,
        "reply_in_thread": reply_in_thread,
        "is_dm": is_dm,
    }


def build_dedup_keys(*, chat_id, thread_or_root, reply_to, kind, file_sha256, file_name, idempotency_key=""):
    payload = json.dumps(
        [chat_id, thread_or_root, reply_to, kind, file_sha256, file_name, idempotency_key or ""],
        ensure_ascii=False,
    )
    dedup_key = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    lark_idem = f"dudu-att-{dedup_key[:32]}"
    return dedup_key, lark_idem


class AttachmentStateStore:
    """附件发送幂等状态库（文件锁 + 原子写入 + 30 天滚动清理）。"""

    def __init__(self, state_base=None, *, clock=time.time, retention_seconds=RETENTION_SECONDS):
        self.base = state_dir(state_base)
        self.path = attachment_state_path(self.base)
        self.lock_path = self.path.with_suffix(".lock")
        self.clock = clock
        self.retention_seconds = float(retention_seconds)

    def _load_unlocked(self):
        raw = read_json(self.path, None)
        st = copy.deepcopy(raw) if isinstance(raw, dict) else {}
        if not isinstance(st.get("records"), dict):
            st["records"] = {}
        if not isinstance(st.get("by_idempotency_key"), dict):
            st["by_idempotency_key"] = {}
        return st

    def _prune_unlocked(self, st, now):
        cutoff = float(now) - self.retention_seconds
        kept = {
            k: v for k, v in st["records"].items()
            if isinstance(v, dict) and _to_epoch_sec(v.get("sent_at"), now) >= cutoff
        }
        st["records"] = kept
        st["by_idempotency_key"] = {
            ik: dk for ik, dk in st["by_idempotency_key"].items()
            if isinstance(dk, str) and dk in kept
        }
        st["_pruned_at"] = float(now)

    def lookup(self, dedup_key, idempotency_key=""):
        now = float(self.clock())
        with file_lock(self.lock_path, exclusive=True):
            st = self._load_unlocked()
            before = len(st["records"])
            self._prune_unlocked(st, now)
            if len(st["records"]) != before:
                atomic_json(self.path, st, mode=0o600)
            if idempotency_key:
                prior_dk = st["by_idempotency_key"].get(idempotency_key)
                if prior_dk and isinstance(st["records"].get(prior_dk), dict):
                    return copy.deepcopy(st["records"][prior_dk])
            rec = st["records"].get(dedup_key)
            return copy.deepcopy(rec) if isinstance(rec, dict) else None

    def record(self, dedup_key, entry, *, idempotency_key=""):
        now = float(self.clock())
        with file_lock(self.lock_path, exclusive=True):
            st = self._load_unlocked()
            self._prune_unlocked(st, now)
            rec = dict(entry, sent_at=now, sent_text=fmt_bj(now))
            st["records"][dedup_key] = rec
            if idempotency_key:
                st["by_idempotency_key"][idempotency_key] = dedup_key
            atomic_json(self.path, st, mode=0o600)
            return copy.deepcopy(rec)


class BotAttachmentClient:
    """严格以当前机器人身份（--as bot）封装飞书查消息、回复发附件与读回核验。"""

    def __init__(self, *, cfg, state_base=None, profile="", lark_cli=None):
        self.cfg = cfg
        self.base = state_dir(state_base)
        self.profile = profile
        self.binary = lark_cli or resolve_lark_cli(cfg)
        self.lark = Lark(self.base, binary=self.binary, profile=self.profile)

    def get_message(self, message_id):
        try:
            data = self.lark.api("GET", f"{IM_PATH}/{message_id}", timeout=12)
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            raise PluginError(f"查询飞书消息失败（{message_id}）：{scrub_text(exc, limit=300)}") from None
        return _extract_msg_obj(data)

    def reply_attachment(self, *, reply_to, file_dir, file_name, kind, reply_in_thread, idempotency_key, timeout=60):
        flag = "--file" if kind == "txt" else "--image"
        args = [
            self.binary,
            *(["--profile", self.profile] if self.profile else []),
            "im", "+messages-reply",
            "--as", "bot",
            "--message-id", str(reply_to),
            *(["--reply-in-thread"] if reply_in_thread else []),
            flag, str(file_name),
            "--idempotency-key", str(idempotency_key)[:MAX_LARK_IDEM_CHARS],
            "--json",
        ]
        try:
            proc = subprocess.run(
                args, capture_output=True, text=True, cwd=str(file_dir), env=_lark_env(), timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            raise PluginError("飞书回复发送附件超时") from None
        except FileNotFoundError:
            raise PluginError(f"未找到 lark-cli：{self.binary}") from None

        raw = (proc.stdout or proc.stderr or "").strip()
        resp = _parse_json_obj(raw)
        if not isinstance(resp, dict):
            raise PluginError(f"飞书发送附件未返回合法 JSON：{scrub_text(raw, limit=240)}")
        ok = resp.get("ok") is True or ("ok" not in resp and resp.get("code") == 0)
        if not ok or proc.returncode != 0:
            err = resp.get("error") if isinstance(resp.get("error"), dict) else {}
            detail = err.get("message") or err.get("msg") or resp.get("msg") or raw[:200]
            code = err.get("code") or resp.get("code")
            raise PluginError(f"飞书发送附件失败（{code}）：{scrub_text(detail, limit=260)}")
        data = resp.get("data") if isinstance(resp.get("data"), dict) else {}
        sent_mid = str(data.get("message_id") or "").strip()
        if not sent_mid:
            raise PluginError("飞书发送附件响应缺少 message_id")
        return {"message_id": sent_mid, "data": data}


def verify_sent_message(client, sent_mid, *, anchor, expected_kind, retry_delay=VERIFY_RETRY_DELAY, sleep_fn=time.sleep):
    """发送后读回校验：未删除、会话一致、消息类型一致、锚定原话题且包含非空 file_key/image_key。"""
    exp_type = "file" if expected_kind == "txt" else "image"
    res_key_name = "file_key" if expected_kind == "txt" else "image_key"
    last_err = ""
    msg = None
    for attempt in range(2):
        try:
            msg = client.get_message(sent_mid)
        except PluginError as exc:
            last_err = str(exc)
            msg = None
        if isinstance(msg, dict):
            break
        if attempt == 0 and retry_delay > 0:
            sleep_fn(retry_delay)

    if not isinstance(msg, dict):
        return False, "", [f"读回发送消息失败：{last_err or '未返回消息对象'}"]

    issues = []
    if msg.get("deleted"):
        issues.append("消息已被删除或撤回")
    if str(msg.get("chat_id") or "").strip() != anchor["chat_id"]:
        issues.append(f"会话不匹配（实测：{msg.get('chat_id')}，期望：{anchor['chat_id']}）")
    actual_type = str(msg.get("msg_type") or msg.get("message_type") or "").strip()
    if actual_type != exp_type:
        issues.append(f"消息类型不匹配（实测：{actual_type}，期望：{exp_type}）")

    parent_id = str(msg.get("parent_id") or "").strip()
    root_id = str(msg.get("root_id") or "").strip()
    thread_id = str(msg.get("thread_id") or "").strip()
    anchor_ok = (
        parent_id == anchor["reply_to"]
        or (anchor.get("root_id") and root_id == anchor["root_id"])
        or (anchor.get("thread_id") and thread_id == anchor["thread_id"])
    )
    if not anchor_ok:
        issues.append(
            f"原话题锚点不匹配（parent={parent_id or '空'}, root={root_id or '空'}, thread={thread_id or '空'}）"
        )

    body = msg.get("body") if isinstance(msg.get("body"), dict) else {}
    raw_content = body.get("content") if "content" in body else msg.get("content")
    parsed_content = _parse_json_obj(raw_content) if isinstance(raw_content, str) else (raw_content if isinstance(raw_content, dict) else None)
    resource_key = str((parsed_content or {}).get(res_key_name) or "").strip()
    if not resource_key:
        issues.append(f"消息正文缺少非空 {res_key_name}")

    return len(issues) == 0, resource_key, issues


def send_bot_attachment(*, reply_to, file_path, kind="", chat_id="", thread_id="", idempotency_key="",
                        dry_run=False, config_path=None, state_base=None, profile=None,
                        client=None, clock=time.time, sleep_fn=time.sleep, verify_retry_delay=VERIFY_RETRY_DELAY):
    cfg = load_plugin_config(config_path)
    clean_reply_to = _validate_id(reply_to, MSG_ID_RE, "--reply-to", required=True)
    clean_chat = _validate_id(chat_id, CHAT_ID_RE, "--chat-id", required=False)
    clean_thread = _validate_id(thread_id, THREAD_ID_RE, "--thread-id", required=False)
    clean_idem = _validate_idempotency_key(idempotency_key)

    file_info = validate_and_inspect_file(file_path, kind=kind, cfg=cfg, cfg_override=config_path, state_base=state_base)
    bot_profile = resolve_bot_profile(explicit_profile=profile, cfg=cfg)
    cli = client if client is not None else BotAttachmentClient(cfg=cfg, state_base=state_base, profile=bot_profile)

    target_msg = cli.get_message(clean_reply_to)
    anchor = validate_target_anchor(
        target_msg, reply_to=clean_reply_to, expected_chat_id=clean_chat, expected_thread_id=clean_thread, cfg=cfg,
    )

    dedup_key, lark_idem = build_dedup_keys(
        chat_id=anchor["chat_id"],
        thread_or_root=anchor["thread_id"] or anchor["root_id"],
        reply_to=anchor["reply_to"],
        kind=file_info["kind"],
        file_sha256=file_info["sha256"],
        file_name=file_info["name"],
        idempotency_key=clean_idem,
    )

    store = AttachmentStateStore(state_base, clock=clock)
    prior = store.lookup(dedup_key, idempotency_key=clean_idem)
    if prior is not None:
        return {
            "ok": True,
            "deduplicated": True,
            "dry_run": False,
            "message_id": prior.get("message_id") or "",
            "resource_key": prior.get("resource_key") or "",
            "verified": bool(prior.get("verified")),
            "verify_issues": list(prior.get("verify_issues") or ()),
            "chat_id": prior.get("chat_id") or anchor["chat_id"],
            "reply_to": prior.get("reply_to") or anchor["reply_to"],
            "thread_id": prior.get("thread_id") or anchor["thread_id"],
            "reply_in_thread": bool(prior.get("reply_in_thread", anchor["reply_in_thread"])),
            "msg_type": prior.get("msg_type") or file_info["msg_type"],
            "kind": file_info["kind"],
            "file": file_info["path"],
            "file_name": file_info["name"],
            "file_sha256": file_info["sha256"],
            "size": file_info["size"],
            "idempotency_key": lark_idem,
            "sent_text": prior.get("sent_text") or "",
        }

    if dry_run:
        return {
            "ok": True,
            "deduplicated": False,
            "dry_run": True,
            "chat_id": anchor["chat_id"],
            "reply_to": anchor["reply_to"],
            "root_id": anchor["root_id"],
            "thread_id": anchor["thread_id"],
            "reply_in_thread": anchor["reply_in_thread"],
            "msg_type": file_info["msg_type"],
            "kind": file_info["kind"],
            "file": file_info["path"],
            "file_name": file_info["name"],
            "file_sha256": file_info["sha256"],
            "size": file_info["size"],
            "idempotency_key": lark_idem,
            "profile": bot_profile,
        }

    send_res = cli.reply_attachment(
        reply_to=anchor["reply_to"],
        file_dir=file_info["dir"],
        file_name=file_info["name"],
        kind=file_info["kind"],
        reply_in_thread=anchor["reply_in_thread"],
        idempotency_key=lark_idem,
    )
    sent_mid = send_res["message_id"]

    do_verify = bool(get_setting("bot_attachment.verify_delivery", True, config=cfg))
    if do_verify:
        verified, resource_key, issues = verify_sent_message(
            cli, sent_mid, anchor=anchor, expected_kind=file_info["kind"],
            retry_delay=verify_retry_delay, sleep_fn=sleep_fn,
        )
    else:
        verified, resource_key, issues = True, "", []

    saved = store.record(dedup_key, {
        "message_id": sent_mid,
        "resource_key": resource_key,
        "verified": verified,
        "verify_issues": issues,
        "chat_id": anchor["chat_id"],
        "reply_to": anchor["reply_to"],
        "root_id": anchor["root_id"],
        "thread_id": anchor["thread_id"],
        "reply_in_thread": anchor["reply_in_thread"],
        "msg_type": file_info["msg_type"],
        "kind": file_info["kind"],
        "file_name": file_info["name"],
        "file_sha256": file_info["sha256"],
        "size": file_info["size"],
        "idempotency_key": lark_idem,
    }, idempotency_key=clean_idem)

    return {
        "ok": verified,
        "deduplicated": False,
        "dry_run": False,
        "message_id": sent_mid,
        "resource_key": resource_key,
        "verified": verified,
        "verify_issues": issues,
        "chat_id": anchor["chat_id"],
        "reply_to": anchor["reply_to"],
        "root_id": anchor["root_id"],
        "thread_id": anchor["thread_id"],
        "reply_in_thread": anchor["reply_in_thread"],
        "msg_type": file_info["msg_type"],
        "kind": file_info["kind"],
        "file": file_info["path"],
        "file_name": file_info["name"],
        "file_sha256": file_info["sha256"],
        "size": file_info["size"],
        "idempotency_key": lark_idem,
        "sent_text": saved.get("sent_text") or "",
    }


def _format_human(result):
    if result.get("dry_run"):
        return (
            f"[dry-run] 校验通过，将以机器人身份发回原话题 {result['reply_to']}（会话：{result['chat_id']}，"
            f"thread={result.get('thread_id') or '无'}，reply_in_thread={result['reply_in_thread']}）："
            f"{result['file_name']}（{result['kind']}，{result['size']} 字节）"
        )
    if result.get("deduplicated"):
        return (
            f"命中 30 天防重复记录，未重复发送：{result['file_name']}（原消息号：{result['message_id']}，"
            f"核验：{'通过' if result.get('verified') else '未通过'}，发送时间：{result.get('sent_text') or '未知'}）"
        )
    if result.get("verified"):
        return (
            f"已以机器人身份发送并完成送达核验：{result['file_name']}（{result['msg_type']}，"
            f"消息号：{result['message_id']}，resource_key：{result.get('resource_key') or '无'}，"
            f"话题：{result.get('thread_id') or result['reply_to']}）"
        )
    return (
        f"附件已发出但送达核验未通过（已记录防重复，请勿盲目重发）：{result['file_name']}"
        f"（消息号：{result['message_id']}，问题：{'；'.join(result.get('verify_issues') or ())}）"
    )


def build_parser():
    p = argparse.ArgumentParser(description="以当前机器人身份受控发送本地 TXT/PNG 附件到指定原话题", allow_abbrev=False)
    p.add_argument("--reply-to", required=True, help="目标原话题消息号（om_...）")
    p.add_argument("--file", required=True, help="本地 .txt 或 .png 文件路径（须在目录白名单内）")
    p.add_argument("--kind", default="", help="附件类型（txt 或 png，默认按后缀推断并交叉校验）")
    p.add_argument("--chat-id", default="", help="可选：期望会话号（oc_...），须与原消息真实会话一致")
    p.add_argument("--thread-id", default="", help="可选：期望话题号（omt_...），须与原消息真实话题一致")
    p.add_argument("--idempotency-key", default="", help="可选：业务幂等键（最多 128 字符）")
    p.add_argument("--dry-run", action="store_true", help="仅做白名单与目标校验，不实际发送")
    p.add_argument("--json", action="store_true", help="以 JSON 格式输出结果")
    p.add_argument("--config", default=None, help="配置文件路径覆盖（仅限本机 CLI/测试）")
    p.add_argument("--state-dir", default=None, help="状态目录覆盖（仅限本机 CLI/测试）")
    p.add_argument("--profile", default=None, help="机器人 lark-cli profile 覆盖（仅限本机 CLI/测试）")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        res = send_bot_attachment(
            reply_to=args.reply_to,
            file_path=args.file,
            kind=args.kind,
            chat_id=args.chat_id,
            thread_id=args.thread_id,
            idempotency_key=args.idempotency_key,
            dry_run=args.dry_run,
            config_path=args.config,
            state_base=args.state_dir,
            profile=args.profile,
        )
    except PluginError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        else:
            print(f"错误：{exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(res, ensure_ascii=False))
    else:
        print(_format_human(res))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
