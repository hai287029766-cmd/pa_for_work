#!/usr/bin/env python3
"""需登录网页读取独立插件：独立 web-profile 隔离、SSRF 拦截、私聊扫码提醒与自动续读、30 天快照清理。"""
import argparse
import hashlib
import ipaddress
import json
import os
import pwd
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dudu_core.config import get_setting  # noqa: E402
from dudu_core.feishu import IM_PATH, Lark, resolve_lark_cli  # noqa: E402
from dudu_core.paths import atomic_bytes, atomic_json, file_lock, read_json, state_dir  # noqa: E402
from plugins.common import PluginError, load_plugin_config, plugin_state_dir, scrub_text  # noqa: E402

PROFILE_DIR_NAME = "web-profile"
SNAPSHOT_DIR_NAME = "web-snapshots"
LOGIN_DIR_NAME = "web-login"
RUNTIME_DIR_NAME = "web-reader-npm"

DEFAULT_WAIT_LOGIN_SECONDS = 300.0
DEFAULT_POLL_MS = 1000
DEFAULT_QR_EXPIRE_MS = 180_000
MAX_LOGIN_ATTEMPTS = 2
MAX_WEB_TEXT_CHARS = 36_000
MAX_TITLE_CHARS = 200
MAX_IMAGE_BYTES = 10 * 1024 * 1024
SNAPSHOT_RETENTION_SECONDS = 30 * 86400.0

READABLE_PHASES = frozenset({"readable", "authorized", "done", "ok"})
LOGIN_PHASES = frozenset({"waiting_qr", "login_required", "qr_ready"})
INTERMEDIATE_PHASES = frozenset({"installing", "extracting", "loading"})
TERMINAL_FAIL_PHASES = frozenset({"expired", "timed_out", "failed", "error", "login_blocked"})

IMAGE_KEY_RE = re.compile(r"^img_[A-Za-z0-9_-]{4,128}$")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_NUMERIC_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)$")
_FORBIDDEN_HOSTS = frozenset({
    "localhost",
    "localhost.localdomain",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
})
_USER_BROWSER_SUBPATHS = (
    "Library/Application Support/Google",
    "Library/Application Support/Chromium",
    "Library/Application Support/BraveSoftware",
    "Library/Application Support/Microsoft Edge",
    ".config/google-chrome",
    ".config/chromium",
)

_SITE_THREAD_LOCKS = {}
_SITE_THREAD_GUARD = threading.Lock()


def _resolve_path(path):
    p = Path(path).expanduser()
    try:
        return p.resolve()
    except OSError:
        return Path(os.path.realpath(str(p)))


def user_browser_roots():
    homes = {Path.home()}
    try:
        pw_home = pwd.getpwuid(os.getuid()).pw_dir
        if pw_home:
            homes.add(Path(pw_home))
    except (KeyError, OSError):
        pass
    roots = []
    for home in homes:
        for rel in _USER_BROWSER_SUBPATHS:
            cand = (home / rel).expanduser().absolute()
            roots.append(cand)
            try:
                roots.append(cand.resolve())
            except OSError:
                pass
    return roots


_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_SITE_LOCAL_V6 = ipaddress.ip_network("fec0::/10")


def _is_forbidden_ip(addr, *, allow_private=False):
    targets = [addr]
    for attr in ("ipv4_mapped", "sixtofour"):
        sub = getattr(addr, attr, None)
        if sub is not None:
            targets.append(sub)
    teredo = getattr(addr, "teredo", None)
    if teredo:
        targets.extend(teredo)
    for item in targets:
        if (
            item.is_loopback
            or item.is_link_local
            or item.is_unspecified
            or item.is_multicast
            or item.is_reserved
            or (item.version == 6 and item in _SITE_LOCAL_V6)
        ):
            return True
        if not allow_private and (item.is_private or (item.version == 4 and item in _CGNAT_NET)):
            return True
    return False


def validate_web_url(raw_url, *, allow_private=False):
    """严格校验 URL 协议与主机，防范 SSRF、危险协议与无域名主机。"""
    text = str(raw_url or "").strip()
    if not text or re.search(r"[\s\x00-\x1f\x7f]", text):
        raise PluginError("URL 格式无效或包含非法空白/控制字符")
    try:
        parts = urlsplit(text)
    except ValueError as exc:
        raise PluginError(f"URL 解析失败：{exc}") from None

    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise PluginError(f"仅允许 http / https 协议，已拒绝：{scheme or '未知协议'}")
    if parts.username is not None or parts.password is not None:
        raise PluginError("不允许在 URL 中内嵌用户名或密码")
    if not parts.hostname:
        raise PluginError("URL 缺少合法主机名")
    try:
        port = parts.port
    except ValueError:
        raise PluginError("URL 端口无效") from None

    host = parts.hostname.lower().rstrip(".").strip("[]")
    if not host or host in _FORBIDDEN_HOSTS or host.endswith(".localhost") or host.endswith(".local"):
        raise PluginError(f"禁止访问本机回环或内部保留主机：{host or raw_url}")

    is_ip = False
    try:
        addr = ipaddress.ip_address(host)
        is_ip = True
        if _is_forbidden_ip(addr, allow_private=allow_private):
            raise PluginError(f"禁止访问回环、链路本地、私网或元数据 IP 地址：{host}")
    except ValueError:
        pass

    if not is_ip:
        if "." not in host:
            raise PluginError(f"禁止访问无域名主机：{host}")
        labels = host.split(".")
        if any(not lb or not _DOMAIN_LABEL_RE.fullmatch(lb) for lb in labels):
            raise PluginError(f"主机域名格式无效：{host}")
        if all(_NUMERIC_LABEL_RE.fullmatch(lb) for lb in labels):
            raise PluginError(f"禁止使用非标准数字/八进制/十六进制主机地址：{host}")
        tld = labels[-1]
        if len(tld) < 2 or not any(ch.isalpha() for ch in tld):
            raise PluginError(f"顶级域名无效：{host}")

    default_port = 443 if scheme == "https" else 80
    site_name = f"{host}:{port}" if (port and port != default_port) else host
    site_slug = re.sub(r"[^A-Za-z0-9._-]", "_", site_name).strip("._-")[:96] or "site"
    return {
        "url": text,
        "scheme": scheme,
        "host": host,
        "port": port,
        "site": site_name,
        "site_slug": site_slug,
    }


def resolve_dns_no_forbidden_ip(host, *, allow_private=False):
    """解析非 IP 域名并确保不指向回环、链路本地、元数据或保留 IP，降低 DNS 重绑定/SSRF 风险。"""
    h = str(host or "").strip().lower().rstrip(".").strip("[]")
    if not h:
        raise PluginError("主机名为空")
    try:
        ipaddress.ip_address(h)
        return
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(h, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise PluginError(f"域名解析失败（{h}）：{exc}") from None
    if not infos:
        raise PluginError(f"域名未解析到任何地址：{h}")
    for info in infos:
        raw_ip = info[4][0].split("%", 1)[0]
        try:
            addr = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        if _is_forbidden_ip(addr, allow_private=allow_private):
            raise PluginError(f"域名 {h} 解析到禁止访问的内网回环、私网或保留地址：{raw_ip}")


def _has_inner_symlink(raw_path, anchor_resolved):
    cur = Path(os.path.abspath(str(raw_path)))
    tail = []
    for node in (cur, *cur.parents):
        if _resolve_path(node) == anchor_resolved:
            return any(item.is_symlink() for item in tail)
        tail.append(node)
    return cur.is_symlink()


def assert_isolated_profile_dir(profile_path, *, state_base=None):
    """强断言浏览器配置目录绝不触碰用户默认浏览器目录，且必须位于 <state_dir>/plugins/web-profile/ 下。"""
    raw = Path(profile_path).expanduser()
    if not raw.is_absolute():
        raise PluginError("浏览器配置目录必须为绝对路径")
    if raw.is_symlink():
        raise PluginError("浏览器配置目录不允许为符号链接")
    resolved = _resolve_path(raw)
    for bad in user_browser_roots():
        if raw == bad or raw.is_relative_to(bad) or resolved == bad or resolved.is_relative_to(bad):
            raise PluginError("禁止读取或使用用户默认浏览器目录")
    if state_base is not None:
        base_plugins = _resolve_path(state_dir(state_base)) / "plugins"
        expected_root = base_plugins / PROFILE_DIR_NAME
        if resolved != expected_root and not resolved.is_relative_to(expected_root):
            raise PluginError("浏览器配置目录必须位于 <state_dir>/plugins/web-profile/ 下")
        if _has_inner_symlink(raw, base_plugins):
            raise PluginError("浏览器配置目录路径内不允许包含符号链接")
    return resolved


def profile_dir_for(state_base, site_slug, *, create=True):
    st_base = state_dir(state_base)
    clean_slug = re.sub(r"[^A-Za-z0-9._-]", "_", str(site_slug or "")).strip("._-")[:96] or "site"
    root_profile = plugin_state_dir(st_base) / PROFILE_DIR_NAME if create else (st_base / "plugins" / PROFILE_DIR_NAME)
    assert_isolated_profile_dir(root_profile, state_base=st_base)
    site_profile = root_profile / clean_slug
    assert_isolated_profile_dir(site_profile, state_base=st_base)
    if create:
        root_profile.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(root_profile, 0o700)
        site_profile.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(site_profile, 0o700)
        return assert_isolated_profile_dir(site_profile, state_base=st_base)
    return site_profile


def snapshot_dir_for(state_base, *, create=True):
    st_base = state_dir(state_base)
    target = (plugin_state_dir(st_base) if create else (st_base / "plugins")) / SNAPSHOT_DIR_NAME
    if create:
        target.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(target, 0o700)
    return target


def prune_snapshots(snapshot_dir, *, now=None, retention_seconds=SNAPSHOT_RETENTION_SECONDS):
    """清理 <state_dir>/plugins/web-snapshots/ 下超过 30 天的旧快照文件。"""
    snap_root = Path(snapshot_dir)
    if not snap_root.is_dir():
        return []
    ts = float(time.time() if now is None else now)
    cutoff = ts - float(retention_seconds)
    removed = []
    for entry in sorted(snap_root.iterdir()):
        try:
            if entry.is_symlink() or not entry.is_file():
                continue
            st = entry.stat()
            if st.st_mtime < cutoff:
                entry.unlink(missing_ok=True)
                removed.append(entry.name)
        except OSError:
            continue
    return removed


def _resolve_node_bin():
    explicit = (os.environ.get("DUDU_NODE_BIN") or "").strip()
    if explicit:
        return str(Path(explicit).expanduser())
    if found := shutil.which("node"):
        return found
    for cand in (
        Path.home() / ".local/bin/node",
        Path("/opt/homebrew/bin/node"),
        Path("/usr/local/bin/node"),
    ):
        if cand.is_file():
            return str(cand)
    return ""


def resolve_reader_command():
    """支持 DUDU_WEB_READER_CMD / DUDU_NODE_BIN 覆盖执行命令，默认运行 tools/web_reader/reader.mjs。"""
    override = (os.environ.get("DUDU_WEB_READER_CMD") or "").strip()
    if override:
        parts = shlex.split(override)
        if not parts:
            raise PluginError("DUDU_WEB_READER_CMD 为空")
        return parts
    node = _resolve_node_bin()
    if not node:
        raise PluginError("未找到 node 可执行文件，无法启动网页读取器（可通过 DUDU_NODE_BIN 指定）")
    script = ROOT / "tools" / "web_reader" / "reader.mjs"
    if not script.is_file():
        raise PluginError(f"网页读取器脚本不存在：{script}")
    return [node, str(script)]


@contextmanager
def _site_lock(state_base, site_slug):
    lock_root = plugin_state_dir(state_base) / LOGIN_DIR_NAME / "locks"
    lock_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(lock_root, 0o700)
    key = (str(state_dir(state_base)), site_slug)
    with _SITE_THREAD_GUARD:
        tlock = _SITE_THREAD_LOCKS.setdefault(key, threading.Lock())
    with tlock:
        with file_lock(lock_root / f"{site_slug}.lock", exclusive=True):
            yield


def _kill_process_group(proc, *, grace=0.8):
    """干净终止子进程及其整个进程组，绝不留孤儿浏览器进程。"""
    if proc is None:
        return
    pgid = proc.pid
    if not isinstance(pgid, int) or pgid <= 1:
        return

    def _pg_alive():
        try:
            os.killpg(pgid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return False

    if proc.poll() is not None and not _pg_alive():
        return

    for sig, wait_s in ((signal.SIGTERM, float(grace)), (signal.SIGKILL, 0.5)):
        try:
            os.killpg(pgid, sig)
        except ProcessLookupError:
            pass
        except PermissionError:
            try:
                proc.terminate() if sig == signal.SIGTERM else proc.kill()
            except OSError:
                pass
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            if proc.poll() is not None and not _pg_alive():
                return
            time.sleep(0.03)

    try:
        proc.wait(timeout=0.5)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _sniff_image_ext(data):
    if not isinstance(data, (bytes, bytearray)) or not data:
        return None
    raw = bytes(data)
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if raw.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if raw[:6] in (b"GIF87a", b"GIF89a"):
        return ".gif"
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return ".webp"
    if len(raw) >= 26 and raw[:2] == b"BM" and raw[6:10] == b"\x00\x00\x00\x00":
        return ".bmp"
    return None


def _upload_lark_image(cfg, state_base, image_path, *, binary=None, profile=None, timeout=30):
    raw_path = Path(image_path)
    fd = os.open(raw_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size <= 0 or info.st_size > MAX_IMAGE_BYTES:
            raise PluginError("待上传二维码图片大小无效")
        data = stream.read(MAX_IMAGE_BYTES + 1)
    ext = _sniff_image_ext(data)
    if not ext or len(data) > MAX_IMAGE_BYTES:
        raise PluginError("待上传文件不是有效图片")

    prog = binary or resolve_lark_cli(cfg)
    prof = profile if profile is not None else str(get_setting("feishu.profile", "dudu", config=cfg) or "").strip()
    filename = "qrcode" + ext
    env = dict(os.environ)
    env.setdefault("LARKSUITE_CLI_NO_UPDATE_NOTIFIER", "1")
    env.setdefault("LARKSUITE_CLI_NO_SKILLS_NOTIFIER", "1")
    with tempfile.TemporaryDirectory(dir=str(plugin_state_dir(state_base))) as td:
        atomic_json(Path(td) / "request.json", {"image_type": "message"}, mode=0o600)
        (Path(td) / filename).write_bytes(data)
        cmd = [
            prog, *(["--profile", prof] if prof else []),
            "api", "POST", "/open-apis/im/v1/images", "--as", "bot",
            "--data", "@request.json", "--file", f"image={filename}",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, cwd=td, timeout=timeout, env=env)
    raw_out = (res.stdout or res.stderr or "").strip()
    try:
        parsed = json.loads(raw_out)
    except ValueError as exc:
        raise PluginError(f"飞书图片上传未返回合法 JSON：{raw_out[:120]}") from exc
    if res.returncode != 0 or not isinstance(parsed, dict) or parsed.get("ok") is False:
        raise PluginError(f"飞书图片上传失败：{scrub_text(raw_out, limit=180)}")
    img_key = ((parsed.get("data") or {}).get("image_key") if isinstance(parsed.get("data"), dict) else "") or ""
    if not IMAGE_KEY_RE.fullmatch(str(img_key)):
        raise PluginError("飞书图片上传未返回有效 image_key")
    return str(img_key)


def _notify_login_dm(cfg, state_base, *, site, url, attempt, qr_path="", login_url="",
                     config_path=None, lark=None):
    """遇登录页时经内核 Lark 向本人私聊推送二维码图片与扫码提醒。"""
    chat_id = str(get_setting("feishu.dm_chat_id", "", config=cfg) or "").strip()
    if not chat_id:
        return {"sent": False, "error": "未配置 feishu.dm_chat_id，无法推送登录提醒"}
    client = lark if lark is not None else Lark(state_base, config_override=config_path)
    dig = hashlib.sha256(f"{site}:{url}:{attempt}:{qr_path}:{login_url}:{time.time_ns()}".encode("utf-8")).hexdigest()[:20]

    image_key = ""
    image_sent = False
    image_error = ""
    if qr_path and Path(qr_path).is_file():
        try:
            image_key = _upload_lark_image(cfg, state_base, qr_path)
            client.api(
                "POST",
                IM_PATH,
                params={"receive_id_type": "chat_id"},
                data={
                    "receive_id": chat_id,
                    "msg_type": "image",
                    "uuid": f"dudu-web-qr-{dig}",
                    "content": json.dumps({"image_key": image_key}, ensure_ascii=False),
                },
            )
            image_sent = True
        except Exception as exc:
            image_error = scrub_text(exc, limit=180)

    lines = [f"读取网页 {site} 需要登录，请扫码登录，完成后自动继续读取。"]
    if login_url:
        lines.append(f"登录链接：{scrub_text(login_url, limit=400)}")
    if attempt and attempt > 1:
        lines.append(f"（已自动刷新第 {attempt} 次二维码）")
    text_body = "\n".join(lines)

    text_sent = False
    text_error = ""
    try:
        client.send_text(chat_id, text_body, f"dudu-web-login-{dig}")
        text_sent = True
    except Exception as exc:
        text_error = scrub_text(exc, limit=180)

    return {
        "sent": bool(image_sent or text_sent),
        "attempt": int(attempt or 1),
        "image_sent": image_sent,
        "image_key": image_key,
        "text_sent": text_sent,
        **({"image_error": image_error} if image_error else {}),
        **({"text_error": text_error} if text_error else {}),
    }


def _finalize_snapshot(snapshot_dir, snapshot_name, data, *, clean_title, clean_content, url, final_url):
    snap_root = _resolve_path(snapshot_dir)
    html_path = str(data.get("html_path") or "").strip()
    pdf_path = str(data.get("pdf_path") or "").strip()
    verified_html = ""
    verified_pdf = ""

    for raw_p, kind in ((html_path, "html"), (pdf_path, "pdf")):
        if not raw_p:
            continue
        p = Path(raw_p)
        if p.is_symlink():
            raise PluginError("网页快照路径不允许为符号链接")
        resolved = _resolve_path(p)
        if not resolved.is_relative_to(snap_root):
            raise PluginError("网页快照路径超出 <state_dir>/plugins/web-snapshots/ 边界")
        if resolved.is_file():
            try:
                os.chmod(resolved, 0o600)
            except OSError:
                pass
            if kind == "html":
                verified_html = str(resolved)
            else:
                verified_pdf = str(resolved)

    text_snapshot = snap_root / f"{snapshot_name}.txt"
    snap_lines = [
        f"Title: {clean_title}",
        f"URL: {url}",
        f"Final-URL: {final_url}",
        "",
        clean_content,
    ]
    atomic_bytes(text_snapshot, ("\n".join(snap_lines) + "\n").encode("utf-8"), mode=0o600)
    return str(text_snapshot), verified_html, verified_pdf


def read_web_page(*, url, wait_login=DEFAULT_WAIT_LOGIN_SECONDS, no_notify=False, dry_run=False,
                  config_path=None, state_base=None, lark=None, clock=time.time, allowed_domains=""):
    cfg = load_plugin_config(config_path)
    allow_priv = bool(get_setting("web_read.allow_private_network", False, config=cfg))
    parsed_url = validate_web_url(url, allow_private=allow_priv)
    try:
        wait_sec = float(wait_login)
    except (TypeError, ValueError):
        raise PluginError("--wait-login 须为正数秒") from None
    if wait_sec <= 0:
        raise PluginError("--wait-login 须大于 0")

    st_base = state_dir(state_base)
    site = parsed_url["site"]
    site_slug = parsed_url["site_slug"]
    clean_url = parsed_url["url"]

    profile_dir = profile_dir_for(st_base, site_slug, create=not dry_run)
    snap_dir = snapshot_dir_for(st_base, create=not dry_run)
    cmd = resolve_reader_command()

    if dry_run:
        pw_installed = (ROOT / "tools/web_reader/node_modules/playwright-core/package.json").is_file()
        hint = "" if pw_installed else "（提示：尚未安装 playwright-core，首次正式运行将自动联网执行 npm ci。）"
        return {
            "ok": True,
            "dry_run": True,
            "status": "dry_run",
            "url": clean_url,
            "site": site,
            "site_slug": site_slug,
            "profile_dir": str(profile_dir),
            "snapshot_dir": str(snap_dir),
            "wait_login": wait_sec,
            "no_notify": bool(no_notify),
            "playwright_installed": pw_installed,
            "command": cmd,
            "message": f"【预演】URL 校验通过（{site}），隔离目录：{profile_dir}，快照目录：{snap_dir}。{hint}",
        }
    resolve_dns_no_forbidden_ip(parsed_url["host"], allow_private=allow_priv)

    with _site_lock(st_base, site_slug):
        sessions_root = plugin_state_dir(st_base) / LOGIN_DIR_NAME / "sessions"
        sessions_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(sessions_root, 0o700)
        session_id = f"{site_slug[:32]}-{uuid.uuid4().hex[:12]}"
        session_dir = sessions_root / session_id
        session_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(session_dir, 0o700)

        state_file = session_dir / "state.json"
        log_file = session_dir / "reader.log"
        snapshot_name = f"{site_slug[:40]}-{hashlib.sha256(f'{clean_url}:{time.time_ns()}'.encode('utf-8')).hexdigest()[:12]}"

        poll_ms = max(50, int(float(os.environ.get("DUDU_WEB_POLL_MS") or DEFAULT_POLL_MS)))
        max_wait_ms = max(500, int(wait_sec * 1000))
        qr_expire_ms = max(1000, min(DEFAULT_QR_EXPIRE_MS, max_wait_ms))
        runtime_dir = plugin_state_dir(st_base) / RUNTIME_DIR_NAME

        argv = [
            *cmd,
            "--url", clean_url,
            "--profile-dir", str(profile_dir),
            "--snapshot-dir", str(snap_dir),
            "--snapshot-name", snapshot_name,
            "--state-file", str(state_file),
            "--qr-dir", str(session_dir),
            "--runtime-dir", str(runtime_dir),
            "--poll-ms", str(poll_ms),
            "--max-wait-ms", str(max_wait_ms),
            "--qr-expire-ms", str(qr_expire_ms),
            "--max-attempts", str(MAX_LOGIN_ATTEMPTS),
        ]

        env = dict(os.environ, PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD="1", DUDU_WEB_ALLOW_PRIVATE=("1" if allow_priv else "0"))
        if str(allowed_domains or "").strip():
            env["DUDU_WEB_ALLOWED_DOMAINS"] = str(allowed_domains).strip()
        proxy = str(get_setting("proxy", "", config=cfg) or "").strip()
        if proxy:
            env.setdefault("DUDU_EGRESS_PROXY", proxy)

        with log_file.open("ab") as log_stream:
            try:
                os.chmod(log_file, 0o600)
            except OSError:
                pass
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=log_stream,
                stderr=log_stream,
                start_new_session=True,
                close_fds=True,
                env=env,
            )

        prior_signals = {}
        in_main = threading.current_thread() is threading.main_thread()
        if in_main:
            def _on_term(sig, frame):
                _kill_process_group(proc)
                prev = prior_signals.get(sig)
                if callable(prev):
                    prev(sig, frame)
                raise SystemExit(128 + sig)

            for sig in (signal.SIGTERM, signal.SIGINT):
                prior_signals[sig] = signal.signal(sig, _on_term)

        login_waited = False
        notifications = []
        notified_sig = None
        final_data = None
        timed_out = False
        started_mono = time.monotonic()
        login_deadline = started_mono + wait_sec
        step_sleep = min(0.15, max(0.02, poll_ms / 1000.0 / 4.0))

        try:
            while True:
                now_mono = time.monotonic()
                candidate = read_json(state_file, None) if state_file.is_file() else None
                if isinstance(candidate, dict):
                    phase = str(candidate.get("phase") or "").strip().lower()
                    if phase in READABLE_PHASES or (not phase and candidate.get("ok") is True):
                        final_data = candidate
                        break
                    if phase in TERMINAL_FAIL_PHASES:
                        final_data = candidate
                        break
                    if phase in LOGIN_PHASES:
                        login_waited = True
                        attempt = int(candidate.get("attempt") or 1)
                        qr_path = str(candidate.get("qr_path") or "").strip()
                        login_url = str(candidate.get("login_url") or "").strip()
                        sig_key = (attempt, qr_path, login_url)
                        if sig_key != notified_sig:
                            notified_sig = sig_key
                            if not no_notify:
                                note = _notify_login_dm(
                                    cfg, st_base, site=site, url=clean_url,
                                    attempt=attempt, qr_path=qr_path, login_url=login_url,
                                    config_path=config_path, lark=lark,
                                )
                                notifications.append(note)

                if proc.poll() is not None:
                    # 进程刚退出时再读一次，防止最后一次原子写竞态。
                    latest = read_json(state_file, None) if state_file.is_file() else None
                    if isinstance(latest, dict):
                        final_data = latest
                    break

                if now_mono >= login_deadline:
                    timed_out = True
                    break
                time.sleep(step_sleep)

            if timed_out:
                _kill_process_group(proc)
                msg = (
                    f"等待 {site} 扫码登录超时（已等待 {int(round(wait_sec))} 秒），已清理浏览器进程组，请重试。"
                    if login_waited
                    else f"读取 {site} 超时（{int(round(wait_sec))} 秒），已清理浏览器进程组。"
                )
                return {
                    "ok": False,
                    "status": "timeout",
                    "url": clean_url,
                    "site": site,
                    "login_waited": login_waited,
                    "notifications": notifications,
                    "message": msg,
                }

            if not isinstance(final_data, dict):
                err_tail = ""
                if log_file.is_file():
                    lines = log_file.read_text(encoding="utf-8", errors="replace").strip().splitlines()
                    err_tail = lines[-1] if lines else ""
                return {
                    "ok": False,
                    "status": "failed",
                    "url": clean_url,
                    "site": site,
                    "login_waited": login_waited,
                    "notifications": notifications,
                    "message": scrub_text(err_tail or "网页读取器异常退出，未产出状态结果", limit=240),
                }

            phase = str(final_data.get("phase") or "").strip().lower()
            if phase in READABLE_PHASES or (not phase and final_data.get("ok") is True):
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    pass
                _kill_process_group(proc)

                raw_content = str(final_data.get("content") or "")
                cleaned_full = scrub_text(raw_content)
                truncated = len(cleaned_full) > MAX_WEB_TEXT_CHARS
                clean_content = cleaned_full[:MAX_WEB_TEXT_CHARS]
                clean_title = scrub_text(str(final_data.get("title") or ""), limit=MAX_TITLE_CHARS).strip()
                final_url = scrub_text(str(final_data.get("final_url") or clean_url), limit=500).strip()

                snap_path, html_path, pdf_path = _finalize_snapshot(
                    snap_dir, snapshot_name, final_data,
                    clean_title=clean_title, clean_content=clean_content,
                    url=clean_url, final_url=final_url,
                )
                pruned = prune_snapshots(snap_dir, now=float(clock()))

                return {
                    "ok": True,
                    "status": "ok",
                    "url": clean_url,
                    "final_url": final_url,
                    "site": site,
                    "site_slug": site_slug,
                    "title": clean_title,
                    "content": clean_content,
                    "content_length": len(clean_content),
                    "truncated": truncated,
                    "profile_dir": str(profile_dir),
                    "snapshot_path": snap_path,
                    "html_path": html_path,
                    "pdf_path": pdf_path,
                    "login_waited": login_waited,
                    "notified": any(n.get("sent") for n in notifications),
                    "notifications": notifications,
                    "pruned_snapshots": pruned,
                    "message": (
                        f"已读取网页「{clean_title or site}」（{len(clean_content)} 字"
                        + ("，已截断至 36,000 字" if truncated else "")
                        + ("，已完成登录后自动续读" if login_waited else "")
                        + f"），快照：{snap_path}"
                    ),
                }

            _kill_process_group(proc)
            status = "timeout" if phase in ("expired", "timed_out") else "failed"
            err_msg = scrub_text(
                final_data.get("error")
                or ("登录二维码已过期，请重新触发读取" if phase == "expired" else "")
                or ("等待登录超时，请重试" if phase == "timed_out" else "")
                or f"网页读取失败（阶段：{phase or 'unknown'}）",
                limit=260,
            )
            return {
                "ok": False,
                "status": status,
                "phase": phase,
                "url": clean_url,
                "site": site,
                "login_waited": login_waited,
                "notifications": notifications,
                "message": err_msg,
            }
        finally:
            if in_main:
                for sig, prev in prior_signals.items():
                    try:
                        signal.signal(sig, prev)
                    except (OSError, ValueError):
                        pass
            _kill_process_group(proc)


def build_parser():
    parser = argparse.ArgumentParser(description="dudu-core 需登录网页读取独立插件", allow_abbrev=False)
    parser.add_argument("--url", required=True, help="目标网页链接（仅支持 http / https）")
    parser.add_argument(
        "--wait-login", type=float, default=DEFAULT_WAIT_LOGIN_SECONDS, dest="wait_login",
        help="遇登录页时等待扫码登录秒数（默认 300）",
    )
    parser.add_argument("--no-notify", action="store_true", dest="no_notify", help="遇登录页时不推送飞书私聊提醒")
    parser.add_argument("--json", action="store_true", dest="as_json", help="输出结构化 JSON")
    parser.add_argument("--dry-run", action="store_true", dest="dry_run", help="仅校验 URL、隔离目录与命令预览，不启动浏览器")
    parser.add_argument("--allowed-domains", default="", dest="allowed_domains", help="可选：逗号分隔允许跳转域名白名单")
    parser.add_argument("--config", default=None, help="配置文件路径（默认读取 DUDU_CONFIG）")
    parser.add_argument("--state-dir", default=None, dest="state_dir", help="状态目录（默认读取 DUDU_STATE）")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        res = read_web_page(
            url=args.url,
            wait_login=args.wait_login,
            no_notify=args.no_notify,
            dry_run=args.dry_run,
            config_path=args.config,
            state_base=args.state_dir,
            allowed_domains=args.allowed_domains,
        )
    except Exception as exc:
        err_msg = scrub_text(exc, limit=300)
        if args.as_json:
            print(json.dumps({"ok": False, "status": "error", "message": err_msg}, ensure_ascii=False, indent=2))
        else:
            print(f"网页读取失败：{err_msg}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    elif res.get("ok"):
        if res.get("dry_run"):
            print(res["message"])
        else:
            header = f"标题：{res.get('title') or '（无标题）'}\n链接：{res.get('final_url') or res.get('url')}\n快照：{res.get('snapshot_path') or ''}"
            print(header + "\n\n" + (res.get("content") or ""))
    else:
        print(res.get("message") or json.dumps(res, ensure_ascii=False), file=sys.stderr)
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
