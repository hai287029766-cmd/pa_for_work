#!/usr/bin/env python3
"""飞书 CLI 增量权限扫码授权插件：后台权限预检、私聊直推链接与二维码、有限等待后当轮续跑。"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dudu_core.config import get_setting  # noqa: E402
from dudu_core.feishu import IM_PATH, Lark, resolve_lark_cli  # noqa: E402
from dudu_core.paths import state_dir  # noqa: E402
from plugins.common import PluginError, load_plugin_config, plugin_state_dir, scrub_text  # noqa: E402
from plugins.web_reader import _upload_lark_image  # noqa: E402

PROFILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
SCOPE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
DOMAIN_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
DEFAULT_WAIT_SECONDS = 180
MIN_WAIT_SECONDS = 5
MAX_WAIT_SECONDS = 600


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
    for idx, ch in enumerate(text):
        if ch != "{":
            continue
        try:
            val, _ = decoder.raw_decode(text, idx)
            if isinstance(val, dict):
                return val
        except ValueError:
            continue
    return None


def _norm_profile(raw):
    val = str(raw or "").strip()
    if not val or val == "default":
        return ""
    if not PROFILE_RE.fullmatch(val):
        raise PluginError(f"lark-cli profile 名称无效：{val!r}")
    return val


def _split_tokens(raw, *, pattern, kind):
    parts = [p.strip() for p in re.split(r"[\s,]+", str(raw or "").strip()) if p.strip()]
    out = []
    for item in parts:
        if not pattern.fullmatch(item):
            raise PluginError(f"{kind}格式无效：{item!r}")
        if item not in out:
            out.append(item)
    return out


def _redact_device_code(text, device_code):
    clean = str(text or "")
    if device_code:
        clean = clean.replace(device_code, "<REDACTED>")
    return scrub_text(clean)


def _run_cli(prog, prof, args, *, runner=subprocess.run, cwd=None, timeout=20):
    cmd = [prog, *(["--profile", prof] if prof else []), *args]
    try:
        return runner(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, cwd=cwd, timeout=timeout, env=_lark_env())
    except subprocess.TimeoutExpired:
        raise
    except OSError as exc:
        raise PluginError(f"启动 lark-cli 失败：{exc}") from exc


def _send_qr_to_dm(cfg, state_base, *, prog, qr_path, verification_url, target_desc, prof_label, wait_seconds, config_path=None, lark=None):
    chat_id = str(get_setting("feishu.dm_chat_id", "", config=cfg) or "").strip()
    if not chat_id:
        raise PluginError("未配置 feishu.dm_chat_id，无法向本人私聊推送扫码授权二维码")
    client = lark if lark is not None else Lark(state_base, config_override=config_path)
    dig = hashlib.sha256(f"{prof_label}:{target_desc}:{verification_url}:{time.time_ns()}".encode("utf-8")).hexdigest()[:20]

    msg_lines = [
        f"飞书增量授权（配置档：{prof_label}｜范围：{target_desc}）",
        f"请点下方链接或扫描下一条二维码确认授权（等待 {int(wait_seconds)} 秒，完成后自动继续）：",
        str(verification_url),
    ]
    client.send_text(chat_id, "\n".join(msg_lines), f"dudu-lark-auth-txt-{dig}")

    image_key = _upload_lark_image(cfg, state_base, qr_path, binary=prog)
    client.api(
        "POST",
        IM_PATH,
        params={"receive_id_type": "chat_id"},
        data={
            "receive_id": chat_id,
            "msg_type": "image",
            "uuid": f"dudu-lark-auth-qr-{dig}",
            "content": json.dumps({"image_key": image_key}, ensure_ascii=False),
        },
    )
    return {"dm_chat_id": chat_id, "image_key": image_key}


def run_lark_auth(*, scope="", domain="", profile="", wait_seconds=DEFAULT_WAIT_SECONDS,
                  no_notify=False, dry_run=False, config_path=None, state_base=None,
                  runner=subprocess.run, lark=None):
    req_scopes = _split_tokens(scope, pattern=SCOPE_RE, kind="scope ")
    req_domains = _split_tokens(domain, pattern=DOMAIN_RE, kind="domain ")
    if not req_scopes and not req_domains:
        raise PluginError("请至少指定 --scope 或 --domain（例如 --scope \"calendar:calendar.event:read task:task:read\"）")
    if any(d.lower() == "all" for d in req_domains):
        raise PluginError("不允许传 --domain all，请按最小权限指定具体业务域或 --scope")

    try:
        wait_sec = int(wait_seconds)
    except (TypeError, ValueError):
        raise PluginError("--wait-seconds 须为整数秒") from None
    if wait_sec < MIN_WAIT_SECONDS or wait_sec > MAX_WAIT_SECONDS:
        raise PluginError(f"--wait-seconds 须在 {MIN_WAIT_SECONDS}–{MAX_WAIT_SECONDS} 秒之间")

    prof = _norm_profile(profile)
    prof_label = prof or "default"
    cfg = load_plugin_config(config_path)
    st_base = state_dir(state_base)
    prog = resolve_lark_cli(cfg)
    if not prog:
        raise PluginError("未找到 lark-cli 可执行文件，请在配置 paths.lark_cli 或 PATH 中检查")

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "profile": prof_label,
            "scopes": req_scopes,
            "domains": req_domains,
            "wait_seconds": wait_sec,
            "dm_notify": not no_notify,
        }

    # 1) 快速核验本机 user 登录态是否已具备全部请求 scope
    if req_scopes and not req_domains:
        st_proc = _run_cli(prog, prof, ["auth", "status", "--json"], runner=runner, timeout=15)
        st_obj = _parse_json_obj(st_proc.stdout) or _parse_json_obj(st_proc.stderr) or {}
        u_info = ((st_obj.get("identities") or {}).get("user") if isinstance(st_obj.get("identities"), dict) else None) or {}
        if u_info.get("available"):
            granted = set(str(u_info.get("scope") or "").split())
            if all(s in granted for s in req_scopes):
                return {
                    "ok": True,
                    "status": "already_authorized",
                    "profile": prof_label,
                    "granted_scopes": req_scopes,
                }

    # 2) 快速预检应用后台是否已开启对应 userScopes，避免未开后台权限时白等 10 分钟
    if req_scopes:
        sc_proc = _run_cli(prog, prof, ["auth", "scopes", "--format", "json"], runner=runner, timeout=20)
        sc_obj = _parse_json_obj(sc_proc.stdout) or _parse_json_obj(sc_proc.stderr)
        if sc_proc.returncode == 0 and isinstance(sc_obj, dict) and isinstance(sc_obj.get("userScopes"), list):
            app_id = str(sc_obj.get("appId") or "").strip()
            app_user_scopes = {str(s).strip() for s in sc_obj["userScopes"] if str(s).strip()}
            missing_app = [s for s in req_scopes if s not in app_user_scopes]
            if missing_app:
                console_url = f"https://open.feishu.cn/app/{app_id}/auth" if app_id else "https://open.feishu.cn/app"
                return {
                    "ok": False,
                    "status": "app_scope_not_enabled",
                    "profile": prof_label,
                    "app_id": app_id,
                    "missing_app_scopes": missing_app,
                    "console_url": console_url,
                    "message": (
                        f"飞书应用（{app_id or prof_label}）后台尚未开通用户身份权限：{', '.join(missing_app)}。"
                        f"请先在开发者后台 {console_url} 搜索开通对应【用户身份权限】并发布版本，再重新触发扫码授权。"
                    ),
                }

    # 3) 发起非阻塞设备授权，拿到 verification_url 与 device_code
    init_args = ["auth", "login", "--no-wait", "--json"]
    if req_scopes:
        init_args.extend(["--scope", " ".join(req_scopes)])
    if req_domains:
        init_args.extend(["--domain", ",".join(req_domains)])
    init_proc = _run_cli(prog, prof, init_args, runner=runner, timeout=25)
    init_obj = _parse_json_obj(init_proc.stdout) or _parse_json_obj(init_proc.stderr)
    if init_proc.returncode != 0 or not isinstance(init_obj, dict):
        msg = (init_obj.get("error") if isinstance(init_obj, dict) else None) or init_proc.stderr or init_proc.stdout or f"exit {init_proc.returncode}"
        raise PluginError(scrub_text(f"发起飞书授权失败：{str(msg)[:240]}"))

    verification_url = str(init_obj.get("verification_url") or init_obj.get("verification_uri_complete") or "").strip()
    device_code = str(init_obj.get("device_code") or "").strip()
    if not verification_url or not device_code:
        raise PluginError("lark-cli auth login 未返回有效 verification_url 或 device_code")

    target_desc = "、".join([*req_scopes, *(f"domain:{d}" for d in req_domains)])
    dm_meta = {}

    # 4) 生成 PNG 二维码并立即推送到本人飞书私聊（绕开无头对话缓冲，让用户在当前轮即可扫码）
    with tempfile.TemporaryDirectory(dir=str(plugin_state_dir(st_base))) as td:
        qr_proc = _run_cli(prog, prof, ["auth", "qrcode", verification_url, "-o", "qrcode.png"], runner=runner, cwd=td, timeout=15)
        qr_file = Path(td) / "qrcode.png"
        if qr_proc.returncode != 0 or not qr_file.is_file():
            raise PluginError(scrub_text(f"生成授权二维码失败：{(qr_proc.stderr or qr_proc.stdout or '')[:180]}"))
        if not no_notify:
            dm_meta = _send_qr_to_dm(
                cfg, st_base, prog=prog, qr_path=qr_file, verification_url=verification_url,
                target_desc=target_desc, prof_label=prof_label, wait_seconds=wait_sec,
                config_path=config_path, lark=lark,
            )

    # 5) 有限超时轮询 --device-code，扫码完成后当轮自动继续
    try:
        poll_proc = _run_cli(prog, prof, ["auth", "login", "--device-code", device_code, "--json"], runner=runner, timeout=wait_sec)
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "status": "timeout_or_declined",
            "profile": prof_label,
            "verification_url": verification_url,
            "wait_seconds": wait_sec,
            "dm_notified": not no_notify,
            **dm_meta,
            "message": f"等待扫码授权超过 {wait_sec} 秒未完成，请先基于已有数据回复用户，严禁在本轮重复发起扫码轮询。",
        }

    poll_obj = _parse_json_obj(poll_proc.stdout) or _parse_json_obj(poll_proc.stderr) or {}
    if poll_proc.returncode != 0 or poll_obj.get("ok") is False:
        err_msg = (poll_obj.get("error") if isinstance(poll_obj, dict) else None) or poll_proc.stderr or poll_proc.stdout or ""
        return {
            "ok": False,
            "status": "timeout_or_declined",
            "profile": prof_label,
            "verification_url": verification_url,
            "dm_notified": not no_notify,
            **dm_meta,
            "error": _redact_device_code(str(err_msg)[:240], device_code),
            "message": "授权未完成或被拒绝，请先基于已有数据回复用户，严禁在本轮重复发起扫码轮询。",
        }

    return {
        "ok": True,
        "status": "authorized",
        "profile": prof_label,
        "scopes": req_scopes,
        "domains": req_domains,
        "dm_notified": not no_notify,
        **dm_meta,
    }


def build_parser():
    p = argparse.ArgumentParser(description="飞书 CLI 增量权限扫码授权插件", allow_abbrev=False)
    p.add_argument("--scope", default="", help="空格或逗号分隔的飞书 scope 列表")
    p.add_argument("--domain", default="", help="逗号分隔的飞书业务域（禁传 all）")
    p.add_argument("--profile", default="", help="可选 lark-cli profile，留空走默认档")
    p.add_argument("--wait-seconds", type=int, default=DEFAULT_WAIT_SECONDS, help="最长等待扫码秒数（5-600）")
    p.add_argument("--no-notify", action="store_true", help="跳过向本人飞书私聊推送二维码")
    p.add_argument("--dry-run", action="store_true", help="仅校验参数并输出执行计划")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        res = run_lark_auth(
            scope=args.scope,
            domain=args.domain,
            profile=args.profile,
            wait_seconds=args.wait_seconds,
            no_notify=args.no_notify,
            dry_run=args.dry_run,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    except PluginError as exc:
        print(scrub_text(str(exc)), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
