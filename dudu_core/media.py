"""飞书图片资源下载、短期缓存清理与 macOS Vision 离线识字（G14 / 无外发凭据）。"""
import hashlib
import json
import logging
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from .config import get_setting, load_config
from .paths import atomic_bytes, atomic_json, file_lock, has_forbidden_char, read_json, state_dir

MEDIA_RETENTION_SECONDS = 3 * 86400.0
_CLEANUP_INTERVAL_SECONDS = 3600.0
_MAX_OCR_CHARS = 6000
_IMAGE_EXTS = (".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".heic", ".tiff")
_IMAGE_TAG_RE = re.compile(r"\[Image:\s*(img_[A-Za-z0-9_-]+)\s*\]", re.I)
_SAFE_KEY_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_SWIFT_OCR_SOURCE = """import Foundation
import Vision
import ImageIO

guard CommandLine.arguments.count > 1 else { exit(2) }
let path = CommandLine.arguments[1]
let url = URL(fileURLWithPath: path)
guard let src = CGImageSourceCreateWithURL(url as CFURL, nil),
      let cgImg = CGImageSourceCreateImageAtIndex(src, 0, nil) else {
    fputs("IMAGE_LOAD_ERROR\\n", stderr)
    exit(1)
}
let req = VNRecognizeTextRequest()
req.recognitionLevel = .accurate
req.usesLanguageCorrection = true
req.recognitionLanguages = ["zh-Hans", "zh-Hant", "en-US"]
let handler = VNImageRequestHandler(cgImage: cgImg, options: [:])
try handler.perform([req])
var lines: [String] = []
for obs in (req.results ?? []) {
    if let top = obs.topCandidates(1).first {
        let s = top.string.trimmingCharacters(in: .whitespacesAndNewlines)
        if !s.isEmpty { lines.append(s) }
    }
}
let out: [String: Any] = [
    "width": cgImg.width,
    "height": cgImg.height,
    "line_count": lines.count,
    "text": lines.joined(separator: "\\n"),
]
let data = try JSONSerialization.data(withJSONObject: out, options: [])
FileHandle.standardOutput.write(data)
"""
_OCR_SOURCE_HASH = hashlib.sha256(_SWIFT_OCR_SOURCE.encode("utf-8")).hexdigest()[:10]
_LAST_CLEANUP_AT = {}


def media_dir(state_base=None):
    return state_dir(state_base) / "media"


def cleanup_old_media(state_base=None, *, max_age_seconds=MEDIA_RETENTION_SECONDS, now=None):
    now_ts = float(now if now is not None else time.time())
    mdir = media_dir(state_base)
    key = str(mdir)
    if now_ts - _LAST_CLEANUP_AT.get(key, 0.0) < _CLEANUP_INTERVAL_SECONDS:
        return 0
    _LAST_CLEANUP_AT[key] = now_ts
    if not mdir.is_dir():
        return 0
    removed = 0
    cutoff = now_ts - float(max_age_seconds)
    try:
        for p in mdir.iterdir():
            if not p.is_file():
                continue
            try:
                if p.stat().st_mtime < cutoff:
                    p.unlink()
                    removed += 1
            except OSError:
                continue
    except OSError:
        pass
    return removed


def extract_image_keys(raw):
    """兼容飞书 JSON（image / post）与 lark-cli `[Image: img_...]` 字符串提取图片 key。"""
    keys = []
    seen = set()

    def _add(val):
        s = str(val or "").strip()
        if s and s not in seen and _SAFE_KEY_RE.fullmatch(s):
            seen.add(s)
            keys.append(s)

    def _walk(obj):
        if isinstance(obj, dict):
            if isinstance(obj.get("image_key"), str):
                _add(obj["image_key"])
            if obj.get("tag") == "img" and isinstance(obj.get("image_key"), str):
                _add(obj["image_key"])
            for v in obj.values():
                _walk(v)
        elif isinstance(obj, list):
            for it in obj:
                _walk(it)

    if isinstance(raw, (dict, list)):
        _walk(raw)
        return keys
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return []
        if s.startswith("{") or s.startswith("["):
            try:
                _walk(json.loads(s))
            except ValueError:
                pass
        for m in _IMAGE_TAG_RE.finditer(s):
            _add(m.group(1))
    return keys


def _parse_json_obj(raw):
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        val = json.loads(text)
        return val if isinstance(val, dict) else None
    except ValueError:
        pass
    dec = json.JSONDecoder()
    for idx in reversed([i for i, ch in enumerate(text) if ch == "{"]):
        try:
            val, _ = dec.raw_decode(text, idx)
            if isinstance(val, dict):
                return val
        except ValueError:
            continue
    return None


def _resolve_lark_binary(cfg):
    from .feishu import resolve_lark_cli

    return resolve_lark_cli(cfg)


def _find_cached_stem(mdir, stem):
    if not mdir.is_dir():
        return None
    for ext in _IMAGE_EXTS:
        cand = mdir / f"{stem}{ext}"
        if cand.is_file() and cand.stat().st_size > 0:
            return cand
    for p in sorted(mdir.iterdir()):
        if p.is_file() and p.name.startswith(stem) and not p.name.endswith((".json", ".swift", ".lock")) and p.stat().st_size > 0:
            return p
    return None


def download_feishu_image(
    message_id,
    file_key,
    *,
    cfg=None,
    state_base=None,
    profile=None,
    identity="bot",
    lark_bin="",
    runner=subprocess.run,
    timeout=20,
):
    mid = str(message_id or "").strip()
    fkey = str(file_key or "").strip()
    if (not mid or not fkey or "/" in mid or "\\" in mid or "/" in fkey or "\\" in fkey
            or has_forbidden_char(mid) or has_forbidden_char(fkey)
            or not _SAFE_KEY_RE.fullmatch(mid) or not _SAFE_KEY_RE.fullmatch(fkey)):
        return ""

    cfg = cfg if isinstance(cfg, dict) else load_config()
    cleanup_old_media(state_base)
    mdir = media_dir(state_base)
    mdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    stem = "img_" + hashlib.sha256(f"{mid}:{fkey}".encode("utf-8")).hexdigest()[:24]
    if existing := _find_cached_stem(mdir, stem):
        return str(existing)

    prog = str(lark_bin or _resolve_lark_binary(cfg) or "").strip()
    if not prog:
        logging.warning("下载飞书图片跳过：未找到 lark-cli")
        return ""

    raw_prof = str(get_setting("feishu.profile", "", config=cfg) if profile is None else profile or "").strip()
    prof = "" if (not raw_prof or raw_prof == "default") else raw_prof
    cmd = [
        prog,
        *(["--profile", prof] if prof else ()),
        "im",
        "+messages-resources-download",
        "--message-id",
        mid,
        "--file-key",
        fkey,
        "--type",
        "image",
        "--output",
        stem,
        "--format",
        "json",
        "--as",
        str(identity or "bot").strip() or "bot",
    ]
    env = dict(os.environ)
    env.setdefault("LARKSUITE_CLI_NO_UPDATE_NOTIFIER", "1")
    env.setdefault("LARKSUITE_CLI_NO_SKILLS_NOTIFIER", "1")
    try:
        proc = runner(cmd, cwd=str(mdir), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, env=env)
    except (OSError, subprocess.SubprocessError) as exc:
        logging.warning("下载飞书图片失败（%s / %s）：%s", mid, fkey, exc)
        return ""

    parsed = _parse_json_obj(proc.stdout) or _parse_json_obj(proc.stderr) or {}
    if proc.returncode != 0 or parsed.get("ok") is False:
        err = parsed.get("error") if isinstance(parsed.get("error"), dict) else {}
        msg = err.get("message") or proc.stderr or proc.stdout or f"exit {proc.returncode}"
        logging.warning("下载飞书图片失败（%s / %s）：%s", mid, fkey, str(msg)[:200])
        return ""

    data = parsed.get("data") if isinstance(parsed.get("data"), dict) else {}
    saved_raw = str(data.get("saved_path") or "").strip()
    if saved_raw:
        sp = Path(saved_raw)
        if not sp.is_absolute():
            sp = mdir / sp
        try:
            sp_res = sp.resolve()
            mdir_res = mdir.resolve()
            if sp_res.is_relative_to(mdir_res) and sp_res.is_file() and sp_res.stat().st_size > 0:
                return str(sp_res)
        except OSError:
            pass
    if found := _find_cached_stem(mdir, stem):
        return str(found.resolve())
    return ""


def ensure_vision_ocr_binary(state_base=None, *, runner=subprocess.run, platform_name=None):
    plat = sys.platform if platform_name is None else platform_name
    if plat != "darwin":
        return ""
    bdir = state_dir(state_base) / "bin"
    bdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    bin_path = bdir / f"dudu-vision-ocr-{_OCR_SOURCE_HASH}"
    if bin_path.is_file() and os.access(bin_path, os.X_OK):
        return str(bin_path)

    with file_lock(bdir / "dudu-vision-ocr.lock", exclusive=True):
        if bin_path.is_file() and os.access(bin_path, os.X_OK):
            return str(bin_path)
        src_path = bdir / f"dudu-vision-ocr-{_OCR_SOURCE_HASH}.swift"
        tmp_bin = bdir / f".dudu-vision-ocr-{_OCR_SOURCE_HASH}.tmp"
        atomic_bytes(src_path, _SWIFT_OCR_SOURCE.encode("utf-8"), mode=0o600)
        try:
            proc = runner(
                ["/usr/bin/xcrun", "swiftc", "-O", str(src_path), "-o", str(tmp_bin)],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
            )
            if proc.returncode != 0 or not tmp_bin.is_file():
                logging.warning("编译 Vision OCR 工具失败：%s", (proc.stderr or proc.stdout or f"exit {proc.returncode}")[:240])
                if tmp_bin.exists():
                    tmp_bin.unlink()
                return ""
            os.chmod(tmp_bin, 0o700)
            os.replace(tmp_bin, bin_path)
            return str(bin_path)
        except (OSError, subprocess.SubprocessError) as exc:
            logging.warning("编译 Vision OCR 工具异常：%s", exc)
            if tmp_bin.exists():
                try:
                    tmp_bin.unlink()
                except OSError:
                    pass
            return ""


def ocr_image_file(image_path, *, state_base=None, runner=subprocess.run, timeout=15, platform_name=None):
    p = Path(str(image_path or "")).expanduser()
    if not str(image_path or "").strip() or not p.is_file():
        return {"ok": False, "text": "", "reason": "file_missing"}

    cache_path = Path(str(p) + ".ocr.json")
    cached = read_json(cache_path, None)
    if isinstance(cached, dict) and "ok" in cached and "text" in cached:
        return cached

    ocr_bin = ensure_vision_ocr_binary(state_base, runner=runner, platform_name=platform_name)
    if not ocr_bin:
        return {"ok": False, "text": "", "reason": "ocr_unavailable"}

    try:
        proc = runner(
            [ocr_bin, str(p)],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logging.warning("离线图片 OCR 调用失败（%s）：%s", p.name, exc)
        return {"ok": False, "text": "", "reason": "ocr_exec_error"}

    parsed = _parse_json_obj(proc.stdout)
    if proc.returncode != 0 or not isinstance(parsed, dict):
        return {"ok": False, "text": "", "reason": "ocr_parse_error"}

    txt = str(parsed.get("text") or "").strip()
    truncated = len(txt) > _MAX_OCR_CHARS
    if truncated:
        txt = txt[:_MAX_OCR_CHARS].rstrip() + "\n…（已截断）"
    res = {
        "ok": True,
        "width": int(parsed.get("width") or 0),
        "height": int(parsed.get("height") or 0),
        "line_count": int(parsed.get("line_count") or 0),
        "text": txt,
        "truncated": truncated,
    }
    try:
        atomic_json(cache_path, res, mode=0o600)
    except OSError:
        pass
    return res


def enrich_image_attachments(
    attachments,
    *,
    default_message_id="",
    cfg=None,
    state_base=None,
    profile=None,
    identity="bot",
    max_images=3,
    runner=subprocess.run,
    download_fn=None,
    ocr_fn=None,
):
    items = [dict(a) if isinstance(a, dict) else a for a in (attachments or ())]
    if not items:
        return []
    dl = download_fn or (
        lambda mid, key: download_feishu_image(
            mid, key, cfg=cfg, state_base=state_base, profile=profile, identity=identity, runner=runner,
        )
    )
    ocr = ocr_fn or (lambda path: ocr_image_file(path, state_base=state_base, runner=runner))

    seen_pairs = {}
    processed = 0
    for att in items:
        if not isinstance(att, dict) or str(att.get("type") or "").strip().lower() != "image":
            continue
        mid = str(att.get("source_message_id") or default_message_id or "").strip()
        key = str(att.get("key") or "").strip()
        if mid and not att.get("source_message_id"):
            att["source_message_id"] = mid
        if not mid or not key:
            continue
        pair = (mid, key)
        if pair in seen_pairs:
            cached = seen_pairs[pair]
            att.update({k: cached[k] for k in ("local_path", "ocr_text", "image_size", "download_ok", "ocr_ok") if k in cached})
            continue
        if processed >= int(max_images):
            continue
        processed += 1
        local_path = str(dl(mid, key) or "").strip()
        att["download_ok"] = bool(local_path)
        if local_path:
            att["local_path"] = local_path
            ores = ocr(local_path) or {}
            att["ocr_ok"] = bool(ores.get("ok"))
            att["ocr_text"] = str(ores.get("text") or "").strip()
            if ores.get("width") and ores.get("height"):
                att["image_size"] = f"{int(ores['width'])}x{int(ores['height'])}"
        else:
            att["ocr_ok"] = False
            att["ocr_text"] = ""
        seen_pairs[pair] = dict(att)
    return items


def format_enriched_images_block(attachments, *, include_local_path=False):
    imgs = [a for a in (attachments or ()) if isinstance(a, dict) and str(a.get("type") or "").strip().lower() == "image"]
    if not imgs:
        return ""
    blocks = []
    seen = set()
    idx = 0
    for att in imgs:
        pair = (str(att.get("source_message_id") or "").strip(), str(att.get("key") or "").strip())
        if pair in seen:
            continue
        seen.add(pair)
        idx += 1
        name = str(att.get("name") or f"图片{idx}").strip()
        size_hint = f"（{att['image_size']}）" if att.get("image_size") else ""
        path_line = (
            f"\n原图路径：{att['local_path']}（多模态模型可直接 read_file 看图）"
            if include_local_path and att.get("local_path") else ""
        )
        ocr_txt = str(att.get("ocr_text") or "").strip()
        if ocr_txt:
            blocks.append(f"[图片 {idx}：{name}{size_hint}]{path_line}\n{ocr_txt}")
        elif att.get("download_ok"):
            blocks.append(
                f"[图片 {idx}：{name}{size_hint}]{path_line}\n"
                "（已下载原图，但离线识字未提取到显著文字——可能为纯表情包、架构示意图或无字图片；若无法确认细节请直接如实说明，严禁去代码仓盲搜硬猜）"
            )
        else:
            blocks.append(
                f"[图片 {idx}：{name}]\n"
                "（飞书原图下载未成功，请直接如实说明未拿到原图，严禁耗时全仓盲搜硬猜图中内容）"
            )
    return "【消息/引用图片内容（本机离线识字提取，请直接据此作答，无需盲搜代码仓猜原话）】\n" + "\n\n".join(blocks)
