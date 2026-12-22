#!/usr/bin/env python3
"""只读本地脱敏定位与高德生活服务插件（内部精确查周边/天气/路线，对外仅暴露脱敏片区）。"""
import argparse
import datetime as dt
import json
import math
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dudu_core.paths import BEIJING, atomic_json, read_json, state_dir  # noqa: E402
from plugins.common import MAX_HTTP_BYTES, PluginError, _NoRedirect, load_plugin_config  # noqa: E402
from plugins.web_search import run_search  # noqa: E402

AMAP_BASE = "https://restapi.amap.com"
_LOCATION_CACHE_TTL = 600.0
_KEY_QS_RE = re.compile(r"([?&]key=)[^&\s\"']+", flags=re.I)

# 国务院官方 2026–2027 法定节假日与调休补班表
_HOLIDAY_RANGES = (
    ("2026-01-01", "2026-01-03", "元旦"),
    ("2026-02-15", "2026-02-23", "春节"),
    ("2026-04-04", "2026-04-06", "清明节"),
    ("2026-05-01", "2026-05-05", "劳动节"),
    ("2026-06-19", "2026-06-21", "端午节"),
    ("2026-09-25", "2026-09-27", "中秋节"),
    ("2026-10-01", "2026-10-07", "国庆节"),
    ("2027-01-01", "2027-01-03", "元旦"),
    ("2027-02-05", "2027-02-13", "春节"),
    ("2027-04-03", "2027-04-05", "清明节"),
    ("2027-05-01", "2027-05-05", "劳动节"),
    ("2027-06-09", "2027-06-09", "端午节"),
    ("2027-09-15", "2027-09-15", "中秋节"),
    ("2027-10-01", "2027-10-07", "国庆节"),
)
_COMP_WORKDAYS = frozenset({
    "2026-01-04", "2026-02-14", "2026-02-28", "2026-05-09", "2026-09-20", "2026-10-10",
    "2027-01-31", "2027-02-14", "2027-05-08", "2027-09-26", "2027-10-09",
})
_WEEKDAYS_ZH = ("周一", "周二", "周三", "周四", "周五", "周六", "周日")


def _scrub_key(text, key=""):
    out = _KEY_QS_RE.sub(r"\1[已脱敏]", str(text or ""))
    if key:
        out = out.replace(key, "[已脱敏]")
    return out


def _clean_str(val):
    if isinstance(val, list):
        val = val[0] if val else ""
    return str(val or "").strip() if val not in (None, False) else ""


def _resolve_amap_key(cfg):
    amap = cfg.get("amap") or {}
    kfile = str(amap.get("api_key_file") or "").strip()
    if kfile:
        p = Path(kfile).expanduser()
        try:
            key = p.read_text(encoding="utf-8").strip()
            if key:
                return key
        except OSError:
            pass
    env_name = str(amap.get("api_key_env") or "AMAP_API_KEY").strip()
    return str(os.environ.get(env_name) or "").strip()


def _amap_get(path, params, *, cfg, timeout=10.0):
    key = _resolve_amap_key(cfg)
    if not key:
        raise PluginError("尚未配置高德 Web 服务 API Key（amap.api_key_file 或 AMAP_API_KEY）")
    qs = urllib.parse.urlencode({**{k: v for k, v in (params or {}).items() if v not in (None, "")}, "key": key})
    url = f"{AMAP_BASE}{path}?{qs}"
    proxy = str(cfg.get("proxy") or "").strip()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}), _NoRedirect()) if proxy else urllib.request.build_opener(_NoRedirect())
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "dudu-core-life-lbs/1.0"})
    try:
        with opener.open(req, timeout=float(timeout)) as resp:
            data = json.loads(resp.read(MAX_HTTP_BYTES).decode("utf-8", errors="replace"))
    except (OSError, urllib.error.URLError, TimeoutError, ValueError) as exc:
        raise PluginError(f"高德接口请求失败：{_scrub_key(exc, key)}") from None
    ok = str(data.get("status") or "") == "1" or str(data.get("errcode") or "") == "0"
    if not ok:
        info = _scrub_key(data.get("info") or data.get("errmsg") or "未知错误", key)
        code = str(data.get("infocode") or data.get("errcode") or "").strip()
        raise PluginError(f"高德接口返回异常（{code or 'ERR'}）：{info}")
    return data


def _out_of_china(lng, lat):
    return not (72.004 <= lng <= 137.8347 and 0.8293 <= lat <= 55.8271)


def _wgs84_to_gcj02(lng, lat):
    if _out_of_china(lng, lat):
        return lng, lat
    a, ee = 6378245.0, 0.00669342162296594323
    x, y = lng - 105.0, lat - 35.0
    dlat = (-100.0 + 2.0 * x + 3.0 * y + 0.2 * y * y + 0.1 * x * y + 0.2 * math.sqrt(abs(x))
            + (20.0 * math.sin(6.0 * x * math.pi) + 20.0 * math.sin(2.0 * x * math.pi)) * 2.0 / 3.0
            + (20.0 * math.sin(y * math.pi) + 40.0 * math.sin(y / 3.0 * math.pi)) * 2.0 / 3.0
            + (160.0 * math.sin(y / 12.0 * math.pi) + 320 * math.sin(y * math.pi / 30.0)) * 2.0 / 3.0)
    dlng = (300.0 + x + 2.0 * y + 0.1 * x * x + 0.1 * x * y + 0.1 * math.sqrt(abs(x))
            + (20.0 * math.sin(6.0 * x * math.pi) + 20.0 * math.sin(2.0 * x * math.pi)) * 2.0 / 3.0
            + (20.0 * math.sin(x * math.pi) + 40.0 * math.sin(x / 3.0 * math.pi)) * 2.0 / 3.0
            + (150.0 * math.sin(x / 12.0 * math.pi) + 300.0 * math.sin(x / 30.0 * math.pi)) * 2.0 / 3.0)
    rad = lat / 180.0 * math.pi
    magic = 1 - ee * math.sin(rad) ** 2
    sqrt_m = math.sqrt(magic)
    dlat = (dlat * 180.0) / ((a * (1 - ee)) / (magic * sqrt_m) * math.pi)
    dlng = (dlng * 180.0) / (a / sqrt_m * math.cos(rad) * math.pi)
    return lng + dlng, lat + dlat


def _rect_center(rect_text):
    parts = [p.strip() for p in _clean_str(rect_text).split(";") if "," in p]
    if len(parts) != 2:
        return ""
    try:
        lng1, lat1 = (float(x) for x in parts[0].split(",", 1))
        lng2, lat2 = (float(x) for x in parts[1].split(",", 1))
        return f"{(lng1 + lng2) / 2.0:.6f},{(lat1 + lat2) / 2.0:.6f}"
    except ValueError:
        return ""


def _helper_location(cfg, *, cache_path=None):
    cfile = cache_path or (state_dir() / "cache" / "location_cache.json")
    now = time.time()
    cached = read_json(cfile, {})
    if isinstance(cached, dict) and cached.get("coords") and (now - float(cached.get("ts") or 0)) < _LOCATION_CACHE_TTL:
        return cached["coords"], "gps_cache"

    lcfg = cfg.get("location") or {}
    hbin = str(lcfg.get("helper_bin") or "").strip()
    cand = Path(hbin).expanduser() if hbin else (state_dir() / "bin" / "dudu-locate")
    if not (cand.is_file() and os.access(cand, os.X_OK)):
        return "", ""
    try:
        proc = subprocess.run([str(cand)], capture_output=True, text=True, timeout=5)
        if proc.returncode != 0 or not proc.stdout.strip():
            return "", ""
        obj = json.loads(proc.stdout.strip().splitlines()[-1])
        if not obj.get("ok"):
            return "", ""
        lng, lat = _wgs84_to_gcj02(float(obj["lng"]), float(obj["lat"]))
        coords = f"{lng:.6f},{lat:.6f}"
        atomic_json(cfile, {"coords": coords, "ts": now, "source": "corelocation"}, mode=0o600)
        return coords, "corelocation"
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError):
        return "", ""


def _resolve_exact_coords(cfg, *, cache_path=None):
    """内部获取精确 GCJ-02 坐标（CoreLocation → default_coords → IP 定位 → default_city）。绝不直接对外部暴露。"""
    lcfg = cfg.get("location") or {}
    if str(lcfg.get("mode") or "blurred").strip() == "disabled":
        raise PluginError("当前已禁用本机定位（location.mode=disabled），请显式指定城市或地址")
    coords, src = _helper_location(cfg, cache_path=cache_path)
    if coords:
        return {"coords": coords, "source": src, "ip_meta": {}}

    dcoords = str(lcfg.get("default_coords") or "").strip()
    if dcoords and "," in dcoords:
        return {"coords": dcoords, "source": "default_coords", "ip_meta": {}}

    ip_error = None
    try:
        ip_data = _amap_get("/v3/ip", {}, cfg=cfg)
        c = _rect_center(ip_data.get("rectangle"))
        if c:
            return {
                "coords": c,
                "source": "amap_ip",
                "ip_meta": {
                    "province": _clean_str(ip_data.get("province")),
                    "city": _clean_str(ip_data.get("city")),
                    "adcode": _clean_str(ip_data.get("adcode")),
                },
            }
    except PluginError as exc:
        ip_error = exc

    dcity = str(lcfg.get("default_city") or "").strip()
    if dcity:
        geo = _geocode_one(dcity, cfg=cfg)
        return {"coords": geo["location"], "source": "default_city", "ip_meta": {"city": dcity, "adcode": geo.get("adcode") or ""}}
    if ip_error is not None:
        raise ip_error
    raise PluginError("未能定位当前城市（GPS 未授权且 IP 定位未返回坐标），请提供城市或地址")


def _regeo_area(coords, *, cfg):
    data = _amap_get("/v3/geocode/regeo", {"location": coords, "extensions": "base", "radius": "1000"}, cfg=cfg)
    regeo = data.get("regeocode") or {}
    comp = regeo.get("addressComponent") or {}
    province = _clean_str(comp.get("province"))
    city = _clean_str(comp.get("city")) or province
    district = _clean_str(comp.get("district"))
    township = _clean_str(comp.get("township"))
    areas = []
    for ba in (comp.get("businessAreas") or ()):
        if isinstance(ba, dict) and _clean_str(ba.get("name")):
            areas.append(_clean_str(ba.get("name")))
    return {
        "province": province,
        "city": city,
        "district": district,
        "township": township,
        "business_areas": areas[:2],
        "adcode": _clean_str(comp.get("adcode")),
        "citycode": _clean_str(comp.get("citycode")),
    }


def _geocode_one(address, *, city="", cfg=None):
    data = _amap_get("/v3/geocode/geo", {"address": address, "city": city or ""}, cfg=cfg)
    geos = data.get("geocodes") or []
    if not geos or not _clean_str(geos[0].get("location")):
        raise PluginError(f"未能解析地点坐标：{address}")
    g = geos[0]
    return {
        "location": _clean_str(g.get("location")),
        "city": _clean_str(g.get("city")) or _clean_str(g.get("province")),
        "district": _clean_str(g.get("district")),
        "adcode": _clean_str(g.get("adcode")),
        "citycode": _clean_str(g.get("citycode")),
        "formatted": _clean_str(g.get("formatted_address")) or address,
    }


def _format_dist(meters_raw):
    try:
        m = int(float(str(meters_raw)))
    except (TypeError, ValueError):
        return ""
    return f"{m}m" if m < 1000 else f"{m / 1000.0:.1f}km"


def action_location(args, *, cfg):
    loc = _resolve_exact_coords(cfg)
    area = _regeo_area(loc["coords"], cfg=cfg)
    mode = str((cfg.get("location") or {}).get("mode") or "blurred").strip()
    source_map = {
        "corelocation": "GPS精确内部定位（对外已脱敏）",
        "gps_cache": "GPS精确内部定位（对外已脱敏）",
        "amap_ip": "IP城市级定位（未获本机GPS权限，约城市/区级精度）",
        "default_coords": "默认配置位置（对外已脱敏）",
        "default_city": "默认配置城市",
    }
    region_parts = []
    for p in (area["province"], area["city"], area["district"], area["township"]):
        if p and p not in region_parts:
            region_parts.append(p)
    out = {
        "ok": True,
        "action": "location",
        "mode": mode,
        "source": source_map.get(loc["source"], loc["source"]),
        "city": area["city"],
        "district": area["district"],
        "business_areas": area["business_areas"],
        "blurred_area": "".join(region_parts) + (f"（{'/'.join(area['business_areas'])}商圈附近）" if area["business_areas"] else ""),
    }
    if mode == "exact":
        out["coords"] = loc["coords"]
    text = (
        f"当前大致位置：{out['blurred_area'] or area['city']}\n"
        f"定位方式：{out['source']}"
    )
    if mode == "exact":
        text += f"\n坐标：{out['coords']}"
    return out, text


def action_around(args, *, cfg):
    kw = str(args.keyword or "").strip() or ("美食" if not str(args.types or "").strip() else "")
    types = str(args.types or "").strip()
    radius = max(100, min(50000, int(args.radius or 3000)))
    limit = max(1, min(15, int(args.limit or 6)))
    city = str(args.city or "").strip()
    address = str(args.address or "").strip()

    if address:
        geo = _geocode_one(address, city=city, cfg=cfg)
        data = _amap_get("/v3/place/around", {
            "location": geo["location"], "keywords": kw, "types": types,
            "radius": str(radius), "sortrule": "distance", "offset": str(limit), "page": "1", "extensions": "all",
        }, cfg=cfg)
        scope_label = f"{city + ' ' if city else ''}{address} 附近 {radius}m"
    elif city:
        data = _amap_get("/v3/place/text", {
            "keywords": kw, "types": types, "city": city, "citylimit": "true",
            "offset": str(limit), "page": "1", "extensions": "all",
        }, cfg=cfg)
        scope_label = f"{city}"
    else:
        loc = _resolve_exact_coords(cfg)
        data = _amap_get("/v3/place/around", {
            "location": loc["coords"], "keywords": kw, "types": types,
            "radius": str(radius), "sortrule": "distance", "offset": str(limit), "page": "1", "extensions": "all",
        }, cfg=cfg)
        scope_label = f"当前位置附近 {radius}m" + ("（当前按IP定位，精度约城市/区级）" if loc["source"] == "amap_ip" else "（精确位置已内部计算）")

    pois = []
    for p in (data.get("pois") or [])[:limit]:
        biz = p.get("biz_ext") or {}
        pois.append({
            "name": _clean_str(p.get("name")),
            "type": _clean_str(p.get("type")).split(";")[0],
            "distance": _format_dist(p.get("distance")),
            "district": _clean_str(p.get("adname")),
            "business_area": _clean_str(p.get("business_area")),
            "address": _clean_str(p.get("address")),
            "rating": _clean_str(biz.get("rating")),
            "cost": _clean_str(biz.get("cost")),
            "tel": _clean_str(p.get("tel")),
        })

    out = {"ok": True, "action": "around", "keyword": kw or types, "scope": scope_label, "count": len(pois), "pois": pois}
    if not pois:
        return out, f"在「{scope_label}」未搜到「{kw or types}」相关门店或地点。"
    lines = [f"「{kw or types}」查询结果（范围：{scope_label}，共 {len(pois)} 条）："]
    for idx, p in enumerate(pois, 1):
        meta = [x for x in (p["distance"] and f"距约{p['distance']}", p["district"], p["business_area"],
                            p["rating"] and f"评分{p['rating']}", p["cost"] and f"人均¥{p['cost']}") if x]
        lines.append(f"{idx}. {p['name']}" + (f"（{'｜'.join(meta)}）" if meta else "") + f"\n   地址：{p['address'] or '暂无'}")
    return out, "\n".join(lines)


def action_weather(args, *, cfg):
    city_in = str(args.city or "").strip()
    if city_in:
        adcode, city_label = "", city_in
        dist = _amap_get("/v3/config/district", {"keywords": city_in, "subdistrict": "0"}, cfg=cfg)
        dlist = dist.get("districts") or []
        if dlist and _clean_str(dlist[0].get("adcode")):
            adcode = _clean_str(dlist[0].get("adcode"))
            city_label = _clean_str(dlist[0].get("name")) or city_in
        else:
            geo = _geocode_one(city_in, cfg=cfg)
            adcode, city_label = geo["adcode"], geo["city"] or city_in
    else:
        loc = _resolve_exact_coords(cfg)
        area = _regeo_area(loc["coords"], cfg=cfg)
        adcode = area["adcode"] or _clean_str(loc["ip_meta"].get("adcode"))
        city_label = f"{area['city']}{area['district']}" if area["district"] and area["district"] != area["city"] else (area["city"] or "当前城市")
        if not adcode:
            raise PluginError("未能解析当前位置对应的城市编码，请直接指定 --city 城市名")

    live_d = _amap_get("/v3/weather/weatherInfo", {"city": adcode, "extensions": "base"}, cfg=cfg)
    all_d = _amap_get("/v3/weather/weatherInfo", {"city": adcode, "extensions": "all"}, cfg=cfg)
    lives = (live_d.get("lives") or [{}])[0]
    casts = ((all_d.get("forecasts") or [{}])[0]).get("casts") or []

    out = {"ok": True, "action": "weather", "city": _clean_str(lives.get("city")) or city_label, "live": lives, "forecasts": casts[:4]}
    lines = [
        f"{out['city']}天气（发布于 {_clean_str(lives.get('reporttime')) or '最新'}）：",
        f"- 实况：{_clean_str(lives.get('weather'))}，{_clean_str(lives.get('temperature'))}℃，{_clean_str(lives.get('winddirection'))}风 {_clean_str(lives.get('windpower'))}级，湿度 {_clean_str(lives.get('humidity'))}%",
    ]
    for c in casts[:3]:
        lines.append(
            f"- {_clean_str(c.get('date'))}：白天{_clean_str(c.get('dayweather'))} {_clean_str(c.get('daytemp'))}℃ / 夜间{_clean_str(c.get('nightweather'))} {_clean_str(c.get('nighttemp'))}℃"
        )
    return out, "\n".join(lines)


def _format_dur(sec_raw):
    try:
        m = max(1, round(float(str(sec_raw)) / 60.0))
    except (TypeError, ValueError):
        return ""
    return f"{m}分钟" if m < 60 else f"{m // 60}小时{m % 60}分钟"


def action_route(args, *, cfg):
    to_addr = str(args.to or "").strip()
    if not to_addr:
        raise PluginError("查路线必须指定终点（--to 目的地）")
    mode = str(args.mode or "transit").strip().lower()
    if mode not in ("transit", "driving", "walking", "bicycling"):
        raise PluginError("出行方式仅支持：transit（公交地铁）、driving（驾车）、walking（步行）、bicycling（骑行）")
    city_hint = str(args.city or "").strip()
    from_addr = str(args.from_addr or "").strip()

    if from_addr:
        orig_geo = _geocode_one(from_addr, city=city_hint, cfg=cfg)
        origin_coords, origin_label = orig_geo["location"], from_addr
        city_hint = city_hint or orig_geo["city"] or orig_geo["citycode"]
        orig_citycode = orig_geo["citycode"]
    else:
        loc = _resolve_exact_coords(cfg)
        area = _regeo_area(loc["coords"], cfg=cfg)
        origin_coords, origin_label = loc["coords"], f"当前位置（{area['city']}{area['district']}片区，精确起点已脱敏）"
        city_hint = city_hint or area["city"] or area["citycode"]
        orig_citycode = area["citycode"]

    dest_geo = _geocode_one(to_addr, city=city_hint, cfg=cfg)
    dest_coords = dest_geo["location"]

    if mode == "walking":
        d = _amap_get("/v3/direction/walking", {"origin": origin_coords, "destination": dest_coords}, cfg=cfg)
        path = ((d.get("route") or {}).get("paths") or [{}])[0]
        steps = [_clean_str(s.get("instruction")) for s in (path.get("steps") or [])[:5] if _clean_str(s.get("instruction"))]
        summary = {"distance": _format_dist(path.get("distance")), "duration": _format_dur(path.get("duration")), "steps": steps}
    elif mode == "driving":
        d = _amap_get("/v3/direction/driving", {"origin": origin_coords, "destination": dest_coords, "strategy": "0"}, cfg=cfg)
        path = ((d.get("route") or {}).get("paths") or [{}])[0]
        steps = [_clean_str(s.get("instruction")) for s in (path.get("steps") or [])[:5] if _clean_str(s.get("instruction"))]
        summary = {"distance": _format_dist(path.get("distance")), "duration": _format_dur(path.get("duration")),
                   "tolls": _clean_str(path.get("tolls")), "steps": steps}
    elif mode == "bicycling":
        d = _amap_get("/v4/direction/bicycling", {"origin": origin_coords, "destination": dest_coords}, cfg=cfg)
        path = ((d.get("data") or {}).get("paths") or [{}])[0]
        steps = [_clean_str(s.get("instruction")) for s in (path.get("steps") or [])[:5] if _clean_str(s.get("instruction"))]
        summary = {"distance": _format_dist(path.get("distance")), "duration": _format_dur(path.get("duration")), "steps": steps}
    else:
        city_code = orig_citycode or dest_geo["citycode"] or city_hint
        city_d = dest_geo["citycode"] or city_code
        d = _amap_get("/v3/direction/transit/integrated", {
            "origin": origin_coords, "destination": dest_coords, "city": city_code, "cityd": city_d, "strategy": "0",
        }, cfg=cfg)
        route = d.get("route") or {}
        tr = (route.get("transits") or [{}])[0]
        segs = []
        for sg in (tr.get("segments") or []):
            lines_bus = ((sg.get("bus") or {}).get("buslines") or [])
            if lines_bus:
                segs.append(_clean_str(lines_bus[0].get("name")))
            elif ((sg.get("walking") or {}).get("distance")):
                wd = _format_dist((sg.get("walking") or {}).get("distance"))
                if wd:
                    segs.append(f"步行{wd}")
        summary = {
            "distance": _format_dist(tr.get("distance") or route.get("distance")),
            "duration": _format_dur(tr.get("duration")),
            "cost": _clean_str(tr.get("cost")),
            "taxi_cost": _clean_str(route.get("taxi_cost")),
            "steps": [s for s in segs if s][:6],
        }

    out = {"ok": True, "action": "route", "mode": mode, "from": origin_label, "to": to_addr, "summary": summary}
    mode_zh = {"transit": "公交地铁", "driving": "驾车", "walking": "步行", "bicycling": "骑行"}[mode]
    head = f"{mode_zh}路线（{origin_label} → {to_addr}）：约 {summary.get('distance') or '未知'}，预计 {summary.get('duration') or '未知'}"
    extra = []
    if summary.get("cost"):
        extra.append(f"票价约{summary['cost']}元")
    if summary.get("taxi_cost"):
        extra.append(f"打车约{summary['taxi_cost']}元")
    if summary.get("tolls") and summary["tolls"] != "0":
        extra.append(f"过路费约{summary['tolls']}元")
    lines = [head + (f"（{'｜'.join(extra)}）" if extra else "")]
    for idx, st in enumerate(summary.get("steps") or (), 1):
        lines.append(f"{idx}. {st}")
    return out, "\n".join(lines)


def _expand_holidays():
    hmap = {}
    for s_str, e_str, name in _HOLIDAY_RANGES:
        cur = dt.date.fromisoformat(s_str)
        end = dt.date.fromisoformat(e_str)
        while cur <= end:
            hmap[cur.isoformat()] = name
            cur += dt.timedelta(days=1)
    return hmap


def action_calendar(args, *, cfg=None):
    raw_date = str(args.date or "").strip()
    target = dt.date.fromisoformat(raw_date) if raw_date else dt.datetime.now(BEIJING).date()
    dstr = target.isoformat()
    hmap = _expand_holidays()
    wd = _WEEKDAYS_ZH[target.weekday()]

    if dstr in hmap:
        day_type = f"法定节假日（{hmap[dstr]}）"
    elif dstr in _COMP_WORKDAYS:
        day_type = "调休补班工作日"
    elif target.weekday() >= 5:
        day_type = "周末休息日"
    else:
        day_type = "正常工作日"

    nxt = None
    for s_str, e_str, name in _HOLIDAY_RANGES:
        sd = dt.date.fromisoformat(s_str)
        ed = dt.date.fromisoformat(e_str)
        if sd > target:
            nxt = {"name": name, "start": s_str, "end": e_str, "days_until": (sd - target).days, "total_days": (ed - sd).days + 1}
            break

    out = {"ok": True, "action": "calendar", "date": dstr, "weekday": wd, "status": day_type, "next_holiday": nxt}
    text = f"日期：{dstr}（{wd}）｜日历属性：{day_type}"
    if nxt:
        text += f"\n下一个法定节假日：{nxt['name']}（{nxt['start']} 至 {nxt['end']}，放假 {nxt['total_days']} 天，还有 {nxt['days_until']} 天）"
    return out, text


def action_drama(args, *, cfg=None):
    genre = str(args.genre or "").strip()
    q_extra = str(args.query or "").strip()
    limit = max(1, min(8, int(args.limit or 6)))
    query = " ".join(p for p in ("红果短剧", "热门 排行榜 推荐", genre, q_extra) if p)
    res = run_search(query, limit=limit)
    out = {"ok": True, "action": "drama", **res}
    if not res["results"]:
        return out, f"暂未搜到「{query}」的公开红果短剧榜单结果。"
    lines = [f"红果短剧公开推荐检索（关键词：{query}，引擎：{res['engine']}）："]
    for idx, r in enumerate(res["results"], 1):
        lines.append(f"{idx}. {r['title']}\n   摘要：{r['snippet'] or '暂无'}\n   链接：{r['url']}")
    return out, "\n".join(lines)


def action_brand_deals(args, *, cfg=None):
    brand = str(args.brand or args.keyword or "").strip() or "瑞幸咖啡 麦当劳 肯德基"
    q_extra = str(args.query or "").strip()
    limit = max(1, min(8, int(args.limit or 6)))
    query = " ".join(p for p in (brand, "新品 优惠 推荐 测评", q_extra) if p)
    res = run_search(query, limit=limit)
    out = {"ok": True, "action": "brand-deals", "brand": brand, **res}
    if not res["results"]:
        return out, f"暂未搜到「{brand}」的最新公开新品或优惠资讯（查附近门店请用 `--action around --keyword {brand}`）。"
    lines = [f"「{brand}」公开新品/优惠资讯（引擎：{res['engine']}；查附近门店用 `--action around --keyword {brand}`）："]
    for idx, r in enumerate(res["results"], 1):
        lines.append(f"{idx}. {r['title']}\n   摘要：{r['snippet'] or '暂无'}\n   链接：{r['url']}")
    return out, "\n".join(lines)


def action_express(args, *, cfg):
    num = str(args.number or "").strip()
    if not num:
        raise PluginError("查快递请提供运单号（--number 运单号）")
    ecfg = cfg.get("express") or {}
    if not (isinstance(ecfg, dict) and (ecfg.get("api_key_file") or ecfg.get("api_key_env") or (cfg.get("mcp_servers") or {}).get("express"))):
        raise PluginError("当前尚未配置快递查询 API Key（如快递100/阿里云快递接口）或 express MCP，无法直查实时物流轨迹；请提示群友需管理员补齐快递接口密钥后再查。")
    raise PluginError("已检测到快递配置字段，请通过对应 `mcp-bridge --server express` 调用。")


_ACTIONS = {
    "location": action_location,
    "around": action_around,
    "weather": action_weather,
    "route": action_route,
    "calendar": action_calendar,
    "drama": action_drama,
    "brand-deals": action_brand_deals,
    "express": action_express,
}


def build_parser():
    p = argparse.ArgumentParser(description="dudu-core 脱敏定位与高德生活服务只读插件", allow_abbrev=False)
    p.add_argument("--action", "-a", required=True, choices=sorted(_ACTIONS.keys()), help="查询动作")
    p.add_argument("--keyword", "-k", default="", help="周边搜索关键词（如 瑞幸咖啡/麦当劳/肯德基/火锅）")
    p.add_argument("--types", default="", help="高德 POI 分类码（可选）")
    p.add_argument("--city", "-c", default="", help="指定城市（不传则自动使用当前位置）")
    p.add_argument("--address", default="", help="指定锚点地址（如某写字楼/地铁站）")
    p.add_argument("--radius", type=int, default=3000, help="周边半径（米，默认 3000）")
    p.add_argument("--limit", "-n", type=int, default=6, help="返回条数")
    p.add_argument("--from", dest="from_addr", default="", help="路线起点（不传默认当前位置）")
    p.add_argument("--to", default="", help="路线终点")
    p.add_argument("--mode", default="transit", help="出行方式（transit|driving|walking|bicycling）")
    p.add_argument("--date", default="", help="日历查询日期（YYYY-MM-DD）")
    p.add_argument("--genre", default="", help="红果短剧题材（如 甜宠/逆袭/悬疑/古装）")
    p.add_argument("--brand", default="", help="品牌名（如 瑞幸咖啡/麦当劳/肯德基）")
    p.add_argument("--query", "-q", default="", help="补充检索关键词")
    p.add_argument("--number", default="", help="快递单号")
    p.add_argument("--company", default="", help="快递公司编码（可选）")
    p.add_argument("--config", default=None, help="自定义 config.json 路径（测试用）")
    p.add_argument("--json", action="store_true", dest="as_json", help="输出 JSON")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    cfg = load_plugin_config(args.config)
    try:
        out, text = _ACTIONS[args.action](args, cfg=cfg)
    except Exception as exc:
        print(_scrub_key(f"生活服务查询失败：{exc}"), file=sys.stderr)
        return 1
    if args.as_json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(text[:4000])
    return 0


if __name__ == "__main__":
    sys.exit(main())
