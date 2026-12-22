#!/usr/bin/env python3
"""通用只读 MCP 桥接插件（支持 stdio 与 Streamable HTTP 传输、工具白名单及密钥隔离注入）。"""
import argparse
import json
import os
import re
import select
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plugins.common import MAX_HTTP_BYTES, PluginError, _NoRedirect, load_plugin_config, scrub_text  # noqa: E402

PROTOCOL_VERSION = "2024-11-05"
_URL_KEY_RE = re.compile(r"([?&](?:key|api_key|apikey|token)=)[^&\s\"']+", re.I)


def _scrub_secret(text, secret=""):
    return _URL_KEY_RE.sub(r"\1[已脱敏]", scrub_text(text, secret))


def _resolve_server_key(scfg):
    kfile = str(scfg.get("api_key_file") or "").strip()
    if kfile:
        try:
            val = Path(kfile).expanduser().read_text(encoding="utf-8").strip()
            if val:
                return val
        except OSError:
            pass
    kenv = str(scfg.get("api_key_env") or "").strip()
    return str(os.environ.get(kenv) or "").strip() if kenv else ""


def _parse_sse_or_json(raw_bytes, target_id=None):
    text = raw_bytes.decode("utf-8", errors="replace").strip()
    if not text:
        return {}
    if text.startswith("{") or text.startswith("["):
        return json.loads(text)
    msgs = []
    data_lines = []
    for line in text.splitlines():
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip())
        elif not line.strip() and data_lines:
            chunk = "\n".join(data_lines).strip()
            data_lines = []
            if chunk:
                try:
                    msgs.append(json.loads(chunk))
                except ValueError:
                    pass
    if data_lines:
        chunk = "\n".join(data_lines).strip()
        if chunk:
            try:
                msgs.append(json.loads(chunk))
            except ValueError:
                pass
    if target_id is not None:
        for m in msgs:
            if isinstance(m, dict) and m.get("id") == target_id:
                return m
    return msgs[-1] if msgs else {}


class _StdioMCP:
    def __init__(self, scfg, *, timeout=35.0):
        self.scfg = scfg
        self.timeout = float(scfg.get("timeout_seconds") or timeout or 35.0)
        self.secret = _resolve_server_key(scfg)
        self.proc = None

    def __enter__(self):
        cmd = [str(x) for x in (self.scfg.get("command") or ())]
        if not cmd:
            raise PluginError("stdio MCP 缺少 command 配置")
        env = dict(os.environ)
        for k, v in (self.scfg.get("env") or {}).items():
            env[str(k)] = str(v)
        kenv = str(self.scfg.get("api_key_env") or "").strip()
        if self.secret and kenv:
            env[kenv] = self.secret
        cwd = str(self.scfg.get("cwd") or "").strip() or None
        self.proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            cwd=cwd, env=env, bufsize=0,
        )
        return self

    def __exit__(self, *args):
        if self.proc is not None:
            for s in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
                try:
                    if s:
                        s.close()
                except OSError:
                    pass
            try:
                self.proc.terminate()
                self.proc.wait(timeout=2)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass

    def _send(self, obj):
        assert self.proc and self.proc.stdin
        line = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
        self.proc.stdin.write(line)
        self.proc.stdin.flush()

    def _read_until_id(self, req_id):
        assert self.proc and self.proc.stdout
        fd = self.proc.stdout.fileno()
        deadline = time.monotonic() + self.timeout
        buf = b""
        while time.monotonic() < deadline:
            rem = max(0.05, deadline - time.monotonic())
            rlist, _, _ = select.select([fd], [], [], rem)
            if not rlist:
                continue
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                txt = line.decode("utf-8", errors="replace").strip()
                if not txt or not txt.startswith("{"):
                    continue
                try:
                    msg = json.loads(txt)
                except ValueError:
                    continue
                if isinstance(msg, dict) and msg.get("id") == req_id:
                    return msg
        stderr_hint = ""
        try:
            if self.proc.poll() is not None and self.proc.stderr:
                stderr_hint = scrub_text(self.proc.stderr.read().decode("utf-8", errors="replace"), self.secret, limit=240)
        except Exception:
            pass
        raise PluginError(f"stdio MCP 响应超时或进程提前退出" + (f"：{stderr_hint}" if stderr_hint else ""))

    def request(self, req_id, method, params=None):
        self._send({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}})
        resp = self._read_until_id(req_id)
        if "error" in resp and resp["error"]:
            raise PluginError(f"MCP 错误：{scrub_text(json.dumps(resp['error'], ensure_ascii=False), self.secret)}")
        return resp.get("result") or {}

    def notify(self, method, params=None):
        self._send({"jsonrpc": "2.0", "method": method, **({"params": params} if params is not None else {})})


class _HttpMCP:
    def __init__(self, scfg, *, cfg=None, timeout=30.0):
        self.scfg = scfg
        self.url = str(scfg.get("url") or "").strip()
        if not self.url:
            raise PluginError("http MCP 缺少 url 配置")
        self.timeout = float(scfg.get("timeout_seconds") or timeout or 30.0)
        self.secret = _resolve_server_key(scfg)
        self.session_id = ""
        proxy = str((cfg or {}).get("proxy") or "").strip()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}), _NoRedirect()) if proxy else urllib.request.build_opener(_NoRedirect())

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def _post(self, payload, expect_id=None):
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "User-Agent": "dudu-core-mcp-bridge/1.0",
        }
        for k, v in (self.scfg.get("headers") or {}).items():
            headers[str(k)] = str(v)
        if self.secret:
            hname = str(self.scfg.get("auth_header") or "Authorization").strip()
            prefix = "Bearer " if "auth_prefix" not in self.scfg else str(self.scfg.get("auth_prefix") or "")
            headers[hname] = f"{prefix}{self.secret}"
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        req = urllib.request.Request(
            self.url, data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers=headers, method="POST",
        )
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                sid = resp.headers.get("Mcp-Session-Id") or resp.headers.get("mcp-session-id")
                if sid:
                    self.session_id = sid.strip()
                raw = resp.read(MAX_HTTP_BYTES)
        except urllib.error.HTTPError as exc:
            body = ""
            try:
                body = exc.read(512).decode("utf-8", errors="replace")
            except Exception:
                pass
            if expect_id is None and exc.code in (202, 204):
                return {}
            raise PluginError(f"HTTP MCP 请求失败（{exc.code}）：{_scrub_secret(body or exc.reason, self.secret)}") from None
        except (OSError, urllib.error.URLError, TimeoutError) as exc:
            raise PluginError(f"HTTP MCP 连接失败：{_scrub_secret(exc, self.secret)}") from None
        if expect_id is None or not raw.strip():
            return {}
        return _parse_sse_or_json(raw, target_id=expect_id)

    def request(self, req_id, method, params=None):
        resp = self._post({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}, expect_id=req_id)
        if isinstance(resp, dict) and resp.get("error"):
            raise PluginError(f"MCP 错误：{_scrub_secret(json.dumps(resp['error'], ensure_ascii=False), self.secret)}")
        return (resp.get("result") or {}) if isinstance(resp, dict) else {}

    def notify(self, method, params=None):
        try:
            self._post({"jsonrpc": "2.0", "method": method, **({"params": params} if params is not None else {})}, expect_id=None)
        except PluginError:
            pass


def _open_client(scfg, *, cfg=None):
    tr = str(scfg.get("transport") or "").strip().lower()
    if tr == "stdio":
        return _StdioMCP(scfg)
    if tr == "http":
        return _HttpMCP(scfg, cfg=cfg)
    raise PluginError(f"不支持的 MCP 传输类型：{tr}")


def _handshake(client):
    client.request(1, "initialize", {
        "protocolVersion": PROTOCOL_VERSION,
        "capabilities": {},
        "clientInfo": {"name": "dudu-core", "version": "0.1.0"},
    })
    client.notify("notifications/initialized", {})


def _format_tool_schema(tool):
    schema = tool.get("inputSchema") or {}
    props = schema.get("properties") or {}
    req = set(schema.get("required") or ())
    args_desc = []
    for k, v in props.items():
        typ = (v.get("type") if isinstance(v, dict) else "") or "any"
        mark = "*" if k in req else ""
        args_desc.append(f"{k}{mark}:{typ}")
    return f"{tool.get('name')}({', '.join(args_desc)})" + (f" - {str(tool.get('description') or '').strip().splitlines()[0][:80]}" if tool.get("description") else "")


def _format_call_result(res):
    if isinstance(res, dict) and isinstance(res.get("content"), list):
        parts = []
        for item in res["content"]:
            if not isinstance(item, dict):
                continue
            if item.get("type") == "text":
                parts.append(str(item.get("text") or "").strip())
            else:
                parts.append(json.dumps(item, ensure_ascii=False))
        txt = "\n".join(p for p in parts if p)
        if txt:
            return ("（工具返回错误标记）\n" + txt) if res.get("isError") else txt
    return json.dumps(res, ensure_ascii=False, indent=2)


def run_mcp(*, server, list_tools=False, tool_name="", tool_args="{}", cfg=None):
    servers = (cfg or {}).get("mcp_servers") or {}
    if server not in servers or not isinstance(servers[server], dict):
        avail = ", ".join(sorted(servers.keys())) or "无"
        raise PluginError(f"未在 mcp_servers 中配置服务「{server}」（当前已配置：{avail}）")
    scfg = servers[server]
    allowed = {str(x).strip() for x in (scfg.get("allowed_tools") or ()) if str(x).strip()}
    if not list_tools and not tool_name:
        raise PluginError("请指定 --list 或 --tool <工具名>")

    if tool_name and allowed and tool_name not in allowed:
        raise PluginError(f"MCP 服务「{server}」未授权调用工具「{tool_name}」")

    parsed_args = {}
    if not list_tools:
        try:
            parsed_args = json.loads(str(tool_args or "{}").strip() or "{}")
            if not isinstance(parsed_args, dict):
                raise ValueError("参数须为 JSON 对象")
        except ValueError as exc:
            raise PluginError(f"--args 必须是合法 JSON 对象：{exc}") from None

    with _open_client(scfg, cfg=cfg) as client:
        _handshake(client)
        if list_tools:
            res = client.request(2, "tools/list", {})
            tools = res.get("tools") or []
            if allowed:
                tools = [t for t in tools if isinstance(t, dict) and t.get("name") in allowed]
            out = {"ok": True, "server": server, "count": len(tools), "tools": tools}
            lines = [f"MCP 服务「{server}」可用工具（共 {len(tools)} 个）："]
            lines.extend(f"- {_format_tool_schema(t)}" for t in tools if isinstance(t, dict))
            return out, "\n".join(lines)
        res = client.request(2, "tools/call", {"name": tool_name, "arguments": parsed_args})
        out = {"ok": True, "server": server, "tool": tool_name, "result": res}
        return out, _format_call_result(res)


def build_parser():
    p = argparse.ArgumentParser(description="dudu-core 通用只读 MCP 桥接插件", allow_abbrev=False)
    p.add_argument("--server", "-s", required=True, help="config.json mcp_servers 中配置的服务名")
    p.add_argument("--list", action="store_true", dest="list_tools", help="列出可用工具")
    p.add_argument("--tool", "-t", default="", help="要调用的 MCP 工具名")
    p.add_argument("--args", default="{}", help="传给 MCP 工具的 JSON 对象参数")
    p.add_argument("--config", default=None, help="自定义 config.json 路径（测试用）")
    p.add_argument("--json", action="store_true", dest="as_json", help="输出 JSON")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    cfg = load_plugin_config(args.config)
    try:
        out, text = run_mcp(
            server=args.server, list_tools=bool(args.list_tools),
            tool_name=str(args.tool or "").strip(), tool_args=args.args, cfg=cfg,
        )
    except Exception as exc:
        print(f"MCP 调用失败：{exc}", file=sys.stderr)
        return 1
    if args.as_json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(text[:4000])
    return 0


if __name__ == "__main__":
    sys.exit(main())
