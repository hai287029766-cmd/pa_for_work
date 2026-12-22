"""本机 Unix Domain Socket 服务与客户端（0600 仅本人可连，基于 Darwin LOCAL_PEERPID 对端进程识别与短行 JSON 协议）。"""
import json
import logging
import os
import socket
import socketserver
import struct
import sys
import threading

from .paths import socket_path, state_dir

MAX_REQUEST_BYTES = 128000
MAX_RESPONSE_BYTES = 1024 * 1024


class IPCError(RuntimeError):
    """本机 IPC 调用异常。"""


def _peer_pid(conn):
    if sys.platform != "darwin":
        return None
    try:
        return struct.unpack("i", conn.getsockopt(0, 2, 4))[0]
    except (OSError, struct.error):
        return None


class _UnixServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, address, handler_cls, dispatch_fn):
        self.dispatch_fn = dispatch_fn
        super().__init__(address, handler_cls)

    def server_bind(self):
        old_umask = os.umask(0o177)
        try:
            super().server_bind()
            os.chmod(self.server_address, 0o600)
        finally:
            os.umask(old_umask)


class _RequestHandler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            self.connection.settimeout(5.0)
            raw = self.rfile.readline(MAX_REQUEST_BYTES + 1)
            if not raw or not raw.endswith(b"\n") or len(raw) > MAX_REQUEST_BYTES:
                raise IPCError("请求格式无效或超出长度限制")
            self.connection.settimeout(None)
            body = json.loads(raw.decode("utf-8"))
            if not isinstance(body, dict) or not isinstance(body.get("op"), str):
                raise IPCError("请求须为包含 op 的 JSON 对象")
            reply = {"ok": True, "data": self.server.dispatch_fn(body, _peer_pid(self.connection))}
        except (IPCError, PermissionError, ValueError) as exc:
            reply = {"ok": False, "error": str(exc)}
        except Exception:
            logging.exception("IPC 请求内部异常")
            reply = {"ok": False, "error": "内核处理请求时发生错误"}
        try:
            self.wfile.write(json.dumps(reply, ensure_ascii=False).encode("utf-8") + b"\n")
            self.wfile.flush()
        except OSError:
            pass


class IPCServer:
    def __init__(self, dispatch_fn, *, state_base=None):
        self.base = state_dir(state_base)
        self.path = socket_path(self.base)
        self.dispatch_fn = dispatch_fn
        self._server = self._thread = None

    def start(self):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.path.exists():
            if not self.path.is_socket():
                raise IPCError(f"Socket 路径已存在且不是 Unix socket：{self.path}")
            self.path.unlink()
        self._server = _UnixServer(str(self.path), _RequestHandler, self.dispatch_fn)
        os.chmod(self.path, 0o600)
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.05}, name="dudu-ipc", daemon=True)
        self._thread.start()

    def stop(self):
        try:
            self.path.unlink(missing_ok=True)
        except OSError:
            pass
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


def request(op, *, state_base=None, timeout=10.0, **params):
    target = socket_path(state_base)
    payload = json.dumps({"op": op, **params}, ensure_ascii=False).encode("utf-8")
    if len(payload) > MAX_REQUEST_BYTES:
        raise IPCError("请求内容过大")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(timeout)
            conn.connect(str(target))
            conn.sendall(payload + b"\n")
            with conn.makefile("rb") as reader:
                line = reader.readline(MAX_RESPONSE_BYTES)
    except FileNotFoundError:
        raise IPCError(f"dudu-core 未运行（未找到 socket：{target}）") from None
    except OSError as exc:
        raise IPCError(f"连接 dudu-core 失败：{exc}") from exc
    if not line:
        raise IPCError("dudu-core 未返回响应")
    try:
        resp = json.loads(line.decode("utf-8"))
    except ValueError as exc:
        raise IPCError("dudu-core 返回格式无效") from exc
    if not isinstance(resp, dict) or not resp.get("ok"):
        raise IPCError(str((resp or {}).get("error") or "请求失败"))
    return resp.get("data")
