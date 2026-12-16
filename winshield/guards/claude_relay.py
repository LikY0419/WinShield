"""仅回环的 HTTPS CONNECT 中继，关闭闸门时同时中断现有连接。"""

from __future__ import annotations

from ipaddress import ip_address
import re
import selectors
import socket
from socketserver import BaseRequestHandler, ThreadingTCPServer
from threading import BoundedSemaphore, Lock, Thread


def _header(sock: socket.socket) -> tuple[bytes, bytes]:
    data = bytearray()
    while b"\r\n\r\n" not in data:
        part = sock.recv(4096)
        if not part or len(data) + len(part) > 16384:
            raise ValueError("无效的代理握手")
        data.extend(part)
    header, _, rest = data.partition(b"\r\n\r\n")
    return bytes(header), bytes(rest)


def _authority(header: bytes) -> bytes:
    first = header.split(b"\r\n", 1)[0]
    match = re.fullmatch(rb"CONNECT ([A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\]):443 HTTP/1\.[01]", first)
    if not match:
        raise ValueError("仅接受 HTTPS CONNECT")
    host = match[1].strip(b"[]").rstrip(b".").lower().decode("ascii")
    try:
        addr = ip_address(host)
    except ValueError:
        if "." not in host or host.endswith((".localhost", ".local", ".lan", ".internal", ".test", ".home.arpa")):
            raise ValueError("不转发本地域名")
    else:
        if not addr.is_global or addr.is_multicast:
            raise ValueError("不转发本地地址")
    return match[1] + b":443"


class _Tunnel(BaseRequestHandler):
    def handle(self) -> None:
        relay = self.server
        client = self.request
        upstream = socket.socket()
        connected = False
        try:
            with relay.lock:
                port = relay.upstream_port
                if not port:
                    raise ValueError("出口验证未通过")
                relay.sockets.update((client, upstream))
            client.settimeout(4)
            upstream.settimeout(4)
            header, pending = _header(client)
            target = _authority(header)
            upstream.connect(("127.0.0.1", port))
            with relay.lock:
                if client not in relay.sockets:
                    # 已关闭的未连接 socket 可能无法被 shutdown，中止握手。
                    return
            upstream.sendall(b"CONNECT " + target + b" HTTP/1.1\r\nHost: " + target + b"\r\n\r\n")
            response, extra = _header(upstream)
            if not re.match(rb"HTTP/1\.[01] 200(?: |\r|$)", response):
                raise ValueError("上游代理拒绝连接")
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n" + extra)
            connected = True
            if pending:
                upstream.sendall(pending)
            with selectors.DefaultSelector() as selector:
                selector.register(client, selectors.EVENT_READ, upstream)
                selector.register(upstream, selectors.EVENT_READ, client)
                while True:
                    for key, _ in selector.select():
                        packet = key.fileobj.recv(65536)
                        if not packet:
                            return
                        key.data.sendall(packet)
        except (OSError, ValueError):
            if not connected:
                try:
                    client.settimeout(0.2)
                    client.recv(4096)
                except OSError:
                    pass
                try:
                    client.sendall(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n")
                    client.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
        finally:
            with relay.lock:
                relay.sockets.discard(client)
                relay.sockets.discard(upstream)
            upstream.close()


class ClaudeRelay(ThreadingTCPServer):
    daemon_threads = True

    def __init__(self):
        self.lock = Lock()
        self.upstream_port = 0
        self.sockets = set()
        self.capacity = BoundedSemaphore(96)
        super().__init__(("127.0.0.1", 0), _Tunnel)
        Thread(target=self.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()

    def server_bind(self) -> None:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    @property
    def port(self) -> int:
        return self.server_address[1]

    def process_request(self, request, client_address) -> None:
        if not self.capacity.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.capacity.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.capacity.release()

    def arm(self, port: int) -> None:
        with self.lock:
            self.upstream_port = port

    def disarm(self) -> None:
        with self.lock:
            self.upstream_port = 0
            for sock in self.sockets:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            self.sockets.clear()

    def close(self) -> None:
        self.disarm()
        self.shutdown()
        self.server_close()
