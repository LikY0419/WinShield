"""WinShield bundled CONNECT adapter: bridges private container net to local SOCKS5 sidecar."""
from pathlib import Path
import os
import select
import socket
import socketserver
import struct
import sys
import threading
import time

root = Path("/run/winshield-p0")
username, password = (root / "sidecar-auth").read_bytes().splitlines()


def alive():
    try:
        return time.time() - (root / "guard-heartbeat").stat().st_mtime <= 14
    except OSError:
        return False


def read_exact(conn, n):
    result = bytearray()
    while len(result) < n:
        data = conn.recv(n - len(result))
        if not data:
            raise ConnectionError("SOCKS reply incomplete")
        result.extend(data)
    return bytes(result)


def socks(host):
    name = host.encode("ascii")
    if not 1 <= len(name) <= 253:
        raise ValueError("out-of-range hostname")
    conn = socket.create_connection(("127.0.0.1", 1080), timeout=8)
    try:
        conn.sendall(b"\x05\x01\x02")
        if read_exact(conn, 2) != b"\x05\x02":
            raise ConnectionError("auth unavailable")
        conn.sendall(bytes((1, len(username))) + username + bytes((len(password),)) + password)
        if read_exact(conn, 2) != b"\x01\x00":
            raise ConnectionError("auth failed")
        conn.sendall(b"\x05\x01\x00\x03" + bytes((len(name),)) + name + struct.pack("!H", 443))
        version, status, _, atyp = read_exact(conn, 4)
        if version != 5 or status:
            raise ConnectionError("connection failed")
        size = {1: 4, 4: 16}.get(atyp)
        if atyp == 3:
            size = read_exact(conn, 1)[0]
        if size is None:
            raise ConnectionError("bad address")
        read_exact(conn, size + 2)
        return conn
    except BaseException:
        conn.close()
        raise


class Handler(socketserver.StreamRequestHandler):
    rbufsize = 0

    def handle(self):
        self.connection.settimeout(8)
        try:
            action, address, version = self.rfile.readline(1025).decode("ascii").strip().split()
            host, _, port = address.rpartition(":")
            if action != "CONNECT" or port != "443" or version not in ("HTTP/1.0", "HTTP/1.1"):
                self.wfile.write(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                return
            if not host or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-" for c in host):
                return
            for _ in range(64):
                header = self.rfile.readline(2049)
                if header == b"\r\n":
                    break
                if not header or len(header) > 2048:
                    return
            else:
                return
            if not alive():
                return
            with socks(host) as server:
                self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                while alive():
                    ready, _, _ = select.select([self.connection, server], [], [], 2)
                    for s in ready:
                        data = s.recv(32768)
                        if not data:
                            return
                        target = server if s is self.connection else self.connection
                        target.sendall(data)
        except (OSError, ValueError):
            return


def expire():
    while alive():
        time.sleep(2)
    os._exit(0)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    if not alive():
        raise SystemExit("guard lease unavailable")
    with Server((sys.argv[1], 8119), Handler) as server:
        threading.Thread(target=expire, daemon=True).start()
        server.serve_forever()
