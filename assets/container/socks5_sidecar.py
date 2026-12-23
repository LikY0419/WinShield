"""WinShield bundled SOCKS5 sidecar: forwards authenticated container traffic to host 17896."""
from pathlib import Path
import socket
import struct
import threading

UP_HOST, UP_PORT = "host.docker.internal", 17896
USER, PASS = Path("/run/winshield-p0/sidecar-auth").read_bytes().splitlines()


def recv_exact(c, n):
    d = b""
    while len(d) < n:
        x = c.recv(n - len(d))
        if not x:
            raise ConnectionError
        d += x
    return d


def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def handle(c):
    try:
        ver, n = recv_exact(c, 2)
        methods = recv_exact(c, n)
        if 2 not in methods:
            c.sendall(b"\x05\xff")
            return
        c.sendall(b"\x05\x02")
        _v, ulen = recv_exact(c, 2)
        user = recv_exact(c, ulen)
        plen = recv_exact(c, 1)[0]
        pw = recv_exact(c, plen)
        if user != USER or pw != PASS:
            c.sendall(b"\x01\x01")
            return
        c.sendall(b"\x01\x00")
        _ver, cmd, _rsv, atyp = recv_exact(c, 4)
        if cmd != 1:
            c.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        if atyp == 1:
            host = socket.inet_ntoa(recv_exact(c, 4))
        elif atyp == 3:
            ln = recv_exact(c, 1)[0]
            host = recv_exact(c, ln).decode()
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, recv_exact(c, 16))
        else:
            return
        port = struct.unpack(">H", recv_exact(c, 2))[0]
        up = socket.create_connection((UP_HOST, UP_PORT), timeout=15)
        target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        up.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            x = up.recv(4096)
            if not x:
                raise ConnectionError
            resp += x
        if b" 200 " not in resp.split(b"\r\n")[0]:
            c.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        c.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        t = threading.Thread(target=pipe, args=(c, up), daemon=True)
        t.start()
        pipe(up, c)
    except Exception:
        try:
            c.close()
        except OSError:
            pass


if __name__ == "__main__":
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 1080))
    srv.listen(64)
    print("socks5 sidecar listening 1080", flush=True)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()
