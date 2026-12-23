"""使用显式回环代理探测出口、DNS 和 Mihomo 固定链路。"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import csv
import ctypes
from ctypes import wintypes
from dataclasses import dataclass, replace
from email.utils import parsedate_to_datetime
from http.client import HTTPException, HTTPResponse, HTTPSConnection, IncompleteRead, RemoteDisconnected
import io
from ipaddress import ip_address, ip_network
import json
import os
from pathlib import Path
import re
import socket
import ssl
import sys
from threading import Lock
import time
from urllib.request import HTTPHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import uuid4
import winreg
import _winapi

import psutil

from winshield.guards.app_split import SPLIT_PORT
from winshield.guards.claude_policy import Exit, Resolver
from winshield.utils import run_cmd_safe


SYSTEM32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
POWERSHELL = SYSTEM32 / "WindowsPowerShell" / "v1.0" / "powershell.exe"
WINDOWS_SCRIPT = Path(__file__).with_name("windows_network.ps1")
# Guest inspect measured ~10-12s (firewall/Appx enumeration); 12s timed out
# intermittently and tripped the shield. 30s stays well inside the 150s lease.
INSPECT_TIMEOUT_SECONDS = 30
DEFAULT_PORTS = (SPLIT_PORT, 7897, 7890, 10809, 8080)
# 使用带真实域名 SNI 的双栈独立回显域名，避免家宽链式代理将纯 IP 1.1.1.1 在中转机房直接劫持应答。
TRACE_HOSTS = {4: "ipv4.icanhazip.com", 6: "ipv6.icanhazip.com"}
# Cloudflare 边缘回显：部分节点对 Cloudflare 目标使用与普通回显站点不同的出口，
# 必须用带域名 SNI 的 trace 独立核验，不能只看 icanhazip/ipify。
CLOUDFLARE_TRACE_HOST = "one.one.one.one"
IPSB = "https://api.ip.sb/geoip"
IPWHOIS = "https://ipwho.is"
PROBE_UA = "Mozilla/5.0"
_PIPE_REQUESTS = Lock()
_SSL_CONTEXT: ssl.SSLContext | None = None
_SSL_CONTEXT_LOCK = Lock()


def _bundled_cafile() -> Path | None:
    roots = []
    meipass = getattr(sys, "_MEIPASS", "")
    if meipass:
        roots.append(Path(meipass))
    roots.append(Path(__file__).resolve().parents[2])
    roots.append(Path(sys.executable).resolve().parent)
    for root in roots:
        candidate = root / "assets" / "cacert.pem"
        if candidate.is_file():
            return candidate
    return None


def _ssl_context() -> ssl.SSLContext:
    """系统信任库 + 随包 Mozilla CA 包。

    干净 Windows 的根证书库可能尚未通过自动更新补齐，Python/OpenSSL
    只读现有系统库、不触发根证书下载，会误报 TLS 证书校验失败；
    随包 CA 包补齐公共根证书，校验本身保持开启。
    """
    global _SSL_CONTEXT
    if _SSL_CONTEXT is None:
        with _SSL_CONTEXT_LOCK:
            if _SSL_CONTEXT is None:
                context = ssl.create_default_context()
                cafile = _bundled_cafile()
                if cafile is not None:
                    try:
                        context.load_verify_locations(cafile=str(cafile))
                    except (OSError, ssl.SSLError):
                        pass
                _SSL_CONTEXT = context
    return _SSL_CONTEXT


def probe_port(port: int) -> bool:
    if not port:
        return False
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.15):
            return True
    except OSError:
        return False


def curl_proxy(port: int, url: str) -> tuple[str, float | None]:
    started = time.time()
    code, output, _ = run_cmd_safe([
        str(SYSTEM32 / "curl.exe"), "-q", "--silent", "--show-error", "--fail",
        "--connect-timeout", "7", "--max-time", "11", "--max-filesize", "65536",
        "--user-agent", PROBE_UA,
        "--header", "Cache-Control: no-cache",
        "--noproxy", "", "--proxy", f"http://127.0.0.1:{port}", "--proxytunnel",
        "--suppress-connect-headers", "--dump-header", "-", url,
    ], timeout=13)
    ended = time.time()
    headers, separator, body = output.replace("\r\n", "\n").partition("\n\n")
    if code or not separator:
        return "", None
    date = re.search(r"^date: (.+)$", headers, re.MULTILINE | re.IGNORECASE)
    offset = None
    if date and url.startswith("https://"):
        try:
            offset = (started + ended) / 2 - parsedate_to_datetime(date[1]).timestamp()
        except (ValueError, TypeError, OverflowError):
            pass
    return body, offset


def json_dict(raw: str | bytes) -> dict:
    try:
        value = json.loads(raw)
        return value if isinstance(value, dict) else {}
    except (UnicodeError, ValueError):
        return {}


def public_ip(raw: object) -> str:
    try:
        address = ip_address(str(raw))
        return str(address) if address.is_global and not address.is_multicast else ""
    except ValueError:
        return ""


def metadata(response: dict) -> Exit:
    if not response:
        return Exit("")
    conn = response.get("connection") if isinstance(response.get("connection"), dict) else {}
    tz_val = response.get("timezone")
    if isinstance(tz_val, dict):
        tz_str = str(tz_val.get("id") or "")
    else:
        tz_str = str(tz_val or "")
    asn_num = response.get("asn") if response.get("asn") is not None else conn.get("asn", "")
    org_name = (
        response.get("asn_organization")
        or response.get("isp")
        or conn.get("org")
        or conn.get("isp")
        or ""
    )
    return Exit(
        public_ip(response.get("ip")),
        str(response.get("country_code") or "").upper(),
        str(response.get("city") or ""),
        f"AS{asn_num} {org_name}".strip() if str(asn_num).isdigit() else "",
        tz_str,
        str(response.get("region_code") or "").removeprefix("UA-"),
    )


def _metadata_json(port: int, url: str, host: str, path: str) -> dict:
    raw = json_dict(curl_proxy(port, url)[0])
    if raw:
        return raw
    # curl.exe 走系统 Schannel，干净系统上可能因吊销检查等失败；
    # 回退到带随包 CA 包的探针通道再查一次。
    return json_dict(_trace(Proxy(port), host, path).body)


def lookup_ip_metadata(port: int, addr: str) -> tuple[Exit, dict]:
    raw = _metadata_json(port, f"{IPSB}/{addr}", "api.ip.sb", f"/geoip/{addr}")
    info = metadata(raw)
    if info.ip == addr and info.country and info.asn:
        return info, raw
    fallback_raw = _metadata_json(port, f"{IPWHOIS}/{addr}", "ipwho.is", f"/{addr}")
    if fallback_raw.get("success") is not False:
        fb_info = metadata(fallback_raw)
        if fb_info.ip == addr and fb_info.country:
            return fb_info, fallback_raw
    if info.ip == addr and info.country:
        return info, raw
    return info, raw


def probe_route(details: dict, source_port: int) -> tuple[str, ...]:
    for entry in details.get("connections") or ():
        meta = entry.get("metadata") or {}
        if (meta.get("sourceIP") not in {"127.0.0.1", "::ffff:127.0.0.1"}
                or str(meta.get("sourcePort")) != str(source_port)):
            continue
        chains = entry.get("chains") or []
        if isinstance(chains, list):
            return tuple(name for name in reversed(chains) if isinstance(name, str) and name)
    return ()


@dataclass(frozen=True)
class TraceReply:
    body: str = ""
    clock_offset: float | None = None
    route: tuple[str, ...] = ()
    error: str = ""
    retryable: bool = False


def _trace(proxy: Proxy, host: str, path: str = "/cdn-cgi/trace", *, timeout: int = 9) -> TraceReply:
    connection = HTTPSConnection("127.0.0.1", proxy.port, timeout=timeout, context=_ssl_context())
    connection.set_tunnel(host, port=443)
    started = time.time()
    phase = "连接代理或建立 TLS"
    try:
        connection.connect()
        source_port = connection.sock.getsockname()[1]
        phase = "读取 HTTPS 响应"
        connection.request("GET", path, headers={"Cache-Control": "no-cache", "User-Agent": PROBE_UA})
        response = connection.getresponse()
        ended = time.time()
        if response.status != 200:
            return TraceReply(error=f"回显服务 HTTP {response.status}", retryable=response.status in (502, 503, 504))
        # 在 CONNECT 会话结束前按回环源端口匹配，只保留这条探针连接的节点链。
        details = controller_json(proxy, "connections") if proxy.mihomo else {}
        route = probe_route(details, source_port)
        body = response.read(8192).decode("utf-8", errors="replace")
        offset = None
        date = response.getheader("Date")
        if date:
            try:
                offset = (started + ended) / 2 - parsedate_to_datetime(date).timestamp()
            except (ValueError, TypeError, OverflowError):
                pass
        return TraceReply(body, offset, route)
    except ssl.SSLCertVerificationError:
        return TraceReply(error="TLS 证书校验失败")
    except (ssl.SSLEOFError, ssl.SSLZeroReturnError):
        return TraceReply(error=f"{phase}时 TLS 提前关闭", retryable=True)
    except ssl.SSLError:
        return TraceReply(error="TLS 连接失败")
    except TimeoutError:
        return TraceReply(error=f"{phase}超时", retryable=True)
    except ConnectionRefusedError:
        return TraceReply(error="本地代理拒绝连接")
    except (ConnectionResetError, ConnectionAbortedError, RemoteDisconnected, IncompleteRead):
        return TraceReply(error=f"{phase}时连接中断", retryable=True)
    except OSError as error:
        tunnel = re.match(r"Tunnel connection failed: (\d{3})\b", str(error))
        if tunnel:
            status = int(tunnel[1])
            return TraceReply(error=f"代理 CONNECT HTTP {status}", retryable=status in (502, 503, 504))
        return TraceReply(error=f"{phase}失败")
    except (HTTPException, ValueError):
        return TraceReply(error="回显服务响应格式异常")
    finally:
        connection.close()


@dataclass(frozen=True)
class PrimaryExit:
    sample: Exit | None = None
    clock_offset: float | None = None
    failures: tuple[Exit, ...] = ()


def observe_primary_exit(proxy: Proxy, family: int, previous: dict[str, Exit], *,
                         sources: tuple[str, ...] = ("icanhazip", "IP.SB"), timeout: int = 9) -> PrimaryExit:
    failures = []
    fallback: PrimaryExit | None = None
    for source in sources:
        if source == "icanhazip":
            reply = _trace(proxy, TRACE_HOSTS[family], "/", timeout=timeout)
            sample = _confirmed_exit(reply, public_ip(reply.body.strip()), family, source)
            if sample.ip:
                info = previous.get(sample.ip) or lookup_ip_metadata(proxy.port, sample.ip)[0]
                if info.ip == sample.ip:
                    sample = replace(info, source=source, route=reply.route)
        elif source == "IP.SB":
            reply = _trace(proxy, f"api-ipv{family}.ip.sb", "/geoip", timeout=timeout)
            info = metadata(json_dict(reply.body))
            sample = _confirmed_exit(reply, info.ip, family, source)
            if sample.ip:
                sample = replace(info, source=source, route=reply.route)
        else:
            raise ValueError("未知的主出口探针来源")
        if sample.ip and sample.country:
            return PrimaryExit(sample, reply.clock_offset, tuple(failures))
        if sample.ip and fallback is None:
            # 拿到出口 IP 但没拿到国家/地区时先留作兜底，
            # 继续用下一个来源补齐地区信息。
            fallback = PrimaryExit(sample, reply.clock_offset, tuple(failures))
            continue
        failures.append(sample)
    if fallback is not None:
        return PrimaryExit(fallback.sample, fallback.clock_offset, tuple(failures))
    return PrimaryExit(failures=tuple(failures))


def exit_sample(proxy: Proxy, family: int, previous: dict[str, Exit]) -> tuple[Exit | None, float | None]:
    observed = observe_primary_exit(proxy, family, previous)
    return observed.sample, observed.clock_offset


def confirm_exit(proxy: Proxy, family: int, *, timeout: int | None = None) -> Exit:
    host = "api.ipify.org" if family == 4 else "api6.ipify.org"
    reply = _trace(proxy, host, "/") if timeout is None else _trace(proxy, host, "/", timeout=timeout)
    return _confirmed_exit(reply, public_ip(reply.body.strip()), family, "ipify")


def trace_ip(body: str) -> str:
    match = re.search(r"^ip=(\S+)\s*$", body, re.MULTILINE)
    return public_ip(match[1]) if match else ""


def cloudflare_exit(proxy: Proxy, family: int, *, timeout: int | None = None) -> Exit:
    reply = (_trace(proxy, CLOUDFLARE_TRACE_HOST, "/cdn-cgi/trace") if timeout is None
             else _trace(proxy, CLOUDFLARE_TRACE_HOST, "/cdn-cgi/trace", timeout=timeout))
    return _confirmed_exit(reply, trace_ip(reply.body), family, "Cloudflare trace")


def _confirmed_exit(reply: TraceReply, address: str, family: int, source: str) -> Exit:
    if reply.error:
        return Exit("", source=source, probe_error=reply.error, retryable=reply.retryable)
    if not address:
        return Exit("", source=source, probe_error="响应中没有有效公网 IP")
    observed_family = ip_address(address).version
    if observed_family != family:
        return Exit("", source=source, probe_error=f"收到 IPv{observed_family}，当前需要 IPv{family}")
    return Exit(address, source=source, route=reply.route)


def dns_echo(port: int) -> dict:
    name = uuid4().hex
    # 免费权威回显只提供 HTTP。仅发送一次性探测域名，不发送会话数据。
    return json_dict(curl_proxy(port, f"http://{name}.edns.ip-api.com/json")[0])


def bash_dns_echo(port: int) -> tuple[dict, ...]:
    test_id = curl_proxy(port, "https://bash.ws/id")[0].strip()
    if not re.fullmatch(r"[A-Za-z0-9]{6,32}", test_id):
        return ()
    for index in (1, 2):
        curl_proxy(port, f"https://{index}.{test_id}.bash.ws/")
    raw = curl_proxy(port, f"https://bash.ws/dnsleak/test/{test_id}?json")[0]
    try:
        rows = json.loads(raw)
    except ValueError:
        return ()
    if not isinstance(rows, list):
        return ()
    return tuple({"ip": row.get("ip"), "geo": f"{row.get('country_name') or ''} - {row.get('asn') or ''}"}
                 for row in rows if isinstance(row, dict) and row.get("type") == "dns" and public_ip(row.get("ip")))


def resolver_metadata(port: int, item: dict, ecs: bool) -> Resolver | None:
    address = public_ip(item.get("ip"))
    if not address:
        return None
    info, raw = lookup_ip_metadata(port, address)
    conn = raw.get("connection") if isinstance(raw.get("connection"), dict) else {}
    country, _, provider = str(item.get("geo") or "").partition(" - ")
    isp_label = provider or str(raw.get("isp") or conn.get("isp") or conn.get("org") or "")
    return Resolver(address, "CN" if country.casefold() == "china" else info.country,
                    info.asn.split()[0] if info.asn else "", isp_label, ecs)


def dns_samples(port: int, pool: ThreadPoolExecutor) -> tuple[tuple[Resolver, ...], bool]:
    alternative = pool.submit(bash_dns_echo, port)
    echoes = list(pool.map(dns_echo, (port, port)))
    queries = {}
    complete = True
    for echo in echoes:
        if not isinstance(echo.get("dns"), dict) or not public_ip(echo["dns"].get("ip")):
            complete = False
        for key in ("dns", "edns"):
            item = echo.get(key)
            if isinstance(item, dict):
                ip = public_ip(item.get("ip"))
                if (ip, key) not in queries:
                    queries[(ip, key)] = pool.submit(resolver_metadata, port, item, key == "edns")
    other_samples = alternative.result()
    for item in other_samples:
        if (item["ip"], "dns") not in queries:
            queries[(item["ip"], "dns")] = pool.submit(resolver_metadata, port, item, False)
    samples = [future.result() for future in queries.values()]
    return tuple(sample for sample in samples if sample is not None), (complete or bool(other_samples)) and None not in samples


def google_dns_from_geofeed(samples: tuple[Resolver, ...], feed: str) -> frozenset[str]:
    candidates = [sample for sample in samples if sample.asn == "AS15169" and sample.country and not sample.ecs]
    verified = set()
    for row in csv.reader(io.StringIO(feed)):
        if len(row) < 2 or row[0].startswith("#"):
            continue
        try:
            network = ip_network(row[0].strip())
        except ValueError:
            continue
        country = row[1].strip().upper()
        for sample in candidates:
            if sample.country == country and ip_address(sample.ip) in network:
                verified.add(sample.ip)
    return frozenset(verified)


def verify_google_public_dns(port: int, samples: tuple[Resolver, ...]) -> frozenset[str]:
    if not any(sample.asn == "AS15169" and not sample.ecs for sample in samples):
        return frozenset()
    feed, _ = curl_proxy(port, "https://www.gstatic.com/ipranges/publicdns_geofeed.txt")
    return google_dns_from_geofeed(samples, feed)


@dataclass(frozen=True)
class Proxy:
    port: int
    pid: int = 0
    started: float = 0
    mihomo: bool = False
    controller: int = 0
    secret: str = ""
    pipe: str = ""

    def healthy(self) -> bool:
        if self.pid:
            try:
                if psutil.Process(self.pid).create_time() != self.started:
                    return False
            except (psutil.Error, PermissionError, RuntimeError, OSError):
                return False
        return probe_port(self.port)


def _mihomo_config(process: psutil.Process) -> tuple[int, str, str]:
    argv = process.info.get("cmdline") or []
    candidates = []
    if "-f" in argv and argv.index("-f") + 1 < len(argv):
        candidates.append(Path(argv[argv.index("-f") + 1]))
    if "-d" in argv and argv.index("-d") + 1 < len(argv):
        directory = Path(argv[argv.index("-d") + 1])
        candidates += [directory / name for name in ("clash-verge.yaml", "config.yaml")]
    root = Path(os.environ.get("APPDATA", ".")) / "io.github.clash-verge-rev.clash-verge-rev"
    candidates += [root / name for name in ("clash-verge.yaml", "config.yaml")]
    for path in candidates:
        try:
            if path.stat().st_size > 4 * 1024 * 1024:
                continue
            raw = path.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeError):
            continue
        controller = re.search(r"^external-controller:\s*['\"]?(127\.0\.0\.1|localhost|0\.0\.0\.0)?:(\d{1,5})", raw, re.M)
        pipe = re.search(r"^external-controller-pipe:[ \t]*['\"]?(\\\\\.\\pipe\\[A-Za-z0-9_.-]+)", raw, re.M | re.I)
        controller_port = int(controller[2]) if controller and 0 < int(controller[2]) <= 65535 else 0
        if pipe or controller_port:
            secret = re.search(r"^secret:[ \t]*([^\r\n]*)", raw, re.M)
            return controller_port, secret[1].strip().strip("'\"") if secret else "", pipe[1] if pipe else ""
    return 9090, "", ""


def discover_proxy(port: int) -> Proxy:
    candidates = (port,) if port else DEFAULT_PORTS
    online = [n for n in candidates if probe_port(n)]
    if not online:
        return Proxy(port)
    processes = {}
    for process in psutil.process_iter(["name", "create_time", "cmdline"]):
        name = (process.info["name"] or "").lower()
        if "mihomo" in name or name.startswith("clash"):
            processes[process.pid] = process
    try:
        listeners = {
            entry.laddr.port: entry.pid for entry in psutil.net_connections(kind="tcp")
            if entry.status == psutil.CONN_LISTEN and entry.laddr.ip in {"127.0.0.1", "0.0.0.0"}
        }
    except (psutil.Error, PermissionError, RuntimeError, OSError):
        listeners = {}
    selected = next((n for n in online if listeners.get(n) in processes), online[0])
    pid = listeners.get(selected) or 0
    if pid in processes:
        process = processes[pid]
        controller, secret, pipe = _mihomo_config(process)
        if listeners.get(controller) != pid:
            controller = 0
        directory = r"\\.\pipe" + "\\"
        try:
            pipe_names = os.listdir(directory)
        except OSError:
            pipe_names = []
        if pipe.casefold() not in {f"{directory}{name}".casefold() for name in pipe_names}:
            # Verge 的服务模式会使用 production 管道，即使配置仍写着 release。
            for name in pipe_names:
                if name.lower().startswith(("verge-mihomo-", "mihomo-")):
                    candidate = f"{directory}{name}"
                    try:
                        handle = _open_pipe(candidate)
                        try:
                            if _pipe_owner(handle) == pid:
                                pipe = candidate
                                break
                        finally:
                            _winapi.CloseHandle(handle)
                    except OSError:
                        continue
        return Proxy(selected, pid, process.info["create_time"], True, controller, secret, pipe)
    try:
        return Proxy(selected, pid, psutil.Process(pid).create_time()) if pid else Proxy(selected)
    except (psutil.Error, PermissionError, RuntimeError, OSError):
        return Proxy(selected)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class _PipeStream(io.RawIOBase):
    """为 HTTPResponse 提供有截止时间的 Windows 命名管道。"""

    def __init__(self, handle: int, deadline: float):
        super().__init__()
        self.handle = handle
        self.deadline = deadline

    def readable(self) -> bool:
        return True

    def makefile(self, mode: str) -> io.BufferedReader:
        return io.BufferedReader(self)

    def finish(self, operation, error: int) -> int:
        if error == _winapi.ERROR_IO_PENDING:
            remaining = max(0, int((self.deadline - time.monotonic()) * 1000))
            if _winapi.WaitForSingleObject(operation.event, remaining) != 0:
                operation.cancel()
                operation.GetOverlappedResult(True)
                raise TimeoutError("Mihomo 管道响应超时")
        size, result = operation.GetOverlappedResult(True)
        if result:
            raise OSError(f"Mihomo 管道错误 {result}")
        return size

    def readinto(self, buffer) -> int:
        try:
            operation, error = _winapi.ReadFile(self.handle, len(buffer), overlapped=True)
            size = self.finish(operation, error)
        except OSError as exc:
            if getattr(exc, "winerror", None) in (_winapi.ERROR_BROKEN_PIPE, _winapi.ERROR_NO_DATA):
                return 0
            raise
        buffer[:size] = operation.getbuffer()[:size]
        return size


def _open_pipe(name: str) -> int:
    flags = (name, _winapi.GENERIC_READ | _winapi.GENERIC_WRITE, 0, _winapi.NULL,
             _winapi.OPEN_EXISTING, _winapi.FILE_FLAG_OVERLAPPED, _winapi.NULL)
    try:
        return _winapi.CreateFile(*flags)
    except OSError as exc:
        if exc.winerror != _winapi.ERROR_PIPE_BUSY:
            raise
        _winapi.WaitNamedPipe(name, 250)
        return _winapi.CreateFile(*flags)


def _pipe_owner(handle: int) -> int:
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetNamedPipeServerProcessId.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
    owner = wintypes.ULONG()
    if not kernel.GetNamedPipeServerProcessId(handle, ctypes.byref(owner)):
        raise ctypes.WinError(ctypes.get_last_error())
    return owner.value


def _pipe_request(proxy: Proxy, endpoint: str, payload: bytes | None = None) -> tuple[int, bytes]:
    handle = _open_pipe(proxy.pipe)
    try:
        if proxy.pid and _pipe_owner(handle) != proxy.pid:
            return 0, b""
        method = "GET" if payload is None else "PUT"
        request = f"{method} /{endpoint} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
        if proxy.secret and not any(ch in proxy.secret for ch in "\r\n"):
            request += f"Authorization: Bearer {proxy.secret}\r\n"
        if payload is not None:
            request += f"Content-Type: application/json\r\nContent-Length: {len(payload)}\r\n"
        data = (request + "\r\n").encode("utf-8") + (payload or b"")
        with _PipeStream(handle, time.monotonic() + (15 if payload is not None else 0.6)) as stream:
            operation, error = _winapi.WriteFile(handle, data, overlapped=True)
            if stream.finish(operation, error) != len(data):
                return 0, b""
            with HTTPResponse(stream) as response:
                response.begin()
                return response.status, response.read(2_000_000)
    finally:
        _winapi.CloseHandle(handle)


def controller_json(proxy: Proxy, endpoint: str) -> dict:
    if proxy.pipe:
        try:
            with _PIPE_REQUESTS:
                status, raw = _pipe_request(proxy, endpoint)
            if status == 200 and (result := json_dict(raw)):
                return result
        except (OSError, ValueError, HTTPException):
            pass
    if not proxy.controller:
        return {}
    opener = build_opener(ProxyHandler({}), HTTPHandler(), _NoRedirect())
    headers = {"Authorization": f"Bearer {proxy.secret}"} if proxy.secret else {}
    try:
        with opener.open(Request(f"http://127.0.0.1:{proxy.controller}/{endpoint}", headers=headers), timeout=0.6) as response:
            return json_dict(response.read(2_000_000))
    except (OSError, ValueError, HTTPException):
        return {}


def reload_mihomo(proxy: Proxy, rendered: str) -> bool:
    """Reload an identified local core from inline config without changing its files."""
    if not proxy.mihomo or not proxy.pid or not proxy.healthy() or "\r" in proxy.secret or "\n" in proxy.secret:
        return False
    endpoint = "configs?force=true"
    body = json.dumps({"payload": rendered}, ensure_ascii=False).encode("utf-8")
    if proxy.pipe:
        try:
            with _PIPE_REQUESTS:
                status, _ = _pipe_request(proxy, endpoint, body)
            return status == 204
        except (OSError, ValueError, HTTPException):
            return False
    if not proxy.controller:
        return False
    # Refuse to send credentials if the TCP control port has changed ownership or cannot be verified.
    try:
        tcp_conns = psutil.net_connections(kind="tcp")
    except (psutil.Error, PermissionError, RuntimeError, OSError):
        return False
    if not any(item.pid == proxy.pid and item.status == psutil.CONN_LISTEN and
               item.laddr.ip == "127.0.0.1" and item.laddr.port == proxy.controller
               for item in tcp_conns):
        return False
    headers = {"Content-Type": "application/json"}
    if proxy.secret:
        headers["Authorization"] = f"Bearer {proxy.secret}"
    opener = build_opener(ProxyHandler({}), HTTPHandler(), _NoRedirect())
    try:
        request = Request(f"http://127.0.0.1:{proxy.controller}/{endpoint}", body, headers, method="PUT")
        with opener.open(request, timeout=15) as response:
            return response.status == 204
    except (OSError, ValueError):
        return False


def inspect_windows() -> dict:
    code, output, _ = run_cmd_safe([
        str(POWERSHELL), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
        "-File", str(WINDOWS_SCRIPT), "-Action", "inspect",
    ], timeout=INSPECT_TIMEOUT_SECONDS)
    return json_dict(output) if code == 0 else {}


def physical_ipv6(adapters: list[dict]) -> tuple[str, ...]:
    addresses = psutil.net_if_addrs()
    return tuple(
        f"{adapter['name']} · {address.address.split('%')[0]}"
        for adapter in adapters if adapter.get("hardware")
        for address in addresses.get(adapter["name"], ())
        if address.family == socket.AF_INET6 and public_ip(address.address.split("%")[0])
    )


def physical_ipv4(adapters: list[dict]) -> tuple[str, ...]:
    addresses = psutil.net_if_addrs()
    return tuple(f"{adapter['name']} {address.address}" for adapter in adapters if adapter.get("hardware")
                 for address in addresses.get(adapter["name"], ()) if address.family == socket.AF_INET)


def topology() -> tuple:
    return tuple(sorted((name, tuple(sorted(
        addr.address.split("%")[0] for addr in values if addr.family in (socket.AF_INET, socket.AF_INET6)
    ))) for name, values in psutil.net_if_addrs().items() if not name.startswith("Loopback")))


def location_disabled() -> bool:
    def read(hive, path: str, key: str):
        try:
            with winreg.OpenKey(hive, path) as handle:
                return winreg.QueryValueEx(handle, key)[0]
        except OSError:
            return None

    location = r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location"
    if read(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors", "DisableLocation") == 1:
        return True
    if read(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\lfsvc\Service\Configuration", "Status") == 0:
        return True
    return any(read(hive, location + suffix, "Value") == "Deny"
               for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER)
               for suffix in ("", r"\NonPackaged"))
