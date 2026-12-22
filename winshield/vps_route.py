"""Build and preflight the B and D deployment profiles."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from ipaddress import ip_address
from pathlib import Path
from secrets import token_hex
import re
import socket
import subprocess
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import monotonic, sleep
from uuid import UUID

import psutil
import yaml

from winshield.deploy_journal import DeployError
from winshield.guards.app_split import fixed_node
from winshield.guards.claude_probe import discover_proxy
from winshield.utils import CREATE_NO_WINDOW


VPS_NODE = "WinShield VPS"
VPS_TOPOLOGIES = frozenset({"B", "D"})


def _host(value: str, field_name: str) -> str:
    value = value.strip()
    try:
        address = ip_address(value)
    except ValueError:
        labels = value.rstrip(".").split(".")
        if len(value) <= 253 and len(labels) >= 2 and all(
            re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label) for label in labels
        ):
            return value.rstrip(".").lower()
    else:
        if address.is_global and not address.is_multicast:
            return str(address)
    raise DeployError(f"{field_name}须为公网 IP 或完整域名")


@dataclass(frozen=True)
class VpsEndpoint:
    server: str
    port: int
    protocol: str
    expected_ip: str
    servername: str
    secret: str = field(repr=False)

    @classmethod
    def from_form(cls, form: dict) -> VpsEndpoint:
        protocol = form.get("protocol")
        if protocol not in {"vless", "trojan"}:
            raise DeployError("请选择 VLESS + TLS 或 Trojan + TLS")
        server = _host(str(form.get("server", "")), "VPS 地址")
        try:
            port = int(form.get("port", ""))
        except (TypeError, ValueError):
            raise DeployError("VPS 端口须为 1–65535") from None
        if not 1 <= port <= 65535:
            raise DeployError("VPS 端口须为 1–65535")
        try:
            address = ip_address(str(form.get("expected_ip") or server).strip())
        except ValueError:
            raise DeployError("VPS 使用域名时请填写购买页面提供的固定公网出口 IP") from None
        if not address.is_global or address.is_multicast:
            raise DeployError("VPS 固定出口须为公网 IP")
        servername = _host(str(form.get("servername") or server), "TLS 证书名称")
        secret = form.get("secret")
        if not isinstance(secret, str) or not secret.strip() or len(secret) > 512 or not secret.isprintable():
            raise DeployError("请输入有效的 VPS 密钥")
        if protocol == "vless":
            try:
                secret = str(UUID(secret.strip()))
            except ValueError:
                raise DeployError("VLESS 密钥须为 UUID") from None
        return cls(server, port, protocol, str(address), servername, secret)

    def proxy(self, front: str = "") -> dict:
        credential = {"uuid": self.secret} if self.protocol == "vless" else {"password": self.secret}
        tls = {"tls": True, "servername": self.servername} if self.protocol == "vless" else {"sni": self.servername}
        return {
            "name": VPS_NODE, "type": self.protocol, "server": self.server, "port": self.port,
            "network": "tcp", "skip-cert-verify": False, **credential, **tls,
            **({"dialer-proxy": front} if front else {}),
        }


def direct_leaves(profile: dict) -> dict[str, dict]:
    entries = profile.get("proxies")
    if not isinstance(entries, list):
        return {}
    nodes = {entry["name"]: entry for entry in entries if isinstance(entry, dict) and isinstance(entry.get("name"), str)}
    aliases = {"ss": "shadowsocks", "ssr": "shadowsocksr"}
    normalized = {name: {**entry, "type": aliases.get(str(entry.get("type")).casefold(), entry.get("type"))}
                  for name, entry in nodes.items()}
    return {name: entry for name, entry in nodes.items() if name != VPS_NODE and fixed_node(normalized, name)
            and not entry.get("dialer-proxy")
            and str(entry.get("type")).casefold() not in {"hysteria", "hysteria2", "tuic", "wireguard"}}


def build_profiles(endpoint: VpsEndpoint, subscription: dict, front: str) -> tuple[dict, list[dict]]:
    if front:
        front_node = direct_leaves(subscription).get(front)
        if front_node is None:
            raise DeployError("B 拓扑须选择一个可独立连接的机场前置节点")
        groups = subscription.get("proxy-groups") or []
        if any(isinstance(item, dict) and item.get("name") == VPS_NODE for item in [*subscription["proxies"], *groups]):
            raise DeployError("订阅已有同名节点或策略组，请使用其他配置")
        landing = endpoint.proxy(front)
        return {**subscription, "proxies": [*subscription["proxies"], landing]}, [front_node, landing]
    landing = endpoint.proxy()
    return {"mode": "rule", "proxies": [landing], "rules": ["MATCH,DIRECT"]}, [landing]


def _ports() -> tuple[int, int]:
    with socket.socket() as first, socket.socket() as second:
        first.bind(("127.0.0.1", 0))
        second.bind(("127.0.0.1", 0))
        return first.getsockname()[1], second.getsockname()[1]


def front_verified(front_node: dict, observed: set[tuple[str, int]]) -> bool:
    try:
        resolved = socket.getaddrinfo(front_node["server"], int(front_node["port"]), type=socket.SOCK_STREAM)
    except (OSError, KeyError, TypeError, ValueError):
        return False
    expected = {(str(ip_address(address[0])), address[1]) for *_, address in resolved}
    return bool(expected & observed) and all(
        target in expected or ip_address(target[0]).is_loopback for target in observed
    )


@contextmanager
def observe_front(proxy, front_node: dict):
    """Correlate a dedicated preview's outbound connections with its configured first hop."""
    stop = Event()
    seen: set[tuple[str, int]] = set()
    process = psutil.Process(proxy.pid)

    def collect() -> None:
        while not stop.is_set():
            try:
                for connection in process.net_connections(kind="tcp"):
                    if connection.status == psutil.CONN_ESTABLISHED and connection.raddr:
                        address = ip_address(connection.raddr.ip)
                        seen.add((str(getattr(address, "ipv4_mapped", None) or address), connection.raddr.port))
            except (psutil.Error, PermissionError, RuntimeError, OSError):
                return
            stop.wait(.08)

    watcher = Thread(target=collect, name="VPS first-hop verification", daemon=True)
    watcher.start()
    try:
        yield
    finally:
        stop.set()
        watcher.join(3)
    if watcher.is_alive() or not front_verified(front_node, seen):
        raise DeployError("未观察到临时 Mihomo 仅通过所选机场前置建立连接，已阻止写入")


def configured_front(profile: dict, expected: str) -> bool:
    proxies = profile.get("proxies")
    if not isinstance(proxies, list):
        return False
    landing = next((node for node in proxies if isinstance(node, dict) and node.get("name") == VPS_NODE), {})
    return landing.get("dialer-proxy") == expected and expected in direct_leaves(profile)


@contextmanager
def preview_proxy(verge: Path, nodes: list[dict]):
    engine = next((path for path in (verge.with_name("verge-mihomo.exe"), verge.with_name("verge-mihomo-alpha.exe"))
                   if path.is_file()), None)
    if engine is None:
        raise DeployError("找不到 Clash Verge 自带的 Mihomo，无法预检 VPS 链路")
    port, controller = _ports()
    with TemporaryDirectory(prefix="winshield-vps-") as name:
        directory = Path(name)
        config = directory / "config.yaml"
        config.write_text(yaml.safe_dump({
            "mixed-port": port, "allow-lan": False, "bind-address": "127.0.0.1", "mode": "rule",
            "external-controller": f"127.0.0.1:{controller}", "secret": token_hex(24),
            "proxies": nodes, "rules": [f"MATCH,{VPS_NODE}"],
        }, allow_unicode=True, sort_keys=False), encoding="utf-8")
        process = subprocess.Popen([str(engine), "-d", str(directory), "-f", str(config)],
                                   cwd=directory, creationflags=CREATE_NO_WINDOW,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            until = monotonic() + 12
            while process.poll() is None and monotonic() < until:
                proxy = discover_proxy(port)
                if proxy.pid == process.pid and proxy.controller == controller and proxy.secret and proxy.healthy():
                    yield proxy
                    return
                sleep(.25)
            raise DeployError("临时 Mihomo 启动失败，请检查前置节点格式、VPS 协议与 TLS 设置")
        finally:
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=5)
