"""Claude 护盾的配置、比对与启动参数。"""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import ip_address, ip_network
import json
from pathlib import Path
import re


# Anthropic Supported Regions Policy, effective 2026-11-12.
# https://www.anthropic.com/legal/supported-regions
SUPPORTED_REGIONS = frozenset("""
AL DZ AD AO AG AR AM AU AT AZ BS BH BD BB BE BZ BJ BT BO BA BW BR BN BG BF BI
CV KH CM CA CF TD CL CO KM CG CD CR CI HR CY CZ DK DJ DM DO EC EG SV GQ ER EE SZ
ET FJ FI FR GA GM GE DE GH GR GD GT GN GW GY HT HN HU IS IN ID IQ IE IL IT JM JP
JO KZ KE KI KW KG LA LV LB LS LR LY LI LT LU MG MW MY MV ML MT MH MR MU MX FM MD
MC MN ME MA MZ NA NR NP NL NZ NI NE NG MK NO OM PK PW PS PA PG PY PE PH PL PT QA
RO RW KN LC VC WS SM ST SA SN RS SC SL SG SK SI SO SB ZA KR SS ES LK SD SR SE CH
TW TJ TZ TH TL TG TO TT TN TR TM TV UG UA AE GB US UY UZ VU VA VN ZM ZW
AX AS AI AW BM BQ BV IO KY CX CC CW FK FO GF PF TF GI GL GP GU GG IM JE MQ YT MS
NC NF MP PN PR RE BL MF PM SX GS SJ TK TC UM VG VI WF
""".split())
DOMESTIC_DNS = {"114.114.114.114", "223.5.5.5", "119.29.29.29"}
DOMESTIC_OPERATORS = (
    "china telecom", "china unicom", "china mobile", "chinanet", "alibaba",
    "aliyun", "tencent", "中国电信", "中国联通", "中国移动",
)


def save_json(path: Path, value: object) -> None:
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
    temporary.replace(path)


def normalize_pins(value: str) -> tuple[str, ...]:
    pins = []
    for item in re.split(r"[\s,，]+", value.strip()):
        if item:
            address = ip_network(item) if "/" in item else ip_address(item)
            base = address.network_address if "/" in item else address
            if not address.is_global or base.is_multicast:
                raise ValueError("绑定项必须是公网 IP 或公网 CIDR")
            pins.append(str(address))
    return tuple(dict.fromkeys(pins))


@dataclass(frozen=True)
class Exit:
    ip: str
    country: str = ""
    city: str = ""
    asn: str = ""
    timezone: str = ""
    region: str = ""
    source: str = ""
    route: tuple[str, ...] = ()
    probe_error: str = ""
    retryable: bool = False


def restricted_exit(exits: tuple[Exit, ...]) -> Exit | None:
    return next((x for x in exits if x.country and (
        x.country not in SUPPORTED_REGIONS
        or (x.country == "UA" and x.region in {"43", "14", "65", "09", "23", "40"})
    )), None)


def exit_issue(exits: tuple[Exit, ...], pins: tuple[str, ...], *, route_verified: bool = True) -> str:
    if not route_verified:
        return "等待受保护代理链路通过后核验固定出口"
    if not exits:
        return "未验证代理公网出口"
    blocked = restricted_exit(exits)
    if blocked:
        return f"出口 {blocked.ip} 位于受限地区 {blocked.country}"
    if not pins:
        return "请先绑定出口"
    networks = [ip_network(pin) for pin in pins]
    addresses = [ip_address(observation.ip) for observation in exits]
    for address in addresses:
        if not any(address in network for network in networks):
            return f"出口漂移：{address} 不在绑定白名单"
    if {x.version for x in networks} - {x.version for x in addresses}:
        return "绑定的 IP 协议栈未全部验证"
    if any(not x.country for x in exits):
        return "无法确认所有出口的国家或地区"
    return ""


def corroboration_issue(sample: Exit, confirmation: Exit, pins: tuple[str, ...], expected_node: str = "") -> str:
    family = ip_address(sample.ip).version
    if not confirmation.ip:
        parts = (f"IPv{family} 独立出口回显未完成", confirmation.source, confirmation.probe_error)
        return " · ".join(filter(None, parts))
    if expected_node and (not confirmation.route or confirmation.route[-1] != expected_node):
        return " · ".join(filter(None, (f"IPv{family} 独立出口探针链路未通过核验", confirmation.source)))
    allowed = [ip_network(pin) for pin in pins]
    if sample.ip != confirmation.ip and not all(
        any(ip_address(address) in network for network in allowed) for address in (sample.ip, confirmation.ip)
    ):
        return (f"出口回显不一致 · {sample.source or '主探针'} {sample.ip} / "
                f"{confirmation.source} {confirmation.ip}")
    return ""


@dataclass(frozen=True)
class Resolver:
    ip: str
    country: str
    asn: str
    name: str = ""
    ecs: bool = False


def dns_issue(
    samples: tuple[Resolver, ...], exits: tuple[Exit, ...], complete: bool,
    *, verified_public_dns: frozenset[str] = frozenset(),
) -> str:
    for sample in samples:
        if (sample.ip in DOMESTIC_DNS or sample.country == "CN"
                or any(name in sample.name.casefold() for name in DOMESTIC_OPERATORS)):
            return f"DNS 高危：{'EDNS 客户端子网' if sample.ecs else '解析器'} {sample.ip} · {sample.name or sample.country}"
    if not complete or not samples:
        return "权威 DNS 回显未完整返回"
    countries = {x.country for x in exits if x.country}
    networks = {x.asn.split()[0] for x in exits if x.asn}
    for sample in samples:
        if sample.ecs:
            # ECS 回显的是节点分流子网，不是解析器本身；国内高危已在上方拦截，
            # 地区/ASN 一致性只查解析器，避免分流网段误报熔断。
            continue
        if not sample.country or sample.country not in countries:
            return f"DNS 地区不一致：{sample.ip} · {sample.country or '未知'}"
        if not sample.ecs and sample.asn in ("AS15169", "AS13335"):  # Google/Cloudflare Public DNS，地区已在上方核对，国内高危已拦截
            continue
        if not sample.asn or sample.asn not in networks:
            return f"DNS ASN 不一致：{sample.ip} · {sample.asn or '未知'}"
    return ""


CLEAN_BROWSER_SWITCHES = ("--disable-extensions", "--disable-sync")


def browser_command(exe: Path, profile: Path, port: int, url: str = "https://claude.ai/",
                    *, clean_browser: bool = True) -> list[str]:
    return [
        str(exe), f"--user-data-dir={profile}", f"--proxy-server=http://127.0.0.1:{port}",
        "--proxy-bypass-list=<-loopback>",
        "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--disable-quic",
        "--lang=en-US", "--no-first-run", *(CLEAN_BROWSER_SWITCHES if clean_browser else ()), url,
    ]


def proxy_environment(port: int, timezone: str, original: dict[str, str]) -> dict[str, str]:
    proxy = f"http://127.0.0.1:{port}"
    values = {"HTTP_PROXY": proxy, "HTTPS_PROXY": proxy, "ALL_PROXY": proxy,
              "NO_PROXY": "localhost,127.0.0.1", "TZ": timezone}
    env = {key: value for key, value in original.items() if key.upper() not in values}
    env.update({key: value for key, value in values.items() if value})
    return env


def audit_global_chain(config: dict, proxies: dict) -> tuple[str, str]:
    if str(config.get("mode", "")).lower() != "global":
        automated = [name for name, group in proxies.items() if isinstance(group, dict) and
                     str(group.get("type", "")).casefold().replace("-", "") in {"urltest", "loadbalance", "fallback"}]
        detail = "Mihomo 未启用全局固定链路，域名规则可能走不同出口"
        if automated:
            detail += f" · 配置含 {len(automated)} 个自动切换组"
        return "", detail
    current = "GLOBAL"
    visited = set()
    while current in proxies and current not in visited:
        visited.add(current)
        group = proxies[current]
        if not isinstance(group, dict):
            break
        kind = str(group.get("type", "")).casefold().replace("-", "")
        if kind in {"urltest", "loadbalance", "fallback", "relay"}:
            return "", f"Mihomo 节点组 {current} 使用 {group['type']}"
        if kind in {"direct", "reject", "rejectdrop", "pass", "compatible", "dns", ""}:
            return "", f"Mihomo 链路包含不可验证节点 {current}"
        if kind != "selector":
            if not group.get("all") and len(visited) > 1:
                return current, f"Mihomo 手动链路 · {' → '.join(sorted(visited - {current}))} → {current}"
            break
        current = str(group.get("now") or "")
    return "", "无法确认 Mihomo 的手动固定节点"
