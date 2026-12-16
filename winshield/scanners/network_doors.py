"""
网络护盾引擎：开放端口 (Open Doors)、实时连接 (Connections) 与局域网设备雷达 (Devices)
复刻 Mac Shield 的三大网络可见性工作区：
1. Open Doors: 枚举本机所有监听端口，区分 0.0.0.0 全网暴露与 127.0.0.1 回环，定位进程与高危服务
2. Connections: 枚举实时外部连接，并发缓存解析反向 DNS 真实域名，标记临时目录/异常外联进程，并支持一键防火墙封禁
3. Devices: 解析局域网 ARP 邻居表，识别厂商前缀 (OUI)、网关与疑似 ARP 欺骗冲突
"""

from __future__ import annotations
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import re
import socket
from typing import Dict, List, Tuple

import psutil

from winshield.models import ConnectionEntry, Finding, LanDevice, PortEntry, RiskLevel
from winshield.utils import run_cmd_safe, run_elevated_wait


COMMON_PORTS: Dict[int, Tuple[str, bool]] = {
    21: ("FTP 文件传输 (明文高危)", True),
    22: ("SSH 远程终端", True),
    23: ("Telnet 明文远程控制", True),
    80: ("HTTP Web 服务", False),
    135: ("Windows RPC 远程过程调用", False),
    139: ("NetBIOS 局域网会话", True),
    443: ("HTTPS 加密服务", False),
    445: ("SMB 文件共享 (重点防护)", True),
    1234: ("LM Studio 本地推理", True),
    1433: ("SQL Server 数据库", True),
    3000: ("本地 Web 开发服务", False),
    3306: ("MySQL 数据库", True),
    3389: ("RDP 远程桌面", True),
    5173: ("Vite 前端开发服务器", False),
    5432: ("PostgreSQL 数据库", True),
    5900: ("VNC 远程屏幕共享", True),
    6379: ("Redis 缓存库 (常无密码!)", True),
    7860: ("Gradio / AI WebUI", True),
    8000: ("Python / 本地 API 服务", False),
    8080: ("HTTP 代理 / Web 服务", False),
    9222: ("Chrome / Electron 远程调试端口 (高危!)", True),
    11434: ("Ollama 本地大模型", True),
    27017: ("MongoDB 数据库", True),
}

OUI_VENDORS: Dict[str, str] = {
    "00:50:56": "VMware 虚拟网卡",
    "00:0C:29": "VMware 虚拟网卡",
    "00:15:5D": "Microsoft Hyper-V",
    "08:00:27": "VirtualBox 虚拟机",
    "DC:A6:32": "Raspberry Pi 树莓派",
    "B8:27:EB": "Raspberry Pi 树莓派",
    "24:0A:C4": "Espressif (智能家居/IoT)",
    "30:AE:A4": "Espressif (智能家居/IoT)",
    "AC:DE:48": "Apple 设备",
    "F0:18:98": "Apple 设备",
    "3C:22:FB": "Apple 设备",
    "BC:D0:74": "Apple 设备",
    "00:E0:4C": "Realtek 有线网卡",
    "04:D4:C4": "ASUS 华硕网络设备",
    "24:4B:FE": "ASUS 华硕网络设备",
    "50:C7:BF": "TP-Link 路由器/终端",
    "EC:17:2F": "TP-Link 路由器/终端",
    "60:38:E0": "TP-Link 路由器/终端",
    "48:8A:D2": "华为 / 荣耀终端",
    "88:66:39": "华为网络设备",
    "64:90:C1": "小米 / Redmi 设备",
    "28:6C:07": "小米路由器/智能设备",
    "A4:C3:F0": "Intel 无线网卡",
    "8C:8D:28": "Intel 无线网卡",
}

_DNS_CACHE: Dict[str, str] = {}

SUSPICIOUS_PATH_TOKENS = ("\\appdata\\local\\temp\\", "\\downloads\\", "\\public\\", "\\perflogs\\")


def _resolve_proc_info(pid: int | None) -> Tuple[str, str]:
    if not pid:
        return ("System", "")
    if pid == 4:
        return ("System (NT Kernel)", "NT Kernel & System")
    try:
        p = psutil.Process(pid)
        name = p.name()
        try:
            exe = p.exe()
        except Exception:
            exe = ""
        return (name, exe)
    except Exception:
        return (f"PID {pid}", "")


def _is_loopback(ip_str: str) -> bool:
    if ip_str in ("127.0.0.1", "::1", "localhost"):
        return True
    try:
        return ipaddress.ip_address(ip_str).is_loopback
    except Exception:
        return ip_str.startswith("127.")


def _reverse_dns_lookup(ip_str: str) -> str:
    if ip_str in _DNS_CACHE:
        return _DNS_CACHE[ip_str]
    try:
        old_to = socket.getdefaulttimeout()
        socket.setdefaulttimeout(0.45)
        try:
            host, _, _ = socket.gethostbyaddr(ip_str)
        finally:
            socket.setdefaulttimeout(old_to)
        _DNS_CACHE[ip_str] = host
        return host
    except Exception:
        _DNS_CACHE[ip_str] = "直接 IP 连接"
        return "直接 IP 连接"


def scan_open_doors_and_connections() -> Tuple[List[PortEntry], List[ConnectionEntry], List[Finding]]:
    open_ports: List[PortEntry] = []
    connections: List[ConnectionEntry] = []
    findings: List[Finding] = []

    try:
        raw_conns = psutil.net_connections(kind="inet")
    except Exception:
        raw_conns = []

    seen_listeners = set()
    raw_ext_conns = []

    for c in raw_conns:
        proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
        if not c.laddr:
            continue

        lip = c.laddr.ip
        lport = c.laddr.port

        # 1. Open Doors (监听中的服务)
        if c.status == psutil.CONN_LISTEN:
            dedup_key = (proto, lip, lport, c.pid or 0)
            if dedup_key in seen_listeners:
                continue
            seen_listeners.add(dedup_key)

            proc_name, exe_path = _resolve_proc_info(c.pid)
            loopback = _is_loopback(lip)
            scope = "仅本机回环" if loopback else "外部/局域网可达"
            svc_hint, high_risk_port = COMMON_PORTS.get(lport, ("自定义应用端口", False))

            risk = RiskLevel.SAFE
            reason = "仅限本机内部通信"

            exe_low = exe_path.lower()
            if any(tok in exe_low for tok in SUSPICIOUS_PATH_TOKENS):
                risk = RiskLevel.CRITICAL
                reason = "位于临时或下载目录的程序正在开启网络监听（疑似木马后门）"
            elif not loopback:
                if lport in (9222, 6379, 27017, 23):
                    risk = RiskLevel.CRITICAL
                    reason = f"高危无鉴权/远程调试端口 ({svc_hint}) 向局域网直接敞开！"
                elif high_risk_port and lport not in (445, 139):
                    risk = RiskLevel.HIGH
                    reason = f"敏感服务 ({svc_hint}) 允许外部设备连接"
                elif lport in (445, 139, 135):
                    risk = RiskLevel.LOW
                    reason = "Windows 系统内置局域网通信服务（依靠防火墙保护）"
                else:
                    risk = RiskLevel.MEDIUM
                    reason = "绑定在 0.0.0.0/全网卡，同一 Wi-Fi 设备可尝试探测连接"

            open_ports.append(
                PortEntry(
                    protocol=proto,
                    local_ip=lip,
                    port=lport,
                    exposure_scope=scope,
                    pid=c.pid or 0,
                    process_name=proc_name,
                    exe_path=exe_path,
                    service_hint=svc_hint,
                    risk=risk,
                    risk_reason=reason,
                )
            )

        # 2. Connections (活跃外部连接)
        elif c.raddr and not _is_loopback(c.raddr.ip):
            if c.status in (psutil.CONN_TIME_WAIT, psutil.CONN_NONE):
                continue
            raw_ext_conns.append((proto, c))

    # 并发反向解析外部连接的真实主机名（最多取前 45 个独立 IP 快速解析，保证亚秒级响应）
    unique_rips = list({c.raddr.ip for _, c in raw_ext_conns if c.raddr})[:45]
    unresolved = [ip for ip in unique_rips if ip not in _DNS_CACHE]
    if unresolved:
        with ThreadPoolExecutor(max_workers=10) as pool:
            list(pool.map(_reverse_dns_lookup, unresolved))

    suspicious_conn_count = 0
    for proto, c in raw_ext_conns:
        rip = c.raddr.ip
        rport = c.raddr.port
        host = _DNS_CACHE.get(rip, "直接 IP 连接")
        proc_name, exe_path = _resolve_proc_info(c.pid)

        risk = RiskLevel.SAFE
        reason = "正常应用加密/常规通信"
        exe_low = exe_path.lower()
        pname_low = proc_name.lower()

        if any(tok in exe_low for tok in SUSPICIOUS_PATH_TOKENS):
            risk = RiskLevel.CRITICAL
            reason = "临时/下载目录程序正在向外传输数据！"
            suspicious_conn_count += 1
        elif pname_low in ("powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe"):
            risk = RiskLevel.HIGH
            reason = f"系统脚本/宿主工具 ({proc_name}) 正在直接发起外部网络连接！"
            suspicious_conn_count += 1
        elif rport not in (80, 443, 53, 123, 5228, 5222, 8080, 8443) and c.status == psutil.CONN_ESTABLISHED:
            risk = RiskLevel.LOW
            reason = f"使用非常规远端端口 ({rport}) 保持长连接"

        connections.append(
            ConnectionEntry(
                protocol=proto,
                local_addr=f"{c.laddr.ip}:{c.laddr.port}",
                remote_ip=rip,
                remote_port=rport,
                remote_host=host,
                status=c.status,
                pid=c.pid or 0,
                process_name=proc_name,
                exe_path=exe_path,
                risk=risk,
                risk_reason=reason,
            )
        )

    open_ports.sort(key=lambda x: (x.risk.sort_weight, 0 if "外部" in x.exposure_scope else 1, x.port))
    connections.sort(key=lambda x: (x.risk.sort_weight, x.process_name.lower()))

    high_open = [p for p in open_ports if p.risk in (RiskLevel.CRITICAL, RiskLevel.HIGH)]
    if high_open:
        names = "、".join(f"{p.process_name}(:{p.port})" for p in high_open[:4])
        findings.append(
            Finding(
                id="net_high_open_doors",
                category="网络暴露",
                title=f"检测到 {len(high_open)} 个向局域网敞开的高风险监听端口",
                detail=f"包含：{names}。在开放办公网或公共 Wi-Fi 下容易遭受端口探测攻击。",
                recommendation="前往「开放端口 (Open Doors)」检查对应进程，关闭不需要的服务或将其限制为 127.0.0.1。",
                risk=RiskLevel.CRITICAL if any(p.risk == RiskLevel.CRITICAL for p in high_open) else RiskLevel.HIGH,
                evidence=names,
            )
        )

    if suspicious_conn_count > 0:
        findings.append(
            Finding(
                id="net_suspicious_outbound",
                category="网络暴露",
                title=f"发现 {suspicious_conn_count} 条由系统脚本或临时目录发起的可疑外联",
                detail="PowerShell / CMD / WScript 或 Temp 目录程序正在与外部服务器建立连接，需警惕远控或窃密外传。",
                recommendation="立即前往「实时连接 (Connections)」核查目标 IP，必要时一键终止或使用防火墙封禁。",
                risk=RiskLevel.HIGH,
                evidence=f"{suspicious_conn_count} suspicious connections",
            )
        )

    return open_ports, connections, findings


def _lookup_oui(mac_norm: str) -> str:
    prefix = mac_norm[:8].upper()
    if prefix in OUI_VENDORS:
        return OUI_VENDORS[prefix]
    # 判断本地管理随机 MAC 地址 (第二位十六进制为 2, 6, A, E)
    if len(mac_norm) >= 2 and mac_norm[1].upper() in ("2", "6", "A", "E"):
        return "移动设备 (启用隐私随机 MAC)"
    return "通用网络终端"


def scan_lan_devices() -> Tuple[List[LanDevice], List[Finding]]:
    devices: List[LanDevice] = []
    findings: List[Finding] = []

    code, out, _ = run_cmd_safe(["arp", "-a"], timeout=6)
    if code != 0 or not out:
        return devices, findings

    current_iface = "默认网卡"
    iface_re = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})\s+---")
    entry_re = re.compile(r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F\-]{17})\s+(\S+)")

    mac_to_ips: Dict[str, List[str]] = {}

    for line in out.splitlines():
        m_if = iface_re.search(line)
        if m_if:
            current_iface = m_if.group(1)
            continue
        m_en = entry_re.match(line)
        if not m_en:
            continue

        ip_str, raw_mac, arp_type = m_en.group(1), m_en.group(2), m_en.group(3)
        mac_norm = raw_mac.replace("-", ":").upper()

        # 过滤广播与组播地址
        if mac_norm == "FF:FF:FF:FF:FF:FF" or mac_norm.startswith("01:00:5E"):
            continue
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if ip_obj.is_multicast or ip_str.endswith(".255"):
                continue
        except Exception:
            continue

        mac_to_ips.setdefault(f"{current_iface}|{mac_norm}", []).append(ip_str)
        is_gateway = ip_str.endswith(".1") or ip_str.endswith(".254")
        vendor = _lookup_oui(mac_norm)

        devices.append(
            LanDevice(
                ip=ip_str,
                mac=mac_norm,
                vendor_hint=vendor,
                interface_ip=current_iface,
                device_type="网关 / 路由器" if is_gateway else f"局域网设备 ({arp_type})",
                risk=RiskLevel.SAFE,
                note="本网段网关节点" if is_gateway else "共享当前局域网",
            )
        )

    # 检测同一网段内多个单播 IP 指向同一个 MAC（ARP 欺骗 / 中间人劫持特征）
    spoof_macs = {k.split("|")[1]: ips for k, ips in mac_to_ips.items() if len(ips) > 1}
    if spoof_macs:
        for dev in devices:
            if dev.mac in spoof_macs:
                ips_joined = ", ".join(spoof_macs[dev.mac])
                dev.risk = RiskLevel.HIGH
                dev.device_type = "疑似 ARP 冲突/嗅探"
                dev.note = f"同一 MAC 绑定了多个 IP ({ips_joined})"

        findings.append(
            Finding(
                id="lan_arp_duplicate",
                category="网络暴露",
                title="局域网 ARP 异常：发现同一硬件地址映射多个 IP",
                detail="可能是虚拟机桥接/旁路由代理，也可能是公共 Wi-Fi 下的 ARP 中间人流量劫持攻击。",
                recommendation="前往「局域网设备」核查该 MAC 对应的设备；若在陌生公共 Wi-Fi 下，建议启用 VPN 或一键开启红色警戒断网。",
                risk=RiskLevel.MEDIUM,
                evidence=str(spoof_macs),
            )
        )

    return devices, findings


def block_executable_in_firewall(exe_path: str) -> Tuple[bool, str]:
    """使用 Windows 高级防火墙一键封禁指定程序的出站联网（按需触发 UAC）"""
    if not exe_path:
        return False, "无法获取该系统进程的完整可执行路径"
    app_name = exe_path.split("\\")[-1]
    rule_name = f"WinShield_Block_{app_name}"
    params = f'/c netsh advfirewall firewall add rule name="{rule_name}" dir=out action=block program="{exe_path}" enable=yes'
    ok, msg = run_elevated_wait("cmd.exe", params)
    if ok:
        return True, f"已添加防火墙出站拦截规则：{rule_name}"
    return False, f"添加拦截规则失败：{msg}"


def unblock_winshield_firewall_rules() -> Tuple[bool, str]:
    """清除所有由神盾单应用封禁功能创建的 WinShield_Block_* 规则"""
    ps_cmd = (
        "Get-NetFirewallRule -DisplayName 'WinShield_Block_*' -ErrorAction SilentlyContinue | "
        "Remove-NetFirewallRule -ErrorAction SilentlyContinue"
    )
    ok, msg = run_elevated_wait("powershell.exe", f'-NoProfile -ExecutionPolicy Bypass -Command "{ps_cmd}"')
    return ok, ("已清理全部神盾单应用防火墙拦截规则" if ok else msg)
