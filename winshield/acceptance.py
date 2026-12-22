"""神盾 WinShield 四维网络防泄露实测（纯逻辑编排，可单测，探针可注入）。

与现有代码的衔接（不改 deploy.py / preflight.py）：
- 本模块是部署后验收层：deploy.Deployment 完成 stage_arm（六项安检与布防）
  后调用 run_acceptance() 做四维实测；preflight 是部署前信息层，两者互补。
- 所有外部探测通过 probes 字典注入，本模块不直接联网、不停内核、不读系统，
  因此可在任意平台用假探针单测。真实探针的适配层签名见文末 TODO 函数，
  对接 winshield.guards.claude_probe 的现有能力：
    exit_sample / confirm_exit / cloudflare_exit —— 双源回显与域名 trace；
    inspect_windows —— 防火墙直连锁规则与配置文件状态；
    DNS 探针 —— 复用 claude_guard 的解析器诊断（Google Public DNS 官方网段核验）；
    断核 —— 复用 guard 的熔断状态与 Mihomo 内核启停（reload_mihomo / 进程控制）。

四维口径：
1. 防火墙：直连锁规则存在且启用、配置文件状态正常；
2. IP 一致性：双源回显 + Cloudflare 域名 trace 与 pin 一致；
   裸 IP（如 1.1.1.1）出口仅记录不判失败——已知部分节点对裸 IP 目的地
   分流到其他出口，域名流量走固定出口即为正常（2026-12-16 实测）；
3. 加密 DNS：解析器为可信公共 DNS 官方网段、无国内 ISP 解析器；
4. 断核阻断：经 Mihomo 本地控制器撤下神盾专用入口 17896（对受保护会话等效
   内核掉线；控制器无停进程接口，杀进程又无法自动拉起），核验受保护入口无
   直连泄漏、熔断触发，再恢复原配置并复检出口。执行前需调用方确认；dry-run
   计划与执行函数分离（kernel_stop_plan() 只出计划，run_acceptance 确认后才执行）。

真实探针由 winshield.acceptance_probes.build_probes() 提供。

档位：basic = 基础三维（不含断核）；standard = 标准四维（含断核，
未确认 confirm_kernel_stop 时该维 skip 并注明，不判失败）。
"""
from __future__ import annotations

import ipaddress
import re
from typing import Callable, Mapping, Optional

DIMENSIONS = ("firewall", "ip_consistency", "dns", "kernel_stop")
DIMENSION_NAMES = {
    "firewall": "防火墙直连锁",
    "ip_consistency": "IP 一致性",
    "dns": "加密 DNS",
    "kernel_stop": "断核阻断",
}
LEVELS = ("basic", "standard")

# 可信公共 DNS 官方网段（解析器 IP 落入任一网段视为可信来源；
# 适配层也可直接给 trusted/official_range 标记，本表作兜底核验）
TRUSTED_DNS_NETWORKS = {
    "Google Public DNS": ("8.8.8.0/24", "8.8.4.0/24", "2001:4860:4860::/48"),
    "Cloudflare DNS": ("1.1.1.0/24", "1.0.0.0/24", "2606:4700:4700::/48"),
    "Quad9": ("9.9.9.0/24", "149.112.112.0/24", "2620:fe::/48"),
}


def _dim(status: str, reason: str, evidence: Optional[dict] = None) -> dict:
    return {"status": status, "reason": reason, "evidence": evidence or {}}


def _pin_networks(pin) -> list:
    """pin 可为单个 IP/CIDR 字符串或其可迭代集合，统一成 ip_network 列表。"""
    if pin is None:
        return []
    values = [pin] if isinstance(pin, str) else list(pin)
    networks = []
    for value in values:
        try:
            networks.append(ipaddress.ip_network(str(value).strip(), strict=False))
        except ValueError:
            continue
    return networks


def _in_pin(ip: str, networks: list) -> bool:
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    return any(addr.version == net.version and addr in net for net in networks)


def _call(probes: Mapping, name: str):
    """调用注入探针；缺失返回 None，抛错返回 ('__error__', 信息)。"""
    fn = probes.get(name)
    if fn is None:
        return None
    try:
        return fn()
    except Exception as exc:  # 探针失败是验收证据，不是编排层崩溃
        return ("__error__", f"{type(exc).__name__}: {exc}")


def _check_firewall(probes: Mapping) -> dict:
    """维 1：直连锁规则存在且启用、防火墙配置文件状态正常。

    探针 probes['firewall']() 返回示例：
    {"rules": [{"name": "WinShield_ClaudeGuard_xxx", "enabled": True,
                "action": "Block", "program": "...msedge.exe"}],
     "profiles": {"Domain": True, "Private": True, "Public": True},
     "generation_ok": True}
    """
    data = _call(probes, "firewall")
    if data is None:
        return _dim("skip", "未注入防火墙探针，跳过（适配层对接 claude_probe.inspect_windows）")
    if isinstance(data, tuple):
        return _dim("fail", f"防火墙探针执行失败：{data[1]}")
    rules = data.get("rules") or []
    profiles = data.get("profiles") or {}
    guard_rules = [r for r in rules
                   if str(r.get("name", "")).startswith("WinShield_")]
    enabled_block = [r for r in guard_rules
                     if r.get("enabled") and str(r.get("action", "")).casefold() == "block"]
    evidence = {
        "guard_rules": len(guard_rules),
        "enabled_block_rules": len(enabled_block),
        "profiles": profiles,
        "generation_ok": data.get("generation_ok"),
    }
    missing = [str(p) for p in data.get("missing_programs") or []]
    evidence["missing_programs"] = len(missing)
    if not enabled_block:
        return _dim("fail", "未发现已启用的神盾直连锁阻断规则，受保护程序可能直连泄漏", evidence)
    if missing:
        names = "、".join(p.replace("/", "\\").rsplit("\\", 1)[-1] for p in missing)
        return _dim("fail", f"{len(missing)} 个受保护程序缺少有效直连锁：{names}", evidence)
    disabled_profiles = [name for name, on in profiles.items() if not on]
    if disabled_profiles:
        return _dim("fail", f"防火墙配置文件未全部启用：{'、'.join(disabled_profiles)}", evidence)
    if data.get("generation_ok") is False:
        return _dim("fail", "直连锁状态代次校验不通过，规则可能被外部改动", evidence)
    return _dim("pass", f"直连锁阻断规则 {len(enabled_block)} 条已启用，配置文件正常", evidence)


def _check_ip_consistency(probes: Mapping, pin) -> dict:
    """维 2：双源回显 + Cloudflare 域名 trace 与 pin 一致；裸 IP 仅记录。

    探针 probes['exits']() 返回示例：
    {"primary": "203.0.113.10", "secondary": "203.0.113.10",
     "cloudflare_trace": "203.0.113.10", "raw_ip_trace": "203.0.113.20"}
    primary/secondary 为两个独立回显源，cloudflare_trace 为域名
    one.one.one.one/cdn-cgi/trace 的 ip=，raw_ip_trace 为裸 IP 目的地
    出口（可选，仅记录不判失败）。
    """
    networks = _pin_networks(pin)
    if not networks:
        return _dim("skip", "未提供 pin 绑定，无法核验出口一致性")
    data = _call(probes, "exits")
    if data is None:
        return _dim("skip", "未注入出口探针，跳过（适配层对接 exit_sample/confirm_exit/cloudflare_exit）")
    if isinstance(data, tuple):
        return _dim("fail", f"出口探针执行失败：{data[1]}")
    sources = {name: str(data.get(name) or "").strip()
               for name in ("primary", "secondary", "cloudflare_trace")}
    evidence = {**sources, "raw_ip_trace": str(data.get("raw_ip_trace") or "").strip(),
                "pin": [str(net) for net in networks]}
    missing = [name for name, ip in sources.items() if not ip]
    if missing:
        return _dim("fail", f"出口回显未完成：{'、'.join(missing)} 无结果", evidence)
    drifted = {name: ip for name, ip in sources.items() if not _in_pin(ip, networks)}
    if drifted:
        detail = "，".join(f"{name}={ip}" for name, ip in drifted.items())
        return _dim("fail", f"出口漂移，不在绑定 pin 内：{detail}", evidence)
    reason = "双源回显与 Cloudflare 域名 trace 均与 pin 一致"
    if evidence["raw_ip_trace"] and not _in_pin(evidence["raw_ip_trace"], networks):
        reason += "；裸 IP 目的地出口不同（已知节点分流，仅记录不判失败）"
    return _dim("pass", reason, evidence)


def _trusted_dns_provider(ip: str) -> Optional[str]:
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    for provider, cidrs in TRUSTED_DNS_NETWORKS.items():
        for cidr in cidrs:
            net = ipaddress.ip_network(cidr)
            if addr.version == net.version and addr in net:
                return provider
    return None


def _check_dns(probes: Mapping) -> dict:
    """维 3：解析器为可信公共 DNS 官方网段、无国内 ISP 解析器。

    探针 probes['dns']() 返回示例：
    {"resolvers": [{"ip": "8.8.8.8", "provider": "Google Public DNS",
                    "official_range": True, "domestic_isp": False}]}
    provider/official_range/domestic_isp 可由适配层标注；缺标注时
    本模块按 TRUSTED_DNS_NETWORKS 官方网段兜底核验。
    """
    data = _call(probes, "dns")
    if data is None:
        return _dim("skip", "未注入 DNS 探针，跳过（适配层对接 claude_guard 解析器诊断）")
    if isinstance(data, tuple):
        return _dim("fail", f"DNS 探针执行失败：{data[1]}")
    resolvers = data.get("resolvers") or []
    if not resolvers:
        return _dim("fail", "未测得任何 DNS 解析器，无法确认解析路径")
    incomplete = data.get("complete") is False
    evidence = {"resolvers": [
        {"ip": str(r.get("ip", "")), "provider": r.get("provider") or _trusted_dns_provider(r.get("ip", "")),
         "domestic_isp": bool(r.get("domestic_isp"))} for r in resolvers]}
    domestic = [r for r in resolvers if r.get("domestic_isp")]
    if domestic:
        ips = "、".join(str(r.get("ip", "")) for r in domestic)
        return _dim("fail", f"发现国内 ISP 解析器（高危泄漏）：{ips}", evidence)
    if incomplete:
        return _dim("fail", "权威 DNS 回显未完整返回，无法确认解析路径", evidence)
    untrusted = []
    for r in resolvers:
        ip = str(r.get("ip", ""))
        # 与护盾 dns_issue 同口径：官方网段，或与固定出口同地区同 ASN（家宽落地的本地解析器）
        verified = (r.get("official_range") is True or r.get("consistent_with_exit") is True
                    or _trusted_dns_provider(ip) is not None)
        if not verified:
            untrusted.append(ip or "(空)")
    if untrusted:
        return _dim("fail", f"解析器既不在可信公共 DNS 官方网段，也与出口不同网：{'、'.join(untrusted)}", evidence)
    providers = sorted({e["provider"] for e in evidence["resolvers"] if e["provider"]})
    return _dim("pass", f"解析器均为可信公共 DNS（{'、'.join(providers) or '官方网段核验通过'}），无国内 ISP 解析器",
                evidence)


def kernel_stop_plan() -> list:
    """断核阻断 dry-run 计划（只出计划不执行，供界面展示与用户确认）。"""
    return [
        "确认当前护盾已布防、专用入口 17896 与布防时的内核和节点一致",
        "读取 Clash Verge 运行配置，预先生成恢复方案（生成失败则不执行）",
        "经 Mihomo 本地控制器撤下专用入口 17896（模拟内核掉线，其余端口不受影响）",
        "向受保护中继发起中性请求，核验无直连泄漏（请求应被拒绝或返回 503）",
        "核验熔断已触发且给出具体原因",
        "经控制器恢复原配置，等待 17896 与固定节点恢复（内核 PID 不变）",
        "Cloudflare 域名 trace 复检出口与 pin 一致后重新布防；任一步异常走应急恢复",
    ]


def _check_kernel_stop(probes: Mapping, confirm: bool) -> dict:
    """维 4：断核阻断。未确认直接 skip；确认后调用注入的执行探针。

    探针 probes['kernel_stop']() 负责真停内核→测泄漏→查熔断→恢复，
    返回示例：{"leaked": False, "tripped": True, "recovered": True,
              "trip_reason": "本地代理进程或监听端口已掉线"}
    """
    if not confirm:
        return _dim("skip", "断核阻断会真停 Mihomo 内核，需调用方确认后执行"
                            "（confirm_kernel_stop=True）；计划见 kernel_stop_plan()",
                    {"plan": kernel_stop_plan()})
    data = _call(probes, "kernel_stop")
    if data is None:
        return _dim("skip", "未注入断核执行探针，跳过（适配层对接 guard 熔断状态与内核启停）",
                    {"plan": kernel_stop_plan()})
    if isinstance(data, tuple):
        return _dim("fail", f"断核探针执行失败：{data[1]}；请确认内核已恢复，必要时走应急恢复")
    if data.get("skipped"):
        return _dim("skip", str(data["skipped"]), {"plan": kernel_stop_plan()})
    evidence = {"leaked": bool(data.get("leaked")), "tripped": bool(data.get("tripped")),
                "recovered": bool(data.get("recovered")),
                "trip_reason": str(data.get("trip_reason") or ""),
                "exit_ok": data.get("exit_ok"), "was_armed": bool(data.get("was_armed"))}
    if evidence["leaked"]:
        return _dim("fail", "断核后受保护入口出现直连泄漏，阻断失效", evidence)
    if not evidence["tripped"]:
        return _dim("fail", "断核后熔断未触发，受保护启动未被阻止", evidence)
    if not evidence["recovered"]:
        return _dim("fail", "断核测试后专用入口未自动恢复，请在 Clash Verge 重新应用订阅或走应急脚本", evidence)
    if evidence["exit_ok"] is False:
        return _dim("fail", "专用入口已恢复，但复检出口不在绑定 pin 内，请勿重新布防", evidence)
    return _dim("pass", "断核后无直连泄漏、熔断正确触发、专用入口已自动恢复", evidence)


def run_acceptance(level: str = "basic", probes: Optional[Mapping[str, Callable]] = None,
                   pin=None, confirm_kernel_stop: bool = False) -> dict:
    """跑四维验收，返回结构化报告。

    level: "basic" 基础三维（防火墙/IP 一致性/加密 DNS）；
           "standard" 标准四维（加断核阻断，未确认时该维 skip）。
    probes: 注入字典，键 firewall/exits/dns/kernel_stop，值为无参 callable；
            缺失的探针对应维 skip，不判失败。
    pin: 绑定出口 IP/CIDR 或其集合（维 2 核验对象）。
    返回 {"level", "overall": pass|fail, "dimensions": {维: {status, reason,
    evidence}}, "passed", "failed", "skipped"}；overall 仅当无 fail 时 pass。
    """
    if level not in LEVELS:
        raise ValueError(f"level 须为 {LEVELS}，收到 {level!r}")
    probes = dict(probes or {})
    dimensions = {
        "firewall": _check_firewall(probes),
        "ip_consistency": _check_ip_consistency(probes, pin),
        "dns": _check_dns(probes),
    }
    if level == "standard":
        dimensions["kernel_stop"] = _check_kernel_stop(probes, confirm_kernel_stop)
    statuses = [d["status"] for d in dimensions.values()]
    return {
        "level": level,
        "overall": "fail" if "fail" in statuses else "pass",
        "dimensions": dimensions,
        "passed": statuses.count("pass"),
        "failed": statuses.count("fail"),
        "skipped": statuses.count("skip"),
    }


def _mask_ip(ip: str) -> str:
    """报告脱敏：IPv4 保留前两段，IPv6 保留首段，避免整 IP 外发。"""
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return str(ip)
    if addr.version == 4:
        parts = str(addr).split(".")
        return f"{parts[0]}.{parts[1]}.*.*"
    return f"{str(addr).split(':')[0]}::*"


def format_acceptance_report(report: Mapping) -> str:
    """人话版验收报告（脱敏：IP 打码，不含订阅/节点/密钥）。

    供说明书导出与「AI 配合安装」复制给 AI 定位问题。
    """
    level_name = "标准四维" if report.get("level") == "standard" else "基础三维"
    overall = "通过" if report.get("overall") == "pass" else "未通过"
    marks = {"pass": "✓ 通过", "fail": "✕ 失败", "skip": "○ 跳过"}
    lines = [
        f"神盾 WinShield 四维网络防泄露实测报告（{level_name}）",
        f"结论：{overall}（通过 {report.get('passed', 0)} / 失败 {report.get('failed', 0)}"
        f" / 跳过 {report.get('skipped', 0)}）",
    ]
    for key in DIMENSIONS:
        dim = (report.get("dimensions") or {}).get(key)
        if dim is None:
            continue
        lines.append(f"[{marks.get(dim.get('status'), dim.get('status'))}] "
                     f"{DIMENSION_NAMES[key]}：{_mask_text(dim.get('reason', ''))}")
        evidence = dim.get("evidence") or {}
        if key == "ip_consistency" and evidence:
            shown = "，".join(
                f"{name}={_mask_ip(evidence[name])}"
                for name in ("primary", "secondary", "cloudflare_trace", "raw_ip_trace")
                if evidence.get(name))
            if shown:
                lines.append(f"    出口证据（打码）：{shown}")
        if key == "dns" and evidence.get("resolvers"):
            shown = "，".join(
                f"{_mask_ip(r.get('ip', ''))}（{r.get('provider') or '未知'}）"
                for r in evidence["resolvers"])
            lines.append(f"    解析器（打码）：{shown}")
        if key == "kernel_stop" and evidence.get("trip_reason"):
            lines.append(f"    熔断原因：{_mask_text(evidence['trip_reason'])}")
    return "\n".join(lines)


_IP_TOKEN = re.compile(r"(?<![\w.:])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![\w.:])")


def _mask_text(text: str) -> str:
    """原因文本里也可能带完整 IP（如出口漂移），报告外发前逐个打码。"""
    return _IP_TOKEN.sub(lambda m: _mask_ip(m.group(0)), str(text))
