"""四维验收的真实探针适配层（acceptance.py 保持纯逻辑，本模块负责接线）。

只复用现有能力，不改防护核心：
- firewall  → claude_probe.inspect_windows()（windows_network.ps1 inspect）
- exits     → exit_sample / confirm_exit / cloudflare_exit（经神盾专用入口），裸 IP trace 仅记录
- dns       → dns_samples + verify_google_public_dns，国内判定与 claude_policy.dns_issue 同口径
- kernel_stop → 通过 Mihomo 本地控制器（与部署 stage_route 相同的 reload_mihomo 通道）
                撤下神盾专用入口 17896，核验受保护中继无直连、熔断触发，再恢复原配置。

断核说明：Mihomo 控制器没有"停止内核进程"的接口，杀进程又无法自动拉起（服务模式还需管理员）。
因此这里撤下的是受保护链路唯一依赖的专用入口监听，对受保护会话等效于内核掉线；
内核其余端口与日常流量不受影响，恢复时内核 PID 不变。

所有探针在后台线程调用（acceptance.run_acceptance 内），禁止访问 claude.ai / api.anthropic.com。
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
import os
from pathlib import Path
import socket
import time
from typing import Callable, Optional

import psutil

from winshield.guards.app_split import SPLIT_LISTENER, SPLIT_PORT, inspect_saved_split_script
from winshield.guards.claude_policy import DOMESTIC_DNS, DOMESTIC_OPERATORS
from winshield.guards import claude_probe as cp

NEUTRAL_TARGET = b"one.one.one.one:443"
STOP_WAIT_S = 6.0
TRIP_WAIT_S = 6.0
RECOVER_WAIT_S = 25.0


def verge_runtime_config() -> Path:
    return Path(os.environ.get("APPDATA", ".")) / "io.github.clash-verge-rev.clash-verge-rev" / "clash-verge.yaml"


@dataclass
class ProbeContext:
    """一次验收的共享上下文：探针间复用代理与出口，避免重复联网。"""

    pins: tuple[str, ...] = ()
    port: int = 0
    gate: object = None  # claude_guard.GuardGate；为 None 时断核维不可执行
    runtime_config: Path = field(default_factory=verge_runtime_config)
    _proxy: Optional[cp.Proxy] = None
    _exit: object = None

    def family(self) -> int:
        from winshield.acceptance import _pin_networks

        nets = _pin_networks(self.pins)
        return 6 if nets and all(n.version == 6 for n in nets) else 4

    def proxy(self) -> cp.Proxy:
        if self._proxy is None:
            from winshield.guards.claude_guard import verge_script_path

            selected = self.port or (SPLIT_PORT if inspect_saved_split_script(verge_script_path())[0] else 0)
            proxy = cp.discover_proxy(selected)
            if not proxy.healthy():
                raise RuntimeError(f"受保护代理入口 127.0.0.1:{proxy.port or selected} 未在线")
            self._proxy = proxy
        return self._proxy

    def primary_exit(self):
        if self._exit is None:
            sample, _ = cp.exit_sample(self.proxy(), self.family(), {})
            self._exit = sample or cp.Exit("")
        return self._exit


# -- 维 1：防火墙 ---------------------------------------------------------------
def firewall_probe(ctx: ProbeContext) -> dict:
    windows = cp.inspect_windows()
    if not windows:
        raise RuntimeError("无法读取 Windows 防火墙状态（PowerShell inspect 失败）")
    verified = [str(p) for p in windows.get("programs") or [] if p]
    configured = [str(p) for p in windows.get("configured") or [] if p]
    verified_keys = {p.casefold() for p in verified}
    enabled = bool(windows.get("firewall"))
    return {
        # inspect 只返回通过核验（已启用、出站、阻断、远端网段完整）的神盾规则对应程序
        "rules": [{"name": f"WinShield_ClaudeGuard · {Path(p).name}", "enabled": True,
                   "action": "Block", "program": p} for p in verified],
        "profiles": {"域/专用/公用": enabled},
        "generation_ok": bool(windows.get("generation")) if verified else None,
        "missing_programs": [p for p in configured if p.casefold() not in verified_keys],
    }


# -- 维 2：IP 一致性 ------------------------------------------------------------
def exits_probe(ctx: ProbeContext) -> dict:
    proxy = ctx.proxy()
    family = ctx.family()
    raw_host = "2606:4700:4700::1111" if family == 6 else "1.1.1.1"
    with ThreadPoolExecutor(max_workers=4) as pool:
        primary = pool.submit(ctx.primary_exit)
        secondary = pool.submit(cp.confirm_exit, proxy, family)
        trace = pool.submit(cp.cloudflare_exit, proxy, family)
        raw = pool.submit(cp._trace, proxy, raw_host)
        result = {
            "primary": primary.result().ip,
            "secondary": secondary.result().ip,
            "cloudflare_trace": trace.result().ip,
        }
        try:
            result["raw_ip_trace"] = cp.trace_ip(raw.result()[0])
        except Exception:  # 裸 IP 仅记录，失败不影响结论
            result["raw_ip_trace"] = ""
    return result


# -- 维 3：DNS -------------------------------------------------------------------
def _domestic(resolver) -> bool:
    return (resolver.ip in DOMESTIC_DNS or resolver.country == "CN"
            or any(name in resolver.name.casefold() for name in DOMESTIC_OPERATORS))


def dns_probe(ctx: ProbeContext) -> dict:
    proxy = ctx.proxy()
    exit_info = ctx.primary_exit()
    with ThreadPoolExecutor(max_workers=6) as pool:
        samples, complete = cp.dns_samples(proxy.port, pool)
    google = cp.verify_google_public_dns(proxy.port, samples) if complete else frozenset()
    exit_asn = exit_info.asn.split()[0] if exit_info.asn else ""
    resolvers = []
    for sample in samples:
        official = sample.ip in google and not sample.ecs
        same_net = bool(exit_info.country and sample.country == exit_info.country
                        and exit_asn and sample.asn == exit_asn)
        if official:
            provider = "Google Public DNS（官方网段）"
        elif same_net:
            provider = f"与出口同地区同网 {exit_asn}"
        else:
            provider = sample.name or sample.country or ""
        resolvers.append({
            "ip": sample.ip, "provider": provider, "official_range": official,
            "consistent_with_exit": same_net, "domestic_isp": _domestic(sample), "ecs": sample.ecs,
        })
    return {"resolvers": resolvers, "complete": bool(complete)}


# -- 维 4：断核阻断 --------------------------------------------------------------
def _relay_blocks(port: int) -> bool:
    """向受保护中继发起中性 CONNECT；建立隧道即视为泄漏（False），拒绝/503/断开为阻断（True）。"""
    if not port:
        return True
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
            sock.settimeout(6)
            sock.sendall(b"CONNECT " + NEUTRAL_TARGET + b" HTTP/1.1\r\nHost: " + NEUTRAL_TARGET + b"\r\n\r\n")
            head = sock.recv(64)
    except OSError:
        return True
    return not head.startswith((b"HTTP/1.1 200", b"HTTP/1.0 200"))


def _down_config(mapping: dict) -> dict:
    listeners = [item for item in mapping.get("listeners") or []
                 if not (isinstance(item, dict) and (item.get("name") == SPLIT_LISTENER
                                                      or str(item.get("port")) == str(SPLIT_PORT)))]
    rules = [rule for rule in mapping.get("rules") or []
             if not (isinstance(rule, str) and rule.replace(" ", "").startswith(f"IN-PORT,{SPLIT_PORT},"))]
    return {**mapping, "listeners": listeners, "rules": rules}


def _has_split(mapping: dict, node: str) -> bool:
    return any(isinstance(item, dict) and item.get("name") == SPLIT_LISTENER
               and str(item.get("port")) == str(SPLIT_PORT) and item.get("proxy") == node
               for item in mapping.get("listeners") or [])


def _control_handle(armed: cp.Proxy) -> cp.Proxy:
    """17896 撤下后仍能通过同一内核（PID+启动时间不变）的其他存活端口调用控制器。"""
    owned = set()
    try:
        owned = {c.laddr.port for c in psutil.net_connections(kind="tcp")
                 if c.pid == armed.pid and c.status == psutil.CONN_LISTEN}
    except (psutil.Error, PermissionError, RuntimeError, OSError):
        pass
    for port in (*cp.DEFAULT_PORTS, armed.controller):
        if port and port != SPLIT_PORT and port in owned:
            return replace(armed, port=port)
    return armed


def _wait(predicate: Callable[[], bool], timeout_s: float, step: float = 0.25) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(step)
    return predicate()


def kernel_stop_probe(ctx: ProbeContext) -> dict:
    from winshield.deploy import dump_yaml, route_config, yaml_mapping
    from winshield.guards.claude_guard import mihomo_chain

    gate = ctx.gate
    if gate is None:
        return {"skipped": "未连接护盾服务，无法观察熔断状态"}
    lease, _, armed, chain, *_ = gate.read()
    if not lease:
        return {"skipped": "护盾未布防。请先完成六项安检并布防，再做断核阻断测试"}
    if armed.port != SPLIT_PORT or not armed.mihomo or not chain:
        return {"skipped": f"当前布防链路不是神盾专用入口 {SPLIT_PORT}，断核模拟仅支持应用分流模式"}
    live = cp.discover_proxy(SPLIT_PORT)
    if (live.pid, live.started) != (armed.pid, armed.started) or mihomo_chain(live)[0] != chain:
        return {"skipped": "专用入口与布防时的内核或节点不一致，请先复检"}
    try:
        disk = ctx.runtime_config.read_bytes()
        mapping = yaml_mapping(disk)
        restore = disk.decode("utf-8-sig") if _has_split(mapping, chain) else \
            dump_yaml(route_config(mapping, chain)).decode("utf-8")
        down = dump_yaml(_down_config(mapping)).decode("utf-8")
    except Exception as exc:  # DeployError / OSError：未动任何配置
        return {"skipped": f"无法从 Clash Verge 运行配置生成恢复方案，测试未执行（{type(exc).__name__}）"}

    result = {"leaked": False, "tripped": False, "recovered": False, "trip_reason": "",
              "exit_ok": None, "was_armed": True}
    stopped = False
    try:
        if not cp.reload_mihomo(live, down):
            return {"skipped": "Mihomo 控制器未接受断开配置，测试未执行，链路未改动"}
        stopped = True
        if not _wait(lambda: not cp.probe_port(SPLIT_PORT), STOP_WAIT_S):
            raise RuntimeError(f"控制器已接受重载但专用入口 {SPLIT_PORT} 仍在线")
        relay_port = gate.relay.port
        blocked_early = _relay_blocks(relay_port)
        result["tripped"] = _wait(lambda: not gate.read()[0], TRIP_WAIT_S)
        result["trip_reason"] = gate.read()[6] or ""
        blocked_late = _relay_blocks(relay_port)
        result["leaked"] = not (blocked_early and blocked_late)
    finally:
        if stopped:
            handle = _control_handle(armed)
            for _ in range(3):
                if cp.reload_mihomo(handle, restore):
                    break
                time.sleep(1)
            dedicated = {}

            def back() -> bool:
                proxy = cp.discover_proxy(SPLIT_PORT)
                ok = proxy.mihomo and proxy.pid == armed.pid and mihomo_chain(proxy)[0] == chain
                if ok:
                    dedicated["proxy"] = proxy
                return bool(ok)

            result["recovered"] = _wait(back, RECOVER_WAIT_S, step=0.5)
            if result["recovered"] and ctx.pins:
                from winshield.acceptance import _in_pin, _pin_networks

                observed = cp.cloudflare_exit(dedicated["proxy"], ctx.family()).ip
                result["exit_ok"] = bool(observed) and _in_pin(observed, _pin_networks(ctx.pins))
    return result


def build_probes(pins=(), port: int = 0, gate=None, runtime_config: Path | None = None) -> dict:
    ctx = ProbeContext(pins=tuple(pins or ()), port=port, gate=gate,
                       **({"runtime_config": runtime_config} if runtime_config else {}))
    return {
        "firewall": lambda: firewall_probe(ctx),
        "exits": lambda: exits_probe(ctx),
        "dns": lambda: dns_probe(ctx),
        "kernel_stop": lambda: kernel_stop_probe(ctx),
    }
