"""Claude 护盾后台巡检、熔断状态、事件日志与 Windows 操作。"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import datetime
from ipaddress import ip_address, ip_network
import json
import os
from pathlib import Path
import subprocess
from threading import Lock
import time
from uuid import uuid4

import psutil
from PySide6.QtCore import QLocale, QObject, QThread, QTimeZone, QTimer, Signal, Slot

from winshield.guards.app_split import (
    SPLIT_PORT,
    WEB_ENTRIES,
    SplitVerification,
    audit_split_chain,
    fixed_node,
    inspect_saved_split_script,
    update_verge_script,
    verify_split_effective,
)
from winshield.guards.claude_clients import (
    RESTRICTED_NATIVE_ACTIONS,
    Clients,
    NativeClientAudit,
    audit_native_clients,
    discover_clients,
    launch_client,
)
from winshield.guards.claude_policy import (
    DOMESTIC_DNS,
    PROBE_FAILURE_THRESHOLD,
    PROBE_FAST_RECHECK_DELAY,
    CorroborationVerdict,
    Exit,
    audit_global_chain,
    corroboration_issue,
    dns_issue,
    evaluate_corroboration,
    exit_issue,
    format_probe_failure,
    ip_matches_pins,
    is_egress_drift_reason,
    is_local_proxy_error,
    normalize_pins,
    restricted_exit,
    save_json,
)
from winshield.guards.claude_probe import (
    POWERSHELL,
    SYSTEM32,
    WINDOWS_SCRIPT,
    PrimaryExit,
    Proxy,
    cloudflare_exit,
    confirm_exit,
    controller_json,
    discover_proxy,
    dns_samples,
    exit_sample,
    inspect_windows,
    json_dict,
    location_disabled,
    observe_primary_exit,
    physical_ipv4,
    physical_ipv6,
    reload_mihomo,
    topology,
    verify_google_public_dns,
)
from winshield.guards.claude_relay import ClaudeRelay
from winshield.utils import get_data_dir, run_cmd_safe, run_elevated_wait

_DEFAULT_EXIT_SAMPLE = exit_sample
PROBE_FAST_RECHECK_TIMEOUT = 6


CHECK_NAMES = ("代理链路", "固定出口", "远端 DNS", "IPv6 旁路", "系统定位", "系统时钟")
LAUNCH_ACTIONS = (*WEB_ENTRIES, "desktop", "cli")
ALL_CLIENT_ACTIONS = (*LAUNCH_ACTIONS, *RESTRICTED_NATIVE_ACTIONS)
HEALTH_INTERVAL_MS = 25_000
LEASE_SECONDS = 150  # 虚拟机探针偶发慢，53 秒租约会误报复检超时
DNS_INTERVAL = 100


def change_windows(action: str, programs: tuple[Path, ...] = (), *, owner: str = "") -> tuple[bool, str]:
    result_file = get_data_dir() / f"winshield_net_result_{uuid4().hex[:12]}.json"
    args = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-File", str(WINDOWS_SCRIPT), "-Action", action, "-ResultFile", str(result_file)]
    if programs:
        payload = base64.b64encode(json.dumps(list(map(str, programs))).encode("utf-8")).decode("ascii")
        args += ["-Payload", payload]
    if owner:
        args += ["-DeploymentOwner", owner]
    try:
        ok, message = run_elevated_wait(str(POWERSHELL), subprocess.list2cmdline(args), timeout_ms=120_000)
        if not ok and result_file.is_file():
            try:
                info = json_dict(result_file.read_text(encoding="utf-8-sig"))
            except OSError:
                info = {}
            detail = str(info.get("message") or "").strip()
            stage = str(info.get("stage") or "").strip()
            if detail:
                prefix = f"网络操作 {action}（{stage}）失败" if stage else f"网络操作 {action} 失败"
                return False, f"{prefix}：{detail}"
        if not ok:
            return False, f"网络操作 {action} 未完成：{message}"
        return True, message
    finally:
        try:
            result_file.unlink(missing_ok=True)
        except OSError:
            pass


@dataclass(frozen=True)
class Check:
    passed: bool
    detail: str


@dataclass(frozen=True)
class GuardStatus:
    pins: tuple[str, ...] = ()
    port: int = 0
    browser: str = "edge"
    exits: tuple[Exit, ...] = ()
    checks: tuple[Check, ...] = ()
    link: str = ""
    route: str = ""
    windows: str = "尚未验证 Windows 规则"
    dns_observations: str = ""
    fingerprint: str = ""
    risk: str = ""
    trip: str = ""
    probe_jitter: str = ""
    probe_failure_streak: int = 0
    armed: bool = False
    ready: bool = False
    launchable: tuple[str, ...] = ()
    native_clients: tuple[NativeClientAudit, ...] = ()
    split_nodes: tuple[str, ...] = ()
    split_installed: bool = False
    split_live: bool = False
    split_verification: SplitVerification = SplitVerification()
    split_recoverable: bool = False
    history: tuple[str, ...] = ()
    message: str = ""


LOCK_MISSING_MARK = "需要安装并验证客户端直连锁"


def lock_missing(status: GuardStatus) -> bool:
    """直连锁未安装/未验证（规则被禁用、删除或从未安装）。"""
    return LOCK_MISSING_MARK in status.windows


def lock_only_blocked(status: GuardStatus) -> bool:
    """未布防且仅因直连锁缺失而未 ready：六项安检全过，或仅 IPv6 项因锁缺失报警。

    这是布防自愈的唯一触发条件；其它安检失败（代理、出口、DNS 等）不自愈，
    避免在链路本身有问题时弹 UAC 装锁掩盖真因。
    """
    if status.ready or status.armed or not lock_missing(status):
        return False
    if len(status.checks) != len(CHECK_NAMES):
        return False
    for index, check in enumerate(status.checks):
        if check.passed:
            continue
        # IPv6 旁路项在物理网卡有公网 IPv6 且锁缺失时必然失败，装锁即可修复
        if index == 3 and check.detail.startswith("发现直连风险"):
            continue
        return False
    return True


def split_only_blocked(status: GuardStatus) -> bool:
    """未布防且专用入口可自愈：脚本已保存、17896 未加载，但 Mihomo 常规端口健康。

    典型场景是 Clash 内核重启后专用入口监听未回来；此时六项安检会因入口离线
    连带失败，不能用安检全过作触发条件。是否真能布防仍由自愈后的完整复检决定。
    """
    verification = status.split_verification
    return (not status.ready and not status.armed and status.split_recoverable
            and verification.script_saved and not verification.listener_loaded)


class GuardGate:
    def __init__(self, data: Path):
        self.data = data
        self.file = data / "claude_guard_lease"
        self.snapshot = data / "claude_guard_windows.json"
        self.lock = Lock()
        self.relay = ClaudeRelay()
        self.lease_id = ""
        self.deadline = 0.0
        self.proxy = Proxy(0)
        self.chain = ""
        self.interfaces = ()
        self.generation = ""
        self.trip = "上次会话未正常关闭，请复检" if self.file.exists() else ""
        self.stopping = False

    def close(self, reason: str = "", *, expected: str | None = None, stop: bool = False) -> bool:
        with self.lock:
            if expected is not None and self.lease_id != expected:
                return False
            self.stopping |= stop
            had_lease = bool(self.lease_id)
            self.lease_id = ""
            self.relay.disarm()
            if had_lease and reason:
                self.trip = reason
            if had_lease:
                try:
                    self.file.unlink(missing_ok=True)
                except OSError:
                    pass
            return had_lease

    def valid_generation(self, generation: str) -> bool:
        try:
            return bool(generation) and json_dict(self.snapshot.read_text(encoding="utf-8")).get("generation") == generation
        except OSError:
            return False

    def arm(self, proxy: Proxy, chain: str, interfaces: tuple, verified_at: float, generation: str) -> None:
        if verified_at + LEASE_SECONDS <= time.monotonic():
            raise ValueError("出口探测结果已过期")
        with self.lock:
            if self.stopping:
                raise ValueError("护盾正在退出")
            if (self.data / "code_red_state.json").exists():
                state = json_dict((self.data / "code_red_state.json").read_text(encoding="utf-8"))
                if state.get("active") and state.get("mode") != "drill":
                    raise ValueError("红色警戒生效中")
            lease_id = uuid4().hex
            self.file.write_text(lease_id, encoding="ascii")
            if not self.valid_generation(generation) or not self.file.exists():
                self.file.unlink(missing_ok=True)
                raise ValueError("防火墙规则正在变更，请重新检查")
            self.lease_id = lease_id
            self.proxy, self.chain, self.interfaces, self.generation = proxy, chain, interfaces, generation
            self.deadline = verified_at + LEASE_SECONDS
            self.trip = ""
            self.relay.arm(proxy.port)

    def matches(self, lease_id: str, proxy: Proxy, chain: str, interfaces: tuple, generation: str) -> bool:
        """校验租约绑定的本地代理、节点、网卡与防火墙代次未变化（不延长租约截止时间）。"""
        with self.lock:
            if not lease_id or self.lease_id != lease_id:
                return True
            return (proxy == self.proxy and chain == self.chain and interfaces == self.interfaces
                    and generation == self.generation)

    def extend(self, lease_id: str, proxy: Proxy, chain: str, interfaces: tuple, verified_at: float, generation: str) -> bool:
        with self.lock:
            if not lease_id or self.lease_id != lease_id:
                return True
            if (proxy != self.proxy or chain != self.chain or interfaces != self.interfaces
                    or generation != self.generation):
                return False
            self.deadline = verified_at + LEASE_SECONDS
            return True

    def read(self) -> tuple:
        with self.lock:
            return self.lease_id, self.deadline, self.proxy, self.chain, self.interfaces, self.generation, self.trip


def verge_script_path() -> Path:
    return Path(os.environ["APPDATA"]) / "io.github.clash-verge-rev.clash-verge-rev" / "profiles" / "Script.js"


def mihomo_chain(
    proxy: Proxy,
    config: dict | None = None,
    proxies: dict | None = None,
    rules: list | None = None,
    script: Path | None = None,
) -> tuple[str, str]:
    if not proxy.mihomo:
        return "", "通用回环 HTTP 代理 · 无节点控制器"
    if config is None:
        config = controller_json(proxy, "configs")
    if proxies is None:
        proxies = controller_json(proxy, "proxies").get("proxies")
    if not isinstance(proxies, dict) or not config:
        return "", "无法读取 Mihomo 回环控制器，请检查控制器端口和授权"
    if str(config.get("mode", "")).casefold() == "rule":
        if rules is None:
            raw_rules = controller_json(proxy, "rules").get("rules")
            rules = raw_rules if isinstance(raw_rules, list) else []
        if proxy.port != SPLIT_PORT:
            return audit_split_chain(proxy.port, rules, proxies)
        split_check = verify_split_effective(
            script or verge_script_path(),
            proxy.pid,
            config,
            rules,
            proxies,
        )
        if not split_check.all_live:
            return "", f"分流未就绪 · {split_check.blocking_reason()}"
        return split_check.active_node, f"应用分流 · 专用入口 → {split_check.active_node}"
    return audit_global_chain(config, proxies)


class GuardWatch(QThread):
    tripped = Signal(str)

    def __init__(self, gate: GuardGate, parent: QObject):
        super().__init__(parent)
        self.gate = gate

    def run(self) -> None:
        previous_lease, next_check = "", 0.0
        controller = None
        with ThreadPoolExecutor(max_workers=1) as pool:
            while not self.isInterruptionRequested():
                lease, deadline, proxy, chain, interfaces, generation, _ = self.gate.read()
                reason = ""
                if lease:
                    now = time.monotonic()
                    try:
                        if now >= deadline:
                            reason = "出口或 Windows 防护复检超时"
                        elif not self.gate.file.exists() or not self.gate.valid_generation(generation):
                            reason = "防护规则已由应急恢复撤销"
                        elif not proxy.healthy():
                            reason = "本地代理进程或监听端口已掉线"
                        elif controller and controller[1].done():
                            watch_lease, result = controller
                            controller = None
                            live_node, live_detail = result.result()
                            if watch_lease == lease and live_node != chain:
                                reason = live_detail or f"Mihomo 固定节点发生变更（原为 {chain}）"
                        elif lease != previous_lease or now >= next_check:
                            previous_lease, next_check = lease, now + 2
                            if topology() != interfaces:
                                reason = "检测到网卡地址变化，请重新检查 IPv6 和出口"
                            elif proxy.mihomo and controller is None:
                                controller = lease, pool.submit(mihomo_chain, proxy)
                    except (OSError, ValueError, RuntimeError, TypeError, psutil.Error):
                        reason = "本地链路状态无法验证"
                    if reason and self.gate.close(reason, expected=lease):
                        self.tripped.emit(reason)
                self.msleep(250)


class GuardWorker(QObject):
    result = Signal(object)
    event = Signal(str, str)
    busy = Signal(bool)
    deployed = Signal(object)

    def __init__(self, data: Path, gate: GuardGate):
        super().__init__()
        self.data, self.gate = data, gate
        self.config_path = data / "claude_guard_config.json"
        self.events_path = data / "claude_guard_events.json"
        self.pins: tuple[str, ...] = ()
        self.port = 0
        self.browser = "edge"
        self.edge_only = False
        self._deploying = False
        self.exits: tuple[Exit, ...] = ()
        self.history: list[str] = []
        self.last_dns = ("", 0.0, (), False, frozenset())
        self.last_dns_issue = ""
        self.previous_ips = ()
        self.probe = Proxy(0)
        self.probe_failure_threshold = PROBE_FAILURE_THRESHOLD
        self.fast_recheck_delay = PROBE_FAST_RECHECK_DELAY
        self.consecutive_probe_failures = 0
        self.last_probe_jitter = ""
        self.last_clock_offset: float | None = None
        self.status = GuardStatus()
        self.timer: QTimer | None = None

    @Slot()
    def start(self) -> None:
        self.timer = QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.setInterval(HEALTH_INTERVAL_MS)
        self.timer.timeout.connect(lambda: self.command("refresh", None))
        try:
            self.load_configuration()
        except (OSError, ValueError, TypeError) as exc:
            self.event.emit("配置", f"绑定配置读取失败 · {exc}")
        try:
            if self.events_path.exists():
                saved = json.loads(self.events_path.read_text(encoding="utf-8"))
                self.history = [line for line in saved if isinstance(line, str)][-150:]
        except (OSError, ValueError, TypeError):
            self.event.emit("日志", "历史记录读取失败")
        if (self.data / "deploy_snapshot.json").is_file():
            self.deploy_command(("status", {}))
        self.command("refresh", None)

    def load_configuration(self) -> None:
        settings = json.loads(self.config_path.read_text(encoding="utf-8")) if self.config_path.exists() else {}
        if not isinstance(settings, dict) or not isinstance(settings.get("pins", []), list):
            raise ValueError("固定出口配置格式无效")
        pins = normalize_pins(" ".join(settings.get("pins", [])))
        port = int(settings.get("proxy_port", 0))
        browser = settings.get("browser", "edge")
        if not 0 <= port <= 65535 or browser not in {"edge", "chrome"}:
            raise ValueError("代理端口或浏览器设置无效")
        self.pins, self.port, self.browser = pins, port, browser
        self.edge_only = settings.get("guard_scope") == "edge-only"

    def _configured_clients(self, desktop_hint: str) -> Clients:
        clients = discover_clients(self.browser, desktop_hint)
        return replace(clients, desktop=None, cli=None, terminal=None, cli_script=None) if self.edge_only else clients

    def _record(self, kind: str, detail: str, notify: bool = True) -> None:
        line = f"{datetime.now().astimezone():%Y-%m-%d %H:%M:%S %z}  {kind}  {detail}"
        self.history = [*self.history[-149:], line]
        try:
            save_json(self.events_path, self.history)
        except OSError as exc:
            self.event.emit("日志", f"事件仅存于本次会话 · {exc}")
        if notify:
            self.event.emit(kind, detail)

    @Slot(str)
    def report_watch_trip(self, reason: str) -> None:
        self.consecutive_probe_failures = 0
        self.last_probe_jitter = ""
        self._record("熔断", reason, notify=False)
        self.publish()

    def trip(self, reason: str) -> None:
        if self.gate.close(reason):
            self.consecutive_probe_failures = 0
            self.last_probe_jitter = ""
            self._record("熔断", reason)
            self.publish()

    def _sleep_recheck(self) -> None:
        delay = float(self.fast_recheck_delay or 0.0)
        if delay <= 0:
            return
        deadline = time.monotonic() + delay
        while time.monotonic() < deadline:
            if QThread.currentThread().isInterruptionRequested():
                return
            time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))

    def _observe_primary(self, proxy: Proxy, family: int, previous: dict[str, Exit], *, timeout: int = 9) -> PrimaryExit:
        if exit_sample is not _DEFAULT_EXIT_SAMPLE:
            sample, offset = exit_sample(proxy, family, previous)
            return PrimaryExit(sample, offset)
        return observe_primary_exit(proxy, family, previous, timeout=timeout)

    def _corroborate_sample(
        self, pool: ThreadPoolExecutor, proxy: Proxy, sample: Exit, expected_node: str,
    ) -> tuple[CorroborationVerdict, bool]:
        family = 6 if ":" in sample.ip else 4
        futures = [pool.submit(check, proxy, family) for check in (confirm_exit, cloudflare_exit)]
        first = tuple(future.result() for future in futures)
        verdict = evaluate_corroboration(sample, first, self.pins, expected_node)
        if verdict.kind != "probe_failed":
            return verdict, False
        # 熔断前快速复核：仅对全部探针连接失败执行一次快速复核；若复核发现 IP 不一致则立即熔断。
        self._sleep_recheck()
        recheck_futures = [pool.submit(check, proxy, family) for check in (confirm_exit, cloudflare_exit)]
        second = tuple(future.result() for future in recheck_futures)
        return evaluate_corroboration(sample, second, self.pins, expected_node), True

    def _recheck_missing_primary(
        self,
        pool: ThreadPoolExecutor,
        proxy: Proxy,
        missing_families: set[int],
        previous: dict[str, Exit],
        cached_meta: dict[str, Exit],
        expected_node: str,
    ) -> tuple[list[Exit], list[float], list[str], str, list[str], set[int]]:
        """主探针缺失目标协议栈时执行熔断前快速复核，严格区分探针连接失败与真实出口漂移。"""
        recovered_exits: list[Exit] = []
        recovered_offsets: list[float] = []
        jitter_notes: list[str] = []
        failure_details: list[str] = []
        already_corroborated: set[int] = set()

        self._sleep_recheck()
        retry_pending = {
            family: pool.submit(self._observe_primary, proxy, family, previous, timeout=PROBE_FAST_RECHECK_TIMEOUT)
            for family in sorted(missing_families)
        }
        still_missing: list[int] = []
        for family, future in retry_pending.items():
            observed = future.result()
            if observed.clock_offset is not None:
                recovered_offsets.append(observed.clock_offset)
            if observed.sample is not None:
                sample = observed.sample
                recovered_exits.append(sample)
                jitter_notes.append(f"探针抖动 · 主探针 IPv{family} 首次连接失败，快速复核已由 {sample.source or '主探针'} 恢复")
                blocked = restricted_exit((sample,))
                if blocked:
                    return recovered_exits, recovered_offsets, jitter_notes, f"出口 {blocked.ip} 位于受限地区 {blocked.country}", failure_details, already_corroborated
                if self.pins and not ip_matches_pins(sample.ip, self.pins):
                    return recovered_exits, recovered_offsets, jitter_notes, f"出口漂移：{sample.ip} 不在绑定白名单", failure_details, already_corroborated
                continue
            for item in observed.failures:
                if is_local_proxy_error(item):
                    return recovered_exits, recovered_offsets, jitter_notes, f"本地代理连接异常 · {format_probe_failure(item)}", failure_details, already_corroborated
                failure_details.append(f"IPv{family} {format_probe_failure(item)}")
            still_missing.append(family)

        # 主探针复核仍未取得样本时，使用双独立回显源做二次核查：
        # 1) 任一源返回与锁定值不一致的 IP -> 立即判定出口漂移；
        # 2) 双独立源均确认同一锁定 IP 且有已缓存地区信息 -> 视为双源恢复，不误熔断。
        for family in still_missing:
            checks = [pool.submit(check, proxy, family) for check in (confirm_exit, cloudflare_exit)]
            r_ipify, r_cf = (future.result() for future in checks)
            for res in (r_ipify, r_cf):
                if res.ip:
                    if self.pins and not ip_matches_pins(res.ip, self.pins):
                        return (recovered_exits, recovered_offsets, jitter_notes,
                                f"出口漂移：{res.ip} 不在绑定白名单 · {res.source or '独立探针'}",
                                failure_details, already_corroborated)
                    if expected_node and res.route and res.route[-1] != expected_node:
                        return (recovered_exits, recovered_offsets, jitter_notes,
                                f"出口漂移 · 独立探针经由非固定节点 {res.route[-1]}（预期 {expected_node}）· {res.source or '独立探针'}",
                                failure_details, already_corroborated)
                elif is_local_proxy_error(res):
                    return (recovered_exits, recovered_offsets, jitter_notes,
                            f"本地代理连接异常 · {format_probe_failure(res)}",
                            failure_details, already_corroborated)
            if r_ipify.ip and r_cf.ip and r_ipify.ip != r_cf.ip:
                if not (self.pins and ip_matches_pins(r_ipify.ip, self.pins) and ip_matches_pins(r_cf.ip, self.pins)):
                    return (recovered_exits, recovered_offsets, jitter_notes,
                            f"出口漂移 · 出口回显不一致 · {r_ipify.source} {r_ipify.ip} / {r_cf.source} {r_cf.ip}",
                            failure_details, already_corroborated)
            route_ok = (
                not expected_node
                or (bool(r_ipify.route) and r_ipify.route[-1] == expected_node
                    and bool(r_cf.route) and r_cf.route[-1] == expected_node)
            )
            cached = cached_meta.get(r_ipify.ip) if r_ipify.ip else None
            if r_ipify.ip and r_cf.ip and route_ok and cached is not None and cached.country:
                recovered = replace(
                    cached,
                    source=f"{r_ipify.source}+{r_cf.source}",
                    route=r_ipify.route or r_cf.route,
                )
                recovered_exits.append(recovered)
                already_corroborated.add(family)
                jitter_notes.append(
                    f"探针抖动 · 主探针 IPv{family} 不可达，快速复核已由 {r_ipify.source} / {r_cf.source} 确认固定出口 {recovered.ip}"
                )
            else:
                for res in (r_ipify, r_cf):
                    if not res.ip:
                        failure_details.append(f"IPv{family} {format_probe_failure(res)}")
                    elif expected_node and (not res.route or res.route[-1] != expected_node):
                        failure_details.append(f"IPv{family} {res.source or '独立探针'} · 链路未通过核验")
                if not failure_details:
                    failure_details.append(f"IPv{family} 主探针未返回有效公网出口")

        return recovered_exits, recovered_offsets, jitter_notes, "", failure_details, already_corroborated

    def publish(self, message: str = "") -> None:
        lease, _, _, _, _, _, trip = self.gate.read()
        self.result.emit(replace(
            self.status, pins=self.pins, port=self.port, browser=self.browser, exits=self.exits,
            trip=trip, armed=bool(lease), history=tuple(reversed(self.history)), message=message,
        ))

    def _save(self, pins: tuple[str, ...], port: int, browser: str) -> None:
        if not isinstance(port, int) or not 0 <= port <= 65535 or browser not in {"edge", "chrome"}:
            raise ValueError("代理端口或浏览器设置无效")
        self.trip("代理或绑定配置已修改，请重新复检")
        settings = json_dict(self.config_path.read_text(encoding="utf-8")) if self.config_path.exists() else {}
        if self.edge_only and browser != "edge":
            raise ValueError("当前部署的直连锁只保护 Edge")
        save_json(self.config_path, {**settings, "pins": pins, "proxy_port": port, "browser": browser})
        self.pins, self.port, self.browser = pins, port, browser
        self.consecutive_probe_failures = 0
        self.last_probe_jitter = ""

    def _probe(self, fresh_dns: bool, *, diagnose_dns: bool = False) -> tuple[Clients, Proxy, str, tuple, float, str]:
        lease = self.gate.read()[0]
        script = verge_script_path()
        selected_port = self.port or (SPLIT_PORT if inspect_saved_split_script(script)[0] else 0)
        proxy = discover_proxy(selected_port)
        self.probe = proxy
        online = proxy.healthy()
        config = controller_json(proxy, "configs") if online and proxy.mihomo else {}
        proxies = controller_json(proxy, "proxies").get("proxies", {}) if online and proxy.mihomo else {}
        is_rule_mode = bool(online and proxy.mihomo and str(config.get("mode", "")).casefold() == "rule")
        raw_rules = controller_json(proxy, "rules").get("rules", []) if (online and proxy.mihomo) else []
        rules = raw_rules if isinstance(raw_rules, list) else []

        if online:
            chain, audit = mihomo_chain(proxy, config, proxies, rules, script)
        else:
            chain = ""
            audit = (f"神盾专用入口 127.0.0.1:{SPLIT_PORT} 未就绪"
                     if selected_port == SPLIT_PORT else "未检测到在线 HTTP 代理")
        if not online or not chain:
            self.consecutive_probe_failures = 0
            self.trip(audit)
        before = topology()
        offsets: list[float] = []
        exits: list[Exit] = []
        previous_exits = self.exits
        previous = {x.ip: x for x in previous_exits if x.asn and x.country} if not fresh_dns else {}
        cached_meta = {x.ip: x for x in previous_exits if x.country}
        jitter_notes: list[str] = []
        probe_failure_details: list[str] = []
        probe_round_failed = False
        tolerated_probe_jitter = False
        probe_jitter = ""
        immediate_issue = ""
        already_corroborated: set[int] = set()
        probing_split = bool(is_rule_mode and proxy.port == SPLIT_PORT)
        expected_node = chain if probing_split else ""

        with ThreadPoolExecutor(max_workers=6) as pool:
            local = pool.submit(inspect_windows)
            primary_results: dict[int, PrimaryExit] = {}
            if online and (chain or diagnose_dns):
                exits_pending = {
                    family: pool.submit(self._observe_primary, proxy, family, previous)
                    for family in (4, 6)
                }
                for family, future in exits_pending.items():
                    observed = future.result()
                    primary_results[family] = observed
                    if observed.sample:
                        exits.append(observed.sample)
                        for failure in observed.failures:
                            jitter_notes.append(
                                f"探针抖动 · 主探针单源异常已自动切换（{format_probe_failure(failure)} → {observed.sample.source}）"
                            )
                    if observed.clock_offset is not None:
                        offsets.append(observed.clock_offset)

            # 任一已观测主出口发生真实漂移或位于受限地区 -> 立即熔断，绝不降级为探针抖动。
            if chain and exits:
                blocked = restricted_exit(tuple(exits))
                if blocked:
                    immediate_issue = f"出口 {blocked.ip} 位于受限地区 {blocked.country}"
                elif self.pins:
                    for sample in exits:
                        if not ip_matches_pins(sample.ip, self.pins):
                            immediate_issue = f"出口漂移：{sample.ip} 不在绑定白名单"
                            break

            # 主探针缺少目标协议栈时，区分本地代理拒绝与远端探针失败，并执行熔断前快速复核。
            pinned_families = {ip_network(pin).version for pin in self.pins}
            observed_families = {ip_address(x.ip).version for x in exits}
            missing_families = (pinned_families - observed_families) if pinned_families else (set() if exits else {4})
            if chain and not immediate_issue and missing_families:
                local_error = next(
                    (
                        item
                        for family in sorted(missing_families)
                        for item in primary_results.get(family, PrimaryExit()).failures
                        if is_local_proxy_error(item)
                    ),
                    None,
                )
                if local_error is not None:
                    immediate_issue = f"本地代理连接异常 · {format_probe_failure(local_error)}"
                else:
                    rec_exits, rec_offsets, rec_notes, rec_issue, rec_failures, rec_corroborated = (
                        self._recheck_missing_primary(
                            pool, proxy, missing_families, previous, cached_meta, expected_node,
                        )
                    )
                    exits.extend(rec_exits)
                    offsets.extend(rec_offsets)
                    jitter_notes.extend(rec_notes)
                    already_corroborated.update(rec_corroborated)
                    if rec_issue:
                        immediate_issue = rec_issue
                    else:
                        observed_families = {ip_address(x.ip).version for x in exits}
                        still_missing = (
                            (pinned_families - observed_families) if pinned_families else (set() if exits else {4})
                        )
                        if still_missing:
                            probe_round_failed = True
                            probe_failure_details.extend(rec_failures)
                            if not rec_failures:
                                for family in sorted(still_missing):
                                    for item in primary_results.get(family, PrimaryExit()).failures:
                                        probe_failure_details.append(f"IPv{family} {format_probe_failure(item)}")
                                if not probe_failure_details:
                                    probe_failure_details.append("主探针未测得有效公网出口")

            verified_at = time.monotonic()

            # 常规端口可读取控制器状态，用于展示专用入口四段核验。
            mihomo_ref = proxy if (online and proxy.mihomo) else discover_proxy(0)
            ref_pid = mihomo_ref.pid if mihomo_ref.mihomo else 0
            ref_cfg = config if (online and proxy.mihomo) else (controller_json(mihomo_ref, "configs") if ref_pid else {})
            ref_proxies = proxies if (online and proxy.mihomo) else (
                controller_json(mihomo_ref, "proxies").get("proxies", {}) if ref_pid else {}
            )
            ref_rules = rules if (online and proxy.mihomo) else (
                controller_json(mihomo_ref, "rules").get("rules", []) if ref_pid else []
            )
            will_tolerate_missing_primary = bool(
                chain and lease and probe_round_failed and not immediate_issue and not exits
                and (self.consecutive_probe_failures + 1) < max(1, int(self.probe_failure_threshold))
            )
            split_exits = previous_exits if will_tolerate_missing_primary else tuple(exits)
            split_verification = verify_split_effective(
                script,
                ref_pid,
                ref_cfg if isinstance(ref_cfg, dict) else {},
                ref_rules if isinstance(ref_rules, list) else [],
                ref_proxies if isinstance(ref_proxies, dict) else {},
                probed_exits=split_exits,
                require_probe_route=probing_split,
            )
            split_live = bool(probing_split and split_verification.all_live)
            if probing_split and not split_verification.all_live:
                chain = ""
                audit = f"分流未就绪 · {split_verification.blocking_reason()}"
                self.consecutive_probe_failures = 0
                self.trip(audit)

            pinned = ""
            if not chain:
                pinned = exit_issue(tuple(exits), self.pins, route_verified=False)
            elif immediate_issue:
                pinned = immediate_issue
                probe_round_failed = False
                self.trip(pinned)
            elif not probe_round_failed:
                pinned = exit_issue(tuple(exits), self.pins, route_verified=True)
                if pinned:
                    self.trip(pinned)

            if chain and exits and not probe_round_failed and (diagnose_dns or not pinned):
                # 双源独立回显（ipify + Cloudflare trace）+ 熔断前快速复核：
                # 1) 任一源确认 IP 与锁定值不一致 -> 立即熔断，绝不容错；
                # 2) 双源一成一败（无 IP 冲突） -> 记录「探针抖动」不熔断；
                # 3) 双源全失败 -> 快速复核，仍失败则计入连续失败阈值（达阈值 fail-closed 熔断）。
                for sample in exits:
                    family = 6 if ":" in sample.ip else 4
                    if family in already_corroborated:
                        continue
                    verdict, rechecked = self._corroborate_sample(
                        pool, proxy, sample, chain if probing_split else "",
                    )
                    if verdict.kind in ("drift", "local_error"):
                        pinned = verdict.detail
                        probe_round_failed = False
                        self.trip(pinned)
                        break
                    if verdict.kind == "jitter_tolerated":
                        if rechecked:
                            jitter_notes.append(
                                f"探针抖动 · 首次独立回显全部失败，快速复核已由 "
                                f"{' / '.join(verdict.confirmed_sources)} 确认固定出口 {sample.ip}"
                            )
                        else:
                            jitter_notes.append(verdict.detail)
                    elif verdict.kind == "verified":
                        if rechecked:
                            jitter_notes.append(
                                f"探针抖动 · 首次独立回显失败，快速复核已确认固定出口 {sample.ip}"
                            )
                    elif verdict.kind == "probe_failed":
                        probe_round_failed = True
                        probe_failure_details.append(verdict.detail)

            if chain and not pinned and probe_round_failed:
                detail_text = "；".join(dict.fromkeys(probe_failure_details)) or "出口探针未返回有效响应"
                if lease:
                    self.consecutive_probe_failures += 1
                    streak = self.consecutive_probe_failures
                    threshold = max(1, int(self.probe_failure_threshold))
                    if streak < threshold:
                        tolerated_probe_jitter = True
                        probe_jitter = (
                            f"探针抖动（连续失败 {streak}/{threshold} 次，未确认出口变化，维持监控）· {detail_text}"
                        )
                        if probe_jitter != self.last_probe_jitter:
                            self._record("探针抖动", probe_jitter, notify=False)
                        self.last_probe_jitter = probe_jitter
                        self.exits = tuple(exits) or previous_exits
                    else:
                        pinned = (
                            f"探针抖动熔断 · 连续 {streak}/{threshold} 次出口探针全部失败（已按安全底线熔断）· {detail_text}"
                        )
                        probe_jitter = pinned
                        self.exits = tuple(exits)
                        self.trip(pinned)
                else:
                    self.exits = tuple(exits)
                    self.consecutive_probe_failures = 0
                    pinned = f"探针抖动 · 出口探针连接失败（未确认固定出口，请复检）· {detail_text}"
                    probe_jitter = pinned
            else:
                self.exits = tuple(exits)
                if chain and not pinned:
                    self.consecutive_probe_failures = 0
                    if offsets:
                        self.last_clock_offset = max(offsets, key=abs)
                    if jitter_notes:
                        probe_jitter = "；".join(dict.fromkeys(jitter_notes))
                        if probe_jitter != self.last_probe_jitter:
                            self._record("探针抖动", probe_jitter, notify=False)
                        self.last_probe_jitter = probe_jitter
                    else:
                        self.last_probe_jitter = ""
                        probe_jitter = ""

            current_ips = tuple(x.ip for x in self.exits)
            if chain and not tolerated_probe_jitter and current_ips != self.previous_ips:
                if self.previous_ips or current_ips:
                    self._record("出口", f"{' / '.join(self.previous_ips) or '未验证'} → {' / '.join(current_ips) or '未验证'}")
                self.previous_ips = current_ips
            dns_key = (proxy, chain, current_ips, before)
            dns_probed = bool(online and self.exits and (diagnose_dns or (chain and (not pinned or tolerated_probe_jitter))))
            verified_public_dns = frozenset()
            if dns_probed:
                key, last_at, samples, complete, verified_public_dns = self.last_dns
                reuse_cached_dns = bool(tolerated_probe_jitter and key == dns_key and complete)
                if not reuse_cached_dns and (fresh_dns or key != dns_key or verified_at - last_at >= DNS_INTERVAL):
                    samples, complete = dns_samples(proxy.port, pool)
                    verified_public_dns = (
                        verify_google_public_dns(proxy.port, samples) if complete and split_live and not pinned else frozenset()
                    )
                    self.last_dns = (dns_key, time.monotonic(), samples, complete, verified_public_dns)
                if not split_live or pinned:
                    verified_public_dns = frozenset()
            else:
                samples, complete = (), False
            windows = local.result()

        desktop_hint = windows.get("desktop") if isinstance(windows.get("desktop"), str) else ""
        clients = self._configured_clients(desktop_hint)
        if QThread.currentThread().isInterruptionRequested():
            raise RuntimeError("正在退出")
        if dns_probed:
            dns = dns_issue(samples, self.exits, complete, verified_public_dns=verified_public_dns)
            reported = f"端口 {proxy.port} · {dns}" if dns else ""
            if reported and reported != self.last_dns_issue:
                self._record("DNS", reported)
            self.last_dns_issue = reported
            if diagnose_dns and not chain:
                dns = f"端口 {proxy.port} 诊断 · {dns or '回显通过'} · 专用链路待核验"
        else:
            dns = "等待代理链路和固定出口通过后再核验 DNS"

        generation = windows.get("generation") or ""
        verified = {str(path).casefold() for path in windows.get("programs", [])} if windows.get("firewall") and generation else set()
        protected = bool(clients.programs()) and all(str(path).casefold() in verified for path in clients.programs())
        adapters = windows.get("adapters", [])
        ipv6 = physical_ipv6(adapters)
        ipv6_ok = bool(windows) and (not ipv6 or protected)
        ipv6_text = "未观测到物理网卡公网 IPv6"
        if ipv6:
            ipv6_text = ("已拦截直连 · " if protected else "发现直连风险 · ") + "；".join(ipv6)
        if not windows:
            ipv6_text = "无法验证本机网卡和防火墙"
        if not ipv6_ok:
            self.trip(ipv6_text)
        tunnel = [a["name"] for a in adapters if not a.get("hardware") and
                  any(word in (a["name"] + " " + a.get("description", "")).lower()
                      for word in ("mihomo", "meta", "wintun", "tun"))]
        location = location_disabled()
        if offsets:
            clock_ok = all(abs(offset) <= 15 for offset in offsets)
            clock_detail = f"HTTPS 时间偏差 {max(offsets, key=abs):+.1f} 秒"
        elif tolerated_probe_jitter and self.last_clock_offset is not None and abs(self.last_clock_offset) <= 15:
            clock_ok = True
            clock_detail = f"沿用上次 HTTPS 时间核验（{self.last_clock_offset:+.1f} 秒 · 探针抖动中）"
        else:
            clock_ok = False
            clock_detail = "无法验证 HTTPS 服务器时间"
        if tolerated_probe_jitter:
            exit_check = Check(False, probe_jitter)
        elif pinned:
            exit_check = Check(False, pinned)
        elif probe_jitter:
            exit_check = Check(True, f"已验证出口匹配绑定 · {probe_jitter}")
        else:
            exit_check = Check(True, "已验证出口匹配绑定")
        checks = (
            Check(online and bool(chain), audit),
            exit_check,
            Check(not dns, dns or ("出口地区一致 · Google Public DNS 官方网段通过核验"
                                    if verified_public_dns else "权威解析器与出口地区及 ASN 一致")),
            Check(ipv6_ok, ipv6_text),
            Check(location, "桌面应用定位已关闭" if location else "请在 Windows 隐私设置中关闭桌面应用定位"),
            Check(clock_ok, clock_detail),
        )
        current_interfaces = topology()
        if before != current_interfaces:
            self.trip("巡检期间网卡发生变动")
        ready = protected and before == current_interfaces and all(check.passed for check in checks)
        if lease:
            if tolerated_probe_jitter:
                non_probe_ok = protected and before == current_interfaces and all(checks[i].passed for i in (0, 2, 3, 4, 5))
                if not non_probe_ok:
                    reason = next((checks[i].detail for i in (0, 2, 3, 4, 5) if not checks[i].passed), "出站拦截规则或网卡状态发生变化")
                    self.trip(reason)
                elif not self.gate.matches(lease, proxy, chain, current_interfaces, generation):
                    self.trip("本地代理身份、Mihomo 节点或网卡发生变化")
            elif not ready:
                reason = next((check.detail for check in checks if not check.passed), "出站拦截规则或网卡状态发生变化")
                self.trip(reason)
            elif not self.gate.extend(lease, proxy, chain, current_interfaces, verified_at, generation):
                self.trip("本地代理身份、Mihomo 节点或网卡发生变化")

        actual_zone = bytes(QTimeZone.systemTimeZoneId()).decode("utf-8")
        zones = sorted({x.timezone for x in self.exits if x.timezone})
        dns_policy = "已写入 Windows DNS 策略" if windows.get("dns") else "未启用 SMHNR 策略"
        local_dns = sorted(set(windows.get("physicalDns", [])) & DOMESTIC_DNS)
        resolver_text = "；".join(f"{'ECS ' if x.ecs else ''}{x.ip} · {x.country or '未知地区'} · {x.asn or x.name or '未知运营商'}"
                                  for x in samples)
        if local_dns:
            resolver_text += f"  /  物理网卡配置了国内 DNS · {'、'.join(local_dns)}"
        adapters_v4 = physical_ipv4(adapters)
        interface_text = "在线 TUN · " + "、".join(tunnel) if tunnel else "未识别在线 TUN"
        if adapters_v4:
            interface_text += "  /  物理网卡 · " + "、".join(adapters_v4)

        native_audits = audit_native_clients(clients, windows if isinstance(windows, dict) else {}, verified, ready)
        launchable = tuple(kind for kind in ("desktop", "cli")
                           if getattr(clients, kind) and str(getattr(clients, kind)).casefold() in verified
                           and (kind != "cli" or clients.terminal))
        if clients.browser and str(clients.browser).casefold() in verified:
            launchable = (*WEB_ENTRIES, *launchable)

        split_recoverable = bool(
            split_verification.script_saved and not split_verification.listener_loaded
            and mihomo_ref.mihomo and mihomo_ref.port != SPLIT_PORT and mihomo_ref.healthy()
            and str(ref_cfg.get("mode", "")).casefold() == "rule"
            and isinstance(ref_proxies, dict)
            and fixed_node(ref_proxies, split_verification.script_node)
        )
        node_source = ref_proxies if isinstance(ref_proxies, dict) and ref_proxies else proxies
        self.status = GuardStatus(
            checks=checks, link=f"127.0.0.1:{proxy.port} · {audit}" if online else audit,
            route=interface_text,
            windows=("已验证客户端直连锁" if protected else "需要安装并验证客户端直连锁") + f" · {dns_policy}",
            dns_observations=resolver_text,
            fingerprint=(f"系统 {actual_zone} · {QLocale.system().name()}  /  "
                         f"出口时区 {'、'.join(zones) or '未知'} · 净室语言 en-US"),
            risk=pinned if chain and (restricted_exit(self.exits) or is_egress_drift_reason(pinned)) else "",
            probe_jitter=probe_jitter,
            probe_failure_streak=self.consecutive_probe_failures,
            ready=ready, launchable=launchable,
            native_clients=native_audits,
            split_nodes=tuple(sorted(name for name in node_source if fixed_node(node_source, name))) if isinstance(node_source, dict) else (),
            split_installed=split_verification.script_saved,
            split_live=split_live and bool(chain),
            split_verification=split_verification,
            split_recoverable=split_recoverable,
        )
        return clients, proxy, chain, current_interfaces, verified_at, generation

    def _install_lock(self) -> str:
        """安装/重新启用客户端直连锁（已有规则会被 Set Enabled True 并生成新 generation）。

        install 动作与布防自愈共用；失败抛 ValueError，调用方保持未布防。
        """
        self.trip("正在更新 Windows 防护规则，中继已临时关闭")
        inspected = inspect_windows()
        desktop_hint = inspected.get("desktop") if isinstance(inspected.get("desktop"), str) else ""
        programs = self._configured_clients(desktop_hint).programs()
        if not programs:
            raise ValueError("未发现可保护的客户端")
        from winshield.deploy import Deployment

        deployment = Deployment(self) if (self.data / "deploy_snapshot.json").exists() else None
        undo = deployment.firewall_reinstall_record(programs, inspected) if deployment else None
        if undo is not None and deployment is not None and not deployment.windows.exists():
            ok, detail = change_windows("install", programs, owner=undo.get("owner", ""))
        else:
            ok, detail = change_windows("install", programs)
        if not ok:
            raise ValueError(detail)
        if undo is not None and deployment is not None:
            deployment.record_firewall_generation(undo, inspect_windows())
        message = "已安装客户端直连锁"
        self._record("设置", message, notify=False)
        return message

    def _heal_split_entry(self) -> str:
        """内核重启后 17896 未回来时，按已保存脚本节点重载专用入口。

        只重载 Mihomo 运行配置，不改订阅文件、不结束受管会话；失败抛 ValueError，
        调用方保持未布防。重载后仍须完整复检通过才布防。
        """
        script = verge_script_path()
        saved, node, detail = inspect_saved_split_script(script)
        if not saved:
            raise ValueError(f"专用入口脚本未保存，无法自愈 · {detail}")
        proxy = discover_proxy(0)
        if proxy.port == SPLIT_PORT and proxy.mihomo and proxy.healthy():
            return "专用入口已在线"
        if not proxy.mihomo or not proxy.healthy():
            raise ValueError("Mihomo 常规端口未就绪，无法修复专用入口")
        config = controller_json(proxy, "configs")
        if str(config.get("mode", "")).casefold() != "rule":
            raise ValueError("Mihomo 不在规则模式，无法修复专用入口")
        available = controller_json(proxy, "proxies").get("proxies", {})
        if not isinstance(available, dict) or not fixed_node(available, node):
            raise ValueError("已保存的固定节点已失效，无法修复专用入口")
        rendered_path = script.parent.parent / "clash-verge.yaml"
        try:
            baseline = rendered_path.read_bytes()
        except OSError as exc:
            raise ValueError(f"无法读取 Clash 运行配置 · {exc}") from exc
        from winshield.deploy import DeployError, dump_yaml, route_config, yaml_mapping

        try:
            rendered = route_config(yaml_mapping(baseline), node)
        except DeployError as exc:
            raise ValueError(str(exc)) from exc
        if not reload_mihomo(proxy, dump_yaml(rendered).decode("utf-8")):
            raise ValueError("Mihomo 未接受专用入口重载，请检查控制器后重试")
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            dedicated = discover_proxy(SPLIT_PORT)
            if dedicated.mihomo and dedicated.healthy() and mihomo_chain(dedicated)[0] == node:
                message = "已修复神盾专用入口"
                self._record("分流", message, notify=False)
                return message
            time.sleep(0.5)
        raise ValueError("专用入口重载后仍未通过核验，未布防")

    @Slot(str, object)
    def command(self, action: str, value: object) -> None:
        if QThread.currentThread().isInterruptionRequested():
            return
        if action == "deploy":
            self.deploy_command(value)
            return
        if self.timer:
            self.timer.stop()
        self.busy.emit(True)
        message = ""
        try:
            if not self._deploying and action in {"arm", "save", "pin", "install", "remove", "dns", "undo-dns",
                                                    "split-install", "split-remove", *LAUNCH_ACTIONS}:
                snapshot = self.data / "deploy_snapshot.json"
                if snapshot.exists():
                    deployment = json_dict(snapshot.read_text(encoding="utf-8"))
                    if not deployment.get("steps") or any(step.get("state") != "done" for step in deployment["steps"].values()):
                        raise ValueError("一键部署尚未结束，请先在部署向导中继续或回滚")
            if action == "red":
                self.trip("红色警戒进入隔离流程")
                self.status = replace(self.status, ready=False)
                return
            red_path = self.data / "code_red_state.json"
            red = json_dict(red_path.read_text(encoding="utf-8-sig")) if red_path.exists() else {}
            if red.get("active") and red.get("mode") != "drill":
                self.trip("红色警戒网络隔离中")
                self.status = replace(self.status, ready=False)
                return
            if action == "save":
                pins, port, browser = value
                self._save(normalize_pins(pins), port, browser)
                message = "绑定与代理设置已保存"
            elif action == "pin":
                if self.exits and self.status.link:
                    self.gate.close()
                _, _, chain, *_ = self._probe(False)
                if not chain:
                    raise ValueError("受保护代理链路尚未通过核验，请检查专用入口后再绑定")
                if not self.exits or restricted_exit(self.exits) or any(not x.country for x in self.exits):
                    raise ValueError("当前出口未验证或位于受限地区")
                self._save(tuple(x.ip for x in self.exits), self.port, self.browser)
                message = "已绑定当前观测到的 IPv4 / IPv6 出口"
            elif action in {"split-install", "split-remove"}:
                script = verge_script_path()
                if not script.is_file():
                    raise ValueError("未找到 Clash Verge 的全局扩展脚本，请先在 Clash Verge 中打开一次全局扩展脚本")
                node = None
                if action == "split-install":
                    node = value
                    available = controller_json(discover_proxy(0), "proxies").get("proxies", {})
                    if not isinstance(node, str) or not isinstance(available, dict) or not fixed_node(available, node):
                        raise ValueError("请选择当前订阅中可验证的固定节点")
                self.trip("分流配置变更中，已阻断受保护中继直至 Clash Verge 重载复检通过")
                update_verge_script(script, node)
                message = ("已写入分流规则，请在 Clash Verge 中重新应用当前订阅后点击复检"
                           if node else "已撤销神盾分流规则，请在 Clash Verge 中重新应用当前订阅后复检")
                self._record("分流", message, notify=False)
            elif action == "install":
                message = self._install_lock()
            elif action in {"remove", "dns", "undo-dns"}:
                if action in {"remove", "undo-dns"}:
                    self.trip("正在更新 Windows 防护规则，中继已临时关闭")
                ok, detail = change_windows("recover" if action == "remove" else action, ())
                if not ok:
                    raise ValueError(detail)
                message = {"remove": "已卸载神盾防护规则，已恢复自有 DNS 策略",
                           "dns": "已写入 SMHNR 策略，请重启 Windows 后复检",
                           "undo-dns": "已还原 SMHNR 策略，请重启 Windows 后复检"}[action]
                self._record("设置", message, notify=False)
            elif action == "flush":
                code, out, error = run_cmd_safe([str(SYSTEM32 / "ipconfig.exe"), "/flushdns"], timeout=8)
                if code:
                    raise ValueError(error.strip() or out.strip() or "DNS 缓存清理失败")
                message = "Windows DNS 缓存已清理，请重启现有客户端以清理连接池"
            clients, proxy, chain, interfaces, checked_at, generation = self._probe(
                action != "refresh", diagnose_dns=action == "check",
            )
            if action in {"arm", "check"} and not self._deploying and split_only_blocked(self.status) and not self.gate.read()[0]:
                # 专用入口自愈：内核重启后 17896 未回来时重载入口再复检；
                # 不结束冻结的受管会话，复检全过才布防，launch 动作不走这里。
                try:
                    self._heal_split_entry()
                except ValueError as exc:
                    raise ValueError(f"专用入口修复失败，未布防 · {exc}") from exc
                clients, proxy, chain, interfaces, checked_at, generation = self._probe(True)
            if action == "arm" and not self._deploying and lock_only_blocked(self.status) and not self.gate.read()[0]:
                # 布防自愈：六项安检已过、仅直连锁缺失（如手动禁用/删除规则后），
                # 自动安装/重新启用直连锁再重新 probe；失败保持未布防并给出明确错误。
                # launch 动作不走这里，锁缺失时受保护入口仍不放行。
                try:
                    self._install_lock()
                except ValueError as exc:
                    raise ValueError(f"直连锁安装失败，未布防 · {exc}") from exc
                clients, proxy, chain, interfaces, checked_at, generation = self._probe(True)
            if action in RESTRICTED_NATIVE_ACTIONS:
                audit_item = next((x for x in self.status.native_clients if x.key == action), None)
                reason = audit_item.reason if audit_item and audit_item.reason else "该原生客户端未通过进程隔离验证，请使用受保护网页入口"
                self._record("拦截", f"拒绝启动原生客户端 {action} · {reason}", notify=False)
                raise ValueError(f"启动已阻止 · {reason}")
            if action in {"arm", *LAUNCH_ACTIONS}:
                if not self.status.ready:
                    failed_details = [check.detail for check in self.status.checks if not check.passed]
                    if "需要安装" in self.status.windows:
                        failed_details.append(self.status.windows.split(" · ", 1)[0])
                    failure = "；".join(failed_details) if failed_details else self.status.windows
                    self._record("拦截", f"拒绝启动 {action} · {failure}", notify=False)
                    raise ValueError(f"启动已阻止 · {failure}")
                if action != "arm" and action not in self.status.launchable:
                    raise ValueError("未找到该客户端的有效防火墙规则")
                if not proxy.healthy() or topology() != interfaces or (proxy.mihomo and mihomo_chain(proxy)[0] != chain):
                    self.trip("启动前本地链路变更")
                    raise ValueError("启动前本地链路变更，请重新检查")
                newly_armed = not self.gate.read()[0]
                if newly_armed:
                    self.gate.arm(proxy, chain, interfaces, checked_at, generation)
                if action == "arm":
                    message = "护盾已布防"
                else:
                    try:
                        zones = {x.timezone for x in self.exits if x.timezone}
                        timezone = zones.pop() if len(zones) == 1 else ""
                        profile = WEB_ENTRIES[action][2] if action in WEB_ENTRIES else "claude_clean_profile"
                        launch_client(action, clients, self.gate.relay.port, timezone, self.data / profile)
                    except Exception:
                        if newly_armed:
                            self.gate.close()
                        raise
                    message = "已启动受保护会话"
                self._record("会话", message, notify=False)
        except (OSError, ValueError, RuntimeError, TypeError, psutil.Error) as exc:
            message = str(exc)
            if action == "refresh" or action in {"arm", *ALL_CLIENT_ACTIONS}:
                self.status = replace(self.status, ready=False)
                self.trip(f"巡检失败 · {message}")
        finally:
            self.publish(message)
            self.busy.emit(False)
            if self.timer and not QThread.currentThread().isInterruptionRequested():
                self.timer.start()

    def deploy_command(self, request: tuple[str, dict]) -> None:
        from winshield.deploy import Deployment
        from winshield.deploy_journal import DeployError

        if self.timer:
            self.timer.stop()
        self._deploying = True
        deployment = None
        action, values = request
        try:
            deployment = Deployment(self, self.deployed.emit)
            red_path = self.data / "code_red_state.json"
            red = json_dict(red_path.read_text(encoding="utf-8-sig")) if red_path.exists() else {}
            if action == "advance" and red.get("active") and red.get("mode") != "drill":
                raise DeployError("红色警戒正在隔离网络，请先恢复后再部署")
            message = deployment.perform(action, values)
        except DeployError as exc:
            message = str(exc)
            if action in {"advance", "skip", "choose"}:
                self.trip("部署未完成，受保护会话保持断开")
        except (OSError, ValueError, RuntimeError, TypeError, AttributeError, KeyError, psutil.Error) as exc:
            # Vendor errors can include subscription URLs or configuration contents.
            message = f"部署操作未完成（{type(exc).__name__}），已保留快照，可重试或回滚"
            if action in {"advance", "skip", "choose"}:
                self.trip("部署未完成，受保护会话保持断开")
        finally:
            self._deploying = False
            if self.timer and not QThread.currentThread().isInterruptionRequested():
                self.timer.start()
        self.deployed.emit(deployment.status(message) if deployment else {"message": message, "unavailable": True})
        self.publish()


class GuardService(QObject):
    request = Signal(str, object)

    def __init__(self, data: Path, parent: QObject):
        super().__init__(parent)
        self.gate = GuardGate(data)
        self.thread = QThread(self)
        self.worker = GuardWorker(data, self.gate)
        self.worker.moveToThread(self.thread)
        self.thread.started.connect(self.worker.start)
        self.thread.finished.connect(self.worker.deleteLater)
        self.request.connect(self.worker.command)
        self.watch = GuardWatch(self.gate, self)
        self.watch.tripped.connect(self.worker.report_watch_trip)
        self.closed = False

    def start(self) -> None:
        self.thread.start()
        self.watch.start()

    def stop(self) -> None:
        self.gate.close(stop=True)
        self.watch.requestInterruption()
        self.thread.requestInterruption()
        self.thread.quit()
        self.watch.finished.connect(self._stopped)
        self.thread.finished.connect(self._stopped)
        self._stopped()

    stopped = Signal()

    def _stopped(self) -> None:
        if not self.closed and not self.thread.isRunning() and not self.watch.isRunning():
            self.closed = True
            self.gate.relay.close()
            self.stopped.emit()
