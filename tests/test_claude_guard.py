from pathlib import Path
import base64
import socket
import ssl
from tempfile import TemporaryDirectory
from threading import Event, Thread
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from PySide6.QtCore import QCoreApplication

from winshield.guards.app_split import (
    DOMESTIC_APPS,
    SPLIT_PORT,
    WEB_ENTRIES,
    audit_split_chain,
    inspect_saved_split_script,
    SplitVerification,
    merge_split_script,
    update_verge_script,
    verify_domestic_direct_rules,
    verify_split_effective,
    verify_split_listener_loaded,
)
from winshield.guards.claude_clients import (
    Clients,
    _check_browser_profile,
    audit_native_clients,
    launch_client,
)
from winshield.guards.claude_guard import (
    Check,
    GuardGate,
    GuardStatus,
    GuardWatch,
    GuardWorker,
    lock_only_blocked,
    mihomo_chain,
    split_only_blocked,
)
from winshield.guards.claude_policy import (
    Exit,
    Resolver,
    audit_global_chain,
    browser_command,
    dns_issue,
    corroboration_issue,
    evaluate_corroboration,
    exit_issue,
    is_egress_drift_reason,
    is_probe_jitter_reason,
    normalize_pins,
    proxy_environment,
)
from winshield.guards.claude_probe import (
    CLOUDFLARE_TRACE_HOST, TRACE_HOSTS, PrimaryExit, Proxy, TraceReply, cloudflare_exit, confirm_exit, exit_sample,
    google_dns_from_geofeed, metadata, observe_primary_exit, probe_route, trace_ip,
)
from winshield.guards.claude_relay import ClaudeRelay, _authority, _header
from winshield.ui.claude_page import corrected_deploy_summary, guard_headline
from winshield.ui.main_window import MainWindow, trip_alert_copy


class AutoArmTests(unittest.TestCase):
    def test_auto_arm_waits_for_busy_signal_to_clear(self):
        rearm = Mock()
        page = Mock(rearm=rearm)
        page.set_busy.side_effect = lambda busy: setattr(rearm.isEnabled, "return_value", not busy)
        window = SimpleNamespace(
            claude_page=page,
            claude_status=GuardStatus(ready=True),
            code_red=SimpleNamespace(active=False),
            _auto_arm_pending=True,
            _force_quit=False,
            _safe_exit_in_progress=False,
        )
        MainWindow._on_claude_busy(window, True)
        rearm.click.assert_not_called()
        MainWindow._on_claude_busy(window, False)
        MainWindow._on_claude_busy(window, False)
        rearm.click.assert_called_once_with()
        self.assertFalse(window._auto_arm_pending)


def _guard_status(*, lock=True, ready=False, armed=False, failed=(), split_recoverable=False):
    checks = tuple(
        Check(index not in failed, "发现直连风险 · 2001:db8::1" if index == 3 and index in failed else f"check-{index}")
        for index in range(6)
    )
    return GuardStatus(
        pins=("203.0.113.10",), checks=checks, ready=ready, armed=armed,
        windows=("需要安装并验证客户端直连锁 · 未启用 SMHNR 策略" if lock
                 else "已验证客户端直连锁 · 未启用 SMHNR 策略"),
        split_verification=SplitVerification(script_saved=split_recoverable, script_node="fixed"),
        split_recoverable=split_recoverable,
    )


class ArmSelfHealTests(unittest.TestCase):
    def _worker(self, data):
        gate = Mock()
        gate.read.return_value = ("", 0, None, "", (), "", "")
        gate.close.return_value = False
        worker = GuardWorker(Path(data), gate)
        published = []
        worker.result.connect(published.append)
        return worker, gate, published

    def test_lock_only_blocked_predicate(self):
        self.assertTrue(lock_only_blocked(_guard_status()))
        self.assertTrue(lock_only_blocked(_guard_status(failed=(3,))))  # 仅 IPv6 因锁缺失失败
        self.assertFalse(lock_only_blocked(_guard_status(failed=(0,))))
        self.assertFalse(lock_only_blocked(_guard_status(lock=False)))
        self.assertFalse(lock_only_blocked(_guard_status(ready=True)))
        self.assertFalse(lock_only_blocked(_guard_status(armed=True)))
        self.assertFalse(lock_only_blocked(GuardStatus()))

    def test_arm_installs_missing_lock_then_reprobes_and_arms(self):
        with TemporaryDirectory() as data:
            worker, gate, published = self._worker(data)
            clients = Clients(Path(r"C:\Edge\msedge.exe"), None, None, None)
            probes = []

            def probe(fresh, **_kwargs):
                probes.append(fresh)
                if len(probes) == 1:
                    worker.status = _guard_status()
                    return clients, Proxy(SPLIT_PORT), "fixed", (), time.monotonic(), ""
                worker.status = _guard_status(lock=False, ready=True)
                return clients, Proxy(SPLIT_PORT), "fixed", (), time.monotonic(), "gen2"

            with patch.object(worker, "_probe", side_effect=probe), patch(
                "winshield.guards.claude_guard.inspect_windows", return_value={}
            ), patch.object(worker, "_configured_clients", return_value=clients), patch(
                "winshield.guards.claude_guard.change_windows", return_value=(True, "ok")
            ) as change, patch.object(Proxy, "healthy", return_value=True), patch(
                "winshield.guards.claude_guard.topology", return_value=()
            ):
                worker.command("arm", None)
            change.assert_called_once_with("install", clients.programs())
            self.assertEqual(len(probes), 2)
            gate.arm.assert_called_once()
            self.assertEqual(published[-1].message, "护盾已布防")

    def test_arm_install_failure_stays_unarmed_with_clear_error(self):
        with TemporaryDirectory() as data:
            worker, gate, published = self._worker(data)
            clients = Clients(Path(r"C:\Edge\msedge.exe"), None, None, None)

            def probe(fresh, **_kwargs):
                worker.status = _guard_status()
                return clients, Proxy(SPLIT_PORT), "fixed", (), time.monotonic(), ""

            with patch.object(worker, "_probe", side_effect=probe), patch(
                "winshield.guards.claude_guard.inspect_windows", return_value={}
            ), patch.object(worker, "_configured_clients", return_value=clients), patch(
                "winshield.guards.claude_guard.change_windows",
                return_value=(False, "用户取消了管理员授权"),
            ):
                worker.command("arm", None)
            gate.arm.assert_not_called()
            self.assertFalse(published[-1].ready)
            self.assertIn("直连锁安装失败，未布防", published[-1].message)
            self.assertIn("用户取消了管理员授权", published[-1].message)

    def test_arm_does_not_self_heal_when_checks_fail_or_on_launch(self):
        with TemporaryDirectory() as data:
            worker, gate, published = self._worker(data)
            clients = Clients(Path(r"C:\Edge\msedge.exe"), None, None, None)

            def failing_probe(fresh, **_kwargs):
                worker.status = _guard_status(failed=(0,))
                return clients, Proxy(SPLIT_PORT), "", (), time.monotonic(), ""

            with patch.object(worker, "_probe", side_effect=failing_probe), patch(
                "winshield.guards.claude_guard.change_windows"
            ) as change:
                worker.command("arm", None)
            change.assert_not_called()
            gate.arm.assert_not_called()
            self.assertIn("启动已阻止", published[-1].message)

            def lock_missing_probe(fresh, **_kwargs):
                worker.status = _guard_status()
                return clients, Proxy(SPLIT_PORT), "fixed", (), time.monotonic(), ""

            with patch.object(worker, "_probe", side_effect=lock_missing_probe), patch(
                "winshield.guards.claude_guard.change_windows"
            ) as change, patch("winshield.guards.claude_guard.launch_client") as launch:
                worker.command(next(iter(WEB_ENTRIES)), None)
            change.assert_not_called()  # launch 不自愈，锁缺失入口不放行
            launch.assert_not_called()
            self.assertIn("启动已阻止", published[-1].message)

    def test_split_only_blocked_predicate(self):
        self.assertTrue(split_only_blocked(_guard_status(failed=(0, 1, 2, 5), split_recoverable=True)))
        self.assertFalse(split_only_blocked(_guard_status(split_recoverable=False)))
        self.assertFalse(split_only_blocked(_guard_status(ready=True, split_recoverable=True)))
        self.assertFalse(split_only_blocked(_guard_status(armed=True, split_recoverable=True)))
        self.assertFalse(split_only_blocked(GuardStatus()))

    def test_arm_heals_missing_split_entry_then_reprobes_and_arms(self):
        with TemporaryDirectory() as data:
            worker, gate, published = self._worker(data)
            clients = Clients(Path(r"C:\Edge\msedge.exe"), None, None, None)
            probes = []

            def probe(fresh, **_kwargs):
                probes.append(fresh)
                if len(probes) == 1:
                    worker.status = _guard_status(lock=False, failed=(0, 1, 2, 5), split_recoverable=True)
                    return clients, Proxy(SPLIT_PORT), "", (), time.monotonic(), ""
                worker.status = _guard_status(lock=False, ready=True)
                return clients, Proxy(SPLIT_PORT), "fixed", (), time.monotonic(), "gen2"

            with patch.object(worker, "_probe", side_effect=probe), patch.object(
                worker, "_heal_split_entry", return_value="已修复神盾专用入口"
            ) as heal, patch.object(Proxy, "healthy", return_value=True), patch(
                "winshield.guards.claude_guard.topology", return_value=()
            ), patch("winshield.guards.claude_guard.mihomo_chain", return_value=("fixed", "")):
                worker.command("arm", None)
            heal.assert_called_once_with()
            self.assertEqual(len(probes), 2)
            gate.arm.assert_called_once()
            self.assertEqual(published[-1].message, "护盾已布防")

    def test_split_heal_failure_stays_unarmed_and_launch_does_not_heal(self):
        with TemporaryDirectory() as data:
            worker, gate, published = self._worker(data)
            clients = Clients(Path(r"C:\Edge\msedge.exe"), None, None, None)

            def probe(fresh, **_kwargs):
                worker.status = _guard_status(lock=False, failed=(0,), split_recoverable=True)
                return clients, Proxy(SPLIT_PORT), "", (), time.monotonic(), ""

            with patch.object(worker, "_probe", side_effect=probe), patch.object(
                worker, "_heal_split_entry", side_effect=ValueError("Mihomo 未接受专用入口重载")
            ):
                worker.command("arm", None)
            gate.arm.assert_not_called()
            self.assertIn("专用入口修复失败，未布防", published[-1].message)

            with patch.object(worker, "_probe", side_effect=probe), patch.object(
                worker, "_heal_split_entry"
            ) as heal, patch("winshield.guards.claude_guard.launch_client") as launch:
                worker.command(next(iter(WEB_ENTRIES)), None)
            heal.assert_not_called()  # launch 不自愈，入口缺失时不放行
            launch.assert_not_called()
            self.assertIn("启动已阻止", published[-1].message)

    def test_auto_arm_triggers_when_only_lock_missing(self):
        for status, expected in ((_guard_status(), 1), (_guard_status(failed=(0,)), 0)):
            with self.subTest(failed=status.checks[0].passed):
                rearm = Mock()
                rearm.isEnabled.return_value = True
                window = SimpleNamespace(
                    claude_page=Mock(rearm=rearm),
                    claude_status=status,
                    code_red=SimpleNamespace(active=False),
                    _auto_arm_pending=True,
                    _force_quit=False,
                    _safe_exit_in_progress=False,
                )
                MainWindow._on_claude_busy(window, False)
                self.assertEqual(rearm.click.call_count, expected)

    def test_deploy_summary_corrected_when_not_armed(self):
        deployment = {"topology": "A", "next": None,
                      "message": "部署完成，六项安检已通过并成功布防"}
        summary = deployment["message"]
        corrected = corrected_deploy_summary(summary, deployment, _guard_status())
        self.assertIn("直连锁未安装", corrected)
        self.assertNotIn("成功布防", corrected)
        self.assertIn("等待布防", corrected_deploy_summary(
            summary, deployment, _guard_status(lock=False, ready=True)))
        self.assertEqual(corrected_deploy_summary(
            summary, deployment, _guard_status(lock=False, ready=True, armed=True)), summary)
        self.assertEqual(corrected_deploy_summary(
            summary, {**deployment, "next": "pin"}, _guard_status()), summary)
        self.assertEqual(corrected_deploy_summary(summary, deployment, GuardStatus()), summary)


class ExitPolicyTests(unittest.TestCase):
    def test_independent_exit_echo_must_obey_the_pin(self):
        trace = Exit("203.0.113.10", "US", source="Cloudflare", route=("node",))
        different = Exit("203.0.113.20", source="ipify", route=("node",))
        self.assertEqual(exit_issue((trace,), (trace.ip,)), "")
        self.assertEqual(
            corroboration_issue(trace, different, (trace.ip,), "node"),
            "出口回显不一致 · Cloudflare 203.0.113.10 / ipify 203.0.113.20",
        )

    def test_independent_echo_requires_a_response_on_the_expected_route(self):
        trace = Exit("203.0.113.10", "US", source="Cloudflare")
        pins = (trace.ip,)
        self.assertIn("回显未完成", corroboration_issue(trace, Exit("", source="ipify"), pins, "node"))
        self.assertIn("链路未通过核验", corroboration_issue(trace, Exit(trace.ip), pins, "node"))
        self.assertEqual(corroboration_issue(trace, Exit(trace.ip, route=("node",)), pins, "node"), "")

    def test_pinned_ipv4_ipv6_and_cidr(self):
        exits = (Exit("8.8.8.8", "US"), Exit("2606:4700:4700::1111", "US"))
        self.assertEqual(exit_issue(exits, normalize_pins("8.8.8.0/24, 2606:4700:4700::1111")), "")

    def test_new_and_missing_family_block(self):
        ipv4 = Exit("8.8.8.8", "US")
        ipv6 = Exit("2606:4700:4700::1111", "US")
        self.assertIn("漂移", exit_issue((ipv4, ipv6), ("8.8.8.8",)))
        self.assertIn("协议栈", exit_issue((ipv4,), ("8.8.8.8", ipv6.ip)))

    def test_drift_and_restricted_regions_block_even_with_valid_ip(self):
        self.assertIn("漂移", exit_issue((Exit("8.8.4.4", "US"),), ("8.8.8.8",)))
        for country in ("CN", "HK", "MO", "RU", "IR"):
            with self.subTest(country=country):
                self.assertIn(country, exit_issue((Exit("8.8.8.8", country),), ("8.8.8.8",)))
        self.assertIn("受限", exit_issue((Exit("8.8.8.8", "UA", region="43"),), ("8.8.8.8",)))
        self.assertEqual(exit_issue((Exit("8.8.8.8", "PR"),), ("8.8.8.8",)), "")

    def test_invalid_pins_fail(self):
        for value in ("8.8.8.8/24", "127.0.0.1", "fe80::1", "224.0.0.1", "x.example"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize_pins(value)

    def test_missing_observations_fail(self):
        self.assertTrue(exit_issue((), ("8.8.8.8",)))
        self.assertTrue(exit_issue((Exit("8.8.8.8"),), ("8.8.8.8",)))
        self.assertTrue(exit_issue((Exit("8.8.8.8", "US"),), ()))


class ResolverTests(unittest.TestCase):
    exits = (Exit("8.8.8.8", "US", asn="AS15169 Google"),)

    def test_resolver_must_match_region_and_asn(self):
        self.assertEqual(dns_issue((Resolver("8.8.4.4", "US", "AS15169"),), self.exits, True), "")
        self.assertEqual(dns_issue((Resolver("1.1.1.1", "US", "AS13335"),), self.exits, True), "")  # Cloudflare Public DNS 同 Google 豁免 ASN
        self.assertIn("ASN", dns_issue((Resolver("9.9.9.9", "US", "AS19281"),), self.exits, True))
        self.assertIn("地区", dns_issue((Resolver("8.8.4.4", "JP", "AS15169"),), self.exits, True))

    def test_domestic_address_and_ecs_override_unknown_metadata(self):
        for address in ("114.114.114.114", "223.5.5.5", "119.29.29.29"):
            self.assertIn("高危", dns_issue((Resolver(address, "", ""),), self.exits, False))
        self.assertIn("EDNS", dns_issue((Resolver("1.2.3.0", "CN", "", ecs=True),), self.exits, True))

    def test_missing_echo_and_unknown_asn_never_pass(self):
        self.assertTrue(dns_issue((), self.exits, True))
        self.assertTrue(dns_issue((Resolver("8.8.4.4", "US", "AS15169"),), self.exits, False))
        self.assertTrue(dns_issue((Resolver("8.8.4.4", "US", ""),), self.exits, True))

    def test_google_resolver_uses_official_address_and_country(self):
        samples = (
            Resolver("172.253.1.18", "US", "AS15169"),
            Resolver("172.253.1.22", "JP", "AS15169"),
            Resolver("172.253.1.24", "US", "AS15169", ecs=True),
            Resolver("172.253.1.25", "US", "AS13335"),
            Resolver("8.8.4.4", "US", "AS15169"),
        )
        feed = "# version 1\n172.253.1.0/25,US,US-NY,,\ninvalid,US\n"
        self.assertEqual(google_dns_from_geofeed(samples, feed), frozenset({"172.253.1.18"}))

    def test_verified_public_dns_does_not_bypass_region_or_ecs_checks(self):
        exits = (Exit("203.0.113.10", "US", asn="AS7922 Comcast"),)
        approved = frozenset({"172.253.1.18"})
        resolver = Resolver("172.253.1.18", "US", "AS15169")
        self.assertEqual(dns_issue((resolver,), exits, True), "")  # Google DNS 地区对即放行
        self.assertEqual(dns_issue((resolver,), exits, True, verified_public_dns=approved), "")
        self.assertIn("高危", dns_issue(
            (Resolver("172.253.1.18", "CN", "AS15169"),), exits, True, verified_public_dns=approved,
        ))
        # ECS 回显是节点分流子网，2026-12-17 起排除误报；国内 ECS 仍高危（见上方用例）
        self.assertEqual(dns_issue(
            (Resolver("172.253.1.18", "US", "AS15169", ecs=True),), exits, True, verified_public_dns=approved,
        ), "")


class LaunchTests(unittest.TestCase):
    def test_auto_port_does_not_probe_regular_listener_when_split_is_saved(self):
        with TemporaryDirectory() as data:
            script = Path(data) / "Script.js"
            script.write_text(merge_split_script("function main(c){return c;}\n", "Fixed"), encoding="utf-8")
            gate = Mock()
            gate.read.return_value = ("", 0, None, "", (), "", "")
            gate.close.return_value = False
            worker = GuardWorker(Path(data), gate)
            worker.pins = ("203.0.113.10",)
            discover = Mock(side_effect=lambda port: Proxy(port) if port else Proxy(7897, pid=99, mihomo=True))
            sample = Mock(return_value=(Exit("203.0.113.20", "US"), 0.0))
            with patch.multiple(
                "winshield.guards.claude_guard",
                verge_script_path=Mock(return_value=script), discover_proxy=discover,
                exit_sample=sample, controller_json=Mock(return_value={}),
                topology=Mock(return_value=()), inspect_windows=Mock(return_value={}),
                location_disabled=Mock(return_value=True), audit_native_clients=Mock(return_value=()),
            ), patch.object(Proxy, "healthy", return_value=False), patch.object(
                worker, "_configured_clients", return_value=Clients(None, None, None, None)
            ):
                worker._probe(False)
            self.assertEqual(discover.call_args_list[0].args, (SPLIT_PORT,))
            sample.assert_not_called()
            self.assertIn("17896 未就绪", worker.status.link)
            self.assertEqual(worker.status.risk, "")
            self.assertFalse(worker.status.ready)

    def test_mismatched_exit_blocks_every_ai_web_launch(self):
        with TemporaryDirectory() as data:
            gate = Mock()
            gate.read.return_value = ("", 0, None, "", (), "", "")
            gate.close.return_value = False
            worker = GuardWorker(Path(data), gate)
            worker.pins = ("203.0.113.10",)
            worker.status = GuardStatus(
                pins=("203.0.113.10",),
                exits=(Exit("203.0.113.20", "US", route=("Example - 203.0.113.10",)),),
                checks=(
                    Check(False, "规则模式需要神盾专用入口 127.0.0.1:17896"),
                    Check(False, "出口漂移：203.0.113.20 不在绑定白名单"),
                ),
                launchable=tuple(WEB_ENTRIES),
            )
            published = []
            worker.result.connect(published.append)
            with patch.object(worker, "_probe", return_value=(None, Proxy(7897), "", (), 0, "")), patch(
                "winshield.guards.claude_guard.launch_client"
            ) as launch:
                for kind in (*WEB_ENTRIES, "desktop", "cli", "arm"):
                    worker.command(kind, None)
            launch.assert_not_called()
            gate.arm.assert_not_called()
            self.assertTrue(all("203.0.113.20" in item.message and "启动已阻止" in item.message for item in published))

    def test_restricted_native_muse_and_chatgpt_always_refuse_launch_and_protect_shared_webview2(self):
        clients = Clients(Path(r"C:\Edge\msedge.exe"), Path(r"C:\Claude\Claude.exe"), None, None)
        # 确保直连锁只针对受控程序，绝不把共享 msedgewebview2.exe、Muse、ChatGPT 或国内应用加入防火墙封禁清单
        program_names = {p.name.casefold() for p in clients.programs()}
        self.assertEqual(program_names, {"msedge.exe", "claude.exe"})
        for untouched in ("msedgewebview2.exe", "muse.root.exe", "chatgpt.exe", "codex.exe", *(a.casefold() for a in DOMESTIC_APPS)):
            self.assertNotIn(untouched, program_names)

        for restricted in ("muse_desktop", "chatgpt_desktop"):
            with self.assertRaisesRegex(ValueError, "禁用原生启动"):
                launch_client(restricted, clients, 46007, "America/Los_Angeles", Path("profile"))

        windows_info = {
            "systemProxy": "127.0.0.1:7897",
            "musePackage": {
                "name": "Facebook.Muse",
                "family": "Facebook.Muse_8xx8rvfyw5nnt",
                "fullTrust": True,
                "webview2": True,
                "exes": ["Muse.Root.exe", "Muse.ChromeHost.exe", "Muse.FileWorker.exe"],
            },
            "chatgptPackage": {
                "name": "OpenAI.Codex",
                "family": "OpenAI.Codex_2p2nqsd0c76g0",
                "fullTrust": True,
                "webview2": False,
                "exes": [r"app\ChatGPT.exe", r"app\resources\codex.exe", r"app\resources\cua_node\bin\node.exe"],
            },
        }
        with patch(
            "winshield.guards.claude_clients._scan_running_runtime_facts",
            return_value=({"muse.root.exe", "chatgpt.exe"}, {"clash-verge.exe", "codex-plus-plus.exe"}, {"codex-plus-plus.exe"}),
        ):
            audits = {a.key: a for a in audit_native_clients(clients, windows_info, {str(clients.desktop).casefold()}, ready=True)}

        self.assertFalse(audits["muse_desktop"].isolatable)
        self.assertFalse(audits["muse_desktop"].launch_enabled)
        self.assertIn("msedgewebview2.exe", audits["muse_desktop"].reason)
        self.assertIn("clash-verge.exe", audits["muse_desktop"].reason)
        self.assertIn("127.0.0.1:7897", audits["muse_desktop"].reason)

        self.assertFalse(audits["chatgpt_desktop"].isolatable)
        self.assertFalse(audits["chatgpt_desktop"].launch_enabled)
        self.assertIn("codex.exe", audits["chatgpt_desktop"].reason)
        self.assertIn("codex-plus-plus.exe", audits["chatgpt_desktop"].reason)
        self.assertIn("127.0.0.1:7897", audits["chatgpt_desktop"].reason)

        self.assertTrue(audits["desktop"].isolatable)
        self.assertTrue(audits["desktop"].launch_enabled)

        with TemporaryDirectory() as data:
            gate = Mock()
            gate.read.return_value = ("", 0, None, "", (), "", "")
            gate.close.return_value = False
            worker = GuardWorker(Path(data), gate)
            worker.status = GuardStatus(ready=True, launchable=(*WEB_ENTRIES, "desktop"), native_clients=tuple(audits.values()))
            published = []
            worker.result.connect(published.append)
            with patch.object(worker, "_probe", return_value=(clients, Proxy(SPLIT_PORT), "fixed", (), time.monotonic(), "gen1")), patch(
                "winshield.guards.claude_guard.launch_client"
            ) as launch:
                worker.command("muse_desktop", None)
                worker.command("chatgpt_desktop", None)
            launch.assert_not_called()
            self.assertIn("启动已阻止", published[0].message)
            self.assertIn("msedgewebview2.exe", published[0].message)
            self.assertIn("启动已阻止", published[1].message)
            self.assertIn("codex.exe", published[1].message)

    def test_protected_web_entries_use_distinct_profiles_and_same_relay(self):
        clients = Clients(Path("edge.exe"), None, None, None)
        used_profiles = set()
        for kind, (_, url, profile) in WEB_ENTRIES.items():
            with self.subTest(kind=kind), patch("winshield.guards.claude_clients._check_browser_profile"), patch(
                "winshield.guards.claude_clients.subprocess.Popen"
            ) as popen:
                launch_client(kind, clients, 46007, "", Path(profile))
                args = popen.call_args.args[0]
                self.assertEqual(args[-1], url)
                self.assertIn("--proxy-server=http://127.0.0.1:46007", args)
                self.assertIn("--disable-extensions", args)
                self.assertIn("--disable-sync", args)
                self.assertIn(f"--user-data-dir={profile}", args)
                self.assertNotIn(profile, used_profiles)
                used_profiles.add(profile)

    def test_old_clean_browser_cannot_reuse_profile_without_extension_and_sync_locks(self):
        exe = Path("msedge.exe")
        profile = Path(r"C:\WinShield\claude_clean_profile")
        port = 46007
        current = browser_command(exe, profile, port)
        for missing in ("--disable-extensions", "--disable-sync", f"--proxy-server=http://127.0.0.1:{port}"):
            with self.subTest(missing=missing):
                old = [arg for arg in current if arg != missing]
                process = SimpleNamespace(info={"name": exe.name, "cmdline": old})
                with patch("winshield.guards.claude_clients.psutil.process_iter", return_value=[process]):
                    with self.assertRaisesRegex(ValueError, "关闭该净室的全部窗口"):
                        _check_browser_profile(exe, profile, port)
        process = SimpleNamespace(info={"name": exe.name, "cmdline": current})
        with patch("winshield.guards.claude_clients.psutil.process_iter", return_value=[process]):
            _check_browser_profile(exe, profile, port)
        native = browser_command(Path("Claude.exe"), profile, port, clean_browser=False)
        self.assertNotIn("--disable-extensions", native)
        self.assertNotIn("--disable-sync", native)

    def test_browser_flags(self):
        profile = Path("A Profile")
        args = browser_command(Path("edge.exe"), profile, 46007)
        for flag in (f"--user-data-dir={profile}", "--proxy-server=http://127.0.0.1:46007",
                     "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
                     "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--disable-quic",
                     "--lang=en-US", "https://claude.ai/"):
            self.assertIn(flag, args)

    def test_environment_overrides_parent_proxy_and_no_proxy(self):
        env = proxy_environment(46007, "America/Los_Angeles", {"http_proxy": "old", "NO_PROXY": "*", "Path": "a"})
        self.assertEqual(env["HTTP_PROXY"], "http://127.0.0.1:46007")
        self.assertEqual(env["HTTPS_PROXY"], env["ALL_PROXY"])
        self.assertEqual(env["NO_PROXY"], "localhost,127.0.0.1")
        self.assertEqual(env["TZ"], "America/Los_Angeles")
        self.assertEqual(env["Path"], "a")
        self.assertNotIn("http_proxy", env)

    def test_terminal_payload_sets_proxy_inside_new_tab(self):
        clients = Clients(None, None, Path("Claude CLI/claude.exe"), Path("wt.exe"))
        with patch("winshield.guards.claude_clients.subprocess.Popen") as popen:
            launch_client("cli", clients, 46007, "America/Los_Angeles", Path("profile"))
        args = popen.call_args.args[0]
        self.assertIn("--inheritEnvironment", args)
        script = base64.b64decode(args[-1]).decode("utf-16-le")
        self.assertIn("$env:HTTPS_PROXY='http://127.0.0.1:46007'", script)
        self.assertIn("$env:TZ='America/Los_Angeles'", script)
        self.assertIn(f"& '{clients.cli}'", script)

    def test_desktop_receives_proxy_flags_and_environment(self):
        clients = Clients(None, Path("Desktop/Claude.exe"), None, None)
        with patch("winshield.guards.claude_clients.assert_closed"), patch(
            "winshield.guards.claude_clients.subprocess.Popen"
        ) as popen:
            launch_client("desktop", clients, 46007, "America/Los_Angeles", Path("profile"))
        self.assertIn("--proxy-server=http://127.0.0.1:46007", popen.call_args.args[0])
        self.assertEqual(popen.call_args.kwargs["env"]["HTTPS_PROXY"], "http://127.0.0.1:46007")


class RoutingTests(unittest.TestCase):
    def _full_split_rules(self, node: str = "Example - 203.0.113.10") -> list[dict]:
        rows = [{"type": "InPort", "payload": str(SPLIT_PORT), "proxy": node}]
        for app in DOMESTIC_APPS:
            rows.append({"type": "ProcessName", "payload": app, "proxy": "DIRECT"})
        rows.append({"type": "GeoSite", "payload": "CN", "proxy": "DIRECT"})
        rows.append({"type": "GeoIP", "payload": "cn", "proxy": "DIRECT"})
        rows.append({"type": "Match", "payload": "", "proxy": "AutoGroup"})
        return rows

    def test_rule_mode_admits_only_the_first_dedicated_port_rule_with_fixed_node(self):
        proxies = {"fixed": {"type": "Vless"}, "auto": {"type": "URLTest"}, "DIRECT": {"type": "Direct"}}
        first = {"type": "InPort", "payload": str(SPLIT_PORT), "proxy": "fixed"}
        fallback = {"type": "MATCH", "proxy": "DIRECT"}
        self.assertEqual(audit_split_chain(SPLIT_PORT, [first, fallback], proxies)[0], "fixed")
        self.assertFalse(audit_split_chain(7897, [first], proxies)[0])
        self.assertFalse(audit_split_chain(SPLIT_PORT, [fallback, first], proxies)[0])
        for unsafe in (dict(first, proxy="auto"), dict(first, proxy="DIRECT"), dict(first, extra={"disabled": True})):
            self.assertFalse(audit_split_chain(SPLIT_PORT, [unsafe], proxies)[0])

    def test_split_script_can_be_replaced_and_removed_without_touching_existing_script(self):
        original = 'function main(config) { config.profile = "original"; return config; }\n'
        installed = merge_split_script(original, "Example - 203.0.113.10")
        self.assertIn(f"IN-PORT,{SPLIT_PORT},Example - 203.0.113.10", installed)
        self.assertIn("PROCESS-NAME,WeChat.exe,DIRECT", installed)
        changed = merge_split_script(installed, "new node")
        self.assertEqual(changed.count("BEGIN WinShield app split"), 1)
        self.assertNotIn("Example - 203.0.113.10", changed)
        self.assertEqual(merge_split_script(changed, None), original)

    def test_four_stage_split_verification_covers_script_listener_node_and_domestic_rules(self):
        node = "Example - 203.0.113.10"
        proxies = {node: {"type": "Vless"}, "DIRECT": {"type": "Direct"}}
        cfg = {"mode": "rule", "find-process-mode": "always"}
        rules = self._full_split_rules(node)
        listeners = [("127.0.0.1", SPLIT_PORT, 28068)]
        exits = (Exit("203.0.113.10", "US", route=(node,)),)

        with TemporaryDirectory() as tmp:
            script = Path(tmp) / "Script.js"
            script.write_text("function main(c){return c;}\n", encoding="utf-8")

            # 1) 脚本未写入时：即使内存规则还在（模拟刚刚点击撤销但 Mihomo 尚未重载），总核验也必须失败阻断！
            st_unwritten = verify_split_effective(
                script, 28068, cfg, rules, proxies, tcp_listeners=listeners, probed_exits=exits, require_probe_route=True,
            )
            self.assertFalse(st_unwritten.script_saved)
            self.assertFalse(st_unwritten.node_verified)
            self.assertFalse(st_unwritten.all_live)

            # 2) 写入脚本后全部四段均生效
            update_verge_script(script, node)
            self.assertEqual(inspect_saved_split_script(script)[:2], (True, node))
            st_ok = verify_split_effective(
                script, 28068, cfg, rules, proxies, tcp_listeners=listeners, probed_exits=exits, require_probe_route=True,
            )
            self.assertTrue(st_ok.all_live)
            self.assertEqual(st_ok.active_node, node)

            # 3) 脚本切换至新节点但 Mihomo 尚未重载 -> 保持阻断
            update_verge_script(script, "OtherNode")
            st_pending_reload = verify_split_effective(
                script, 28068, cfg, rules, proxies, tcp_listeners=listeners, probed_exits=exits, require_probe_route=True,
            )
            self.assertTrue(st_pending_reload.script_saved)
            self.assertFalse(st_pending_reload.node_verified)
            self.assertFalse(st_pending_reload.all_live)
            self.assertIn("重新应用订阅", st_pending_reload.blocking_reason())

            # 4) 专用入口未监听或暴露在 0.0.0.0 -> 阻断
            update_verge_script(script, node)
            self.assertFalse(verify_split_listener_loaded(28068, [("127.0.0.1", 7897, 28068)])[0])
            self.assertFalse(verify_split_listener_loaded(28068, [("0.0.0.0", SPLIT_PORT, 28068)])[0])
            self.assertFalse(verify_split_listener_loaded(28068, [("127.0.0.1", SPLIT_PORT, 9999)])[0])

            # 5) 国内直连规则缺失、被劫持或位于 MATCH 之后，或 find-process-mode 关闭 -> 阻断
            self.assertFalse(verify_domestic_direct_rules({"mode": "rule", "find-process-mode": "off"}, rules)[0])
            missing_wechat = [r for r in rules if r.get("payload") != "WeChat.exe"]
            self.assertFalse(verify_domestic_direct_rules(cfg, missing_wechat)[0])
            hijacked = [{"type": "ProcessName", "payload": "WeChat.exe", "proxy": node}, *rules]
            self.assertFalse(verify_domestic_direct_rules(cfg, hijacked)[0])
            after_match = [
                {"type": "InPort", "payload": str(SPLIT_PORT), "proxy": node},
                {"type": "Match", "payload": "", "proxy": node},
                *rules[1:],
            ]
            self.assertFalse(verify_domestic_direct_rules(cfg, after_match)[0])

            # 6) mihomo_chain 在脚本回滚后（即使内存尚未重载）立即返回空节点阻断中继
            update_verge_script(script, None)
            with patch("winshield.guards.app_split.verify_split_listener_loaded", return_value=(True, "ok")):
                chain_node, chain_msg = mihomo_chain(Proxy(SPLIT_PORT, pid=28068, mihomo=True), cfg, proxies, rules, script)
            self.assertEqual(chain_node, "")
            self.assertIn("分流未就绪", chain_msg)

    def test_trace_route_matches_only_this_loopback_connection(self):
        connections = {"connections": [
            {"metadata": {"sourceIP": "192.0.2.8", "sourcePort": "53000"}, "chains": ["Unrelated"]},
            {"metadata": {"sourceIP": "127.0.0.1", "sourcePort": "53001"}, "chains": ["Old"]},
            {"metadata": {"sourceIP": "127.0.0.1", "sourcePort": "53000"}, "chains": ["Node", "Fixed"]},
        ]}
        self.assertEqual(probe_route(connections, 53000), ("Fixed", "Node"))
        self.assertEqual(probe_route(connections, 53002), ())

    def test_trace_hosts_use_domain_sni_and_ipwhois_fallback_metadata(self):
        for host in TRACE_HOSTS.values():
            self.assertTrue(any(ch.isalpha() for ch in host), f"TRACE_HOSTS must use domain SNI, not raw IP: {host}")
        parsed = metadata({
            "ip": "8.8.8.8",
            "country_code": "US",
            "city": "New York",
            "region_code": "NY",
            "connection": {"asn": 7922, "org": "Comcast Cable Communications, LLC"},
            "timezone": {"id": "America/New_York"},
        })
        self.assertEqual(parsed.ip, "8.8.8.8")
        self.assertEqual(parsed.asn, "AS7922 Comcast Cable Communications, LLC")
        self.assertEqual(parsed.timezone, "America/New_York")

    def test_node_label_does_not_override_measured_ip_or_binding(self):
        trace = TraceReply("8.8.4.4\n", 0.5, ("IpEqual", "Example - 8.8.8.8"))
        previous = {"8.8.4.4": Exit("8.8.4.4", "US", asn="AS64496 ExampleISP")}
        with patch("winshield.guards.claude_probe._trace", return_value=trace) as request:
            sample, _ = exit_sample(Proxy(7897), 4, previous)
        request.assert_called_once_with(Proxy(7897), TRACE_HOSTS[4], "/", timeout=9)
        self.assertEqual(sample.ip, "8.8.4.4")
        self.assertEqual(sample.route, trace.route)
        self.assertEqual(sample.source, "icanhazip")
        self.assertIn("漂移", exit_issue((sample,), ("8.8.8.8",)))
        self.assertIn("等待受保护代理链路", exit_issue((sample,), ("8.8.8.8",), route_verified=False))
        self.assertEqual(exit_issue((sample,), ("8.8.4.4",)), "")

    def test_cloudflare_trace_exit_must_match_pin(self):
        body = "fl=1407f2\nh=one.one.one.one\nip=8.8.4.4\ncolo=LAX\nloc=US\n"
        self.assertEqual(trace_ip(body), "8.8.4.4")
        self.assertEqual(trace_ip("colo=LAX\n"), "")
        self.assertTrue(any(ch.isalpha() for ch in CLOUDFLARE_TRACE_HOST))
        with patch(
            "winshield.guards.claude_probe._trace",
            return_value=TraceReply(body, 0.5, ("IpEqual", "Example - 8.8.8.8")),
        ) as request:
            sample = cloudflare_exit(Proxy(17896), 4)
        request.assert_called_once_with(Proxy(17896), CLOUDFLARE_TRACE_HOST, "/cdn-cgi/trace")
        self.assertEqual(sample.ip, "8.8.4.4")
        self.assertEqual(sample.source, "Cloudflare trace")
        main = Exit("8.8.8.8", "US", source="icanhazip", route=("Example - 8.8.8.8",))
        self.assertEqual(
            corroboration_issue(main, sample, (main.ip,), "Example - 8.8.8.8"),
            "出口回显不一致 · icanhazip 8.8.8.8 / Cloudflare trace 8.8.4.4",
        )

    def test_independent_probe_reports_http_status_and_family_without_response_data(self):
        main = Exit("8.8.4.4", source="icanhazip", route=("fixed",))
        with patch("winshield.guards.claude_probe.HTTPSConnection") as connection:
            connection.return_value.connect.side_effect = OSError("Tunnel connection failed: 502 private payload")
            secondary = confirm_exit(Proxy(17896), 4)
        self.assertTrue(secondary.retryable)
        self.assertEqual(corroboration_issue(main, secondary, (main.ip,), "fixed"),
                         "IPv4 独立出口回显未完成 · ipify · 代理 CONNECT HTTP 502")

        with patch("winshield.guards.claude_probe._trace", return_value=TraceReply("ip=2606:4700:4700::1111\n")):
            trace = cloudflare_exit(Proxy(17896), 4)
        self.assertFalse(trace.retryable)
        self.assertEqual(corroboration_issue(main, trace, (main.ip,), "fixed"),
                         "IPv4 独立出口回显未完成 · Cloudflare trace · 收到 IPv6，当前需要 IPv4")

    def test_primary_probes_preserve_both_distinct_failures(self):
        replies = (TraceReply(error="读取 HTTPS 响应超时", retryable=True), TraceReply("<html>invalid body</html>"))
        with patch("winshield.guards.claude_probe._trace", side_effect=replies):
            outcome = observe_primary_exit(Proxy(17896), 4, {})
        self.assertIsNone(outcome.sample)
        self.assertEqual([(x.source, x.probe_error, x.retryable) for x in outcome.failures], [
            ("icanhazip", "读取 HTTPS 响应超时", True), ("IP.SB", "响应中没有有效公网 IP", False),
        ])

    def test_fixed_selector_and_automatic_groups(self):
        groups = {"GLOBAL": {"type": "Selector", "now": "A"}, "A": {"type": "Shadowsocks"}}
        self.assertEqual(audit_global_chain({"mode": "Global"}, groups)[0], "A")
        for mode in ("URLTest", "LoadBalance", "Fallback", "Direct"):
            with self.subTest(mode=mode):
                groups["A"]["type"] = mode
                self.assertFalse(audit_global_chain({"mode": "global"}, groups)[0])
        self.assertFalse(audit_global_chain({"mode": "rule"}, groups)[0])

    def test_cycle_and_unresolved_selection_fail(self):
        groups = {"GLOBAL": {"type": "Selector", "now": "GLOBAL"}}
        self.assertFalse(audit_global_chain({"mode": "global"}, groups)[0])
        groups["GLOBAL"]["now"] = "absent"
        self.assertFalse(audit_global_chain({"mode": "global"}, groups)[0])


class RelayTests(unittest.TestCase):
    def test_authority_refuses_non_connect_and_local_names(self):
        self.assertEqual(_authority(b"CONNECT example.org:443 HTTP/1.1"), b"example.org:443")
        for target in (b"localhost:443", b"127.0.0.1:443", b"[::1]:443", b"example.org:80"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                _authority(b"CONNECT " + target + b" HTTP/1.1")

    def test_disarm_closes_existing_and_rejects_new_tunnels(self):
        relay = ClaudeRelay()
        self.addCleanup(relay.close)
        upstream = socket.socket()
        self.addCleanup(upstream.close)
        upstream.bind(("127.0.0.1", 0))
        upstream.listen()
        upstream.settimeout(2)
        received = []
        done = Event()

        def fake_proxy():
            try:
                with upstream.accept()[0] as sock:
                    sock.settimeout(2)
                    received.append(_header(sock)[0])
                    sock.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                    with sock.makefile("rb") as reader:
                        received.append(reader.read(14))
                    sock.sendall(b"ok")
                    received.append(sock.recv(1))
            finally:
                done.set()

        Thread(target=fake_proxy, daemon=True).start()
        relay.arm(upstream.getsockname()[1])
        request = b"CONNECT example.org:443 HTTP/1.1\r\n\r\n"
        with socket.create_connection(("127.0.0.1", relay.port), timeout=2) as client:
            client.sendall(request)
            self.assertIn(b"200", _header(client)[0])
            client.sendall(b"protected data")
            self.assertEqual(client.recv(2), b"ok")
            relay.disarm()
            self.assertEqual(client.recv(1), b"")
        with socket.create_connection(("127.0.0.1", relay.port), timeout=2) as client:
            client.sendall(request)
            self.assertIn(b"503", _header(client)[0])
        self.assertTrue(done.wait(2))
        self.assertEqual(received, [b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443", b"protected data", b""])

    def test_watch_thread_disconnects_live_tunnel_fast_when_proxy_drops_or_rules_revoked(self):
        app = QCoreApplication.instance() or QCoreApplication([])
        with TemporaryDirectory() as temp:
            data = Path(temp)
            gate = GuardGate(data)
            self.addCleanup(gate.relay.close)
            gate.snapshot.write_text('{"generation":"gen_ok"}', encoding="utf-8")

            upstream = socket.socket()
            self.addCleanup(upstream.close)
            upstream.bind(("127.0.0.1", 0))
            upstream.listen()
            up_port = upstream.getsockname()[1]

            accepted = []

            def accept_loop():
                while True:
                    try:
                        conn, _ = upstream.accept()
                    except OSError:
                        break
                    accepted.append(conn)
                    try:
                        _header(conn)
                        conn.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                    except (OSError, ValueError):
                        conn.close()

            Thread(target=accept_loop, daemon=True).start()
            with patch("winshield.guards.claude_guard.topology", return_value=()):
                gate.arm(Proxy(up_port), "fixed", (), time.monotonic(), "gen_ok")

                tripped_reasons = []
                watch = GuardWatch(gate, app)
                watch.tripped.connect(tripped_reasons.append)
                watch.start()
                try:
                    with socket.create_connection(("127.0.0.1", gate.relay.port), timeout=2) as client:
                        client.settimeout(2)
                        client.sendall(b"CONNECT example.org:443 HTTP/1.1\r\n\r\n")
                        self.assertIn(b"200", _header(client)[0])

                        # 关闭本地代理监听端口，验证 GuardWatch 在亚秒级内检测掉线并切断现有 CONNECT 隧道
                        t0 = time.monotonic()
                        upstream.close()
                        self.assertEqual(client.recv(1), b"")
                        elapsed = time.monotonic() - t0
                        self.assertLess(elapsed, 1.0)

                    deadline = time.monotonic() + 1.0
                    while not gate.read()[-1] and time.monotonic() < deadline:
                        time.sleep(0.05)
                    self.assertIn("掉线", gate.read()[-1])
                finally:
                    watch.requestInterruption()
                    watch.wait(2000)
                    for c in accepted:
                        c.close()

    def test_split_rollback_and_rule_remove_immediately_close_active_gate(self):
        with TemporaryDirectory() as temp:
            data = Path(temp)
            script = data / "Script.js"
            script.write_text(merge_split_script("function main(c){return c;}\n", "FixedNode"), encoding="utf-8")
            gate = GuardGate(data)
            self.addCleanup(gate.relay.close)
            gate.snapshot.write_text('{"generation":"gen1"}', encoding="utf-8")
            gate.arm(Proxy(SPLIT_PORT), "FixedNode", (), time.monotonic(), "gen1")
            self.assertTrue(gate.read()[0])

            worker = GuardWorker(data, gate)
            with patch("winshield.guards.claude_guard.verge_script_path", return_value=script), patch.object(
                worker, "_probe", return_value=(Clients(None, None, None, None), Proxy(7897), "", (), time.monotonic(), "gen1")
            ):
                worker.command("split-remove", None)
            self.assertFalse(gate.read()[0])
            self.assertIn("分流配置变更", gate.read()[-1])
            self.assertNotIn("BEGIN WinShield app split", script.read_text(encoding="utf-8"))

            # 重新布防后执行 remove（撤销神盾防火墙规则），同样必须立即关闭中继
            gate.arm(Proxy(SPLIT_PORT), "FixedNode", (), time.monotonic(), "gen1")
            with patch("winshield.guards.claude_guard.inspect_windows", return_value={}), patch(
                "winshield.guards.claude_guard.change_windows", return_value=(True, "ok")
            ) as chg, patch.object(
                worker, "_probe", return_value=(Clients(None, None, None, None), Proxy(7897), "", (), time.monotonic(), "")
            ):
                worker.command("remove", None)
            chg.assert_called_once_with("recover", ())
            self.assertFalse(gate.read()[0])

    def test_old_watch_result_cannot_close_rearmed_gate(self):
        with TemporaryDirectory() as temp, patch("winshield.guards.claude_guard.ClaudeRelay"):
            gate = GuardGate(Path(temp))
            gate.snapshot.write_text('{"generation":"live"}', encoding="utf-8")
            gate.arm(Proxy(7890), "fixed", (), time.monotonic(), "live")
            old = gate.read()[0]
            gate.close("代理掉线", expected=old)
            self.assertEqual(gate.read()[-1], "代理掉线")
            gate.arm(Proxy(7890), "fixed", (), time.monotonic(), "live")
            self.assertFalse(gate.close("过期状态", expected=old))
            self.assertTrue(gate.read()[0])
            self.assertEqual(gate.read()[-1], "")

    def test_revoked_firewall_snapshot_cannot_arm_relay(self):
        with TemporaryDirectory() as temp, patch("winshield.guards.claude_guard.ClaudeRelay") as relay:
            gate = GuardGate(Path(temp))
            gate.snapshot.write_text('{"generation":""}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "防火墙规则正在变更"):
                gate.arm(Proxy(7890), "fixed", (), time.monotonic(), "old")
            self.assertFalse(gate.file.exists())
            self.assertFalse(gate.read()[0])
            relay.return_value.arm.assert_not_called()


class ProbeFaultToleranceTests(unittest.TestCase):
    PIN_IP = "203.0.113.10"
    DRIFT_IP = "198.51.100.99"
    NODE = "FixedNode"

    def _armed_worker(self, data: Path):
        gate = GuardGate(data)
        self.addCleanup(gate.relay.close)
        gate.snapshot.write_text('{"generation":"gen1"}', encoding="utf-8")
        proxy = Proxy(SPLIT_PORT, pid=1234, started=1.0, mihomo=True)
        gate.arm(proxy, self.NODE, (), time.monotonic(), "gen1")
        worker = GuardWorker(data, gate)
        worker.pins = (self.PIN_IP,)
        worker.port = SPLIT_PORT
        worker.fast_recheck_delay = 0.0
        worker.exits = (
            Exit(self.PIN_IP, "US", "Los Angeles", "AS64496 ExampleISP", "America/Los_Angeles",
                 source="icanhazip", route=(self.NODE,)),
        )
        worker.last_clock_offset = 0.2
        return worker, gate, proxy

    def _probe_env(self, worker: GuardWorker, proxy: Proxy, *, primary_fn, confirm_fn, cf_fn):
        clients = Clients(Path(r"C:\Edge\msedge.exe"), None, None, None)
        windows = {
            "firewall": True,
            "generation": "gen1",
            "programs": [str(clients.browser)],
            "adapters": [],
            "dns": True,
            "physicalDns": [],
        }
        split_ok = SplitVerification(
            script_saved=True, script_node=self.NODE, script_detail="ok",
            listener_loaded=True, listener_detail="ok",
            node_verified=True, active_node=self.NODE, node_detail="ok",
            domestic_live=True, domestic_detail="ok",
        )
        resolver = (Resolver("203.0.113.53", "US", "AS64496"),)
        return patch.multiple(
            "winshield.guards.claude_guard",
            verge_script_path=Mock(return_value=worker.data / "Script.js"),
            inspect_saved_split_script=Mock(return_value=(True, self.NODE, "ok")),
            discover_proxy=Mock(return_value=proxy),
            controller_json=Mock(side_effect=lambda _p, ep: (
                {"mode": "rule"} if ep == "configs"
                else {"proxies": {self.NODE: {"type": "Vless"}}} if ep == "proxies"
                else {"rules": []}
            )),
            mihomo_chain=Mock(return_value=(self.NODE, f"应用分流 · 专用入口 → {self.NODE}")),
            verify_split_effective=Mock(return_value=split_ok),
            observe_primary_exit=primary_fn,
            confirm_exit=confirm_fn,
            cloudflare_exit=cf_fn,
            dns_samples=Mock(return_value=(resolver, True)),
            verify_google_public_dns=Mock(return_value=frozenset()),
            inspect_windows=Mock(return_value=windows),
            topology=Mock(return_value=()),
            location_disabled=Mock(return_value=True),
            audit_native_clients=Mock(return_value=()),
        ), patch.object(Proxy, "healthy", return_value=True), patch.object(
            worker, "_configured_clients", return_value=clients
        )

    def _ok_primary(self):
        sample = Exit(
            self.PIN_IP, "US", "Los Angeles", "AS64496 ExampleISP", "America/Los_Angeles",
            source="icanhazip", route=(self.NODE,),
        )
        return Mock(side_effect=lambda _p, family, _prev, **_kw: PrimaryExit(sample, 0.2) if family == 4 else PrimaryExit())

    def test_tls_eof_and_zero_return_classified_as_retryable_tls_close(self):
        for exc_cls in (ssl.SSLEOFError, ssl.SSLZeroReturnError):
            with self.subTest(exc=exc_cls.__name__), patch("winshield.guards.claude_probe.HTTPSConnection") as conn:
                conn.return_value.getresponse.side_effect = exc_cls("EOF occurred in violation of protocol")
                conn.return_value.sock.getsockname.return_value = ("127.0.0.1", 50000)
                result = confirm_exit(Proxy(SPLIT_PORT), 4)
            self.assertEqual(result.ip, "")
            self.assertTrue(result.retryable)
            self.assertIn("TLS 提前关闭", result.probe_error)

    def test_single_tls_close_does_not_trip_via_fast_recheck_or_threshold(self):
        ok_ipify = Exit(self.PIN_IP, source="ipify", route=(self.NODE,))
        ok_cf = Exit(self.PIN_IP, source="Cloudflare trace", route=(self.NODE,))
        tls_ipify = Exit("", source="ipify", probe_error="读取 HTTPS 响应时 TLS 提前关闭", retryable=True)
        tls_cf = Exit("", source="Cloudflare trace", probe_error="连接代理或建立 TLS时 TLS 提前关闭", retryable=True)

        # 1) 首次双源 TLS 提前关闭，熔断前快速复核恢复 -> 不熔断、记录探针抖动、连续失败归零
        with TemporaryDirectory() as tmp:
            worker, gate, proxy = self._armed_worker(Path(tmp))
            confirm = Mock(side_effect=[tls_ipify, ok_ipify])
            cf = Mock(side_effect=[tls_cf, ok_cf])
            env_patch, healthy_patch, client_patch = self._probe_env(
                worker, proxy, primary_fn=self._ok_primary(), confirm_fn=confirm, cf_fn=cf,
            )
            with env_patch, healthy_patch, client_patch:
                worker._probe(False)
            self.assertTrue(gate.read()[0])
            self.assertEqual(gate.read()[-1], "")
            self.assertEqual(worker.consecutive_probe_failures, 0)
            self.assertEqual(confirm.call_count, 2)
            self.assertEqual(cf.call_count, 2)
            self.assertEqual(worker.status.risk, "")
            self.assertIn("探针抖动", worker.status.probe_jitter)
            self.assertIn("快速复核", worker.status.probe_jitter)
            self.assertTrue(any("探针抖动" in line for line in worker.history))
            self.assertFalse(any("  熔断  " in line for line in worker.history))

        # 2) 单轮（含快速复核）均 TLS 提前关闭，但未达连续失败阈值 -> 不熔断、不延长租约；下一轮恢复清零
        with TemporaryDirectory() as tmp:
            worker, gate, proxy = self._armed_worker(Path(tmp))
            initial_deadline = gate.read()[1]
            confirm = Mock(side_effect=[tls_ipify, tls_ipify, ok_ipify])
            cf = Mock(side_effect=[tls_cf, tls_cf, ok_cf])
            env_patch, healthy_patch, client_patch = self._probe_env(
                worker, proxy, primary_fn=self._ok_primary(), confirm_fn=confirm, cf_fn=cf,
            )
            with env_patch, healthy_patch, client_patch:
                worker._probe(False)
                self.assertTrue(gate.read()[0])
                self.assertEqual(gate.read()[-1], "")
                self.assertEqual(gate.read()[1], initial_deadline)  # 抖动轮次不延长租约上限
                self.assertEqual(worker.consecutive_probe_failures, 1)
                self.assertEqual(worker.status.risk, "")
                self.assertIn("探针抖动", worker.status.probe_jitter)
                self.assertIn("1/3", worker.status.probe_jitter)
                self.assertFalse(worker.status.ready)  # 全源失败轮次阻止新启会话，但不熔断存量

                # 下一轮恢复
                worker._probe(False)
                self.assertTrue(gate.read()[0])
                self.assertEqual(worker.consecutive_probe_failures, 0)
                self.assertEqual(worker.status.probe_jitter, "")
                self.assertTrue(worker.status.ready)

    def test_consecutive_probe_failures_trip_fail_closed_at_threshold(self):
        tls_ipify = Exit("", source="ipify", probe_error="读取 HTTPS 响应时 TLS 提前关闭", retryable=True)
        tls_cf = Exit("", source="Cloudflare trace", probe_error="读取 HTTPS 响应超时", retryable=True)

        # 1) 独立复核探针连续 3 轮全失败 -> 第 1、2 轮容错不熔断，第 3 轮 fail-closed 熔断
        with TemporaryDirectory() as tmp:
            worker, gate, proxy = self._armed_worker(Path(tmp))
            confirm = Mock(return_value=tls_ipify)
            cf = Mock(return_value=tls_cf)
            env_patch, healthy_patch, client_patch = self._probe_env(
                worker, proxy, primary_fn=self._ok_primary(), confirm_fn=confirm, cf_fn=cf,
            )
            with env_patch, healthy_patch, client_patch:
                worker._probe(False)
                self.assertTrue(gate.read()[0])
                self.assertEqual(worker.consecutive_probe_failures, 1)

                worker._probe(False)
                self.assertTrue(gate.read()[0])
                self.assertEqual(worker.consecutive_probe_failures, 2)
                self.assertIn("2/3", worker.status.probe_jitter)

                worker._probe(False)
                self.assertEqual(gate.read()[0], "")
                trip_reason = gate.read()[-1]
                self.assertIn("探针抖动熔断", trip_reason)
                self.assertIn("3/3", trip_reason)
                self.assertTrue(is_probe_jitter_reason(trip_reason))
                self.assertFalse(is_egress_drift_reason(trip_reason))
                self.assertEqual(worker.status.risk, "")  # 不误标为出口漂移
                self.assertTrue(any("  熔断  探针抖动熔断" in line for line in worker.history))

        # 2) 主探针连续 3 轮全失败 -> 前 2 轮维持监控（保留已知出口与时钟校验），第 3 轮 fail-closed 熔断
        tls_primary = PrimaryExit(failures=(
            Exit("", source="icanhazip", probe_error="读取 HTTPS 响应时 TLS 提前关闭", retryable=True),
            Exit("", source="IP.SB", probe_error="读取 HTTPS 响应超时", retryable=True),
        ))
        with TemporaryDirectory() as tmp:
            worker, gate, proxy = self._armed_worker(Path(tmp))
            primary = Mock(return_value=tls_primary)
            confirm = Mock(return_value=tls_ipify)
            cf = Mock(return_value=tls_cf)
            env_patch, healthy_patch, client_patch = self._probe_env(
                worker, proxy, primary_fn=primary, confirm_fn=confirm, cf_fn=cf,
            )
            with env_patch, healthy_patch, client_patch:
                worker._probe(False)
                self.assertTrue(gate.read()[0])
                self.assertEqual(worker.consecutive_probe_failures, 1)
                self.assertEqual(worker.exits[0].ip, self.PIN_IP)

                worker._probe(False)
                self.assertTrue(gate.read()[0])
                self.assertEqual(worker.consecutive_probe_failures, 2)

                worker._probe(False)
                self.assertEqual(gate.read()[0], "")
                self.assertIn("探针抖动熔断", gate.read()[-1])

        # 3) 未布防状态下探针全失败 -> fail-closed（不允许布防/启动）
        with TemporaryDirectory() as tmp:
            worker, gate, proxy = self._armed_worker(Path(tmp))
            gate.close()
            confirm = Mock(return_value=tls_ipify)
            cf = Mock(return_value=tls_cf)
            env_patch, healthy_patch, client_patch = self._probe_env(
                worker, proxy, primary_fn=self._ok_primary(), confirm_fn=confirm, cf_fn=cf,
            )
            with env_patch, healthy_patch, client_patch:
                worker._probe(False)
            self.assertFalse(worker.status.ready)
            self.assertIn("探针抖动", worker.status.probe_jitter)
            self.assertEqual(worker.status.risk, "")

    def test_ip_mismatch_trips_immediately_without_tolerance_or_recheck(self):
        ok_cf = Exit(self.PIN_IP, source="Cloudflare trace", route=(self.NODE,))
        drift_ipify = Exit(self.DRIFT_IP, source="ipify", route=(self.NODE,))
        drift_cf = Exit(self.DRIFT_IP, source="Cloudflare trace", route=(self.NODE,))
        tls_ipify = Exit("", source="ipify", probe_error="读取 HTTPS 响应时 TLS 提前关闭", retryable=True)
        tls_cf = Exit("", source="Cloudflare trace", probe_error="读取 HTTPS 响应超时", retryable=True)

        # 1) ipify 报不一致 IP，即使 Cloudflare 一致 -> 立即熔断且不重试
        with TemporaryDirectory() as tmp:
            worker, gate, proxy = self._armed_worker(Path(tmp))
            confirm = Mock(return_value=drift_ipify)
            cf = Mock(return_value=ok_cf)
            env_patch, healthy_patch, client_patch = self._probe_env(
                worker, proxy, primary_fn=self._ok_primary(), confirm_fn=confirm, cf_fn=cf,
            )
            with env_patch, healthy_patch, client_patch:
                worker._probe(False)
            self.assertEqual(gate.read()[0], "")
            self.assertEqual(confirm.call_count, 1)  # 不做快速复核掩盖
            trip_reason = gate.read()[-1]
            self.assertIn("出口漂移", trip_reason)
            self.assertIn(self.DRIFT_IP, trip_reason)
            self.assertTrue(is_egress_drift_reason(trip_reason))
            self.assertEqual(worker.status.risk, trip_reason)

        # 2) ipify TLS 关闭 + Cloudflare 报不一致 IP -> 立即熔断
        with TemporaryDirectory() as tmp:
            worker, gate, proxy = self._armed_worker(Path(tmp))
            env_patch, healthy_patch, client_patch = self._probe_env(
                worker, proxy, primary_fn=self._ok_primary(),
                confirm_fn=Mock(return_value=tls_ipify), cf_fn=Mock(return_value=drift_cf),
            )
            with env_patch, healthy_patch, client_patch:
                worker._probe(False)
            self.assertEqual(gate.read()[0], "")
            self.assertTrue(is_egress_drift_reason(gate.read()[-1]))

        # 3) 首次双源全失败，快速复核阶段 ipify 报不一致 IP -> 立即熔断
        with TemporaryDirectory() as tmp:
            worker, gate, proxy = self._armed_worker(Path(tmp))
            env_patch, healthy_patch, client_patch = self._probe_env(
                worker, proxy, primary_fn=self._ok_primary(),
                confirm_fn=Mock(side_effect=[tls_ipify, drift_ipify]),
                cf_fn=Mock(side_effect=[tls_cf, ok_cf]),
            )
            with env_patch, healthy_patch, client_patch:
                worker._probe(False)
            self.assertEqual(gate.read()[0], "")
            self.assertTrue(is_egress_drift_reason(gate.read()[-1]))

        # 4) 主探针直接观测到漂移 IP -> 立即熔断，不走容错
        drifted_primary = Exit(self.DRIFT_IP, "US", source="icanhazip", route=(self.NODE,))
        with TemporaryDirectory() as tmp:
            worker, gate, proxy = self._armed_worker(Path(tmp))
            env_patch, healthy_patch, client_patch = self._probe_env(
                worker, proxy,
                primary_fn=Mock(side_effect=lambda _p, f, _prev, **_kw: PrimaryExit(drifted_primary, 0.1) if f == 4 else PrimaryExit()),
                confirm_fn=Mock(return_value=ok_cf), cf_fn=Mock(return_value=ok_cf),
            )
            with env_patch, healthy_patch, client_patch:
                worker._probe(False)
            self.assertEqual(gate.read()[0], "")
            self.assertIn("出口漂移", gate.read()[-1])

    def test_dual_source_one_success_one_failure_does_not_trip(self):
        ok_ipify = Exit(self.PIN_IP, source="ipify", route=(self.NODE,))
        ok_cf = Exit(self.PIN_IP, source="Cloudflare trace", route=(self.NODE,))
        tls_ipify = Exit("", source="ipify", probe_error="读取 HTTPS 响应时 TLS 提前关闭", retryable=True)
        timeout_cf = Exit("", source="Cloudflare trace", probe_error="读取 HTTPS 响应超时", retryable=True)

        # 1) ipify 连续 5 次 TLS 关闭，Cloudflare 持续确认 -> 永不熔断，记录去重「探针抖动」
        with TemporaryDirectory() as tmp:
            worker, gate, proxy = self._armed_worker(Path(tmp))
            confirm = Mock(return_value=tls_ipify)
            cf = Mock(return_value=ok_cf)
            env_patch, healthy_patch, client_patch = self._probe_env(
                worker, proxy, primary_fn=self._ok_primary(), confirm_fn=confirm, cf_fn=cf,
            )
            with env_patch, healthy_patch, client_patch:
                for _ in range(5):
                    worker._probe(False)
            self.assertTrue(gate.read()[0])
            self.assertEqual(gate.read()[-1], "")
            self.assertTrue(worker.status.ready)
            self.assertEqual(worker.consecutive_probe_failures, 0)
            self.assertEqual(worker.status.risk, "")
            self.assertIn("探针抖动", worker.status.probe_jitter)
            self.assertIn("Cloudflare trace", worker.status.probe_jitter)
            jitter_lines = [line for line in worker.history if "  探针抖动  " in line]
            self.assertEqual(len(jitter_lines), 1)  # 相同抖动不刷屏
            self.assertFalse(any("  熔断  " in line for line in worker.history))

        # 2) Cloudflare 超时，ipify 确认 -> 不熔断
        with TemporaryDirectory() as tmp:
            worker, gate, proxy = self._armed_worker(Path(tmp))
            env_patch, healthy_patch, client_patch = self._probe_env(
                worker, proxy, primary_fn=self._ok_primary(),
                confirm_fn=Mock(return_value=ok_ipify), cf_fn=Mock(return_value=timeout_cf),
            )
            with env_patch, healthy_patch, client_patch:
                worker._probe(False)
            self.assertTrue(gate.read()[0])
            self.assertTrue(worker.status.ready)
            self.assertIn("ipify", worker.status.probe_jitter)

        # 3) 安全回归：分流模式下两源链路均为空时不得绕过核验
        sample = Exit(self.PIN_IP, "US", source="icanhazip", route=(self.NODE,))
        verdict = evaluate_corroboration(
            sample,
            (Exit(self.PIN_IP, source="ipify", route=()), Exit(self.PIN_IP, source="Cloudflare trace", route=())),
            (self.PIN_IP,),
            self.NODE,
        )
        self.assertEqual(verdict.kind, "probe_failed")

        # 4) 分流模式下任一源命中错误节点 -> 立即判定 drift
        wrong_route = evaluate_corroboration(
            sample,
            (Exit(self.PIN_IP, source="ipify", route=("OtherNode",)), ok_cf),
            (self.PIN_IP,),
            self.NODE,
        )
        self.assertEqual(wrong_route.kind, "drift")
        self.assertIn("OtherNode", wrong_route.detail)

    def test_ui_headline_alert_and_stats_distinguish_jitter_from_drift(self):
        # 1) guard_headline 区分单源抖动 / 连续抖动 / 抖动熔断 / 出口漂移
        single_jitter = GuardStatus(
            pins=(self.PIN_IP,), armed=True, ready=True,
            probe_jitter="探针抖动 · 单源异常已容错", probe_failure_streak=0,
        )
        text, color = guard_headline(single_jitter)
        self.assertIn("探针抖动", text)
        self.assertEqual(color, "#FBBF24")

        streak_jitter = GuardStatus(
            pins=(self.PIN_IP,), armed=True, ready=False,
            probe_jitter="探针抖动（连续失败 2/3 次）", probe_failure_streak=2,
        )
        text, color = guard_headline(streak_jitter)
        self.assertIn("探针抖动", text)
        self.assertIn("未触发熔断", text)
        self.assertEqual(color, "#FBBF24")

        jitter_trip = GuardStatus(
            pins=(self.PIN_IP,), armed=False, ready=False,
            trip="探针抖动熔断 · 连续 3/3 次出口探针全部失败（已按安全底线熔断）",
        )
        text, color = guard_headline(jitter_trip)
        self.assertIn("探针抖动熔断", text)
        self.assertNotIn("出口漂移", text)
        self.assertEqual(color, "#F87171")

        drift_trip = GuardStatus(
            pins=(self.PIN_IP,), armed=False, ready=False,
            risk=f"出口漂移：{self.DRIFT_IP} 不在绑定白名单",
            trip=f"出口漂移：{self.DRIFT_IP} 不在绑定白名单",
        )
        text, color = guard_headline(drift_trip)
        self.assertIn("出口漂移", text)
        self.assertEqual(color, "#F87171")

        # 2) 弹窗文案严格区分「出口漂移」与「探针抖动达到阈值」
        title_d, body_d = trip_alert_copy(drift_trip.trip, auto_code_red=True)
        self.assertIn("出口漂移", title_d)
        self.assertIn("出口漂移", body_d)

        title_j, body_j = trip_alert_copy(jitter_trip.trip, auto_code_red=True)
        self.assertIn("探针持续异常", title_j)
        self.assertIn("未确认出口 IP 漂移", body_j)

        # 3) 统计计数：探针抖动熔断只计 trip_count，不误计 drift_count；出口漂移两者均计
        window = SimpleNamespace(
            _guard_stats={"armed_seconds": 0.0, "trip_count": 0, "drift_count": 0, "armed_since": None},
            _stats_was_armed=False,
            _was_tripped=False,
            _finalize_guard_stats=Mock(),
            _refresh_guard_stats_label=Mock(),
        )
        with patch("winshield.ui.main_window.save_guard_stats"):
            MainWindow._record_guard_transition(window, jitter_trip, True)
            self.assertEqual(window._guard_stats["trip_count"], 1)
            self.assertEqual(window._guard_stats["drift_count"], 0)

            window._was_tripped = False
            MainWindow._record_guard_transition(window, drift_trip, True)
            self.assertEqual(window._guard_stats["trip_count"], 2)
            self.assertEqual(window._guard_stats["drift_count"], 1)

    def test_tolerated_jitter_never_masks_local_security_violation(self):
        tls_ipify = Exit("", source="ipify", probe_error="读取 HTTPS 响应时 TLS 提前关闭", retryable=True)
        tls_cf = Exit("", source="Cloudflare trace", probe_error="读取 HTTPS 响应超时", retryable=True)

        # 探针抖动容错期间，若直连锁被卸载，必须立即熔断（不得因容错掩盖安全失效）
        with TemporaryDirectory() as tmp:
            worker, gate, proxy = self._armed_worker(Path(tmp))
            env_patch, healthy_patch, client_patch = self._probe_env(
                worker, proxy, primary_fn=self._ok_primary(),
                confirm_fn=Mock(return_value=tls_ipify), cf_fn=Mock(return_value=tls_cf),
            )
            with env_patch, healthy_patch, client_patch, patch(
                "winshield.guards.claude_guard.inspect_windows",
                return_value={"firewall": False, "generation": "", "programs": [], "adapters": [], "dns": True, "physicalDns": []},
            ):
                worker._probe(False)
            self.assertEqual(gate.read()[0], "")
            self.assertIn("出站拦截规则", gate.read()[-1])

        # 探针抖动容错期间，若本地代理拒绝连接，必须立即熔断（不归类为远端探针抖动）
        refused = Exit("", source="ipify", probe_error="本地代理拒绝连接", retryable=False)
        with TemporaryDirectory() as tmp:
            worker, gate, proxy = self._armed_worker(Path(tmp))
            env_patch, healthy_patch, client_patch = self._probe_env(
                worker, proxy, primary_fn=self._ok_primary(),
                confirm_fn=Mock(return_value=refused), cf_fn=Mock(return_value=tls_cf),
            )
            with env_patch, healthy_patch, client_patch:
                worker._probe(False)
            self.assertEqual(gate.read()[0], "")
            self.assertIn("本地代理连接异常", gate.read()[-1])
            self.assertFalse(is_egress_drift_reason(gate.read()[-1]))


if __name__ == "__main__":
    unittest.main()
