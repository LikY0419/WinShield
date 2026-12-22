from http.client import IncompleteRead
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from winshield.deploy import (
    DEFAULT_SCRIPT, Deployment, RouteRefreshRequired, STAGES, dump_yaml, local_nodes,
    preview_local_profile, route_config, sample_pins, yaml_mapping,
)
from winshield.deploy_journal import DeployError, Journal, fingerprint, seal
from winshield.guards.claude_policy import Exit
from winshield.guards.claude_probe import PrimaryExit, Proxy
from winshield.profile_source import download_profile, require_local_nodes


class JournalTests(unittest.TestCase):
    def test_retry_after_interruption_then_reverse_rollback(self):
        with TemporaryDirectory() as root:
            path = Path(root) / "deploy_snapshot.json"
            config = Path(root) / "config"
            config.write_bytes(b"private-old-config")
            steps = ("write", "finish")
            journal = Journal(path, steps)
            journal.begin("E")

            def interrupted(undo):
                journal.change_file(undo, config, b"deployed")
                raise OSError("simulated failure after write")

            with self.assertRaises(OSError):
                journal.run("write", interrupted)
            self.assertNotIn("private-old-config", path.read_text(encoding="utf-8"))
            journal = Journal(path, steps)
            self.assertEqual(journal.next, "write")
            journal.run("write", lambda undo: journal.change_file(undo, config, b"deployed"))
            journal.run("finish", lambda undo: None)
            order = []

            def undo_step(step, undo):
                order.append(step)
                journal.restore_files(undo, allowed={config})

            journal.rollback(undo_step)
            self.assertEqual(order, ["finish", "write"])
            self.assertEqual(config.read_bytes(), b"private-old-config")
            self.assertFalse(path.exists())

    def test_rollback_preserves_an_external_edit_and_can_retry(self):
        with TemporaryDirectory() as root:
            path, config = Path(root) / "snapshot.json", Path(root) / "script.js"
            journal = Journal(path, ("edit",))
            journal.begin("C")
            journal.run("edit", lambda undo: journal.change_file(undo, config, b"managed"))
            config.write_bytes(b"external")
            restore = lambda stage, undo: journal.restore_files(undo, allowed={config})
            with self.assertRaisesRegex(DeployError, "其他程序修改"):
                journal.rollback(restore)
            self.assertTrue(journal.data["rolling_back"])
            self.assertEqual(config.read_bytes(), b"external")
            config.write_bytes(b"managed")
            journal.rollback(restore)
            self.assertFalse(config.exists())


class DeployPolicyTests(unittest.TestCase):
    def test_topology_a_uses_declared_chain_and_keeps_original_nodes(self):
        profile = {"proxies": [
            {"name": "front", "type": "vless"},
            {"name": "house", "type": "socks5", "dialer-proxy": "front"},
            {"name": "家宽名称", "type": "vmess"},
            {"name": "broken", "type": "trojan", "dialer-proxy": "missing"},
        ]}
        self.assertEqual(local_nodes(profile, "A"), {"house": True})
        self.assertEqual(local_nodes(profile, "C"), {"front": False, "house": True, "家宽名称": False})
        routed = route_config(profile, "house")
        self.assertEqual(routed["proxies"], profile["proxies"])
        self.assertEqual(routed["rules"][0], "IN-PORT,17896,house")

    def test_topology_a_accepts_ss_front_and_explains_invalid_references(self):
        front = {"name": "front", "type": "ss"}
        house = {"name": "house", "type": "vless", "dialer-proxy": "front"}
        self.assertEqual(require_local_nodes({"proxies": [front, house]}, "A"), {"house": True})
        with self.assertRaisesRegex(DeployError, "前置引用在本文件中找不到"):
            require_local_nodes({"proxies": [house]}, "A")
        with self.assertRaisesRegex(DeployError, "形成循环"):
            require_local_nodes({"proxies": [{**front, "dialer-proxy": "house"}, house]}, "A")

    @patch("winshield.profile_source.build_opener")
    def test_download_errors_include_host_and_cause_without_url_or_response(self, opener):
        url = "https://subscription.example.test/private?token=secret-fragment"
        with opener.return_value.open.return_value as response:
            response.read.return_value = b"<html>private body</html>"
        cases = (
            (URLError(socket.gaierror(11001, url)), "DNS 解析失败"),
            (TimeoutError(url), "超时"),
            (HTTPError(url, 403, "Forbidden", {}, None), "HTTP 403"),
            (IncompleteRead(b"private body"), "未传输完整"),
            (None, "不是 Clash YAML"),
        )
        for error, expected in cases:
            with self.subTest(expected=expected):
                opener.return_value.open.side_effect = error
                with self.assertRaises(DeployError) as failure:
                    download_profile(url)
                message = str(failure.exception)
                self.assertIn("subscription.example.test", message)
                self.assertIn(expected, message)
                for private in ("private", "secret-fragment", "https://"):
                    self.assertNotIn(private, message)

    def test_route_merge_is_idempotent_and_preserves_other_listeners(self):
        other = {"name": "existing", "port": 17897, "proxy": "FIXED"}
        original = {"listeners": [other], "rules": ["MATCH,EXISTING"], "dns": {"enable": True}}
        merged = route_config(original, "FIXED")
        self.assertEqual(route_config(merged, "FIXED"), merged)
        self.assertEqual(merged["listeners"][0], other)
        self.assertEqual(merged["dns"], original["dns"])
        self.assertEqual(merged["rules"][-1], "MATCH,EXISTING")
        changed = route_config(merged, "NEW")
        self.assertNotIn("IN-PORT,17896,FIXED", changed["rules"])

    def test_foreign_listener_is_never_replaced(self):
        with self.assertRaisesRegex(DeployError, "其他监听器"):
            route_config({"listeners": [{"name": "custom", "port": 17896}]}, "FIXED")

    @patch("winshield.deploy.cloudflare_exit")
    @patch("winshield.deploy.confirm_exit")
    @patch("winshield.deploy.observe_primary_exit")
    def test_fixed_exit_requires_all_three_sources_and_stable_repeated_samples(self, primary, confirm, cloudflare):
        one = Exit("8.8.4.4", country="US", route=("fixed",), source="icanhazip")
        two = Exit("9.9.9.9", country="US", route=("fixed",), source="icanhazip")
        primary.side_effect = lambda proxy, family, previous: PrimaryExit(one if family == 4 else None)
        confirm.return_value = one
        cloudflare.return_value = two
        with self.assertRaisesRegex(DeployError, "出口回显不一致"):
            sample_pins(object(), "fixed", 1)
        cloudflare.return_value = one
        self.assertEqual(sample_pins(object(), "fixed", 3), ["8.8.4.4"])
        confirm.side_effect = [one, two]
        cloudflare.side_effect = [one, two]
        primary.side_effect = lambda proxy, family, previous: PrimaryExit(next(ipv4) if family == 4 else None)
        ipv4 = iter([one, two])
        with self.assertRaisesRegex(DeployError, "采样间变化"):
            sample_pins(object(), "fixed", 3)

    @patch("winshield.deploy.cloudflare_exit")
    @patch("winshield.deploy.confirm_exit")
    @patch("winshield.deploy.observe_primary_exit")
    def test_deploy_retries_temporary_independent_error_once_and_keeps_strict_validation(self, primary, confirm, cloudflare):
        sample = Exit("8.8.4.4", country="US", route=("fixed",), source="icanhazip")
        primary.side_effect = lambda proxy, family, previous: PrimaryExit(sample if family == 4 else None)
        transient = Exit("", source="ipify", probe_error="读取 HTTPS 响应超时", retryable=True)
        confirm.side_effect = [transient, sample]
        cloudflare.return_value = sample
        self.assertEqual(sample_pins(object(), "fixed", 1), [sample.ip])
        self.assertEqual(confirm.call_count, 2)

        confirm.reset_mock(side_effect=True)
        confirm.return_value = transient
        cloudflare.reset_mock()
        cloudflare.return_value = Exit("9.9.9.9", source="Cloudflare trace", route=("fixed",))
        with self.assertRaisesRegex(DeployError, "出口回显不一致.*Cloudflare trace"):
            sample_pins(object(), "fixed", 1)
        self.assertEqual(confirm.call_count, 1)
        self.assertEqual(cloudflare.call_count, 1)

        confirm.reset_mock(side_effect=True)
        confirm.return_value = transient
        cloudflare.return_value = sample
        with self.assertRaisesRegex(DeployError, "ipify · 读取 HTTPS 响应超时"):
            sample_pins(object(), "fixed", 1)
        self.assertEqual(confirm.call_count, 2)

    @patch("winshield.deploy.cloudflare_exit")
    @patch("winshield.deploy.confirm_exit")
    @patch("winshield.deploy.observe_primary_exit")
    def test_missing_primary_exit_retries_only_transient_source_then_checks_independent_exit(self, primary, confirm, trace):
        transient = Exit("", source="icanhazip", probe_error="读取 HTTPS 响应超时", retryable=True)
        certificate = Exit("", source="IP.SB", probe_error="TLS 证书校验失败")
        sample = Exit("8.8.4.4", country="US", source="icanhazip", route=("fixed",))

        def observe(proxy, family, previous, *, sources=(), timeout=9):
            if family == 6:
                return PrimaryExit(failures=(certificate,))
            if not sources:
                return PrimaryExit(failures=(transient, certificate))
            self.assertEqual(sources, ("icanhazip",))
            self.assertEqual(timeout, 12)
            return PrimaryExit(sample)

        primary.side_effect = observe
        confirm.return_value = trace.return_value = sample
        self.assertEqual(sample_pins(object(), "fixed", 1), [sample.ip])
        self.assertEqual(primary.call_count, 3)
        confirm.assert_called_once()
        trace.assert_called_once()

    @patch("winshield.deploy.confirm_exit")
    @patch("winshield.deploy.observe_primary_exit")
    def test_missing_primary_exit_reports_both_families_and_stops_before_confirmation(self, primary, confirm):
        timed_out = Exit("", source="icanhazip", probe_error="读取 HTTPS 响应超时", retryable=True)
        certificate = Exit("", source="IP.SB", probe_error="TLS 证书校验失败")
        reset = Exit("", source="icanhazip", probe_error="读取 HTTPS 响应时连接中断", retryable=True)

        def observe(proxy, family, previous, *, sources=(), timeout=9):
            if family == 6:
                return PrimaryExit(failures=(certificate,))
            return PrimaryExit(failures=(reset,) if sources else (timed_out, certificate))

        primary.side_effect = observe
        with self.assertRaises(DeployError) as failure:
            sample_pins(object(), "fixed", 1)
        self.assertIn("IPv4 icanhazip · 读取 HTTPS 响应时连接中断", str(failure.exception))
        self.assertIn("IPv4 IP.SB · TLS 证书校验失败", str(failure.exception))
        self.assertIn("IPv6 IP.SB · TLS 证书校验失败", str(failure.exception))
        self.assertEqual(primary.call_count, 3)
        confirm.assert_not_called()

class SimulatedDeploymentTests(unittest.TestCase):
    def test_e_rollback_resumes_after_core_restart_and_profile_refresh(self):
        with TemporaryDirectory() as root, patch.dict("os.environ", {"APPDATA": root}):
            guard = SimpleNamespace(data=Path(root))
            deploy = Deployment(guard)
            deploy.script.parent.mkdir(parents=True)
            deploy.script.write_bytes(DEFAULT_SCRIPT)
            baseline = dump_yaml({"mode": "rule", "rules": ["MATCH,DIRECT"]})
            deploy.journal.begin("E", {"e_bootstrap": False})
            route = deploy.journal.data["steps"]["route"]
            route["state"] = "done"
            deploy.journal.change_file(route["undo"], deploy.script, b"deployed script")
            route["undo"]["runtime"] = {
                "pid": 1, "started": 1.0, "raw": seal(baseline),
                "disk": fingerprint(baseline), "previous_node": "",
            }
            newer = {"mode": "rule", "rules": ["DOMAIN,example.org,REJECT", "MATCH,DIRECT"]}
            active = dump_yaml(route_config(newer, "test-node"))
            deploy.rendered.write_bytes(active)
            proxy = Proxy(17896, pid=2, started=2.0, mihomo=True)
            with (patch.object(Deployment, "live_proxy", return_value=proxy) as live,
                  patch.object(Proxy, "healthy", return_value=True),
                  patch("winshield.deploy.probe_port", return_value=True) as port,
                  patch("winshield.deploy.controller_json", return_value={
                      "rules": [{"type": "InPort", "payload": "17896", "proxy": "test-node"}],
                  }) as control,
                  patch("winshield.deploy.reload_mihomo", return_value=False) as reload):
                deploy.script.write_bytes(b"external edit")
                with self.assertRaisesRegex(DeployError, "其他程序修改"):
                    deploy.journal.rollback(deploy.undo)
                self.assertEqual(deploy.script.read_bytes(), b"external edit")
                deploy.script.write_bytes(b"deployed script")
                with self.assertRaisesRegex(RouteRefreshRequired, "完全退出 Clash Verge"):
                    deploy.journal.rollback(deploy.undo)
                self.assertEqual(deploy.script.read_bytes(), DEFAULT_SCRIPT)
                self.assertEqual(deploy.rendered.read_bytes(), active)
                deploy = Deployment(guard)
                self.assertTrue(deploy.journal.data["steps"]["route"]["undo"]["runtime"]["refresh_pending"])

                deploy.rendered.write_bytes(dump_yaml(newer))
                port.return_value = False
                live.return_value = Proxy(7897, pid=2, started=2.0, mihomo=True)
                with self.assertRaises(RouteRefreshRequired):
                    deploy.journal.rollback(deploy.undo)  # Controller still reports the old rule.
                control.return_value = {"rules": [{"type": "Match", "proxy": "DIRECT"}]}
                deploy.journal.rollback(deploy.undo)
                self.assertFalse(deploy.journal.path.exists())
                self.assertEqual(deploy.rendered.read_bytes(), dump_yaml(newer))
                self.assertGreaterEqual(reload.call_count, 1)

    def test_e_rollback_self_heals_split_entry_via_mihomo_reload(self):
        with TemporaryDirectory() as root, patch.dict("os.environ", {"APPDATA": root}):
            guard = SimpleNamespace(data=Path(root))
            deploy = Deployment(guard)
            deploy.script.parent.mkdir(parents=True)
            deploy.script.write_bytes(DEFAULT_SCRIPT)
            baseline = dump_yaml({"mode": "rule", "rules": ["MATCH,DIRECT"]})
            deploy.journal.begin("E", {"e_bootstrap": False})
            route = deploy.journal.data["steps"]["route"]
            route["state"] = "done"
            deploy.journal.change_file(route["undo"], deploy.script, b"deployed script")
            route["undo"]["runtime"] = {
                "pid": 1, "started": 1.0, "raw": seal(baseline),
                "disk": fingerprint(baseline), "previous_node": "",
            }
            newer = {"mode": "rule", "rules": ["DOMAIN,example.org,REJECT", "MATCH,DIRECT"]}
            active = dump_yaml(route_config(newer, "test-node"))
            deploy.rendered.write_bytes(active)
            state = {"reloaded": False}

            def fake_reload(proxy, rendered_text):
                self.assertNotIn("winshield-ai", rendered_text)
                self.assertNotIn("IN-PORT,17896,", rendered_text)
                self.assertIn("DOMAIN,example.org,REJECT", rendered_text)
                state["reloaded"] = True
                return True

            def fake_live_proxy():
                return Proxy(7897 if state["reloaded"] else 17896, pid=2, started=2.0, mihomo=True)

            def fake_controller(proxy, endpoint):
                if state["reloaded"]:
                    return {"rules": [{"type": "Domain", "payload": "example.org", "proxy": "REJECT"},
                                      {"type": "Match", "proxy": "DIRECT"}]}
                return {"rules": [{"type": "InPort", "payload": "17896", "proxy": "test-node"}]}

            with (patch.object(Deployment, "live_proxy", side_effect=fake_live_proxy),
                  patch.object(Proxy, "healthy", return_value=True),
                  patch("winshield.deploy.probe_port", side_effect=lambda p: not state["reloaded"]),
                  patch("winshield.deploy.controller_json", side_effect=fake_controller),
                  patch("winshield.deploy.reload_mihomo", side_effect=fake_reload) as reload_mock):
                deploy.journal.rollback(deploy.undo)
            reload_mock.assert_called_once()
            self.assertEqual(deploy.script.read_bytes(), DEFAULT_SCRIPT)
            self.assertFalse(deploy.journal.path.exists())
            cleaned_text = deploy.rendered.read_text(encoding="utf-8")
            self.assertNotIn("winshield-ai", cleaned_text)
            self.assertNotIn("IN-PORT,17896,", cleaned_text)
            self.assertIn("DOMAIN,example.org,REJECT", cleaned_text)

    def test_e_rollback_self_heal_timeout_fails_closed_without_deleting_journal(self):
        with TemporaryDirectory() as root, patch.dict("os.environ", {"APPDATA": root}):
            guard = SimpleNamespace(data=Path(root))
            deploy = Deployment(guard)
            deploy.script.parent.mkdir(parents=True)
            deploy.script.write_bytes(DEFAULT_SCRIPT)
            baseline = dump_yaml({"mode": "rule", "rules": ["MATCH,DIRECT"]})
            deploy.journal.begin("E", {"e_bootstrap": False})
            route = deploy.journal.data["steps"]["route"]
            route["state"] = "done"
            deploy.journal.change_file(route["undo"], deploy.script, b"deployed script")
            route["undo"]["runtime"] = {
                "pid": 1, "started": 1.0, "raw": seal(baseline),
                "disk": fingerprint(baseline), "previous_node": "",
            }
            active = dump_yaml(route_config({"mode": "rule", "rules": ["MATCH,DIRECT"]}, "test-node"))
            deploy.rendered.write_bytes(active)
            proxy = Proxy(17896, pid=2, started=2.0, mihomo=True)
            ticks = iter([0.0, 5.0, 11.0])
            with (patch.object(Deployment, "live_proxy", return_value=proxy),
                  patch.object(Proxy, "healthy", return_value=True),
                  patch("winshield.deploy.probe_port", return_value=True),
                  patch("winshield.deploy.controller_json", return_value={
                      "rules": [{"type": "InPort", "payload": "17896", "proxy": "test-node"}],
                  }),
                  patch("winshield.deploy.reload_mihomo", return_value=True),
                  patch("winshield.deploy.time.monotonic", side_effect=lambda: next(ticks, 12.0)),
                  patch("winshield.deploy.time.sleep")):
                with self.assertRaisesRegex(RouteRefreshRequired, "17896 专用入口或规则仍未清理"):
                    deploy.journal.rollback(deploy.undo)
            self.assertTrue(deploy.journal.path.exists())
            self.assertEqual(deploy.rendered.read_bytes(), active)

    def test_e_rollback_succeeds_when_verge_and_mihomo_offline(self):
        with TemporaryDirectory() as root, patch.dict("os.environ", {"APPDATA": root}):
            guard = SimpleNamespace(data=Path(root))
            deploy = Deployment(guard)
            deploy.script.parent.mkdir(parents=True)
            deploy.script.write_bytes(DEFAULT_SCRIPT)
            baseline = dump_yaml({"mode": "rule", "rules": ["MATCH,DIRECT"]})
            deploy.journal.begin("E", {"e_bootstrap": False})
            route = deploy.journal.data["steps"]["route"]
            route["state"] = "done"
            deploy.journal.change_file(route["undo"], deploy.script, b"deployed script")
            route["undo"]["runtime"] = {
                "pid": 1, "started": 1.0, "raw": seal(baseline),
                "disk": fingerprint(baseline), "previous_node": "",
            }
            active = dump_yaml(route_config({"mode": "rule", "rules": ["DOMAIN,example.org,DIRECT", "MATCH,DIRECT"]}, "test-node"))
            deploy.rendered.write_bytes(active)
            with (patch.object(Deployment, "live_proxy", return_value=Proxy(0, pid=0, started=0.0, mihomo=False)),
                  patch("winshield.deploy._verge_running", return_value=False),
                  patch("winshield.deploy.probe_port", return_value=False)):
                deploy.journal.rollback(deploy.undo)
            self.assertFalse(deploy.journal.path.exists())
            self.assertEqual(deploy.script.read_bytes(), DEFAULT_SCRIPT)
            cleaned = deploy.rendered.read_text(encoding="utf-8")
            self.assertNotIn("winshield-ai", cleaned)
            self.assertNotIn("IN-PORT,17896,", cleaned)
            self.assertIn("DOMAIN,example.org,DIRECT", cleaned)

    def test_uninstall_cleanup_exit_codes_and_error_file(self):
        import main as app_main

        class _FakeSocket:
            def __init__(self, connected: bool):
                self._connected = connected
            def connectToServer(self, key):
                pass
            def waitForConnected(self, ms):
                return self._connected

        class _FakeServer:
            def listen(self, key):
                return True

        class _FakeApp:
            def exec(self):
                pass
            def quit(self):
                pass

        class _SyncWorker:
            def __init__(self, *args, **kwargs):
                self.finished = SimpleNamespace(connect=lambda fn: None)
            def start(self):
                self.run()

        with TemporaryDirectory() as root:
            data = Path(root)
            with (patch.object(app_main, "QLocalSocket", return_value=_FakeSocket(True)),
                  patch("winshield.utils.get_data_dir", return_value=data)):
                self.assertEqual(app_main._rollback_for_uninstall(_FakeApp(), uninstall=True), 3)

            with (patch.object(app_main, "QLocalSocket", return_value=_FakeSocket(False)),
                  patch.object(app_main, "QLocalServer", return_value=_FakeServer()),
                  patch.object(app_main, "QThread", _SyncWorker),
                  patch("winshield.utils.get_data_dir", return_value=data)):
                with patch.object(app_main, "_run_deployment_cleanup", side_effect=RouteRefreshRequired("请退出 Clash Verge 后重试")):
                    self.assertEqual(app_main._rollback_for_uninstall(_FakeApp(), uninstall=True), 4)
                    self.assertIn("请退出 Clash Verge 后重试", (data / "uninstall_cleanup_error.txt").read_text(encoding="utf-8"))

                with patch.object(app_main, "_run_deployment_cleanup", side_effect=RuntimeError("直连锁回滚失败")):
                    self.assertEqual(app_main._rollback_for_uninstall(_FakeApp(), uninstall=True), 1)
                    self.assertIn("直连锁回滚失败", (data / "uninstall_cleanup_error.txt").read_text(encoding="utf-8"))

                with patch.object(app_main, "_run_deployment_cleanup", return_value=None):
                    self.assertEqual(app_main._rollback_for_uninstall(_FakeApp(), uninstall=True), 0)
                    self.assertFalse((data / "uninstall_cleanup_error.txt").exists())

    def test_e_preflight_distinguishes_clean_environment_from_stopped_install(self):
        with TemporaryDirectory() as root, patch.dict("os.environ", {"APPDATA": root}):
            deployment = Deployment(SimpleNamespace(data=Path(root)))
            deployment.journal.begin("E")
            with (
                patch("winshield.deploy._installed_verge") as exe,
                patch("winshield.deploy._verge_running", return_value=False),
                patch("winshield.deploy.discover_proxy"),
                patch("winshield.deploy.probe_port", return_value=False),
                patch("winshield.deploy.discover_clients", return_value=SimpleNamespace(browser="Edge")),
                patch("winshield.deploy.inspect_windows", return_value={}),
                patch("winshield.deploy.shutil.disk_usage", return_value=SimpleNamespace(free=2**30)),
            ):
                exe.return_value = Path(root) / "clash-verge.exe"
                with self.assertRaisesRegex(DeployError, "已发现 Clash Verge.*请先启动"):
                    deployment.journal.run("preflight", lambda undo: deployment.stage_preflight(undo, {}))
                self.assertIsNone(deployment.status()["e_bootstrap"])
                exe.return_value = None
                deployment.journal.run("preflight", lambda undo: deployment.stage_preflight(undo, {}))
                self.assertTrue(Deployment(deployment.guard).status()["e_bootstrap"])

    def test_e_bootstrap_imports_launches_retries_and_rolls_back_files(self):
        with TemporaryDirectory() as root, patch.dict("os.environ", {"APPDATA": root}):
            home = Path(root)
            deployment = Deployment(SimpleNamespace(data=home))
            deployment.journal.begin("E", {"e_bootstrap": True})
            for stage in STAGES[:2]:
                deployment.journal.run(stage, lambda undo: None)
            deployment.root.mkdir()
            previous_settings = dump_yaml({"mode": "global", "allow-lan": False})
            deployment.core_settings.write_bytes(previous_settings)
            source = home / "example.yaml"
            profile = {"proxies": [{"name": "Fixed", "type": "vless"}]}
            source.write_bytes(dump_yaml(profile))
            self.assertEqual(preview_local_profile(source, "E"), 1)
            core = Proxy(port=7897, pid=18, mihomo=True)
            dedicated = Proxy(port=17896, pid=18, mihomo=True)
            fake_verge = SimpleNamespace(create_time=lambda: 100.0, name=lambda: "clash-verge.exe")
            state = {"running": False, "mode": "global", "routed": False}

            def launch(exe):
                self.assertEqual(yaml_mapping(deployment.core_settings.read_bytes())["mode"], "rule")
                self.assertEqual(deployment.script.read_bytes(), DEFAULT_SCRIPT)
                catalog = yaml_mapping(deployment.index.read_bytes())
                script_item = next(item for item in catalog["items"] if item["uid"] == "Script")
                self.assertEqual((script_item["type"], script_item["file"]), ("script", "Script.js"))
                deployment.index.write_bytes(dump_yaml({"items": catalog["items"], "current": catalog["current"]}))
                self.assertEqual(yaml_mapping(deployment.imported.read_bytes()), profile)
                deployment.rendered.write_bytes(dump_yaml(profile))
                state["running"] = True
                return SimpleNamespace(pid=101)

            def control(proxy, endpoint):
                self.assertIn(proxy.port, {7897, 17896})
                return {"mode": state["mode"]} if endpoint == "configs" else {"proxies": {
                    "Fixed": {"type": "Vless"}, "other": {"type": "Vless"},
                }}

            def discover(port):
                if not state["running"]:
                    return Proxy(port)
                if port == 17896:
                    return dedicated if state["routed"] else Proxy(port)
                return core

            def reload_core(proxy, content):
                listeners = yaml_mapping(content.encode()).get("listeners", [])
                state["routed"] = any(item["port"] == 17896 for item in listeners)
                return True

            fake_verge.terminate = lambda: state.update(running=False)
            fake_verge.wait = lambda timeout: None
            with (
                patch("winshield.deploy._installed_verge", return_value=home / "clash-verge.exe"),
                patch("winshield.deploy._verge_running", side_effect=lambda: state["running"]),
                patch("winshield.deploy._launch_verge", side_effect=launch) as started,
                patch("winshield.deploy.psutil.Process", return_value=fake_verge),
                patch("winshield.deploy.probe_port", return_value=False),
                patch("winshield.deploy.discover_proxy", side_effect=discover),
                patch("winshield.deploy.controller_json", side_effect=control),
                patch("winshield.deploy.reload_mihomo", side_effect=reload_core),
                patch("winshield.deploy.sample_pins", return_value=["198.51.100.8"]),
                patch("winshield.guards.claude_guard.mihomo_chain",
                      side_effect=lambda proxy: ("Fixed", "") if proxy.port == 17896 and state["routed"] else ("", "")),
            ):
                with self.assertRaisesRegex(DeployError, "未进入规则模式"):
                    deployment.journal.run("profile", lambda undo: deployment.stage_profile(undo, {"source": str(source)}))
                self.assertTrue(deployment.status()["e_profile_ready"])
                self.assertNotIn("nodes", deployment.options)
                self.assertNotIn(str(source), deployment.journal.path.read_text(encoding="utf-8"))

                # Retry with the saved import even if the source is no longer available.
                source.unlink()
                state["mode"] = "rule"
                deployment = Deployment(deployment.guard)
                deployment.journal.run("profile", lambda undo: deployment.stage_profile(undo, {}))
                started.assert_called_once()
                self.assertEqual(deployment.options["nodes"], {"Fixed": False})
                self.assertEqual(deployment.journal.next, "node")
                self.assertFalse(state["routed"])
                deployment.journal.run("node", lambda undo: deployment.stage_node(undo, {"node": "Fixed"}))
                deployment.journal.run("route", lambda undo: deployment.stage_route(undo, {}))
                self.assertTrue(state["routed"])
                self.assertEqual(deployment.options["pins"], ["198.51.100.8"])
                self.assertIn(b"17896", deployment.script.read_bytes())
                imported = deployment.imported
                deployment.journal.rollback(deployment.undo)
                self.assertFalse(state["running"])
                self.assertFalse(state["routed"])
                self.assertEqual(deployment.core_settings.read_bytes(), previous_settings)
                for path in (deployment.index, deployment.rendered, imported, deployment.script):
                    self.assertFalse(path.exists())

    @patch("winshield.deploy._verge_running", return_value=False)
    def test_local_single_node_rejected_before_writes_then_chain_can_retry(self, running):
        with TemporaryDirectory() as root, patch.dict("os.environ", {"APPDATA": root}):
            home = Path(root)
            source = home / "local.yaml"
            single = {"name": "Comcast example", "type": "vless"}
            source.write_bytes(dump_yaml({"proxies": [single]}))
            deployment = Deployment(SimpleNamespace(data=home))
            deployment.root.mkdir()
            initial = b"current: existing\nitems: []\n"
            deployment.index.write_bytes(initial)
            deployment.journal.begin("A")
            for stage in STAGES[:2]:
                deployment.journal.run(stage, lambda undo: None)

            def import_profile(undo):
                deployment.stage_profile(undo, {"source": str(source)})

            with self.assertRaisesRegex(DeployError, "proxies 第 1 项缺少 dialer-proxy"):
                preview_local_profile(source, "A")
            self.assertEqual(preview_local_profile(source, "C"), 1)
            with self.assertRaisesRegex(DeployError, "dialer-proxy"):
                deployment.journal.run("profile", import_profile)
            self.assertEqual(deployment.index.read_bytes(), initial)
            self.assertNotIn("import_id", deployment.options)
            self.assertEqual(deployment.journal.next, "profile")

            source.write_bytes(dump_yaml({"proxies": [
                {"name": "front", "type": "ss"}, {**single, "dialer-proxy": "front"},
            ]}))
            self.assertEqual(preview_local_profile(source, "A"), 1)
            deployment.journal.run("profile", import_profile)
            self.assertEqual(deployment.journal.next, "node")
            self.assertEqual(deployment.options["nodes"], {"Comcast example": True})

    def test_confirm_pin_refuses_to_sample_while_dedicated_listener_is_down(self):
        with TemporaryDirectory() as root, patch.dict("os.environ", {"APPDATA": root}):
            deployment = Deployment(SimpleNamespace(data=Path(root)))
            deployment.journal.begin("E")
            deployment.options["node"] = "Fixed"
            with patch("winshield.deploy.discover_proxy", return_value=Proxy(17896)) as discover, patch(
                "winshield.deploy.sample_pins"
            ) as sample:
                with self.assertRaisesRegex(DeployError, "17896 专用入口"):
                    deployment.stage_pin({}, {})
            discover.assert_called_once_with(17896)
            sample.assert_not_called()

    def test_progress_emits_durable_stage_before_pausing_at_node(self):
        with TemporaryDirectory() as root, patch.dict("os.environ", {"APPDATA": root}):
            updates = []
            guard = SimpleNamespace(data=Path(root), trip=lambda message: None)
            deployment = Deployment(guard, updates.append)
            deployment.stage_preflight = lambda undo, values: None
            deployment.stage_components = lambda undo, values: None
            deployment.stage_profile = lambda undo, values: None
            message = deployment.perform("advance", {"topology": "E"})
            self.assertEqual([status["working_stage"] for status in updates], ["preflight", "components", "profile"])
            self.assertEqual(updates[2]["steps"]["profile"], "running")
            self.assertEqual(updates[2]["steps"]["preflight"], "done")
            final = deployment.status(message)
            self.assertEqual(final["next"], "node")
            self.assertEqual(final["working_stage"], "")
            self.assertEqual(final["steps"]["profile"], "done")

    @patch("winshield.deploy._verge_running", return_value=False)
    def test_import_preserves_old_subscription_and_rollback_restores_exact_bytes(self, running):
        for topology in ("A", "C"):
            with self.subTest(topology=topology), TemporaryDirectory() as root, patch.dict("os.environ", {"APPDATA": root}):
                home = Path(root)
                initial = b"current: old\nitems:\n- uid: old\n  type: remote\n  url: https://private.example/token\n"
                deployment = Deployment(SimpleNamespace(data=home))
                deployment.root.mkdir()
                deployment.index.write_bytes(initial)
                source = home / "local.yaml"
                source.write_bytes(dump_yaml({"proxies": [
                    {"name": "front", "type": "vless"}, {"name": "house", "type": "socks5", "dialer-proxy": "front"},
                ]}))
                deployment.journal.begin(topology)
                for stage in STAGES[:2]:
                    deployment.journal.run(stage, lambda undo: None)
                deployment.journal.run("profile", lambda undo: deployment.stage_profile(undo, {"source": str(source)}))
                current = yaml_mapping(deployment.index.read_bytes())
                self.assertEqual(current["items"][0]["uid"], "old")
                self.assertEqual(current["current"], deployment.options["import_id"])
                self.assertNotIn("private.example", deployment.journal.path.read_text(encoding="utf-8"))
                imported = deployment.imported
                deployment.journal.rollback(deployment.undo)
                self.assertEqual(deployment.index.read_bytes(), initial)
                self.assertFalse(imported.exists())

    def test_denied_firewall_can_be_skipped_without_arm(self):
        with TemporaryDirectory() as root, patch.dict("os.environ", {"APPDATA": root}):
            calls = []
            guard = SimpleNamespace(data=Path(root), trip=lambda message: calls.append("trip"),
                                    command=lambda name, value: calls.append(name))
            deployment = Deployment(guard)
            deployment.journal.begin("E", {"firewall": True, "shortcuts": False})
            for stage in STAGES[:STAGES.index("firewall")]:
                deployment.journal.run(stage, lambda undo: None)
            deployment.journal.data["steps"]["firewall"]["state"] = "failed"
            self.assertIn("未布防", deployment.perform("skip", {}))
            self.assertIn("check", calls)
            self.assertNotIn("arm", calls)
            self.assertIsNone(deployment.journal.next)

    @patch("winshield.deploy.controller_json")
    def test_e_lists_live_fixed_nodes_without_writing_subscription(self, controller):
        with TemporaryDirectory() as root, patch.dict("os.environ", {"APPDATA": root}):
            deployment = Deployment(SimpleNamespace(data=Path(root)))
            deployment.journal.begin("E")
            proxy = SimpleNamespace(pid=123)
            deployment.live_proxy = lambda: proxy
            controller.return_value = {"proxies": {
                "FIXED": {"type": "Vless"}, "AUTO": {"type": "URLTest", "all": ["FIXED"]}, "DIRECT": {"type": "Direct"},
            }}
            deployment.stage_profile({}, {})
            self.assertEqual(deployment.options["nodes"], {"FIXED": False})
            self.assertFalse(deployment.root.exists())

    @patch("winshield.deploy.reload_mihomo", return_value=True)
    @patch("winshield.deploy.sample_pins", return_value=["8.8.4.4"])
    @patch("winshield.deploy.probe_port", return_value=False)
    @patch("winshield.deploy.discover_proxy")
    @patch("winshield.deploy.controller_json")
    @patch("winshield.guards.claude_guard.mihomo_chain")
    def test_e_reload_and_rollback_leave_subscription_and_other_ports_intact(
        self, chain, controller, discover, port, pins, reload_core,
    ):
        with TemporaryDirectory() as root, patch.dict("os.environ", {"APPDATA": root}):
            deployment = Deployment(SimpleNamespace(data=Path(root)))
            deployment.profile_dir.mkdir(parents=True)
            baseline = {"listeners": [{"name": "existing", "port": 17897}], "rules": ["MATCH,DIRECT"]}
            raw = dump_yaml(baseline)
            deployment.rendered.write_bytes(raw)
            original_script = b"function main(config) { return config; }\n"
            deployment.script.write_bytes(original_script)
            deployment.journal.begin("E")
            deployment.options["node"] = "FIXED"
            proxy = SimpleNamespace(port=17896, pid=55, started=101.0, mihomo=True)
            controller.side_effect = lambda p, endpoint: {"mode": "rule"} if endpoint == "configs" else {
                "proxies": {"FIXED": {"type": "Vless"}}
            }
            chain.side_effect = [("", ""), ("FIXED", "")]
            discover.return_value = proxy
            undo = {}
            deployment.stage_route(undo, {})
            rendered = yaml_mapping(reload_core.call_args.args[1].encode("utf-8"))
            self.assertEqual(rendered["listeners"][0], baseline["listeners"][0])
            self.assertEqual(rendered["rules"][0], "IN-PORT,17896,FIXED")
            self.assertEqual(deployment.rendered.read_bytes(), raw)
            deployment.undo("route", undo)
            self.assertEqual(reload_core.call_args.args[1].encode("utf-8"), raw)
            self.assertEqual(deployment.script.read_bytes(), original_script)
            self.assertFalse(deployment.index.exists())

    @patch("winshield.deploy.download_profile")
    @patch("winshield.deploy._verge_running", return_value=False)
    def test_same_remote_source_reuses_entry_and_undoes_an_updated_copy(self, running, download):
        with TemporaryDirectory() as root, patch.dict("os.environ", {"APPDATA": root}):
            old = dump_yaml({"proxies": [{"name": "old", "type": "vless"}]})
            new = dump_yaml({"proxies": [{"name": "new", "type": "vless"}]})
            download.side_effect = [old, new]
            home = Path(root)
            source = {"source": "https://sub.example.com/private-subscription-token"}
            first = Deployment(SimpleNamespace(data=home))
            first.journal.begin("C")
            first.stage_profile({}, source)
            self.assertEqual(old, first.imported.read_bytes())
            first.journal.path.unlink()
            second = Deployment(SimpleNamespace(data=home))
            second.journal.begin("C")
            undo = {}
            second.stage_profile(undo, source)
            self.assertEqual(first.imported, second.imported)
            self.assertEqual(len(yaml_mapping(second.index.read_bytes())["items"]), 1)
            self.assertEqual(new, second.imported.read_bytes())
            self.assertNotIn(source["source"], second.journal.path.read_text(encoding="utf-8"))
            second.undo("profile", undo)
            self.assertEqual(old, first.imported.read_bytes())


if __name__ == "__main__":
    unittest.main()
