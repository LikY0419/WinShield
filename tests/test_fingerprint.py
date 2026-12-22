"""指纹档案存储、DNS 防泄露参数复用、布防/熔断/中继门禁与会话生命周期回归单测。"""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PySide6.QtWidgets import QApplication

from winshield import isolation as isolation_module
from winshield.fingerprint import FingerprintStore
from winshield.guards.claude_guard import GuardStatus
from winshield.guards.claude_policy import Exit
from winshield.isolation import (
    ISOLATED_BROWSER_SECURITY_FLAGS,
    ISOLATED_HOST_RESOLVER_RULES,
    IsolationSessionManager,
)
from winshield.ui.isolation_panel import IsolationPanel


class _FakeProcNode:
    def __init__(self, pid: int, started: float = 200.0, name: str = "msedge.exe", children=None):
        self.pid = pid
        self._started = started
        self._name = name
        self._children = list(children or [])
        self.alive = True
        self.suspended_calls = 0
        self.resumed_calls = 0
        self.terminated = False

    def is_running(self) -> bool:
        return self.alive and not self.terminated

    def create_time(self) -> float:
        return self._started

    def name(self) -> str:
        return self._name

    def children(self, recursive: bool = True):
        return list(self._children)

    def suspend(self):
        self.suspended_calls += 1

    def resume(self):
        self.resumed_calls += 1

    def terminate(self):
        self.terminated = True
        self.alive = False


def _assert_fingerprint_panel_gate(tc: unittest.TestCase) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        fake_edge = root / "msedge.exe"
        fake_edge.write_bytes(b"MZ")
        net_child = _FakeProcNode(3102, 88.0, "msedge.exe")
        browser_root = _FakeProcNode(3101, 88.0, "msedge.exe", children=[net_child])
        procs = {3101: browser_root, 3102: net_child}
        spawned_cmds = []

        def fake_popen(cmd, **kwargs):
            spawned_cmds.append((cmd, kwargs))
            return SimpleNamespace(pid=3101)

        mgr = IsolationSessionManager(
            root / "data",
            popen=fake_popen,
            process_lookup=lambda pid: procs[pid],
            process_iter=lambda: [],
        )
        relay_state = {"up": True}
        panel = IsolationPanel(
            root / "data",
            manager=mgr,
            relay_probe=lambda port: relay_state["up"] and port == 53123,
        )
        try:
            panel.set_relay_port(53123)
            panel._on_fp_create()
            tc.assertEqual(len(panel.fingerprint_store.profiles), 1)
            # 1. 未布防时：两个启动按钮禁用，强制调用入口也拒绝启动
            tc.assertFalse(panel.btn_fp_launch.isEnabled())
            tc.assertFalse(panel.btn_fp_launch_blank.isEnabled())
            panel._on_fp_launch()
            tc.assertEqual(spawned_cmds, [])
            tc.assertIn("尚未布防", panel.notice.text())
            panel._on_fp_launch_blank()
            tc.assertEqual(spawned_cmds, [])
            tc.assertIn("尚未布防", panel.notice.text())

            # 2. 布防但本地中继失效：按钮仍禁用且拒绝回退到 17896
            relay_state["up"] = False
            panel.sync_status(GuardStatus(
                armed=True, ready=True,
                exits=(Exit("203.0.113.10", "US", "Seattle", "AS7922", "America/Los_Angeles"),),
            ))
            tc.assertFalse(panel.btn_fp_launch.isEnabled())
            tc.assertFalse(panel.btn_fp_launch_blank.isEnabled())
            panel._on_fp_launch()
            tc.assertEqual(spawned_cmds, [])
            tc.assertIn("中继", panel.notice.text())
            panel._on_fp_launch_blank()
            tc.assertEqual(spawned_cmds, [])
            tc.assertIn("中继", panel.notice.text())

            # 3. 布防且本地中继就绪：空白页入口允许启动，参数含本地中继与 DNS 封堵，进入受管会话
            relay_state["up"] = True
            panel.sync_status(GuardStatus(
                armed=True, ready=True,
                exits=(Exit("203.0.113.10", "US", "Seattle", "AS7922", "America/Los_Angeles"),),
            ))
            tc.assertTrue(panel.btn_fp_launch.isEnabled())
            tc.assertTrue(panel.btn_fp_launch_blank.isEnabled())
            with patch.object(
                isolation_module,
                "discover_edge_browser",
                return_value=str(fake_edge),
            ), patch.dict(
                os.environ,
                {"SystemRoot": r"C:\Windows", "OPENAI_API_KEY": "secret"},
            ):
                panel._on_fp_launch_blank()
            tc.assertEqual(len(spawned_cmds), 1)
            tc.assertEqual(mgr.sessions[-1].kind, "fingerprint-browser")
            tc.assertEqual(mgr.summary()["active_count"], 1)
            tc.assertIn("PID 3101", panel.session_label.text())
            cmd, kw = spawned_cmds[0]
            tc.assertIn("--proxy-server=http://127.0.0.1:53123", cmd)
            tc.assertIn(f"--host-resolver-rules={ISOLATED_HOST_RESOLVER_RULES}", cmd)
            for flag in ISOLATED_BROWSER_SECURITY_FLAGS:
                tc.assertIn(flag, cmd)
            tc.assertEqual(cmd[-1], "about:blank")
            tc.assertFalse(any("claude.ai" in arg for arg in cmd))
            tc.assertNotIn("OPENAI_API_KEY", kw["env"])

            # 原入口仍默认打开 Claude；只捕获调用，不真的启动第二个会话。
            with patch.object(
                mgr,
                "launch_fingerprint_profile",
                return_value=SimpleNamespace(label="指纹档案 (档案 1)", pid=3101),
            ) as launch_mock:
                panel._on_fp_launch()
            launch_mock.assert_called_once_with(
                panel.fingerprint_store,
                panel._selected_fp(),
                url="https://claude.ai/",
            )

            # 4. 熔断：主进程与子进程均挂起，启动按钮禁用
            panel.sync_status(GuardStatus(armed=False, trip="出口漂移"))
            panel.sync_status(GuardStatus(armed=False, trip="出口漂移"))
            tc.assertFalse(panel.btn_fp_launch.isEnabled())
            tc.assertFalse(panel.btn_fp_launch_blank.isEnabled())
            tc.assertEqual(browser_root.suspended_calls, 1)
            tc.assertEqual(net_child.suspended_calls, 1)

            # 5. 重新布防：自动解冻
            panel.sync_status(GuardStatus(
                armed=True, ready=True,
                exits=(Exit("203.0.113.10", "US", "Seattle", "AS7922", "America/Los_Angeles"),),
            ))
            tc.assertEqual(browser_root.resumed_calls, 1)
            tc.assertEqual(net_child.resumed_calls, 1)
            tc.assertTrue(panel.btn_fp_launch_blank.isEnabled())

            # 6. 撤防（armed=False, trip=""）：仍在运行的档案会话按既有策略冻结
            panel.sync_status(GuardStatus(armed=False, ready=True))
            tc.assertFalse(panel.btn_fp_launch.isEnabled())
            tc.assertFalse(panel.btn_fp_launch_blank.isEnabled())
            tc.assertEqual(browser_root.suspended_calls, 2)
            tc.assertEqual(net_child.suspended_calls, 2)

            # 7. 安全退出释放：恢复挂起进程以便本地关闭
            panel.release_on_exit()
            tc.assertEqual(browser_root.resumed_calls, 2)
            tc.assertEqual(net_child.resumed_calls, 2)
        finally:
            panel.release_on_exit()


class FingerprintTests(unittest.TestCase):
    def test_create_persists_differs_and_delete_preserves_browser_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = FingerprintStore(Path(tmp))
            a = store.create("A")
            b = store.create("B")
            self.assertNotEqual(a.seed, b.seed)
            self.assertNotEqual(a.webgl_renderer, b.webgl_renderer)
            self.assertEqual(len(FingerprintStore(Path(tmp)).profiles), 2)
            browser_dir = store.profile_dir(a) / "browser"
            browser_dir.mkdir(parents=True)
            marker = browser_dir / "Preferences"
            marker.write_text("{}", encoding="utf-8")
            self.assertTrue(store.delete(a.id))
            self.assertEqual([p.id for p in FingerprintStore(Path(tmp)).profiles], [b.id])
            self.assertTrue(marker.is_file())

    def test_extension_injects_profile_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = FingerprintStore(Path(tmp))
            p = store.create("A", timezone="America/New_York")
            ext = store.write_extension(p)
            script = (ext / "inject.js").read_text(encoding="utf-8")
            self.assertIn("America/New_York", script)
            self.assertIn("hardwareConcurrency", script)

    def test_fingerprint_and_isolated_browser_share_identical_dns_and_leak_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_edge = root / "msedge.exe"
            fake_edge.write_bytes(b"MZ")
            store = FingerprintStore(root / "data")
            fp = store.create("Profile1", timezone="America/New_York")

            fp_args = store.build_launch_args(fp, proxy_port=51999, edge_path=str(fake_edge), url="https://example.com/")
            for flag in ISOLATED_BROWSER_SECURITY_FLAGS:
                self.assertIn(flag, fp_args)
            self.assertIn("--proxy-server=http://127.0.0.1:51999", fp_args)
            with self.assertRaises(ValueError):
                store.build_launch_args(fp, proxy_port=0, edge_path=str(fake_edge))

            # Compare against IsolationSessionManager.launch_browser flags
            calls = []
            node = _FakeProcNode(4100, 12.0)
            mgr = IsolationSessionManager(
                root / "data",
                popen=lambda cmd, **kw: (calls.append(cmd), SimpleNamespace(pid=4100))[1],
                process_lookup=lambda pid: node,
                process_iter=lambda: [],
            )
            mgr.sync_guard_state(armed=True, tripped=False, proxy_port=51999)
            mgr.launch_browser(url="https://example.com/", edge_path=str(fake_edge))
            iso_args = calls[0]
            for flag in ISOLATED_BROWSER_SECURITY_FLAGS:
                self.assertIn(flag, iso_args)

    def test_refuses_launch_when_same_profile_browser_already_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_edge = root / "msedge.exe"
            fake_edge.write_bytes(b"MZ")
            store = FingerprintStore(root / "data")
            fp = store.create("BusyProfile")
            user_data = (store.profile_dir(fp) / "browser").resolve()
            existing_proc = SimpleNamespace(info={
                "pid": 9001,
                "name": "msedge.exe",
                "cmdline": [str(fake_edge), f"--user-data-dir={user_data}"],
            })
            mgr = IsolationSessionManager(
                root / "data",
                popen=lambda *a, **kw: SimpleNamespace(pid=9002),
                process_lookup=lambda pid: _FakeProcNode(pid, 10.0),
                process_iter=lambda: [existing_proc],
            )
            mgr.sync_guard_state(armed=True, tripped=False, proxy_port=52000)
            with self.assertRaisesRegex(ValueError, "已有窗口正在运行"):
                mgr.launch_fingerprint_profile(store, fp, edge_path=str(fake_edge))

    def test_launch_with_unverifiable_process_terminates_spawn_and_reports_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            edge = root / "msedge.exe"
            edge.touch()
            spawned = Mock(pid=7100)
            manager = IsolationSessionManager(
                root / "data", popen=Mock(return_value=spawned),
                process_lookup=Mock(side_effect=PermissionError("QA identity permission denied")),
                process_iter=lambda: [],
            )
            store = FingerprintStore(root / "data")
            profile = store.create("Temporary")
            manager.sync_guard_state(armed=True, tripped=False, proxy_port=53123)
            with self.assertRaisesRegex(RuntimeError, "无法.*进程"):
                manager.launch_fingerprint_profile(store, profile, url="about:blank", edge_path=str(edge))
            spawned.terminate.assert_called_once()
            self.assertEqual(manager.summary()["active_count"], 0)
            self.assertTrue(any("权限不足" in line for line in manager.last_diagnostics))

    def test_panel_and_entry_gate_lifecycle(self):
        existing = QApplication.instance()
        if existing is not None and not isinstance(existing, QApplication):
            code = (
                "import unittest; from PySide6.QtWidgets import QApplication; "
                "app = QApplication([]); "
                "from tests.test_fingerprint import _assert_fingerprint_panel_gate; "
                "_assert_fingerprint_panel_gate(unittest.TestCase())"
            )
            proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=25)
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            return
        if existing is None:
            self._app = QApplication([])
        _assert_fingerprint_panel_gate(self)


if __name__ == "__main__":
    unittest.main()
