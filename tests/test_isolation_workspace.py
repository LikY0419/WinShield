import sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from winshield.isolation import IsolationSessionManager

class FakeProc:
    pid = 4242

    def create_time(self):
        return 100.0

    def is_running(self):
        return True

class WorkspaceLaunchTests(unittest.TestCase):
    def _manager(self, tmp):
        calls = []
        process = FakeProc()

        def popen(cmd, **kwargs):
            calls.append((cmd, kwargs))
            return process

        m = IsolationSessionManager(Path(tmp), popen=popen, process_lookup=lambda pid: process)
        m.sync_guard_state(armed=True, tripped=False, reason="", proxy_port=17896, timezone="America/New_York")
        return m, calls

    def test_browser_uses_isolated_profile_and_proxy(self):
        with tempfile.TemporaryDirectory() as tmp:
            m, calls = self._manager(tmp)
            # 无 Edge 的测试机上应明确报错；有 Edge 时校验参数
            try:
                s = m.launch_browser()
            except RuntimeError as exc:
                self.assertIn("Edge", str(exc)); return
            cmd = calls[0][0]
            self.assertTrue(any(a.startswith("--user-data-dir=") and "browser_profile" in a for a in cmd))
            self.assertIn("--proxy-server=http://127.0.0.1:17896", cmd)
            self.assertIn("--disable-quic", cmd)
            self.assertEqual(s.kind, "browser")

    def test_claude_code_terminal_tracked_and_env_isolated(self):
        with tempfile.TemporaryDirectory() as tmp:
            m, calls = self._manager(tmp)
            s = m.launch_claude_code(base_env={"PATH": "", "SystemRoot": r"C:\Windows", "ANTHROPIC_API_KEY": "x"})
            self.assertEqual(s.kind, "claude-code")
            env = calls[0][1]["env"]
            self.assertNotIn("ANTHROPIC_API_KEY", env)
            self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:17896")
            self.assertEqual(env["TZ"], "America/New_York")

    def test_summary_fingerprint(self):
        with tempfile.TemporaryDirectory() as tmp:
            m, _ = self._manager(tmp)
            info = m.summary()
            self.assertEqual(info["timezone"], "America/New_York")
            self.assertEqual(info["lang"], "en-US")

if __name__ == "__main__":
    unittest.main()
