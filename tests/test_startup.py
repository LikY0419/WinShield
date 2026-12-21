import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from winshield.startup import ensure_clash_running

class StartupTests(unittest.TestCase):
    def test_disabled(self):
        self.assertEqual(ensure_clash_running(enabled=False), "disabled")
    def test_already_running(self):
        self.assertEqual(ensure_clash_running(is_running=lambda: True), "already-running")
    def test_launches_when_missing(self):
        calls = []
        result = ensure_clash_running(is_running=lambda: False,
                                      finder=lambda: Path(r"C:\Program Files\Clash Verge\clash-verge.exe"),
                                      popen=lambda cmd, **kw: calls.append(cmd))
        self.assertEqual(result, "launched")
        self.assertTrue(calls[0][0].endswith("clash-verge.exe"))
    def test_not_found(self):
        self.assertEqual(ensure_clash_running(is_running=lambda: False, finder=lambda: None), "not-found")

if __name__ == "__main__":
    unittest.main()
