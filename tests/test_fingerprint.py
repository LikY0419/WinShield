import sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from winshield.fingerprint import FingerprintStore

class FingerprintTests(unittest.TestCase):
    def test_create_persists_and_differs(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = FingerprintStore(Path(tmp))
            a = store.create("A"); b = store.create("B")
            self.assertNotEqual(a.seed, b.seed)
            self.assertNotEqual(a.webgl_renderer, b.webgl_renderer)
            self.assertEqual(len(FingerprintStore(Path(tmp)).profiles), 2)
    def test_extension_injects_profile_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = FingerprintStore(Path(tmp))
            p = store.create("A", timezone="America/New_York")
            ext = store.write_extension(p)
            script = (ext / "inject.js").read_text(encoding="utf-8")
            self.assertIn("America/New_York", script)
            self.assertIn("hardwareConcurrency", script)

if __name__ == "__main__":
    unittest.main()
