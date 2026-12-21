import sys, unittest
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1]))
from winshield.locale_sync import apply_locale, windows_tz_for

class LocaleSyncTests(unittest.TestCase):
    def test_new_york_mapping(self):
        self.assertEqual(windows_tz_for("America/New_York"), "Eastern Standard Time")
    def test_apply_calls_tzutil_geo_and_resync(self):
        cmds, geos = [], []
        result = apply_locale("America/New_York", "US",
                              runner=lambda cmd: cmds.append(cmd) or 0,
                              registry_setter=geos.append)
        self.assertTrue(result["tz_applied"] and result["geo_applied"])
        self.assertIn(["tzutil", "/s", "Eastern Standard Time"], cmds)
        self.assertEqual(geos, [244])
    def test_unknown_timezone_skips_tz(self):
        result = apply_locale("Mars/Olympus", "US", runner=lambda cmd: 0,
                              registry_setter=lambda g: None)
        self.assertFalse(result["tz_applied"])

if __name__ == "__main__":
    unittest.main()
