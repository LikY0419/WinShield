"""updater 纯逻辑单测：版本比较/清单校验/多源回退/SHA256/节流与忽略。不真联网。"""
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    from winshield import updater
except ImportError:  # 在 update-src 目录直接跑时
    import updater


def _manifest(version="1.2.0", payload=b"installer-bytes", **overrides):
    data = {
        "version": version,
        "notes": "修复若干问题",
        "downloads": [{
            "url": "https://example.com/WinShield-Setup-1.2.0-x64.exe",
            "sha256": hashlib.sha256(payload).hexdigest(),
            "size": len(payload),
        }],
    }
    data.update(overrides)
    return data


class _FakeResponse(io.BytesIO):
    def __init__(self, payload: bytes):
        super().__init__(payload)
        self.headers = {"Content-Length": str(len(payload))}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def _opener_for(mapping):
    """mapping: url -> bytes 或 Exception；按请求 URL 返回假响应。"""
    def opener(request, timeout=None):
        url = request.full_url
        result = mapping[url]
        if isinstance(result, Exception):
            raise result
        return _FakeResponse(result)
    return opener


class VersionTests(unittest.TestCase):
    def test_parse_and_compare(self):
        self.assertEqual(updater.parse_version("1.2.0"), (1, 2, 0))
        self.assertEqual(updater.parse_version("v1.10.3"), (1, 10, 3))
        self.assertIsNone(updater.parse_version("1.2"))
        self.assertIsNone(updater.parse_version("abc"))
        self.assertIsNone(updater.parse_version(None))
        self.assertTrue(updater.is_newer("1.2.0", "1.1.0"))
        self.assertTrue(updater.is_newer("1.10.0", "1.9.9"))
        self.assertFalse(updater.is_newer("1.1.0", "1.1.0"))
        self.assertFalse(updater.is_newer("1.0.9", "1.1.0"))
        self.assertFalse(updater.is_newer("bad", "1.1.0"))


class ManifestTests(unittest.TestCase):
    def test_valid_manifest(self):
        info = updater.parse_manifest(_manifest(), "1.1.0")
        self.assertEqual(info.version, "1.2.0")
        self.assertEqual(len(info.downloads), 1)
        self.assertFalse(info.mandatory)

    def test_not_newer_rejected(self):
        with self.assertRaises(updater.NoUpdateAvailable):
            updater.parse_manifest(_manifest(version="1.1.0"), "1.1.0")
        with self.assertRaises(updater.NoUpdateAvailable):
            updater.parse_manifest(_manifest(version="1.0.0"), "1.1.0")

    def test_rejects_missing_sha256(self):
        data = _manifest()
        del data["downloads"][0]["sha256"]
        with self.assertRaises(updater.UpdateError):
            updater.parse_manifest(data, "1.1.0")
        data = _manifest()
        data["downloads"][0]["sha256"] = "xyz"
        with self.assertRaises(updater.UpdateError):
            updater.parse_manifest(data, "1.1.0")

    def test_rejects_non_https_download(self):
        data = _manifest()
        data["downloads"][0]["url"] = "http://example.com/a.exe"
        with self.assertRaises(updater.UpdateError):
            updater.parse_manifest(data, "1.1.0")

    def test_rejects_bad_shape(self):
        for bad in (None, [], {}, {"version": "x", "downloads": [{}]},
                    {"version": "9.9.9"}, {"version": "9.9.9", "downloads": []}):
            with self.assertRaises(updater.UpdateError, msg=repr(bad)):
                updater.parse_manifest(bad, "1.1.0")

    def test_min_version_mandatory(self):
        info = updater.parse_manifest(_manifest(min_version="1.1.5"), "1.1.0")
        self.assertTrue(info.mandatory)
        info = updater.parse_manifest(_manifest(min_version="1.0.0"), "1.1.0")
        self.assertFalse(info.mandatory)


class CheckTests(unittest.TestCase):
    URL = "https://example.com/update.json"

    def test_check_finds_update(self):
        opener = _opener_for({self.URL: json.dumps(_manifest()).encode()})
        info = updater.check_for_update("1.1.0", [self.URL], opener=opener)
        self.assertEqual(info.version, "1.2.0")

    def test_manifest_source_fallback(self):
        bad = "https://bad.example.com/update.json"
        opener = _opener_for({
            bad: OSError("connection refused"),
            self.URL: json.dumps(_manifest()).encode(),
        })
        info = updater.check_for_update("1.1.0", [bad, self.URL], opener=opener)
        self.assertEqual(info.version, "1.2.0")

    def test_all_manifest_sources_fail(self):
        opener = _opener_for({self.URL: OSError("down")})
        with self.assertRaises(updater.UpdateError):
            updater.check_for_update("1.1.0", [self.URL], opener=opener)

    def test_non_https_manifest_url_rejected(self):
        with self.assertRaises(updater.UpdateError):
            updater.check_for_update("1.1.0", ["http://example.com/update.json"],
                                     opener=_opener_for({}))

    def test_ignored_version_auto_vs_manual(self):
        opener = _opener_for({self.URL: json.dumps(_manifest()).encode()})
        with self.assertRaises(updater.NoUpdateAvailable):
            updater.check_for_update("1.1.0", [self.URL],
                                     ignored_version="1.2.0", opener=opener)
        info = updater.check_for_update("1.1.0", [self.URL],
                                        ignored_version="1.2.0", manual=True,
                                        opener=opener)
        self.assertEqual(info.version, "1.2.0")

    def test_throttle_24h(self):
        now = 1_700_000_000.0
        self.assertTrue(updater.should_check(0, now))
        self.assertTrue(updater.should_check(None, now))
        self.assertTrue(updater.should_check("bad", now))
        self.assertFalse(updater.should_check(now - 3600, now))
        self.assertFalse(updater.should_check(now - 86399, now))
        self.assertTrue(updater.should_check(now - 86400, now))
        self.assertTrue(updater.should_check(now + 3600, now))  # 时钟回拨


class DownloadTests(unittest.TestCase):
    def _info(self, sources):
        return updater.UpdateInfo(version="1.2.0", downloads=tuple(sources))

    def test_download_and_verify(self):
        payload = b"installer-bytes" * 100
        url = "https://example.com/WinShield-Setup-1.2.0-x64.exe"
        info = self._info([updater.DownloadSource(
            url, hashlib.sha256(payload).hexdigest(), len(payload))])
        seen = []
        with tempfile.TemporaryDirectory() as tmp:
            path = updater.download_update(
                info, Path(tmp), opener=_opener_for({url: payload}),
                progress=lambda done, total: seen.append((done, total)))
            self.assertEqual(path.read_bytes(), payload)
            self.assertEqual(path.name, "WinShield-Setup-1.2.0-x64.exe")
            self.assertFalse(list(Path(tmp).glob("*.part")))
        self.assertTrue(seen and seen[-1] == (len(payload), len(payload)))

    def test_sha_mismatch_falls_back_to_next_source(self):
        payload = b"good-bytes"
        sha = hashlib.sha256(payload).hexdigest()
        bad_url = "https://bad.example.com/WinShield-Setup-1.2.0-x64.exe"
        good_url = "https://mirror.example.com/WinShield-Setup-1.2.0-x64.exe"
        info = self._info([
            updater.DownloadSource(bad_url, sha, len(payload)),
            updater.DownloadSource(good_url, sha, len(payload)),
        ])
        opener = _opener_for({bad_url: b"tampered!!", good_url: payload})
        with tempfile.TemporaryDirectory() as tmp:
            path = updater.download_update(info, Path(tmp), opener=opener)
            self.assertEqual(path.read_bytes(), payload)

    def test_all_sources_bad_leaves_no_file(self):
        payload = b"good-bytes"
        sha = hashlib.sha256(payload).hexdigest()
        url = "https://example.com/WinShield-Setup-1.2.0-x64.exe"
        info = self._info([updater.DownloadSource(url, sha, len(payload))])
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(updater.UpdateError):
                updater.download_update(
                    info, Path(tmp), opener=_opener_for({url: b"tampered!!"}))
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_size_mismatch_rejected(self):
        payload = b"short"
        url = "https://example.com/a.exe"
        info = self._info([updater.DownloadSource(
            url, hashlib.sha256(payload).hexdigest(), 9999)])
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(updater.UpdateError):
                updater.download_update(info, Path(tmp),
                                        opener=_opener_for({url: payload}))
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_network_error_fallback_and_cleanup(self):
        payload = b"good-bytes"
        sha = hashlib.sha256(payload).hexdigest()
        bad_url = "https://bad.example.com/a.exe"
        good_url = "https://example.com/a.exe"
        info = self._info([
            updater.DownloadSource(bad_url, sha, len(payload)),
            updater.DownloadSource(good_url, sha, len(payload)),
        ])
        opener = _opener_for({bad_url: OSError("reset"), good_url: payload})
        with tempfile.TemporaryDirectory() as tmp:
            path = updater.download_update(info, Path(tmp), opener=opener)
            self.assertTrue(path.is_file())
            self.assertFalse(list(Path(tmp).glob("*.part")))


class LaunchTests(unittest.TestCase):
    def test_launch_installer_silent_args(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "WinShield-Setup-1.2.0-x64.exe"
            exe.write_bytes(b"MZ")
            with mock.patch.object(updater.subprocess, "Popen") as popen:
                updater.launch_installer(exe)
            args = popen.call_args[0][0]
            self.assertEqual(args[0], str(exe))
            self.assertIn("/SILENT", args)
            self.assertIn("/SUPPRESSMSGBOXES", args)
            self.assertIn("/NORESTART", args)

    def test_launch_missing_installer(self):
        with self.assertRaises(updater.UpdateError):
            updater.launch_installer(Path("Z:/nope/missing.exe"))


if __name__ == "__main__":
    unittest.main()
