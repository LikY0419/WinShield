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


class SignatureAndDowngradeTests(unittest.TestCase):
    def test_ed25519_rfc8032_vector_1(self):
        from winshield import ed25519

        # RFC 8032 Section 7.1 TEST 1 (empty message)
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        expected_pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        expected_sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        pub = ed25519.public_key_from_seed(seed)
        self.assertEqual(pub, expected_pub)
        sig = ed25519.sign(seed, b"")
        self.assertEqual(sig, expected_sig)
        self.assertTrue(ed25519.verify(pub, b"", sig))
        self.assertFalse(ed25519.verify(pub, b"x", sig))

    def test_manifest_signature_verify_and_tamper_rejected(self):
        import base64
        from winshield import ed25519

        seed, pub = ed25519.generate_keypair()
        priv_b64 = base64.b64encode(seed).decode("ascii")
        pub_b64 = base64.b64encode(pub).decode("ascii")
        trusted = {"winshield-release-v1": pub_b64}

        signed = updater.sign_manifest_dict(_manifest(version="1.2.6"), priv_b64, key_id="winshield-release-v1")
        info = updater.parse_manifest(signed, "1.2.5", trusted_keys=trusted, require_signature=True)
        self.assertEqual(info.version, "1.2.6")

        # 篡改下载 sha256 或 URL 必须拒绝
        tampered = json.loads(json.dumps(signed))
        tampered["downloads"][0]["sha256"] = "b" * 64
        with self.assertRaisesRegex(updater.UpdateError, "签名校验失败"):
            updater.parse_manifest(tampered, "1.2.5", trusted_keys=trusted, require_signature=True)

        # 缺失签名在强制验签下必须拒绝
        unsigned = _manifest(version="1.2.6")
        with self.assertRaisesRegex(updater.UpdateError, "签名"):
            updater.parse_manifest(unsigned, "1.2.5", trusted_keys=trusted, require_signature=True)

        # 未知 key_id 必须拒绝
        unknown_key = dict(signed, key_id="attacker-key")
        with self.assertRaisesRegex(updater.UpdateError, "不受信任"):
            updater.parse_manifest(unknown_key, "1.2.5", trusted_keys=trusted, require_signature=True)

    def test_downgrade_explicitly_rejected(self):
        with self.assertRaises(updater.DowngradeRejected):
            updater.parse_manifest(_manifest(version="1.2.4"), "1.2.5")

    def test_signature_transition_v126_to_bridge_to_signed(self):
        """N2：端到端模拟 v1.2.6（无公钥）→ 过渡版 v1.2.7（内置公钥）→ 签名版 v1.2.8 升级链。"""
        import base64
        from winshield import ed25519

        seed, pub = ed25519.generate_keypair()
        priv_b64 = base64.b64encode(seed).decode("ascii")
        pub_b64 = base64.b64encode(pub).decode("ascii")
        bridge_keys = {"winshield-release-v1": pub_b64}

        legacy_url = "https://example.com/update.json"
        signed_url = "https://example.com/update-signed.json"

        # 旧地址长期保留指向过渡版 1.2.7 的无签名清单
        unsigned_bridge_manifest = _manifest(version="1.2.7")
        # 新地址发布指向 1.2.8 的离线签名清单
        signed_next_manifest = updater.sign_manifest_dict(
            _manifest(version="1.2.8"), priv_b64, key_id="winshield-release-v1"
        )
        opener = _opener_for({
            legacy_url: json.dumps(unsigned_bridge_manifest).encode("utf-8"),
            signed_url: json.dumps(signed_next_manifest).encode("utf-8"),
        })

        # 1) v1.2.6（无内置公钥）读旧地址无签名清单 -> 成功升到过渡版 1.2.7
        step1 = updater.check_for_update(
            "1.2.6", [legacy_url], opener=opener, trusted_keys={}, signed_urls=[signed_url]
        )
        self.assertEqual(step1.version, "1.2.7")

        # 2) 反证：若误给旧地址加了签名，v1.2.6 无公钥会直接拒绝（说明为何必须分地址过渡）
        bad_legacy_opener = _opener_for({
            legacy_url: json.dumps(signed_next_manifest).encode("utf-8"),
        })
        with self.assertRaisesRegex(updater.UpdateError, "未配置内置公钥"):
            updater.check_for_update("1.2.6", [legacy_url], opener=bad_legacy_opener, trusted_keys={})

        # 3) 过渡版 v1.2.7（已内置公钥）自动切到 signed_urls 并强制验签 -> 成功升到签名版 1.2.8
        step2 = updater.check_for_update(
            "1.2.7", [legacy_url], opener=opener, trusted_keys=bridge_keys, signed_urls=[signed_url]
        )
        self.assertEqual(step2.version, "1.2.8")

        # 4) 过渡版/签名版若收到篡改清单或无签名清单 -> 全部拒绝
        tampered = json.loads(json.dumps(signed_next_manifest))
        tampered["downloads"][0]["url"] = "https://evil.example.com/fake.exe"
        tampered_opener = _opener_for({signed_url: json.dumps(tampered).encode("utf-8")})
        with self.assertRaisesRegex(updater.UpdateError, "签名校验失败"):
            updater.check_for_update(
                "1.2.7", [legacy_url], opener=tampered_opener, trusted_keys=bridge_keys, signed_urls=[signed_url]
            )

        # 5) 签名版 v1.2.8 遇到旧版本号（即使签名合法）-> 拒绝降级
        signed_downgrade = updater.sign_manifest_dict(
            _manifest(version="1.2.7"), priv_b64, key_id="winshield-release-v1"
        )
        down_opener = _opener_for({signed_url: json.dumps(signed_downgrade).encode("utf-8")})
        with self.assertRaises(updater.DowngradeRejected):
            updater.check_for_update(
                "1.2.8", [legacy_url], opener=down_opener, trusted_keys=bridge_keys, signed_urls=[signed_url]
            )


if __name__ == "__main__":
    unittest.main()
