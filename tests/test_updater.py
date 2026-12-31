"""Offline update tests. The signing seeds in this file are public RFC 8032 vectors."""
import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from urllib.error import HTTPError

from winshield import ed25519, update_manifest_cli, updater


ROOT = Path(__file__).resolve().parents[1]
URL = "https://example.test/channel/update.json"
MIRROR = "https://mirror.example.test/channel/update.json"
INSTALLER = "https://example.test/WinShield-Setup-1.3.2-x64.exe"
PAYLOAD = b"installer-bytes"

# RFC 8032 section 7.1, TEST 1 and TEST 2.
MAIN_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc4" "4449c5697b326919703bac031cae7f60")
BACKUP_SEED = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
MAIN_PUBLIC = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
BACKUP_PUBLIC = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


MAIN_ID = sha256(MAIN_PUBLIC)[:16]
BACKUP_ID = sha256(BACKUP_PUBLIC)[:16]
TEST_KEYS = {MAIN_ID: b64(MAIN_PUBLIC), BACKUP_ID: b64(BACKUP_PUBLIC)}


def manifest(**overrides):
    return {
        "version": "1.3.2", "serial": 24, "notes": "更新说明",
        "downloads": [{"url": INSTALLER, "sha256": sha256(PAYLOAD), "size": len(PAYLOAD)}],
        **overrides,
    }


def encoded(data):
    return (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def sign(raw, *, backup=False):
    seed, key_id = (BACKUP_SEED, BACKUP_ID) if backup else (MAIN_SEED, MAIN_ID)
    return encoded({"signature_alg": "ed25519", "key_id": key_id,
                    "signature": b64(ed25519.sign(seed, raw))})


def opener_for(mapping, seen=None):
    def opener(request, timeout):
        url = request.full_url
        if seen is not None:
            seen.append(url)
        response = mapping[url]
        if isinstance(response, Exception):
            raise response
        return io.BytesIO(response)
    return opener


class OfflineVerifierTests(unittest.TestCase):
    def test_public_rfc8032_vector(self):
        signature = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        self.assertEqual(ed25519.sign(MAIN_SEED, b""), signature)
        self.assertTrue(ed25519.verify(MAIN_PUBLIC, b"", signature))
        self.assertFalse(ed25519.verify(MAIN_PUBLIC, b"x", signature))

    def test_production_fingerprints(self):
        self.assertEqual(updater.update_key_fingerprints(), {
            "25683393de1f2666": "25683393de1f2666e8d72e8533a3117876805d27f4d144ef6c52c2cae28547ec",
            "9f43ec52417e5fcb": "9f43ec52417e5fcba2a4a43751aa8de6722c3d36808e5747754a6e292090e04b",
        })

    def test_raw_bytes_bom_crlf_and_rolling_keys(self):
        raw = encoded(manifest(extra_field={"future": True}))
        bom_crlf = b"\xef\xbb\xbf" + raw.replace(b"\n", b"\r\n")
        self.assertEqual(updater.verify_update_manifest(raw, sign(raw), trusted_keys=TEST_KEYS).key_id, MAIN_ID)
        info = updater.verify_update_manifest(bom_crlf, sign(bom_crlf, backup=True), trusted_keys=TEST_KEYS)
        self.assertEqual((info.key_id, info.serial, info.manifest_sha256), (BACKUP_ID, 24, sha256(bom_crlf)))
        for changed in (raw[:-1], raw.replace(b"\n", b"\r\n"), b"\xef\xbb\xbf" + raw,
                        raw.replace(b"1.3.2", b"1.3.3"), encoded(manifest(serial=25))):
            with self.subTest(changed=changed[:40]), self.assertRaisesRegex(updater.ManifestRejected, "stage=signature"):
                updater.verify_update_manifest(changed, sign(raw), trusted_keys=TEST_KEYS)
        with self.assertRaisesRegex(updater.ManifestRejected, "stage=signature"):
            updater.verify_update_manifest(bom_crlf[3:], sign(bom_crlf), trusted_keys=TEST_KEYS)

    def test_invalid_sidecars(self):
        raw = encoded(manifest())
        metadata = json.loads(sign(raw))
        variants = (
            b"", b" " * (updater.MAX_SIGNATURE_BYTES + 1), b"{bad", b"\xff",
            b"\xef\xbb\xbf" + sign(raw), b"[]",
            encoded({**metadata, "extra": 1}),
            encoded({**metadata, "signature_alg": "Ed25519"}),
            encoded({**metadata, "signature": "%%"}),
            encoded({**metadata, "signature": b64(bytes(63))}),
            encoded({**metadata, "signature": b64(bytes(65))}),
            encoded({**metadata, "key_id": "1234567890abcdef"}),
            sign(raw).replace(b'"signature_alg":', b'"signature_alg":"ed25519","signature_alg":'),
        )
        for sidecar in variants:
            with self.subTest(sidecar=sidecar[:45]), self.assertRaises(updater.ManifestRejected) as failure:
                updater.verify_update_manifest(raw, sidecar, trusted_keys=TEST_KEYS)
            self.assertIn(sha256(raw), str(failure.exception))

    def test_unconfigured_mismatched_and_removed_key(self):
        raw = encoded(manifest())
        for keys in ({}, {MAIN_ID: b64(BACKUP_PUBLIC)}, {BACKUP_ID: b64(BACKUP_PUBLIC)},
                     {MAIN_ID: b64(bytes(31))}):
            with self.subTest(keys=keys), self.assertRaisesRegex(updater.ManifestRejected, "stage=public-key"):
                updater.verify_update_manifest(raw, sign(raw), trusted_keys=keys)

    def test_authentication_precedes_json_and_signed_schema_is_strict(self):
        invalid_json = b'{"broken":'
        with self.assertRaisesRegex(updater.ManifestRejected, "stage=signature"):
            updater.verify_update_manifest(invalid_json, sign(b"other"), trusted_keys=TEST_KEYS)
        variants = [
            invalid_json, b"[]", b"\xff", b'{"serial": 1, "serial": 2}',
            encoded(manifest(version="bad")), encoded(manifest(downloads=[])),
            encoded(manifest(signature="inline")), encoded(manifest(key_id=MAIN_ID)),
            encoded(manifest(signature_alg="ed25519")), encoded(manifest(serial=None)),
        ]
        for serial in (0, -1, True, 1.5, "24"):
            variants.append(encoded(manifest(serial=serial)))
        source = manifest()["downloads"][0]
        for size in (0, -1, False, 1.5, "12", updater.MAX_DOWNLOAD_BYTES + 1):
            variants.append(encoded(manifest(downloads=[{**source, "size": size}])))
        for field in ("size", "sha256"):
            invalid = source.copy()
            del invalid[field]
            variants.append(encoded(manifest(downloads=[source, invalid])))
        variants.append(encoded(manifest(downloads=[{**source, "url": "http://example.test/a.exe"}])))
        variants.append(encoded(manifest(downloads=[{**source, "sha256": "abc"}])))
        for raw in variants:
            with self.subTest(raw=raw[:80]), self.assertRaisesRegex(updater.ManifestRejected, "stage=schema"):
                updater.verify_update_manifest(raw, sign(raw), trusted_keys=TEST_KEYS)

    def test_offline_cli_accept_reject_and_no_runtime_state(self):
        raw = encoded(manifest(version="1.3.1"))
        with tempfile.TemporaryDirectory(dir=ROOT / "tests") as tmp:
            main, sig, diag = [Path(tmp) / name for name in ("update.json", "update.json.sig", "diagnostic.txt")]
            main.write_bytes(raw)
            sig.write_bytes(sign(raw))
            with mock.patch.object(updater, "TRUSTED_UPDATE_PUBLIC_KEYS", TEST_KEYS), \
                    mock.patch.object(updater, "_default_state_path", side_effect=AssertionError), \
                    mock.patch.object(update_manifest_cli, "_print_result"):
                self.assertEqual(update_manifest_cli.main([str(main), str(sig), "--diagnostic-file", str(diag)]), 0)
                self.assertIn("OK version=1.3.1", diag.read_text(encoding="utf-8"))
                self.assertEqual(update_manifest_cli.main([str(main), str(sig), "--diagnostic-file", str(diag)]), 2)
                sig.unlink()
                self.assertEqual(update_manifest_cli.main([str(main), str(sig)]), 1)

    def test_cli_redirected_output_is_utf8(self):
        raw = io.BytesIO()
        with io.TextIOWrapper(raw, encoding="cp936") as redirected, mock.patch.object(sys, "stdout", redirected):
            update_manifest_cli._print_result("验签诊断")
            self.assertEqual(raw.getvalue().decode("utf-8"), "验签诊断\n")

    def test_version_and_throttle(self):
        self.assertEqual(updater.parse_version("v1.10.3"), (1, 10, 3))
        for invalid in (None, "1.2", "abc"):
            self.assertIsNone(updater.parse_version(invalid))
        self.assertTrue(updater.is_newer("1.10.0", "1.9.9"))
        now = 1_700_000_000.0
        self.assertTrue(updater.should_check(0, now))
        self.assertFalse(updater.should_check(now - 86399, now))
        self.assertTrue(updater.should_check(now - 86400, now))
        self.assertTrue(updater.should_check(now + 3600, now))


class UpdateWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.directory = self.enterContext(tempfile.TemporaryDirectory(dir=ROOT / "tests"))
        self.root = Path(self.directory)
        self.state_path = self.root / "state.json"
        self.downloads = self.root / "downloads"
        self.real_popen = subprocess.Popen
        self.popen = self.enterContext(mock.patch.object(updater.subprocess, "Popen"))
        self.keys = TEST_KEYS

    def check(self, raw=None, *, backup=False, current="1.3.1", **options):
        raw = raw if raw is not None else encoded(manifest())
        opener = options.pop("opener", opener_for({URL: raw, URL + ".sig": sign(raw, backup=backup)}))
        urls = options.pop("urls", [URL])
        return updater.check_for_update(current, urls, opener=opener, trusted_keys=self.keys,
                                        state_path=self.state_path, **options)

    def download(self, info, response=PAYLOAD, **options):
        opener = options.pop("opener", opener_for({INSTALLER: response}))
        return updater.download_update(info, self.downloads, opener=opener,
                                       state_path=self.state_path, **options)

    def test_requires_sidecar_and_refuses_any_unsigned_or_cross_source_fallback(self):
        for raw in (encoded(manifest()), encoded(manifest(signature="inline"))):
            for missing in (HTTPError(URL + ".sig", 404, "Not Found", {}, None), TimeoutError(), b"", b"bad JSON"):
                seen = []
                opener = opener_for({URL: raw, URL + ".sig": missing}, seen)
                with self.assertRaises(updater.ManifestRejected):
                    self.check(urls=[URL, MIRROR], opener=opener)
                self.assertEqual(seen, [URL, URL + ".sig"])
        self.assertFalse(self.state_path.exists())
        self.popen.assert_not_called()

    def test_network_mirror_fetches_adjacent_pair(self):
        raw = encoded(manifest())
        seen = []
        opener = opener_for({URL: OSError("connection reset"), MIRROR: raw, MIRROR + ".sig": sign(raw)}, seen)
        self.assertEqual(self.check(urls=[URL, MIRROR], opener=opener).version, "1.3.2")
        self.assertEqual(seen, [URL, MIRROR, MIRROR + ".sig"])
        with self.assertRaisesRegex(updater.ManifestRejected, "stage=manifest-fetch"):
            self.check(urls=["http://example.test/update.json"], opener=opener_for({}))
        with self.assertRaisesRegex(updater.ManifestRejected, "stage=manifest-fetch"):
            self.check(urls=["https://example.test/update-signed.json"], opener=opener_for({}))

    def test_size_bounded_response_and_https_redirect(self):
        raw = b"x" * (updater.MAX_MANIFEST_BYTES + 1)
        with self.assertRaisesRegex(updater.ManifestRejected, "stage=manifest-size"):
            self.check(opener=opener_for({URL: raw}))
        with self.assertRaises(updater.UpdateError):
            updater._HttpsOnlyRedirectHandler().redirect_request(None, None, 302, "", {}, "http://example.test")

    def test_equal_older_ignored_and_mandatory(self):
        with self.assertRaises(updater.NoUpdateAvailable):
            self.check(current="1.3.2")
        with self.assertRaises(updater.DowngradeRejected):
            self.check(current="1.3.3")
        self.assertFalse(self.state_path.exists())
        raw = encoded(manifest(min_version="1.3.2"))
        with self.assertRaises(updater.NoUpdateAvailable):
            self.check(raw, ignored_version="1.3.2")
        self.assertTrue(self.check(raw, ignored_version="1.3.2", manual=True).mandatory)

    def test_serial_conflict_lower_replay_retry_and_rotation(self):
        raw = encoded(manifest())
        first = self.check(raw)
        state_bytes = self.state_path.read_bytes()
        with mock.patch.object(updater, "_atomic_write", side_effect=AssertionError):
            self.assertEqual(self.check(raw), first)
        with self.assertRaises(updater.ManifestRejected):
            self.check(raw, opener=opener_for({URL: raw, URL + ".sig": b"bad signature"}))
        self.assertEqual(self.state_path.read_bytes(), state_bytes)
        for rejected in (encoded(manifest(serial=23)), encoded(manifest(notes="different"))):
            with self.assertRaisesRegex(updater.ManifestRejected, "stage=serial-state"):
                self.check(rejected, backup=True)
        self.assertEqual(self.check(encoded(manifest(serial=25)), backup=True).serial, 25)
        with self.assertRaisesRegex(updater.ManifestRejected, "stage=serial-state"):
            self.download(first)
        self.popen.assert_not_called()

    def test_interrupted_write_and_retry(self):
        info = self.check()
        state_bytes = self.state_path.read_bytes()
        with mock.patch.object(updater.os, "replace", side_effect=OSError("write interrupted")):
            with self.assertRaisesRegex(updater.ManifestRejected, "stage=serial-state"):
                self.check(encoded(manifest(serial=25)), backup=True)
        self.assertEqual(self.state_path.read_bytes(), state_bytes)
        self.assertEqual({p.name for p in self.root.iterdir()}, {"state.json", "state.lock"})
        self.assertEqual(self.check().serial, info.serial)
        self.popen.assert_not_called()

    def test_corrupt_state_reports_path_and_requires_manual_reset(self):
        info = self.check()
        path = self.state_path.relative_to(Path.cwd())
        corrupt = b'{"serial":24'
        self.state_path.write_bytes(corrupt)
        raw = encoded(manifest(serial=25))

        with self.assertRaisesRegex(updater.ManifestRejected, "stage=serial-state") as error:
            updater.check_for_update(
                "1.3.1", [URL], opener=opener_for({URL: raw, URL + ".sig": sign(raw)}),
                state_path=path, trusted_keys=TEST_KEYS,
            )
        self.assertIn(str(self.state_path), str(error.exception))
        self.assertIn("手动删除", str(error.exception))
        self.assertIn("高水位", str(error.exception))
        with self.assertRaisesRegex(updater.ManifestRejected, "stage=serial-state"):
            self.download(info)
        self.assertEqual(self.state_path.read_bytes(), corrupt)
        self.popen.assert_not_called()

        self.state_path.unlink()
        with self.assertRaisesRegex(updater.ManifestRejected, "stage=signature"):
            self.check(raw, opener=opener_for({URL: raw, URL + ".sig": sign(encoded(manifest()))}))
        self.assertFalse(self.state_path.exists())
        self.assertEqual(self.check(raw).serial, 25)
        self.assertEqual(json.loads(self.state_path.read_bytes())["serial"], 25)

    def test_unknown_state_fields_allow_exact_task_retry(self):
        raw = encoded(manifest())
        info = self.check(raw)
        state = json.loads(self.state_path.read_bytes())
        state["future"] = {"channel": "stable"}
        state_bytes = encoded(state)
        self.state_path.write_bytes(state_bytes)

        self.assertEqual(self.check(raw), info)
        self.assertEqual(self.download(info).read_bytes(), PAYLOAD)
        with self.assertRaisesRegex(updater.ManifestRejected, "stage=serial-state"):
            self.check(encoded(manifest(notes="different")))
        self.assertEqual(self.state_path.read_bytes(), state_bytes)

    def test_state_lock_explicitly_unlocks_from_byte_zero_on_error(self):
        info = self.check()
        operations = []
        locker = mock.Mock(LK_LOCK=1, LK_UNLCK=0)

        def locking(fd, mode, size):
            operations.append((mode, os.lseek(fd, 0, os.SEEK_CUR), size))
            if mode == locker.LK_LOCK:
                os.lseek(fd, 2, os.SEEK_SET)

        locker.locking.side_effect = locking
        with mock.patch.dict(sys.modules, {"msvcrt": locker}):
            with self.assertRaisesRegex(OSError, "body failure"):
                with updater._release_state(info, self.state_path):
                    raise OSError("body failure")
            with self.assertRaisesRegex(updater.ManifestRejected, "stage=serial-state"):
                with updater._release_state(replace(info, serial=info.serial - 1), self.state_path):
                    self.fail("replayed task reached the locked operation")

        self.assertEqual(operations, [(locker.LK_LOCK, 0, 1), (locker.LK_UNLCK, 0, 1)] * 2)

    def test_concurrent_processes_and_reopened_state(self):
        # Each Python process obtains the file lock independently and uses a signed pair.
        code = """
import io, sys
from pathlib import Path
sys.path.insert(0, str(Path.cwd() / 'tests'))
from test_updater import URL, TEST_KEYS, encoded, manifest, sign, updater
raw = encoded(manifest(serial=int(sys.argv[2])))
pair = {URL: raw, URL + '.sig': sign(raw)}
try:
    updater.check_for_update('1.3.1', [URL], opener=lambda req, timeout: io.BytesIO(pair[req.full_url]),
                             state_path=Path(sys.argv[1]), trusted_keys=TEST_KEYS)
except updater.ManifestRejected as exc:
    print(exc)
    sys.exit(17)
"""
        def child(serial):
            return subprocess.run([sys.executable, "-c", code, str(self.state_path), str(serial)],
                                  cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=25)

        with mock.patch.object(subprocess, "Popen", self.real_popen):
            with ThreadPoolExecutor(max_workers=4) as pool:
                outcomes = list(pool.map(child, (25, 28, 29, 26, 24, 27)))
            self.assertEqual(outcomes[2].returncode, 0, outcomes[2])
            for result in outcomes:
                self.assertIn(result.returncode, (0, 17), result)
                if result.returncode == 17:
                    self.assertIn("stage=serial-state", result.stdout)
                    self.assertIn("serial 回放或冲突", result.stdout)
            self.assertEqual(json.loads(self.state_path.read_bytes())["serial"], 29)
            replay = child(28)
            self.assertEqual(replay.returncode, 17, replay)
            self.assertTrue(child(29).returncode == 0)

    def test_package_size_and_hash_reject_and_cleanup(self):
        info = self.check()
        for bad in (PAYLOAD[:-1], PAYLOAD + b"x", b"x" * len(PAYLOAD)):
            with self.subTest(bad=bad), self.assertRaisesRegex(updater.UpdateError, "stage=download"):
                self.download(info, bad)
            self.assertFalse(list(self.downloads.rglob("*.part")))
            self.assertFalse(list(self.downloads.rglob("*.exe")))
        self.popen.assert_not_called()

    def test_package_mirror_preserves_verified_workflow(self):
        good = "https://mirror.example.test/x64.exe"
        original = manifest()
        source = original["downloads"][0]
        info = self.check(encoded(manifest(downloads=[source, {**source, "url": good}])))
        for bad in (TimeoutError(), b"x" * len(PAYLOAD)):
            path = self.download(info, opener=opener_for({INSTALLER: bad, good: PAYLOAD}))
            self.assertEqual(path.read_bytes(), PAYLOAD)

    def test_package_replace_errors_retry_mirror_and_report_download_stage(self):
        mirror = "https://mirror.example.test/x64.exe"
        source = manifest()["downloads"][0]
        info = self.check(encoded(manifest(downloads=[source, {**source, "url": mirror}])))
        responses = {INSTALLER: PAYLOAD, mirror: PAYLOAD}
        real_replace = os.replace
        seen = []

        def replace_mirror_only(part, final):
            if final.name == Path(INSTALLER).name:
                raise OSError("installer destination blocked")
            real_replace(part, final)

        with mock.patch.object(updater.os, "replace", side_effect=replace_mirror_only):
            path = self.download(info, opener=opener_for(responses, seen))
        self.assertEqual(seen, [INSTALLER, mirror])
        self.assertEqual(path.name, "x64.exe")
        self.assertEqual(path.read_bytes(), PAYLOAD)
        self.assertFalse(list(self.downloads.rglob("*.part")))
        path.unlink()

        seen.clear()
        with mock.patch.object(updater.os, "replace", side_effect=OSError("installer destination blocked")):
            with self.assertRaisesRegex(updater.UpdateError, "stage=download ") as error:
                self.download(info, opener=opener_for(responses, seen))
        self.assertNotIsInstance(error.exception, updater.ManifestRejected)
        self.assertIn("installer destination blocked", str(error.exception))
        self.assertEqual(seen, [INSTALLER, mirror])
        self.assertFalse(list(self.downloads.rglob("*.part")))
        self.assertFalse(list(self.downloads.rglob("*.exe")))

    def test_launch_requires_accepted_task_and_unchanged_package(self):
        info = self.check()
        seen = []
        path = self.download(info, progress=lambda done, total: seen.append((done, total)))
        self.assertEqual(path.name, "WinShield-Setup-1.3.2-x64.exe")
        self.assertEqual(seen[-1], (len(PAYLOAD), len(PAYLOAD)))
        path.write_bytes(b"x" * len(PAYLOAD))
        with self.assertRaisesRegex(updater.UpdateError, "stage=installer-launch"):
            updater.launch_installer(path, info, state_path=self.state_path)
        path.write_bytes(PAYLOAD)
        with self.assertRaisesRegex(updater.ManifestRejected, "stage=serial-state"):
            updater.launch_installer(path, replace(info, serial=999), state_path=self.state_path)
        self.popen.assert_not_called()
        updater.launch_installer(path, info, state_path=self.state_path)
        args = self.popen.call_args.args[0]
        self.assertEqual(args, [str(path.resolve()), "/SILENT", "/SUPPRESSMSGBOXES", "/NORESTART"])
        self.popen.reset_mock()
        self.check(encoded(manifest(serial=25, version="1.3.3")), backup=True)
        with self.assertRaisesRegex(updater.ManifestRejected, "stage=serial-state"):
            updater.launch_installer(path, info, state_path=self.state_path)
        self.popen.assert_not_called()


class SigningScriptTests(unittest.TestCase):
    def test_encrypted_pkcs8_raw_bytes_and_no_overwrite(self):
        openssl = shutil.which("openssl.exe")
        if not openssl:
            git_openssl = Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Git/usr/bin/openssl.exe"
            if not git_openssl.is_file():
                self.skipTest("OpenSSL 3.x unavailable")
            openssl = str(git_openssl)
        powershell = shutil.which("powershell.exe")
        if not powershell:
            self.skipTest("Windows PowerShell unavailable")

        with tempfile.TemporaryDirectory(prefix="winshield-sign-test-", dir=ROOT / "tests") as tmp:
            directory = Path(tmp)
            key, public_der, main, sidecar = [directory / name for name in (
                "ephemeral.pem", "ephemeral.der", "update.json", "update.json.sig")]
            env = {**os.environ, "WINSHIELD_TEST_OPENSSL": openssl,
                   "WINSHIELD_TEST_KEY_PASSWORD": secrets.token_hex(16)}
            test_pass = "env:WINSHIELD_TEST_KEY_PASSWORD"

            def openssl_run(*args):
                subprocess.run([openssl, *args], env=env, capture_output=True, check=True, timeout=15)

            openssl_run("genpkey", "-algorithm", "ED25519", "-aes-256-cbc", "-pass", test_pass, "-out", key)
            openssl_run("pkey", "-in", key, "-passin", test_pass, "-pubout", "-outform", "DER", "-out", public_der)
            raw_public = public_der.read_bytes()[12:]
            key_id = sha256(raw_public)[:16]
            script = directory / "sign-update-manifest.ps1"
            original = (ROOT / "scripts/sign-update-manifest.ps1").read_text(encoding="ascii")
            for key_name, key_b64 in updater.TRUSTED_UPDATE_PUBLIC_KEYS.items():
                self.assertIn(f"'{key_name}' = '{key_b64}'", original)
            script.write_text(original.replace(updater.MAIN_UPDATE_KEY_ID, key_id).replace(
                updater.TRUSTED_UPDATE_PUBLIC_KEYS[updater.MAIN_UPDATE_KEY_ID], b64(raw_public)), encoding="ascii")

            # The copied script trusts only the substituted test key for this case.
            # Supply the disposable test passphrase to OpenSSL without an interactive console.
            wrapper = directory / "openssl-test.cmd"
            wrapper.write_text(
                '@echo off\n'
                'if "%~2"=="-sign" (\n'
                f'  "%WINSHIELD_TEST_OPENSSL%" %* -passin {test_pass}\n'
                ') else (\n'
                '  "%WINSHIELD_TEST_OPENSSL%" %*\n'
                ')\nexit /b %errorlevel%\n', encoding="ascii")

            def run_script(path=script, encrypted_key=key):
                return subprocess.run([powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(path),
                                       "-Manifest", str(main), "-EncryptedKey", str(encrypted_key),
                                       "-PublicDer", str(public_der), "-OpenSsl", str(wrapper)],
                                      env=env, capture_output=True, text=True, errors="replace", timeout=15)

            raw = b"\xef\xbb\xbf" + encoded(manifest()).replace(b"\n", b"\r\n")
            main.write_bytes(raw)
            untrusted = run_script(path=ROOT / "scripts/sign-update-manifest.ps1")
            self.assertIn("Public key is not trusted", untrusted.stderr)
            self.assertFalse(sidecar.exists())

            another_key = directory / "different.pem"
            openssl_run("genpkey", "-algorithm", "ED25519", "-aes-256-cbc", "-pass", test_pass, "-out", another_key)
            mismatch = run_script(encrypted_key=another_key)
            self.assertIn("Local verification failed", mismatch.stderr)
            self.assertFalse(sidecar.exists())

            inline = encoded(manifest(signature="inline"))
            main.write_bytes(inline)
            self.assertIn("contains inline signature", run_script().stderr)
            self.assertFalse(sidecar.exists())
            main.write_bytes(raw)

            result = run_script()
            self.assertEqual(result.returncode, 0, result.stderr)
            detached = sidecar.read_bytes()
            self.assertEqual(updater.verify_update_manifest(raw, detached, trusted_keys={key_id: b64(raw_public)}).serial, 24)
            again = run_script()
            self.assertNotEqual(again.returncode, 0)
            self.assertIn("Output already exists", again.stderr)
            self.assertEqual(sidecar.read_bytes(), detached)
            self.assertEqual(main.read_bytes(), raw)
            self.assertFalse(list(directory.glob(".winshield-sign-*")))


class InstallerScriptTests(unittest.TestCase):
    @staticmethod
    def _read_iss() -> str:
        return (ROOT / "installer" / "WinShield.iss").read_text(encoding="utf-8")

    @staticmethod
    def _section_lines(text: str, section: str) -> list[str]:
        in_section = False
        lines: list[str] = []
        header = f"[{section}]".lower()
        for raw in text.splitlines():
            stripped = raw.strip()
            if stripped.startswith("[") and stripped.endswith("]"):
                in_section = stripped.lower() == header
                continue
            if in_section and stripped and not stripped.startswith(";"):
                lines.append(stripped)
        return lines

    def test_setup_directives_avoid_immediate_silent_cancel_and_forced_close(self):
        text = self._read_iss()
        setup_lines = self._section_lines(text, "Setup")
        run_lines = self._section_lines(text, "Run")

        self.assertIn("CloseApplications=no", setup_lines)
        self.assertNotIn("CloseApplications=yes", setup_lines)
        self.assertIn("RestartApplications=no", setup_lines)
        self.assertFalse(
            any(line.lower().startswith("appmutex=") for line in setup_lines),
            "AppMutex in [Setup] aborts /SILENT /SUPPRESSMSGBOXES before PrepareToInstall can wait",
        )
        self.assertTrue(
            any(
                'Filename: "{app}\\WinShield.exe"' in line
                and 'Parameters: "--deploy"' in line
                and "nowait postinstall" in line
                for line in run_lines
            ),
            "Post-install --deploy launch must remain intact",
        )

    def test_bounded_full_path_wait_and_never_force_kills(self):
        text = self._read_iss()
        code = "\n".join(self._section_lines(text, "Code"))

        # Bounded wait (60s timeout, 500ms poll)
        self.assertIn("WINSHIELD_WAIT_TIMEOUT_MS = 60000;", code)
        self.assertIn("WINSHIELD_WAIT_POLL_MS = 500;", code)

        # Full-path matching against {app}\WinShield.exe across WOW64
        for token in (
            "CreateToolhelp32Snapshot@kernel32.dll stdcall",
            "Process32FirstW@kernel32.dll stdcall",
            "Process32NextW@kernel32.dll stdcall",
            "OpenProcess@kernel32.dll stdcall",
            "QueryFullProcessImageNameW@kernel32.dll stdcall",
            "PROCESS_QUERY_LIMITED_INFORMATION = $1000;",
            "ExpandConstant('{app}\\WinShield.exe')",
            "CompareText(ExeName, 'WinShield.exe') = 0",
            "WaitForInstalledWinShieldToExit(",
            "PrepareToInstall(var NeedsRestart: Boolean): String;",
            "Timed out after ",
        ):
            self.assertIn(token, code)

        # Must never terminate/force-kill WinShield (risk of leaving firewall locks armed)
        for forbidden in ("terminateprocess", "taskkill", "stop-process", "ntterminateprocess"):
            self.assertNotRegex(text.lower(), forbidden)

    def test_uninstall_mutex_guard_and_cleanup_preserved(self):
        from winshield.sync_constants import SINGLE_INSTANCE_MUTEX

        text = self._read_iss()
        code = "\n".join(self._section_lines(text, "Code"))

        self.assertIn(f"WINSHIELD_MAIN_MUTEX = '{SINGLE_INSTANCE_MUTEX}';", code)
        for token in (
            "function InitializeUninstall(): Boolean;",
            "IsMainWinShieldMutexHeld()",
            "if not UninstallSilent then",
            "procedure CurUninstallStepChanged(Step: TUninstallStep);",
            "StopRunningContainerGuards();",
            "'--uninstall-cleanup'",
            "if Status = 3 then",
            "if Status = 4 then",
            "ReadUninstallCleanupError()",
        ):
            self.assertIn(token, code)


if __name__ == "__main__":
    unittest.main()
