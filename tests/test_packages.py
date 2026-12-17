"""官方包清单校验、断点续传下载、SHA-256 门禁及部署组件阶段接入单测。"""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from winshield.deploy import Deployment
from winshield.deploy_journal import DeployError
from winshield.deploy_vendor import SHA256, VERSION, manifest_path, write_manifest
from winshield.packages import (
    PackageError, download_package, format_package_report, load_manifest,
    select_package, sha256_file, verify_signature,
)
from winshield.utils import get_project_root


class _FakeResponse:
    def __init__(self, body: bytes, status: int = 200, headers: dict | None = None):
        self._buf = io.BytesIO(body)
        self.status = status
        self.headers = headers or {}

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)


class PackagesModuleTest(unittest.TestCase):
    def test_shipped_manifest_matches_pinned_clash_verge(self):
        manifest = load_manifest(manifest_path(get_project_root()))
        pkg = select_package(manifest, "clash-verge-rev", "x64")
        self.assertEqual(pkg["version"], VERSION)
        self.assertEqual(pkg["sha256"], SHA256)
        self.assertTrue(pkg["url"].startswith("https://"))
        with self.assertRaises(PackageError):
            select_package(manifest, "clash-verge-rev", "arm64")

    def test_manifest_rejects_http_url_or_bad_sha256(self):
        with TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text(json.dumps({"packages": [{
                "name": "clash-verge-rev", "version": "2.6.0", "arch": "x64",
                "url": "http://insecure.example/setup.exe", "sha256": "a" * 64,
            }]}), encoding="utf-8")
            with self.assertRaisesRegex(PackageError, "HTTPS"):
                load_manifest(bad)

            bad.write_text(json.dumps({"packages": [{
                "name": "clash-verge-rev", "version": "2.6.0", "arch": "x64",
                "url": "https://example.com/setup.exe", "sha256": "short",
            }]}), encoding="utf-8")
            with self.assertRaisesRegex(PackageError, "sha256"):
                load_manifest(bad)

    def test_download_supports_range_resume_and_deletes_on_hash_mismatch(self):
        payload = b"WinShield-test-binary-" * 4096
        digest = hashlib.sha256(payload).hexdigest()
        entry = {
            "name": "clash-verge-rev", "version": "2.6.0", "arch": "x64",
            "url": "https://example.com/Clash.Verge_2.6.0_x64-setup.exe",
            "sha256": digest,
        }
        with TemporaryDirectory() as tmp:
            dest = Path(tmp)
            part = dest / "Clash.Verge_2.6.0_x64-setup.exe.part"
            part.write_bytes(payload[:1000])
            seen_headers = {}
            progress_events = []

            def opener(url, headers):
                seen_headers.update(headers)
                rest = payload[1000:]
                return _FakeResponse(rest, status=206, headers={
                    "Content-Range": f"bytes 1000-{len(payload) - 1}/{len(payload)}",
                })

            res = download_package(entry, dest, opener=opener,
                                   progress=lambda d, t: progress_events.append((d, t)))
            self.assertEqual(seen_headers.get("Range"), "bytes=1000-")
            self.assertEqual(res["status"], "downloaded")
            self.assertEqual(sha256_file(res["path"]), digest)
            self.assertTrue(progress_events and progress_events[-1] == (len(payload), len(payload)))

            # Second call skips network when SHA-256 already matches
            skipped = download_package(entry, dest, opener=lambda *_: (_ for _ in ()).throw(AssertionError("should skip")))
            self.assertEqual(skipped["status"], "skipped")

            # Tampered hash must delete .part and raise PackageError
            bad_entry = {**entry, "filename": "tampered.exe", "sha256": "0" * 64}
            with self.assertRaisesRegex(PackageError, "哈希校验失败"):
                download_package(bad_entry, dest, opener=lambda u, h: _FakeResponse(b"wrong-bytes", 200))
            self.assertFalse((dest / "tampered.exe").exists())
            self.assertFalse((dest / "tampered.exe.part").exists())

    def test_verify_signature_and_desensitized_report(self):
        passed = verify_signature("dummy.exe", expected_publisher="WinShield",
                                  runner=lambda p: {"status": "Valid", "publisher": "CN=WinShield Labs"})
        self.assertEqual(passed["status"], "pass")
        wrong_pub = verify_signature("dummy.exe", expected_publisher="Anthropic",
                                     runner=lambda p: {"status": "Valid", "publisher": "CN=Other"})
        self.assertEqual(wrong_pub["status"], "fail")
        report = format_package_report([{
            "status": "downloaded", "name": "clash-verge-rev", "version": "2.6.0",
            "arch": "x64", "reason": "下载完成且 SHA-256 校验通过",
            "url": "https://secret.example/setup.exe?token=12345",
        }])
        self.assertNotIn("token=12345", report)
        self.assertIn("clash-verge-rev v2.6.0", report)


class DeployComponentsIntegrationTest(unittest.TestCase):
    def test_e_bootstrap_verifies_bundled_component_and_can_retry_uac(self):
        with TemporaryDirectory() as root, patch.dict("os.environ", {"APPDATA": root}):
            base = Path(root)
            manifest = write_manifest(base)
            payload = json.loads(manifest.read_bytes())
            package = payload["packages"][0]
            bundled = base / package["filename"]
            bundled.write_bytes(b"test bundled installer")
            package["sha256"] = sha256_file(bundled)
            manifest.write_text(json.dumps(payload), encoding="utf-8")
            deployment = Deployment(SimpleNamespace(data=base))
            deployment.journal.begin("E", {"e_bootstrap": True})
            deployment.journal.run("preflight", lambda undo: None)
            installed = None

            def install(exe, args, timeout_ms=None):
                nonlocal installed
                self.assertEqual(Path(exe), bundled)
                self.assertEqual(args, "/S")
                if elevated.call_count == 1:
                    return False, "UAC canceled"
                installed = base / "clash-verge.exe"
                return True, ""

            with (
                patch("winshield.deploy._host_arch", return_value="x64"),
                patch("winshield.deploy._installed_verge", side_effect=lambda: installed),
                patch("winshield.deploy._verge_running", return_value=False),
                patch("winshield.deploy_vendor.installer_path", return_value=bundled),
                patch("winshield.deploy.run_elevated_wait", side_effect=install) as elevated,
            ):
                stage = lambda undo: deployment.stage_components(undo, {}, manifest_file=manifest)
                with self.assertRaisesRegex(DeployError, "SHA-256 校验失败"):
                    bundled.write_bytes(b"corrupt")
                    deployment.journal.run("components", stage)
                elevated.assert_not_called()
                bundled.write_bytes(b"test bundled installer")
                with self.assertRaisesRegex(DeployError, "安装未完成"):
                    deployment.journal.run("components", stage)
                deployment.journal.run("components", stage)
                self.assertEqual(elevated.call_count, 2)
                self.assertEqual(deployment.journal.next, "profile")

            uninstaller = base / "uninstall.exe"
            uninstaller.touch()

            def uninstall(exe, args, timeout_ms=None):
                nonlocal installed
                self.assertEqual(Path(exe), uninstaller)
                self.assertEqual(args, "/S")
                installed = None
                return True, ""

            with (
                patch("winshield.deploy._installed_verge", side_effect=lambda: installed),
                patch("winshield.deploy._verge_running", return_value=False),
                patch("winshield.deploy.run_elevated_wait", side_effect=uninstall) as elevated,
            ):
                deployment.journal.rollback(deployment.undo)
                elevated.assert_called_once()
                self.assertIsNone(installed)
                self.assertFalse(deployment.journal.path.exists())

    def test_stage_components_downloads_verifies_emits_progress_and_installs(self):
        payload = b"official-installer-content-" * 512
        digest = hashlib.sha256(payload).hexdigest()
        with TemporaryDirectory() as root, patch.dict("os.environ", {"APPDATA": root}):
            base = Path(root)
            manifest = base / "packages_manifest.json"
            manifest.write_text(json.dumps({"packages": [{
                "name": "clash-verge-rev", "display": "Clash Verge Rev",
                "version": "2.6.0", "arch": "x64",
                "filename": "Clash.Verge_2.6.0_x64-setup.exe",
                "url": "https://example.com/Clash.Verge_2.6.0_x64-setup.exe",
                "sha256": digest,
            }]}), encoding="utf-8")
            emitted = []
            guard = SimpleNamespace(data=base, trip=lambda msg: None)
            deployment = Deployment(guard, emitted.append)
            deployment.journal.begin("A")
            installed_state = {"installed": False}

            def fake_elevated(exe, args, timeout_ms=0):
                self.assertTrue(Path(exe).is_file())
                self.assertEqual(sha256_file(exe), digest)
                installed_state["installed"] = True
                return True, ""

            with (
                patch("winshield.deploy._host_arch", return_value="x64"),
                patch("winshield.deploy._installed_verge",
                      side_effect=lambda: Path("C:/Clash/clash-verge.exe") if installed_state["installed"] else None),
                patch("winshield.deploy._verge_running", return_value=False),
                patch("winshield.deploy_vendor.installer_path", return_value=None),
                patch("winshield.deploy.run_elevated_wait", side_effect=fake_elevated),
            ):
                undo = {}
                deployment.stage_components(
                    undo, {}, manifest_file=manifest,
                    opener=lambda url, headers: _FakeResponse(
                        payload, 200, {"Content-Length": str(len(payload))}
                    ),
                )

            self.assertTrue(undo.get("new_verge"))
            self.assertIn("SHA-256", deployment.options.get("package_report", ""))
            progress_updates = [s["package_progress"] for s in emitted if "package_progress" in s]
            self.assertTrue(len(progress_updates) >= 2)
            self.assertIsNone(deployment.status().get("package_progress"))

    def test_stage_components_never_executes_when_sha256_fails(self):
        with TemporaryDirectory() as root, patch.dict("os.environ", {"APPDATA": root}):
            base = Path(root)
            manifest = write_manifest(base)
            guard = SimpleNamespace(data=base, trip=lambda msg: None)
            deployment = Deployment(guard)
            deployment.journal.begin("C")
            with (
                patch("winshield.deploy._host_arch", return_value="x64"),
                patch("winshield.deploy._installed_verge", return_value=None),
                patch("winshield.deploy_vendor.installer_path", return_value=None),
                patch("winshield.deploy.run_elevated_wait") as elevated,
            ):
                with self.assertRaisesRegex(DeployError, "哈希校验失败"):
                    deployment.stage_components(
                        {}, {}, manifest_file=manifest,
                        opener=lambda url, headers: _FakeResponse(b"corrupted", 200),
                    )
                elevated.assert_not_called()


if __name__ == "__main__":
    unittest.main()
