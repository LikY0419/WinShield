import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from winshield.claude_desktop import install_claude_desktop
from winshield.deploy_vendor import CLAUDE_COMPONENT, manifest_payload
from winshield.packages import PackageError


class ClaudeDesktopTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.file = self.root / "official.exe"
        self.file.write_bytes(b"fake test package only")
        self.digest = hashlib.sha256(self.file.read_bytes()).hexdigest()
        self.manifest = self.root / "manifest.json"
        pinned = manifest_payload()
        for pkg in pinned["packages"]:
            if pkg["name"] == CLAUDE_COMPONENT:
                pkg["sha256"] = self.digest
        self.manifest.write_text(json.dumps(pinned), encoding="utf-8")

    @patch("winshield.claude_desktop.run_cmd_safe", return_value=(0, "", ""))
    @patch("winshield.claude_desktop.verify_signature")
    @patch("winshield.claude_desktop.download_package")
    def test_architecture_and_both_checks_precede_execution(self, download, sign, execute):
        download.return_value = {"path": str(self.file)}
        sign.return_value = {"status": "pass", "publisher": 'CN="Anthropic, PBC", O="Anthropic, PBC", C=US'}
        detail = install_claude_desktop("arm64", manifest=self.manifest, cache=self.root)
        self.assertIn("网页版", detail)
        self.assertEqual(download.call_args.args[0]["arch"], "arm64")
        self.assertEqual(download.call_args.args[0]["name"], CLAUDE_COMPONENT)
        execute.assert_called_once_with([str(self.file)], timeout=180)

    @patch("winshield.claude_desktop.run_cmd_safe")
    @patch("winshield.claude_desktop.verify_signature")
    @patch("winshield.claude_desktop.download_package")
    def test_refuses_untrusted_publisher_hash_or_architecture(self, download, sign, execute):
        download.return_value = {"path": str(self.file)}
        sign.return_value = {"status": "pass", "publisher": "CN=Some Anthropic PBC Partner, O=Other Global Company"}
        with self.assertRaisesRegex(PackageError, "Anthropic PBC"):
            install_claude_desktop("x64", manifest=self.manifest, cache=self.root)
        sign.return_value = {"status": "pass", "publisher": 'CN="Anthropic, PBC"'}
        self.file.write_bytes(b"changed")
        with self.assertRaisesRegex(PackageError, "SHA-256"):
            install_claude_desktop("x64", manifest=self.manifest, cache=self.root)
        with self.assertRaisesRegex(PackageError, "架构"):
            install_claude_desktop("x86", manifest=self.manifest, cache=self.root)
        execute.assert_not_called()
