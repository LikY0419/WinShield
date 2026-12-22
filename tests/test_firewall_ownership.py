import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from main import _run_deployment_cleanup
from winshield.deploy import Deployment
from winshield.deploy_journal import DeployError


EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
OWNER = "a" * 32


class DeploymentFirewallTests(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict("os.environ", {"APPDATA": root}))
        self.deployment = Deployment(SimpleNamespace(data=Path(root)))
        self.deployment.journal.begin("E", {"firewall": True})
        self.undo = self.deployment.journal.data["steps"]["firewall"]["undo"]

    @staticmethod
    def installed(generation: str, owner: str = "") -> dict:
        return {"firewall": True, "generation": generation, "deploymentOwner": owner,
                "configured": [EDGE], "programs": [EDGE], "guardRules": True}

    def test_new_deployment_records_ownership_and_generation(self):
        with (patch("winshield.deploy.discover_clients", return_value=SimpleNamespace(browser=Path(EDGE))),
              patch("winshield.deploy.inspect_windows", side_effect=[
                  {"firewall": True}, self.installed("installed", OWNER)
              ]),
              patch("winshield.deploy.uuid4", return_value=SimpleNamespace(hex=OWNER)),
              patch("winshield.guards.claude_guard.change_windows", return_value=(True, "")) as change):
            self.deployment.stage_firewall(self.undo, {})
        change.assert_called_once_with("install", (Path(EDGE),), owner=OWNER)
        persisted = json.loads(self.deployment.journal.path.read_bytes())
        self.assertEqual(persisted["steps"]["firewall"]["undo"],
                         {"owner": OWNER, "install": EDGE, "generation": "installed"})

    def test_existing_standalone_lock_keeps_its_ownership(self):
        with (patch("winshield.deploy.discover_clients", return_value=SimpleNamespace(browser=Path(EDGE))),
              patch("winshield.deploy.inspect_windows", return_value=self.installed("existing")),
              patch("winshield.guards.claude_guard.change_windows") as change):
            self.deployment.stage_firewall(self.undo, {})
        self.assertEqual(self.undo, {})
        change.assert_not_called()

    def test_reinstall_updates_generation_only_for_same_owner_and_scope(self):
        self.undo.update(install=EDGE, owner=OWNER, generation="old")
        self.deployment.journal.data["steps"]["firewall"]["state"] = "done"
        self.deployment.windows.write_text("{}")
        for foreign in (self.installed("old", "b" * 32), self.installed("old", OWNER) | {"ownedDns": True}):
            self.assertIsNone(self.deployment.firewall_reinstall_record((Path(EDGE),), foreign))
        self.assertIs(self.deployment.firewall_reinstall_record((Path(EDGE),), self.installed("old", OWNER)), self.undo)
        self.deployment.record_firewall_generation(self.undo, self.installed("new", OWNER))
        self.assertEqual(self.undo["generation"], "new")

    def test_legacy_drift_requires_verified_elevated_removal(self):
        self.deployment.windows.write_text(json.dumps({"generation": "later", "programs": [EDGE]}))
        self.undo.update(install=EDGE, generation="original")
        with patch("winshield.guards.claude_guard.change_windows", return_value=(False, "")):
            with self.assertRaises(DeployError):
                self.deployment.undo("firewall", self.undo)
        self.assertTrue(self.deployment.windows.exists())

        def remove(*args, **kwargs):
            self.deployment.windows.unlink()
            return True, ""

        with patch("winshield.guards.claude_guard.change_windows", side_effect=remove) as change:
            self.deployment.undo("firewall", self.undo)
        change.assert_called_once_with("remove-deployment", (Path(EDGE),), owner="")
        marker = next(self.deployment.journal.path.parent.glob("deploy_*.log")).read_text(encoding="utf-8")
        self.assertIn("generation_drift_verified", marker)


class UninstallFirewallTests(unittest.TestCase):
    def test_no_journal_only_uninstall_removes_standalone_guard(self):
        with (TemporaryDirectory() as root,
              patch("winshield.guards.claude_probe.inspect_windows", return_value={"guardRules": True}),
              patch("winshield.guards.claude_guard.change_windows", return_value=(True, "")) as change):
            data = Path(root)
            (data / "claude_guard_windows.json").touch()
            _run_deployment_cleanup(data, uninstall=False)
            change.assert_not_called()
            _run_deployment_cleanup(data, uninstall=True)
            change.assert_called_once_with("uninstall-guard")


@unittest.skipUnless(sys.platform == "win32" and shutil.which("powershell"), "Windows PowerShell required")
class FirewallScriptTests(unittest.TestCase):
    def test_verified_removal_keeps_foreign_rules_and_preserves_on_conflict(self):
        source = Path(__file__).resolve().parents[1] / "winshield" / "guards" / "windows_network.ps1"
        wrapper = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
function Get-NetFirewallRule {
    param($PolicyStore, $Name)
    if ($Name) { $global:fixtureRules | Where-Object { $_.Name -like $Name } }
    else { $global:fixtureRules }
}
function Get-NetFirewallApplicationFilter {
    param([Parameter(ValueFromPipeline)] $Rule)
    process { [pscustomobject]@{ Program = $Rule.Program } }
}
function Get-NetFirewallAddressFilter {
    param([Parameter(ValueFromPipeline)] $Rule)
    process {
        [pscustomobject]@{ RemoteAddress = @(
            '0.0.0.0-127.0.0.0','127.0.0.2-255.255.255.255','::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'
        ) }
    }
}
function Set-NetFirewallProfile {
    param($PolicyStore,$Name,$Enabled)
    $global:restored += "$($Name)=$($Enabled)"
}
function Remove-NetFirewallRule {
    param([Parameter(ValueFromPipeline)] $Rule)
    process { $global:removed += $Rule.Name }
}
$global:removed = @()
$global:restored = @()
$program = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
$hash = [Security.Cryptography.SHA256]::Create()
try {
    $id = [BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($program.ToUpperInvariant()))).Replace('-','')
} finally { $hash.Dispose() }
$name = "WinShield_ClaudeGuard_$id"
$global:fixtureRules = @(
    [pscustomobject]@{Name=$name; DisplayName=$name; Program=$program; Action='Block'; Direction='Outbound'; Profile='Any'},
    [pscustomobject]@{Name='ThirdPartyRule'; DisplayName='ThirdPartyRule'},
    [pscustomobject]@{Name='WinShield_ClaudeGuard_CodeRed_Outbound'; DisplayName='WinShield_ClaudeGuard_CodeRed_Outbound'}
)
$argsForScript = @{ Action = $env:WS_TEST_ACTION }
if ($env:WS_TEST_ACTION -eq 'remove-deployment') {
    $json = ConvertTo-Json -InputObject @($program) -Compress
    $argsForScript.Payload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
}
if ($env:WS_TEST_CASE -eq 'owner_conflict') { $argsForScript.DeploymentOwner = ('b' * 32) }
if ($env:WS_TEST_CASE -eq 'rule_conflict') { $global:fixtureRules[0].Action = 'Allow' }
$ok = $true
$message = ''
try { & $env:WS_TEST_SCRIPT @argsForScript } catch { $ok = $false; $message = $_.Exception.Message }
[pscustomobject]@{ ok=$ok; removed=$global:removed; restored=$global:restored; message=$message } | ConvertTo-Json -Compress
"""
        script_arg = base64.b64encode(wrapper.encode("utf-16le")).decode("ascii")
        for case, action, owner, succeeds in (
            ("legacy_drift", "remove-deployment", "", True),
            ("standalone", "uninstall-guard", "", True),
            ("owner_conflict", "remove-deployment", OWNER, False),
            ("rule_conflict", "uninstall-guard", "", False),
        ):
            with self.subTest(case=case), TemporaryDirectory() as root:
                path = Path(root)
                script = path / "winshield" / "guards" / source.name
                script.parent.mkdir(parents=True)
                shutil.copyfile(source, script)
                data = path / "data"
                data.mkdir()
                guard = data / "claude_guard_windows.json"
                guard.write_text(json.dumps({
                    "programs": [EDGE], "generation": "later", "deployment_owner": owner, "dns": None,
                    "profiles": [{"name": name, "enabled": "True"} for name in ("Domain", "Private", "Public")],
                }), encoding="utf-8")
                result = subprocess.run(
                    ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                     "-EncodedCommand", script_arg],
                    env=os.environ | {"WS_TEST_ACTION": action, "WS_TEST_CASE": case, "WS_TEST_SCRIPT": str(script)},
                    capture_output=True, encoding="utf-8", errors="replace", timeout=30, check=True,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )
                verdict = json.loads(result.stdout)
                self.assertEqual(verdict["ok"], succeeds, verdict["message"])
                self.assertEqual(guard.exists(), not succeeds)
                self.assertEqual(len(verdict["removed"]), int(succeeds))
                expected = ["Domain=True", "Private=True", "Public=True"] if succeeds else []
                self.assertEqual(verdict["restored"], expected)


class InspectTimeoutTests(unittest.TestCase):
    def test_inspect_timeout_has_headroom_over_guest_measurement(self):
        from winshield.guards.claude_probe import INSPECT_TIMEOUT_SECONDS
        # Guest inspect measured 9.9-11.9s; the old 12s budget tripped the shield.
        self.assertGreaterEqual(INSPECT_TIMEOUT_SECONDS, 30)

    def test_inspect_queries_guard_rules_by_name_prefix(self):
        source = (Path(__file__).resolve().parents[1]
                  / "winshield" / "guards" / "windows_network.ps1").read_text(encoding="utf-8")
        self.assertIn('Get-NetFirewallRule -PolicyStore ActiveStore -Name "$prefix*"', source)
        self.assertIn('Get-NetFirewallRule -PolicyStore PersistentStore -Name "$prefix*"', source)
        self.assertNotIn("Get-NetFirewallRule -PolicyStore ActiveStore |", source)
        # Remove-Rules still enumerates: it also matches DisplayName prefixes.
        self.assertEqual(source.count("Get-NetFirewallRule -PolicyStore PersistentStore |"), 1)
