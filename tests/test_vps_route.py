from contextlib import nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import socket

from winshield.deploy import Deployment, STAGES, sample_pins, yaml_mapping
from winshield.deploy_journal import DeployError
from winshield.guards.claude_policy import Exit
from winshield.guards.claude_probe import PrimaryExit
from winshield.vps_route import VPS_NODE, VpsEndpoint, build_profiles, configured_front, direct_leaves, front_verified


FORM = {
    "server": "vps.example.test", "port": "443", "protocol": "vless",
    "expected_ip": "8.8.4.4", "servername": "vps.example.test",
    "secret": "24115f22-e87f-4c3d-a608-f25d02a0623e",
}
FRONT = {"name": "Front", "type": "ss", "server": "front.example.test"}
SUBSCRIPTION = {"proxies": [FRONT], "rules": ["MATCH,Front"]}


class VpsConfigurationTests(unittest.TestCase):
    def test_b_keeps_subscription_rules_and_dials_through_one_fixed_front(self):
        endpoint = VpsEndpoint.from_form(FORM)
        profile, preview = build_profiles(endpoint, SUBSCRIPTION, "Front")
        self.assertEqual(profile["rules"], SUBSCRIPTION["rules"])
        self.assertEqual(len(SUBSCRIPTION["proxies"]), 1)
        self.assertEqual(preview, profile["proxies"])
        self.assertEqual(preview[1]["dialer-proxy"], "Front")
        self.assertEqual(preview[1]["name"], VPS_NODE)
        self.assertEqual(preview[1]["uuid"], FORM["secret"])
        self.assertFalse(preview[1]["skip-cert-verify"])
        self.assertNotIn(FORM["secret"], repr(endpoint))

    def test_d_trojan_uses_sni_and_no_front(self):
        endpoint = VpsEndpoint.from_form({**FORM, "protocol": "trojan", "secret": "test-owned-secret"})
        profile, preview = build_profiles(endpoint, {}, "")
        self.assertEqual(profile["rules"], ["MATCH,DIRECT"])
        self.assertEqual(preview[0]["sni"], FORM["servername"])
        self.assertNotIn("dialer-proxy", preview[0])

    def test_invalid_endpoint_and_unsafe_front_are_rejected(self):
        for fields in ({"secret": "bad-uuid"}, {"port": -5}, {"expected_ip": ""}, {"expected_ip": "127.0.0.1"},
                       {"server": "https://vps.example.test"}, {"protocol": "unsupported"}):
            with self.subTest(fields=fields), self.assertRaises(DeployError):
                VpsEndpoint.from_form({**FORM, **fields})
        chained = {**SUBSCRIPTION["proxies"][0], "dialer-proxy": "Other"}
        self.assertEqual(direct_leaves({"proxies": [chained]}), {})

    @patch("winshield.deploy.observe_primary_exit")
    @patch("winshield.deploy.confirm_exit")
    @patch("winshield.deploy.cloudflare_exit")
    def test_vps_pin_requires_ip_and_landing_in_each_probe(self, trace, confirm, primary):
        sample = Exit("8.8.4.4", "US", route=(VPS_NODE,))
        primary.side_effect = lambda proxy, family, prior: PrimaryExit(sample if family == 4 else None)
        trace.return_value = confirm.return_value = sample
        self.assertEqual(sample_pins(object(), VPS_NODE, 1, expected_ip="8.8.4.4"), ["8.8.4.4"])
        with self.assertRaisesRegex(DeployError, "固定公网 IP 不一致"):
            sample_pins(object(), VPS_NODE, 1, expected_ip="8.8.8.8")
        trace.return_value = Exit(sample.ip, "US", route=("Unexpected",))
        with self.assertRaisesRegex(DeployError, "链路"):
            sample_pins(object(), VPS_NODE, 1, expected_ip=sample.ip)

    def test_front_witness_rejects_direct_or_missing_external_connection(self):
        resolution = [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("8.8.4.4", 443))]
        with patch("winshield.vps_route.socket.getaddrinfo", return_value=resolution):
            node = {**FRONT, "port": 443}
            self.assertTrue(front_verified(node, {("8.8.4.4", 443), ("127.0.0.1", 5555)}))
            self.assertFalse(front_verified(node, {("127.0.0.1", 5555)}))
            self.assertFalse(front_verified(node, {("8.8.4.4", 443), ("9.9.9.9", 443)}))
        profile, _ = build_profiles(VpsEndpoint.from_form(FORM), SUBSCRIPTION, "Front")
        self.assertTrue(configured_front(profile, "Front"))
        profile["proxies"][-1].pop("dialer-proxy")
        self.assertFalse(configured_front(profile, "Front"))


class VpsDeploymentTests(unittest.TestCase):
    @patch("winshield.deploy._verge_running", return_value=False)
    @patch("winshield.deploy._installed_verge", return_value=Path("clash-verge.exe"))
    @patch("winshield.deploy.preview_proxy", return_value=nullcontext(object()))
    @patch("winshield.deploy.sample_pins")
    def test_preflight_failure_writes_no_profile_then_success_can_rollback(self, probe, preview, installed, running):
        with TemporaryDirectory() as name, patch.dict("os.environ", {"APPDATA": name}):
            deployment = Deployment(SimpleNamespace(data=Path(name)))
            deployment.journal.begin("D")
            for stage in STAGES[:2]:
                deployment.journal.run(stage, lambda undo: None)
            deployment.journal.run("profile", lambda undo: deployment.stage_profile(undo, {"vps": FORM}))
            self.assertNotIn(FORM["secret"], deployment.journal.path.read_text(encoding="utf-8"))
            self.assertNotIn(FORM["secret"], str(deployment.status()))
            probe.side_effect = DeployError("测试链路失败")
            with self.assertRaises(DeployError):
                deployment.journal.run("node", lambda undo: deployment.stage_node(undo, {}))
            self.assertFalse(deployment.index.exists())
            self.assertFalse(deployment.profile_dir.exists())
            probe.side_effect = None
            probe.return_value = [FORM["expected_ip"]]
            deployment.journal.run("node", lambda undo: deployment.stage_node(undo, {}))
            self.assertEqual(deployment.options["node"], VPS_NODE)
            self.assertEqual(yaml_mapping(deployment.imported.read_bytes())["proxies"][0]["uuid"], FORM["secret"])
            installed_profile = deployment.imported
            deployment.journal.rollback(deployment.undo)
            self.assertFalse(installed_profile.exists())
            self.assertFalse(deployment.index.exists())
