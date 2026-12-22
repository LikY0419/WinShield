"""四维验收编排层（acceptance.py）与真实探针适配层（acceptance_probes.py）单测。"""
from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from winshield.acceptance import format_acceptance_report, kernel_stop_plan, run_acceptance
from winshield.acceptance_probes import (
    ProbeContext, build_probes, dns_probe, exits_probe, firewall_probe, kernel_stop_probe,
)
from winshield.guards.app_split import SPLIT_PORT
from winshield.guards.claude_policy import Exit, Resolver
from winshield.guards.claude_probe import Proxy


class AcceptanceOrchestrationTest(unittest.TestCase):
    def test_basic_three_dimensions_all_pass_with_raw_ip_divergence(self):
        probes = {
            "firewall": lambda: {
                "rules": [{"name": "WinShield_ClaudeGuard · msedge.exe", "enabled": True, "action": "Block"}],
                "profiles": {"Domain": True, "Private": True, "Public": True},
                "generation_ok": True,
            },
            "exits": lambda: {
                "primary": "203.0.113.10",
                "secondary": "203.0.113.10",
                "cloudflare_trace": "203.0.113.10",
                "raw_ip_trace": "203.0.113.20",
            },
            "dns": lambda: {
                "resolvers": [{"ip": "8.8.8.8", "provider": "Google Public DNS",
                               "official_range": True, "domestic_isp": False}],
                "complete": True,
            },
        }
        report = run_acceptance("basic", probes=probes, pin=("203.0.113.10",))
        self.assertEqual(report["overall"], "pass")
        self.assertEqual(report["passed"], 3)
        self.assertEqual(report["failed"], 0)
        self.assertIn("仅记录不判失败", report["dimensions"]["ip_consistency"]["reason"])
        text = format_acceptance_report(report)
        self.assertNotIn("203.0.113.10", text)
        self.assertNotIn("203.0.113.20", text)
        self.assertIn("203.0.*.*", text)

    def test_exit_drift_fails_and_masks_full_ip_in_reason(self):
        probes = {
            "exits": lambda: {
                "primary": "203.0.113.10",
                "secondary": "203.0.113.10",
                "cloudflare_trace": "203.0.113.20",
            },
        }
        report = run_acceptance("basic", probes=probes, pin="203.0.113.10")
        self.assertEqual(report["overall"], "fail")
        self.assertEqual(report["dimensions"]["ip_consistency"]["status"], "fail")
        text = format_acceptance_report(report)
        self.assertNotIn("203.0.113.20", text)
        self.assertIn("203.0.*.*", text)

    def test_dns_accepts_same_exit_asn_or_trusted_and_rejects_domestic(self):
        same_asn = run_acceptance("basic", probes={
            "dns": lambda: {"resolvers": [{"ip": "198.51.100.53", "consistent_with_exit": True,
                                           "domestic_isp": False}], "complete": True},
        })
        self.assertEqual(same_asn["dimensions"]["dns"]["status"], "pass")

        domestic = run_acceptance("basic", probes={
            "dns": lambda: {"resolvers": [{"ip": "192.0.2.53", "consistent_with_exit": False,
                                           "domestic_isp": True}], "complete": True},
        })
        self.assertEqual(domestic["dimensions"]["dns"]["status"], "fail")

    def test_standard_kernel_stop_requires_confirmation(self):
        called = []
        report = run_acceptance("standard", probes={"kernel_stop": lambda: called.append(1)},
                                confirm_kernel_stop=False)
        self.assertEqual(called, [])
        self.assertEqual(report["dimensions"]["kernel_stop"]["status"], "skip")
        self.assertTrue(len(kernel_stop_plan()) >= 5)


class AcceptanceProbesAdapterTest(unittest.TestCase):
    def test_firewall_probe_maps_inspect_windows(self):
        inspected = {
            "firewall": True,
            "programs": [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"],
            "configured": [
                r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                r"C:\Users\demo\AppData\Local\AnthropicClaude\app\Claude.exe",
            ],
            "generation": "gen-123",
        }
        with patch("winshield.acceptance_probes.cp.inspect_windows", return_value=inspected):
            data = firewall_probe(ProbeContext())
        self.assertEqual(len(data["rules"]), 1)
        self.assertTrue(data["generation_ok"])
        self.assertEqual(len(data["missing_programs"]), 1)
        report = run_acceptance("basic", probes={"firewall": lambda: data})
        self.assertEqual(report["dimensions"]["firewall"]["status"], "fail")
        self.assertIn("Claude.exe", report["dimensions"]["firewall"]["reason"])

    def test_exits_and_dns_probes_reuse_primary_exit(self):
        fake_proxy = Proxy(SPLIT_PORT, pid=100, started=1.0, mihomo=True)
        ctx = ProbeContext(pins=("203.0.113.10",), port=SPLIT_PORT, _proxy=fake_proxy)
        sample = Exit("203.0.113.10", "US", "Seattle", "AS7922 Comcast", "America/Los_Angeles")
        with (
            patch("winshield.acceptance_probes.cp.exit_sample", return_value=(sample, 0.1)) as mock_exit,
            patch("winshield.acceptance_probes.cp.confirm_exit", return_value=Exit("203.0.113.10")),
            patch("winshield.acceptance_probes.cp.cloudflare_exit", return_value=Exit("203.0.113.10")),
            patch("winshield.acceptance_probes.cp._trace", return_value=("ip=8.8.4.4\n", 0.0, ())),
            patch("winshield.acceptance_probes.cp.dns_samples", return_value=(
                (Resolver("172.253.1.2", "US", "AS15169", "Google LLC"),), True)),
            patch("winshield.acceptance_probes.cp.verify_google_public_dns",
                  return_value=frozenset({"172.253.1.2"})),
        ):
            exits = exits_probe(ctx)
            dns = dns_probe(ctx)
        self.assertEqual(mock_exit.call_count, 1)
        self.assertEqual(exits["cloudflare_trace"], "203.0.113.10")
        self.assertEqual(exits["raw_ip_trace"], "8.8.4.4")
        self.assertTrue(dns["resolvers"][0]["official_range"])

    def test_kernel_stop_probe_removes_17896_verifies_trip_and_restores(self):
        with TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "clash-verge.yaml"
            cfg.write_text(
                "mode: rule\n"
                "listeners:\n"
                "  - {name: winshield-ai, type: mixed, listen: 127.0.0.1, port: 17896, proxy: FixedHome}\n"
                "proxies:\n"
                "  - {name: FixedHome, type: socks5, server: 198.51.100.1, port: 1080}\n"
                "rules:\n"
                "  - IN-PORT,17896,FixedHome\n"
                "  - MATCH,DIRECT\n",
                encoding="utf-8",
            )
            armed = Proxy(SPLIT_PORT, pid=4242, started=10.0, mihomo=True, controller=9090)
            state = {"lease": "lease-1", "trip": "", "up": True, "payloads": []}

            class FakeGate:
                relay = SimpleNamespace(port=0)

                def read(self):
                    return state["lease"], 999.0, armed, "FixedHome", (), "gen1", state["trip"]

            def fake_reload(proxy, rendered):
                state["payloads"].append(rendered)
                if "winshield-ai" not in rendered:
                    state["up"] = False
                    state["lease"] = ""
                    state["trip"] = "本地代理进程或监听端口已掉线"
                else:
                    state["up"] = True
                return True

            with (
                patch("winshield.acceptance_probes.cp.discover_proxy",
                      side_effect=lambda port: armed if state["up"] else Proxy(port)),
                patch("winshield.acceptance_probes.cp.probe_port", side_effect=lambda port: state["up"]),
                patch("winshield.acceptance_probes.cp.reload_mihomo", side_effect=fake_reload),
                patch("winshield.acceptance_probes.cp.cloudflare_exit", return_value=Exit("203.0.113.10")),
                patch("winshield.guards.claude_guard.mihomo_chain",
                      side_effect=lambda p: ("FixedHome", "ok") if state["up"] else ("", "down")),
            ):
                probes = build_probes(pins=("203.0.113.10",), port=SPLIT_PORT,
                                      gate=FakeGate(), runtime_config=cfg)
                report = run_acceptance("standard", probes={
                    "firewall": lambda: {"rules": [{"name": "WinShield_x", "enabled": True, "action": "Block"}],
                                         "profiles": {"All": True}, "generation_ok": True},
                    "exits": lambda: {"primary": "203.0.113.10", "secondary": "203.0.113.10",
                                      "cloudflare_trace": "203.0.113.10"},
                    "dns": lambda: {"resolvers": [{"ip": "1.1.1.1"}], "complete": True},
                    "kernel_stop": probes["kernel_stop"],
                }, pin=("203.0.113.10",), confirm_kernel_stop=True)

            self.assertEqual(report["overall"], "pass")
            self.assertEqual(report["dimensions"]["kernel_stop"]["status"], "pass")
            self.assertEqual(len(state["payloads"]), 2)
            self.assertNotIn("winshield-ai", state["payloads"][0])
            self.assertIn("winshield-ai", state["payloads"][1])


if __name__ == "__main__":
    unittest.main()
