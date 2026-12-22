"""环境预检（preflight.py）与说明书/脱敏状态报告（guide.py）单测。"""
from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from winshield.guide import (
    AI_GUIDE_FILENAME,
    USER_GUIDE_FILENAME,
    build_ai_guide,
    build_status_report,
    build_user_guide,
    save_guides,
)
from winshield.preflight import (
    BIOS_KEY,
    EDGEUPDATE_CLIENTS_KEY,
    WEBVIEW2_GUID,
    collect_preflight,
    detect_virtualization,
    format_preflight_report,
    recommend_mode,
)


class PreflightTest(unittest.TestCase):
    def test_virtualization_detection_and_surface_anti_false_positive(self):
        vbox = detect_virtualization({"SystemManufacturer": "innotek GmbH", "SystemProductName": "VirtualBox"})
        self.assertEqual(vbox["type"], "VirtualBox")
        self.assertTrue(vbox["is_virtual"])

        vmware = detect_virtualization({"SystemManufacturer": "VMware, Inc.", "SystemProductName": "VMware20,1"})
        self.assertEqual(vmware["type"], "VMware")
        self.assertTrue(vmware["is_virtual"])

        hyperv = detect_virtualization({
            "SystemManufacturer": "Microsoft Corporation",
            "SystemProductName": "Virtual Machine",
        })
        self.assertEqual(hyperv["type"], "Hyper-V")
        self.assertTrue(hyperv["is_virtual"])

        qemu = detect_virtualization({"SystemManufacturer": "QEMU", "BIOSVendor": "SeaBIOS"})
        self.assertEqual(qemu["type"], "QEMU")
        self.assertTrue(qemu["is_virtual"])

        # Surface 物理机防误判：制造商为 Microsoft Corporation，但不是 Virtual Machine
        surface = detect_virtualization({
            "SystemManufacturer": "Microsoft Corporation",
            "SystemProductName": "Surface Pro 9",
            "BIOSVendor": "Microsoft Corporation",
        })
        self.assertEqual(surface["type"], "物理机")
        self.assertFalse(surface["is_virtual"])

    def test_collect_preflight_recommend_mode_and_report_formatting(self):
        fake_reg = {
            ("HKEY_LOCAL_MACHINE", BIOS_KEY): {
                "SystemManufacturer": "Oracle Corporation",
                "SystemProductName": "VirtualBox",
            },
            ("HKEY_LOCAL_MACHINE", EDGEUPDATE_CLIENTS_KEY + "\\" + WEBVIEW2_GUID): {
                "pv": "131.0.2903.70",
            },
        }
        info = collect_preflight(
            registry=fake_reg,
            probes={
                "cpu": lambda: {"model": "Test CPU", "threads": 8},
                "memory": lambda: {"total": 16 * 1024**3, "available": 10 * 1024**3},
                "disk": lambda: {"drive": "C:\\", "free": 80 * 1024**3, "total": 200 * 1024**3},
                "interface": lambda: "Ethernet0",
                "verge": lambda: None,
                "python": lambda: r"C:\Python312\python.exe",
                "ports": lambda: {"17896": False, "7897": True},
            },
        )
        self.assertTrue(info["webview2"])
        mode = recommend_mode(info)
        self.assertEqual(mode["mode"], "vm_direct")
        text = format_preflight_report(info)
        self.assertIn("VirtualBox", text)
        self.assertIn("虚拟机内直装", text)
        self.assertIn("WebView2：已装", text)
        self.assertIn("17896 空闲", text)


class GuideAndDesensitizationTest(unittest.TestCase):
    def test_dual_guides_mask_full_pin_and_ignore_injected_secrets(self):
        ctx = {
            "version": "1.0.0-mvp",
            "topology": "A",
            "pin": ["203.0.113.10", "2606:4700:4700::1111"],
            "subscription": "https://sub.secret.example/api?token=supersecret123",
            "node_uuid": "123e4567-e89b-12d3-a456-426614174000",
        }
        user_txt = build_user_guide(ctx)
        ai_txt = build_ai_guide(ctx)
        for txt in (user_txt, ai_txt):
            self.assertNotIn("203.0.113.10", txt)
            self.assertNotIn("2606:4700:4700::1111", txt)
            self.assertNotIn("supersecret123", txt)
            self.assertNotIn("123e4567-e89b-12d3-a456-426614174000", txt)
            self.assertIn("203.0.*.*", txt)
            self.assertIn("不承诺防封", txt)
        for code in ("A ·", "B ·", "C ·", "D ·", "E ·"):
            self.assertIn(code, ai_txt)

    def test_ai_guide_preserves_step_confirmations_and_verification_boundaries(self):
        text = build_ai_guide({"topology": "B"})
        for required in (
            "每次只给我一个可执行动作", "当前判断｜", "下一步｜", "请回报｜",
            "管理员授权由我本人本机操作", "打码 IP 相同不能证明同一个出口",
            "9/9 完成进度本身不等于已布防", "标准四维另含真实断核",
            "通过／失败／未测",
        ):
            self.assertIn(required, text)

    def test_status_report_scrubs_urls_uuids_tokens_paths_and_ips(self):
        dirty_preflight = {
            "clash_verge": r"C:\Users\AliceRealName\AppData\Local\Programs\Clash Verge\clash-verge.exe",
            "subscription_url": "https://airport.example/sub?token=abcdef123456",
            "note": "uuid=123e4567-e89b-12d3-a456-426614174000 ip=203.0.113.10 loopback=127.0.0.1",
        }
        dirty_acceptance = {
            "level": "basic",
            "overall": "pass",
            "passed": 3,
            "failed": 0,
            "skipped": 0,
            "dimensions": {
                "ip_consistency": {
                    "status": "pass",
                    "reason": "与 pin 203.0.113.10 一致",
                    "evidence": {"primary": "203.0.113.10"},
                }
            },
        }
        report = build_status_report(preflight=dirty_preflight, acceptance=dirty_acceptance)
        self.assertEqual(report["overall"], "pass")
        dumped = report["json_text"]
        parsed = json.loads(dumped)
        self.assertEqual(parsed["schema"], "winshield.status-report/v1")
        for forbidden in (
            "AliceRealName", "airport.example", "abcdef123456",
            "123e4567-e89b-12d3-a456-426614174000", "203.0.113.10",
        ):
            self.assertNotIn(forbidden, dumped)
            self.assertNotIn(forbidden, report["summary"])
        self.assertIn("127.0.0.1", dumped)

    def test_save_guides_writes_both_files(self):
        with TemporaryDirectory() as tmp:
            paths = save_guides(tmp, {"topology": "C", "pin": "198.51.100.8", "version": "1.0.0-mvp"})
            self.assertEqual(Path(paths["user_guide"]).name, USER_GUIDE_FILENAME)
            self.assertEqual(Path(paths["ai_guide"]).name, AI_GUIDE_FILENAME)
            self.assertTrue(Path(paths["user_guide"]).is_file())
            self.assertTrue(Path(paths["ai_guide"]).is_file())
            self.assertNotIn("198.51.100.8", Path(paths["user_guide"]).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
