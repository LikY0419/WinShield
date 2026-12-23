"""单实例互斥锁、跨版本/路径核对与向导步骤超时测试。"""
from __future__ import annotations

import os
import subprocess
import sys
import unittest
from uuid import uuid4

from winshield.instance_guard import (
    GlobalSingleInstanceMutex,
    instances_match,
)


class InstanceGuardTests(unittest.TestCase):
    def test_global_mutex_detects_second_holder(self):
        name = f"Local\\WinShield_TestMutex_{uuid4().hex}"
        first = GlobalSingleInstanceMutex(name)
        try:
            self.assertFalse(first.already_exists)
            second = GlobalSingleInstanceMutex(name)
            try:
                self.assertTrue(second.already_exists)
            finally:
                second.release()
        finally:
            first.release()

    def test_instances_match_checks_version_and_path(self):
        cur = {"version": "1.2.5", "executable": r"C:\Apps\WinShield\WinShield.exe"}
        same = {"version": "1.2.5", "executable": r"c:\apps\winshield\winshield.exe"}
        diff_ver = {"version": "1.2.4", "executable": r"C:\Apps\WinShield\WinShield.exe"}
        diff_path = {"version": "1.2.5", "executable": r"C:\Src\WinShield\main.py"}
        legacy_unknown = {}

        self.assertTrue(instances_match(cur, same))
        self.assertFalse(instances_match(cur, diff_ver))
        self.assertFalse(instances_match(cur, diff_path))
        self.assertFalse(instances_match(cur, legacy_unknown))

    def test_deploy_dialog_watchdog_shows_stall_banner_with_version_pid_and_restart(self):
        code = (
            "import os, sys\n"
            "from PySide6.QtWidgets import QApplication\n"
            "from winshield import __version__\n"
            "from winshield.ui.deploy_dialog import DeployDialog\n"
            "app = QApplication([])\n"
            "restarted = []\n"
            "dlg = DeployDialog(scan_environment=False, restart_callback=lambda: restarted.append(True), step_timeout_ms=10)\n"
            "dlg.send('status', {})\n"
            "dlg._on_step_timeout()\n"
            "assert not dlg.stall_banner.isHidden(), 'stall banner must be visible'\n"
            "txt = dlg.stall_label.text()\n"
            "assert f'v{__version__}' in txt, txt\n"
            "assert f'PID {os.getpid()}' in txt, txt\n"
            "dlg.btn_stall_restart.click()\n"
            "assert restarted == [True]\n"
            "dlg.render({'steps': {}, 'next': None})\n"
            "assert dlg.stall_banner.isHidden(), 'stall banner must hide after render'\n"
            "print('WIZARD_WATCHDOG_OK')\n"
        )
        env = dict(os.environ, QT_QPA_PLATFORM="offscreen")
        proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=20, env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertIn("WIZARD_WATCHDOG_OK", proc.stdout)

    def test_terminate_existing_pid_verifies_cmdline_and_blocks_unrelated_pythonw(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import MagicMock, patch
        from winshield.instance_guard import terminate_existing_pid

        # 1) 机器上无关的 pythonw.exe（如其他工具脚本）绝不允许终止
        unrelated = MagicMock()
        unrelated.name.return_value = "pythonw.exe"
        unrelated.cmdline.return_value = ["pythonw.exe", "other_tool.py"]
        with patch("winshield.instance_guard.psutil.Process", return_value=unrelated):
            self.assertFalse(terminate_existing_pid(99991))
            unrelated.terminate.assert_not_called()

        # 2) 命令行确为神盾入口 main.py（同级含 winshield/__init__.py）允许终止
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "winshield").mkdir()
            (root / "winshield" / "__init__.py").write_text("", encoding="utf-8")
            entry = root / "main.py"
            entry.write_text("", encoding="utf-8")

            ws_proc = MagicMock()
            ws_proc.name.return_value = "pythonw.exe"
            ws_proc.cmdline.return_value = ["pythonw.exe", str(entry)]
            with patch("winshield.instance_guard.psutil.Process", return_value=ws_proc):
                self.assertTrue(terminate_existing_pid(99992, expected_executable=str(entry)))
                ws_proc.terminate.assert_called_once()

            # 3) PID 复用：expected_executable 不匹配时拒绝终止
            reused = MagicMock()
            reused.name.return_value = "pythonw.exe"
            reused.cmdline.return_value = ["pythonw.exe", str(root / "other_main.py")]
            with patch("winshield.instance_guard.psutil.Process", return_value=reused):
                self.assertFalse(terminate_existing_pid(99993, expected_executable=str(entry)))
                reused.terminate.assert_not_called()


if __name__ == "__main__":
    unittest.main()
