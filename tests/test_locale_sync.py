"""系统时区与当前用户地区同步：默认关闭、旧配置迁移、所有权快照恢复、部分失败、并发退出与卸载重试单测。"""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from winshield.locale_sync import (
    LocaleSyncCoordinator,
    apply_locale,
    load_locale_state,
    save_locale_state,
    windows_tz_for,
)
from winshield.ui.theme import DEFAULT_UI_SETTINGS, load_ui_settings, save_ui_settings


class _FakeSystemLocale:
    def __init__(self, tz: str | None = "China Standard Time", geo: str | None = "45"):
        self.tz = tz
        self.geo = geo
        self.tz_writes: list[str] = []
        self.geo_writes: list[str] = []
        self.fail_tz_write = False
        self.fail_geo_write = False
        self.fail_tz_read = False
        self.fail_geo_read = False
        self.resync_calls = 0

    def read_tz(self) -> str | None:
        return None if self.fail_tz_read else self.tz

    def write_tz(self, val: str) -> bool:
        self.tz_writes.append(val)
        if self.fail_tz_write:
            return False
        self.tz = val
        return True

    def read_geo(self) -> str | None:
        return None if self.fail_geo_read else self.geo

    def write_geo(self, val: str) -> bool:
        self.geo_writes.append(val)
        if self.fail_geo_write:
            return False
        self.geo = val
        return True

    def resync(self) -> bool:
        self.resync_calls += 1
        return True


class LocaleSyncTests(unittest.TestCase):
    def test_new_york_mapping(self):
        self.assertEqual(windows_tz_for("America/New_York"), "Eastern Standard Time")

    def test_apply_calls_tzutil_geo_and_resync(self):
        cmds, geos = [], []
        result = apply_locale(
            "America/New_York", "US",
            runner=lambda cmd: cmds.append(cmd) or 0,
            registry_setter=geos.append,
        )
        self.assertTrue(result["tz_applied"] and result["geo_applied"])
        self.assertIn(["tzutil", "/s", "Eastern Standard Time"], cmds)
        self.assertEqual(geos, [244])

    def test_unknown_timezone_skips_tz(self):
        result = apply_locale(
            "Mars/Olympus", "US",
            runner=lambda cmd: 0,
            registry_setter=lambda g: None,
        )
        self.assertFalse(result["tz_applied"])


class LocaleSettingsMigrationTests(unittest.TestCase):
    def test_clean_install_defaults_to_disabled(self):
        self.assertFalse(DEFAULT_UI_SETTINGS["sync_locale_with_exit"])
        self.assertFalse(DEFAULT_UI_SETTINGS["sync_locale_user_set"])
        with tempfile.TemporaryDirectory() as tmp:
            loaded = load_ui_settings(Path(tmp) / "missing_ui_settings.json")
            self.assertFalse(loaded["sync_locale_with_exit"])
            self.assertFalse(loaded["sync_locale_user_set"])

    def test_legacy_v123_default_true_migrates_to_disabled_without_losing_other_settings(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "ui_settings.json"
            # v1.2.3 自动保存的旧配置：含 sync_locale_with_exit=true，但无 sync_locale_user_set
            cfg.write_text(json.dumps({
                "theme_mode": "light",
                "auto_arm_on_start": True,
                "recheck_interval": 60,
                "sync_locale_with_exit": True,
            }), encoding="utf-8")
            migrated = load_ui_settings(cfg)
            self.assertFalse(migrated["sync_locale_with_exit"])
            self.assertFalse(migrated["sync_locale_user_set"])
            self.assertEqual(migrated["theme_mode"], "light")
            self.assertTrue(migrated["auto_arm_on_start"])
            self.assertEqual(migrated["recheck_interval"], 60)

    def test_explicit_user_opt_in_persists_across_saves(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "ui_settings.json"
            settings = load_ui_settings(cfg)
            settings["sync_locale_user_set"] = True
            settings["sync_locale_with_exit"] = True
            self.assertTrue(save_ui_settings(settings, cfg))
            reloaded = load_ui_settings(cfg)
            self.assertTrue(reloaded["sync_locale_user_set"])
            self.assertTrue(reloaded["sync_locale_with_exit"])


class LocaleOwnershipAndRestoreTests(unittest.TestCase):
    def _coord(self, tmp: str, sys_loc: _FakeSystemLocale) -> LocaleSyncCoordinator:
        return LocaleSyncCoordinator(
            Path(tmp),
            tz_reader=sys_loc.read_tz,
            tz_writer=sys_loc.write_tz,
            geo_reader=sys_loc.read_geo,
            geo_writer=sys_loc.write_geo,
            time_resync=sys_loc.resync,
        )

    def test_apply_repeated_switch_and_restore_original_on_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            sys_loc = _FakeSystemLocale("China Standard Time", "45")
            coord = self._coord(tmp, sys_loc)

            res1 = coord.apply_for_exit("America/New_York", "US")
            self.assertTrue(res1["tz_applied"] and res1["geo_applied"])
            self.assertEqual(sys_loc.tz, "Eastern Standard Time")
            self.assertEqual(sys_loc.geo, "244")

            # 重复相同目标：不重复调用写接口，且保留最初 original
            writes_before = len(sys_loc.tz_writes)
            res_dup = coord.apply_for_exit("America/New_York", "US")
            self.assertEqual(res_dup["tz_detail"]["status"], "noop_already_applied")
            self.assertEqual(len(sys_loc.tz_writes), writes_before)

            # 切换到另一出口时区：applied 更新为 Pacific，但 original 仍为 China Standard Time
            coord.apply_for_exit("America/Los_Angeles", "US")
            self.assertEqual(sys_loc.tz, "Pacific Standard Time")
            saved = load_locale_state(coord.state_path)
            self.assertEqual(saved["tz"]["original"], "China Standard Time")
            self.assertEqual(saved["tz"]["applied"], "Pacific Standard Time")

            # 安全退出/卸载恢复：回到最初的 China Standard Time 和 45，状态文件清理
            restored = coord.shutdown_restore()
            self.assertTrue(restored["ok"])
            self.assertEqual(restored["tz"]["status"], "restored")
            self.assertEqual(restored["geo"]["status"], "restored")
            self.assertEqual(sys_loc.tz, "China Standard Time")
            self.assertEqual(sys_loc.geo, "45")
            self.assertFalse(coord.state_path.exists())

    def test_crash_during_outlet_switch_keeps_restore_intent_and_manual_value(self):
        for manual_value in (None, "Tokyo Standard Time"):
            with self.subTest(manual_value=manual_value), tempfile.TemporaryDirectory() as tmp:
                sys_loc = _FakeSystemLocale()
                coord = self._coord(tmp, sys_loc)
                coord.apply_for_exit("America/New_York", "")

                def fail_when_commit_follows_write(path, state):
                    if sys_loc.tz == "Pacific Standard Time":
                        raise OSError("simulated failure after system write")
                    save_locale_state(path, state)

                with patch("winshield.locale_sync.save_locale_state", side_effect=fail_when_commit_follows_write):
                    with self.assertRaises(OSError):
                        coord.apply_for_exit("America/Los_Angeles", "")
                self.assertEqual(sys_loc.tz, "Pacific Standard Time")
                if manual_value:
                    sys_loc.tz = manual_value

                restarted = self._coord(tmp, sys_loc)
                restored = restarted.shutdown_restore()
                self.assertTrue(restored["ok"])
                self.assertEqual(restored["tz"]["status"], "kept_user_change" if manual_value else "restored")
                self.assertEqual(sys_loc.tz, manual_value or "China Standard Time")
                self.assertFalse(restarted.state_path.exists())

    def test_prefers_no_system_write_if_switch_intent_cannot_be_saved(self):
        with tempfile.TemporaryDirectory() as tmp:
            sys_loc = _FakeSystemLocale()
            coord = self._coord(tmp, sys_loc)
            coord.apply_for_exit("America/New_York", "")
            with patch("winshield.locale_sync.save_locale_state", side_effect=OSError("disk unavailable")):
                with self.assertRaises(OSError):
                    coord.apply_for_exit("America/Los_Angeles", "")
            self.assertEqual(sys_loc.tz_writes, ["Eastern Standard Time"])
            self.assertTrue(coord.shutdown_restore()["ok"])
            self.assertEqual(sys_loc.tz, "China Standard Time")

    def test_preserves_user_manual_change_per_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            sys_loc = _FakeSystemLocale("China Standard Time", "45")
            coord = self._coord(tmp, sys_loc)
            coord.apply_for_exit("America/Los_Angeles", "US")

            # 用户在运行期间手动把时区改成了 Tokyo Standard Time，但未动地区 244
            sys_loc.tz = "Tokyo Standard Time"

            restored = coord.shutdown_restore()
            self.assertTrue(restored["ok"])
            self.assertEqual(restored["tz"]["status"], "kept_user_change")
            self.assertEqual(restored["geo"]["status"], "restored")
            self.assertEqual(sys_loc.tz, "Tokyo Standard Time")
            self.assertEqual(sys_loc.geo, "45")
            self.assertFalse(coord.state_path.exists())

    def test_unknown_original_preserves_live_value_with_explicit_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            # 初始时区读取不到（未知），地区已知为 45
            sys_loc = _FakeSystemLocale(None, "45")
            coord = self._coord(tmp, sys_loc)
            coord.apply_for_exit("America/New_York", "US")
            self.assertEqual(sys_loc.tz, "Eastern Standard Time")

            restored = coord.shutdown_restore()
            self.assertTrue(restored["ok"])
            self.assertEqual(restored["tz"]["status"], "original_unknown")
            self.assertTrue(restored["tz"].get("preserved"))
            self.assertEqual(sys_loc.tz, "Eastern Standard Time")  # 保留现场不乱猜
            self.assertEqual(sys_loc.geo, "45")  # 已知原值的地区正常恢复
            self.assertFalse(coord.state_path.exists())

    def test_partial_apply_failure_and_uninstall_restore_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            sys_loc = _FakeSystemLocale("China Standard Time", "45")
            sys_loc.fail_geo_write = True
            coord = self._coord(tmp, sys_loc)

            res = coord.apply_for_exit("America/Los_Angeles", "US")
            self.assertTrue(res["tz_applied"])
            self.assertFalse(res["geo_applied"])
            saved = load_locale_state(coord.state_path)
            self.assertTrue(saved["tz"]["owned"])
            self.assertFalse(saved["geo"]["owned"])

            # 首次卸载恢复时模拟 tzutil 写入失败：必须返回 ok=False 并保留状态文件供重试
            sys_loc.fail_tz_write = True
            first_restore = coord.shutdown_restore()
            self.assertFalse(first_restore["ok"])
            self.assertEqual(first_restore["tz"]["status"], "restore_failed")
            self.assertTrue(coord.state_path.is_file())

            # 重试卸载（新建协调器读取同一 data 目录）：写入恢复成功后清理状态文件
            sys_loc.fail_tz_write = False
            retry_coord = self._coord(tmp, sys_loc)
            second_restore = retry_coord.shutdown_restore()
            self.assertTrue(second_restore["ok"])
            self.assertEqual(sys_loc.tz, "China Standard Time")
            self.assertFalse(retry_coord.state_path.exists())

    def test_uninstall_cleanup_integrates_locale_restore_and_retry(self):
        import main as app_main

        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            sys_loc = _FakeSystemLocale("China Standard Time", "45")
            coord = self._coord(tmp, sys_loc)
            coord.apply_for_exit("America/New_York", "US")

            # 第一次卸载：恢复时区失败 -> _run_deployment_cleanup 抛错阻止误删快照
            sys_loc.fail_tz_write = True
            with (
                patch("winshield.guards.claude_probe.inspect_windows", return_value={"guardRules": False}),
                patch("winshield.locale_sync.read_windows_timezone", side_effect=sys_loc.read_tz),
                patch("winshield.locale_sync.write_windows_timezone", side_effect=sys_loc.write_tz),
                patch("winshield.locale_sync.read_user_geo", side_effect=sys_loc.read_geo),
                patch("winshield.locale_sync.write_user_geo", side_effect=sys_loc.write_geo),
                patch("winshield.locale_sync.resync_system_time", side_effect=sys_loc.resync),
            ):
                with self.assertRaises(RuntimeError):
                    app_main._run_deployment_cleanup(data, uninstall=True)
                self.assertTrue((data / "locale_sync_state.json").is_file())

                # 第二次卸载重试：恢复成功并移除快照
                sys_loc.fail_tz_write = False
                app_main._run_deployment_cleanup(data, uninstall=True)
                self.assertEqual(sys_loc.tz, "China Standard Time")
                self.assertEqual(sys_loc.geo, "45")
                self.assertFalse((data / "locale_sync_state.json").exists())

    def test_concurrent_exit_and_background_write_never_leave_post_exit_dirty_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            entered_read = threading.Event()
            allow_read_finish = threading.Event()
            sys_loc = _FakeSystemLocale("China Standard Time", "45")

            def slow_read_tz():
                entered_read.set()
                allow_read_finish.wait(timeout=3.0)
                return sys_loc.tz

            coord = LocaleSyncCoordinator(
                Path(tmp),
                tz_reader=slow_read_tz,
                tz_writer=sys_loc.write_tz,
                geo_reader=sys_loc.read_geo,
                geo_writer=sys_loc.write_geo,
                time_resync=sys_loc.resync,
            )

            worker = threading.Thread(target=lambda: coord.apply_for_exit("America/Los_Angeles", "US"))
            worker.start()
            self.assertTrue(entered_read.wait(timeout=2.0))

            # 后台线程正在读取中时，主线程发起安全退出恢复：先置 _closing，再等 _io_lock
            restore_holder = {}
            restorer = threading.Thread(target=lambda: restore_holder.update(res=coord.shutdown_restore()))
            restorer.start()
            time.sleep(0.05)
            self.assertTrue(coord.is_closing())
            allow_read_finish.set()
            worker.join(timeout=3.0)
            restorer.join(timeout=3.0)

            self.assertTrue(restore_holder["res"]["ok"])
            self.assertEqual(sys_loc.tz, "China Standard Time")
            self.assertEqual(sys_loc.geo, "45")
            writes_after_shutdown = len(sys_loc.tz_writes) + len(sys_loc.geo_writes)

            # 退出门闩封闭后，任何晚到的调用都不得再产生系统写入
            late = coord.apply_for_exit("America/New_York", "US")
            self.assertEqual(late["status"], "cancelled_closing")
            self.assertEqual(len(sys_loc.tz_writes) + len(sys_loc.geo_writes), writes_after_shutdown)

    def test_begin_closing_then_reopen_allows_apply_again(self):
        with tempfile.TemporaryDirectory() as tmp:
            sys_loc = _FakeSystemLocale("China Standard Time", "45")
            coord = self._coord(tmp, sys_loc)

            coord.begin_closing()
            blocked = coord.apply_for_exit("America/New_York", "US")
            self.assertEqual(blocked["status"], "cancelled_closing")
            self.assertEqual(sys_loc.tz, "China Standard Time")

            coord.reopen()
            self.assertFalse(coord.is_closing())
            applied = coord.apply_for_exit("America/New_York", "US")
            self.assertEqual(applied["status"], "ok")
            self.assertTrue(applied["tz_applied"])
            self.assertTrue(applied["geo_applied"])
            self.assertEqual(sys_loc.tz, "Eastern Standard Time")
            self.assertEqual(sys_loc.geo, "244")

    def test_safe_exit_state_machine_reopens_on_busy_retry_and_reports_details(self):
        from types import SimpleNamespace
        from winshield.ui.main_window import MainWindow

        with tempfile.TemporaryDirectory() as tmp:
            sys_loc = _FakeSystemLocale("China Standard Time", "45")
            coord = self._coord(tmp, sys_loc)
            coord.apply_for_exit("America/New_York", "US")

            events = []
            dummy = SimpleNamespace(
                _smoke=False,
                _force_quit=False,
                _safe_exit_in_progress=False,
                _auto_arm_pending=False,
                _network_action=None,
                _claude_busy=True,
                _locale_sync=coord,
                _locale_synced_target=("America/New_York", "US"),
                _ui_settings={"sync_locale_with_exit": True, "sync_locale_user_set": True},
                code_red=SimpleNamespace(safe_exit_restore=lambda: (False, "网络操作 recover（Remove-Guard）失败：权限不足")),
                _on_claude_event=lambda kind, msg: events.append((kind, msg)),
            )
            dummy._reopen_locale_sync = MainWindow._reopen_locale_sync.__get__(dummy)
            dummy._report_locale_sync_issue = MainWindow._report_locale_sync_issue.__get__(dummy)
            dummy._perform_safe_exit_restore = MainWindow._perform_safe_exit_restore.__get__(dummy)
            dummy._start_safe_exit = MainWindow._start_safe_exit.__get__(dummy)
            dummy._sync_locale_with_exit = MainWindow._sync_locale_with_exit.__get__(dummy)

            # 1) _perform_safe_exit_restore 返回具体失败项（网络失败 + 时区状态）
            ok, msg = dummy._perform_safe_exit_restore()
            self.assertFalse(ok)
            self.assertIn("网络恢复失败", msg)
            self.assertIn("Remove-Guard", msg)
            self.assertIn("权限不足", msg)
            self.assertTrue(coord.is_closing())

            # 2) 协调器处于 closing 时，_sync_locale_with_exit 不得静默吞掉，必须记录可见事件
            status = SimpleNamespace(exits=(SimpleNamespace(timezone="America/New_York", country="US"),))
            dummy._sync_locale_with_exit(status)
            self.assertTrue(any(k == "时区同步" and "cancelled_closing" in m for k, m in events))

            # 3) 用户点击重试安全退出，恰好撞上 _claude_busy 提前返回：必须自动 reopen，不再卡死
            with patch("winshield.ui.main_window.QMessageBox.information"):
                dummy._start_safe_exit()
            self.assertFalse(coord.is_closing())
            self.assertIsNone(dummy._locale_synced_target)

            # 4) reopen 后协调器恢复可同步
            res = coord.apply_for_exit("America/New_York", "US")
            self.assertEqual(res["status"], "ok")
            self.assertEqual(sys_loc.tz, "Eastern Standard Time")

    def test_change_windows_reads_structured_powershell_error_detail(self):
        import json
        from winshield.guards import claude_guard

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)

            def fake_elevated(exe, params, timeout_ms=120_000):
                idx = params.find("-ResultFile")
                self.assertNotEqual(idx, -1)
                parts = params[idx:].split()
                result_path = Path(parts[1].strip('"'))
                result_path.write_text(
                    json.dumps({"ok": False, "action": "recover", "stage": "Restore-Dns", "message": "注册表被占用"}, ensure_ascii=False),
                    encoding="utf-8",
                )
                return False, "命令执行完成，返回状态码: 1"

            with (patch.object(claude_guard, "get_data_dir", return_value=data_dir),
                  patch.object(claude_guard, "run_elevated_wait", side_effect=fake_elevated)):
                ok, msg = claude_guard.change_windows("recover")
            self.assertFalse(ok)
            self.assertIn("recover", msg)
            self.assertIn("Restore-Dns", msg)
            self.assertIn("注册表被占用", msg)
            self.assertEqual(list(data_dir.glob("winshield_net_result_*.json")), [])


if __name__ == "__main__":
    unittest.main()
