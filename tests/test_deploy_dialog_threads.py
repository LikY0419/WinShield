"""Regression: wizard background tasks must report on the UI thread and block app quit until done."""
import threading
import time
import unittest

import shiboken6
from PySide6.QtCore import QCoreApplication, QEventLoop, QObject

from winshield.ui import deploy_dialog


def _app() -> QCoreApplication:
    return QCoreApplication.instance() or QCoreApplication([])


def _spin_until(predicate, timeout_s: float = 5.0) -> None:
    app = _app()
    deadline = time.monotonic() + timeout_s
    while not predicate() and time.monotonic() < deadline:
        app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 50)
        time.sleep(0.01)


class BackgroundTaskTest(unittest.TestCase):
    def setUp(self):
        _app()
        self.owner = QObject()
        self.main_ident = threading.get_ident()

    def tearDown(self):
        _spin_until(lambda: not deploy_dialog.background_busy())

    def test_result_delivered_on_ui_thread(self):
        seen = {}
        deploy_dialog.start_background(
            self.owner, lambda: 42,
            lambda value: seen.update(value=value, ident=threading.get_ident()),
            lambda error: seen.update(error=error))
        _spin_until(lambda: "value" in seen or "error" in seen)
        self.assertEqual(seen.get("value"), 42)
        self.assertEqual(seen.get("ident"), self.main_ident)

    def test_failure_delivered_on_ui_thread(self):
        seen = {}

        def boom():
            raise RuntimeError("probe down")

        deploy_dialog.start_background(
            self.owner, boom, lambda value: seen.update(value=value),
            lambda error: seen.update(error=error, ident=threading.get_ident()))
        _spin_until(lambda: "error" in seen)
        self.assertEqual(seen.get("error"), "probe down")
        self.assertEqual(seen.get("ident"), self.main_ident)

    def test_busy_until_finished_and_owner_deletion_is_safe(self):
        release = threading.Event()
        called = []
        deploy_dialog.start_background(self.owner, release.wait, called.append, called.append)
        self.assertTrue(deploy_dialog.background_busy())
        # Owner (dialog) destroyed while the task is still running: must not crash or call back.
        shiboken6.delete(self.owner)
        release.set()
        _spin_until(lambda: not deploy_dialog.background_busy())
        _spin_until(lambda: False, timeout_s=0.2)
        self.assertFalse(deploy_dialog.background_busy())
        self.assertEqual(called, [])


if __name__ == "__main__":
    unittest.main()
