"""深/浅色主题控件覆盖检查、QPalette 兜底与列表四状态截图比对测试（案例二预防）。"""
from __future__ import annotations

import os
import subprocess
import sys
import unittest


class ThemeCoverageAndVisualTests(unittest.TestCase):
    def _run_qt_script(self, script: str) -> str:
        env = dict(os.environ, QT_QPA_PLATFORM="offscreen")
        proc = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        return proc.stdout

    def test_all_page_widget_types_have_theme_rules_in_dark_and_light(self):
        script = r"""
import re
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QComboBox, QFrame, QLabel,
    QLineEdit, QListWidget, QPlainTextEdit, QProgressBar, QPushButton,
    QRadioButton, QScrollArea, QSlider, QSpinBox, QTableWidget, QTextEdit, QWidget,
)
from winshield.ui.main_window import MainWindow
from winshield.ui.deploy_dialog import DeployDialog
from winshield.ui.theme import build_palette, stylesheet_for

app = QApplication([])
dark_qss = stylesheet_for("dark")
light_qss = stylesheet_for("light")

# 检查 QAbstractItemView 与 QMenu 基础规则在深/浅色 QSS 中都存在
assert "QAbstractItemView" in dark_qss, "Dark QSS missing QAbstractItemView"
assert "QAbstractItemView" in light_qss, "Light QSS missing QAbstractItemView"
assert "QMenu" in dark_qss and "QMenu::item" in dark_qss, "Dark QSS missing QMenu rules"
assert "QMenu" in light_qss and "QMenu::item" in light_qss, "Light QSS missing QMenu rules"

# 实例化主窗口与部署向导，遍历所有页面实际使用的交互/展示控件类型
win = MainWindow(smoke=True)
dlg = DeployDialog(win, scan_environment=False)

from PySide6.QtWidgets import QMenu
tracked_types = (
    QPushButton, QLabel, QLineEdit, QComboBox, QSpinBox, QCheckBox, QRadioButton,
    QTableWidget, QListWidget, QTextEdit, QPlainTextEdit, QProgressBar, QScrollArea, QSlider, QMenu,
)

def has_rule(qss: str, cls_name: str, is_item_view: bool) -> bool:
    if re.search(rf"\b{re.escape(cls_name)}\b", qss):
        return True
    if is_item_view and re.search(r"\bQAbstractItemView\b", qss):
        return True
    return False

found = set()
for root in (win, dlg):
    for w in root.findChildren(QWidget):
        for t in tracked_types:
            if isinstance(w, t):
                found.add(t)

assert found, "No widgets discovered"
missing_dark = []
missing_light = []
for t in sorted(found, key=lambda c: c.__name__):
    is_iv = issubclass(t, QAbstractItemView)
    if not has_rule(dark_qss, t.__name__, is_iv):
        missing_dark.append(t.__name__)
    if not has_rule(light_qss, t.__name__, is_iv):
        missing_light.append(t.__name__)

assert not missing_dark, f"Widgets missing dark theme QSS rules: {missing_dark}"
assert not missing_light, f"Widgets missing light theme QSS rules: {missing_light}"
print("THEME_WIDGET_COVERAGE_OK", len(found))
"""
        out = self._run_qt_script(script)
        self.assertIn("THEME_WIDGET_COVERAGE_OK", out)

    def test_palette_and_list_four_states_dark_vs_light_screenshots(self):
        script = r"""
from PySide6.QtGui import QPalette
from PySide6.QtWidgets import QApplication, QListWidget
from winshield.ui.theme import build_palette, stylesheet_for

app = QApplication([])

def mean_luma(img):
    w, h = img.width(), img.height()
    total = 0
    count = 0
    for y in range(4, h - 4, 4):
        for x in range(4, w - 4, 4):
            c = img.pixelColor(x, y)
            total += (0.299 * c.red() + 0.587 * c.green() + 0.114 * c.blue())
            count += 1
    return total / max(1, count)

def raw_bytes(img):
    ptr = img.constBits()
    return bytes(ptr[:img.sizeInBytes()])

results = {}
for mode in ("dark", "light"):
    is_dark = mode == "dark"
    pal = build_palette(is_dark)
    app.setPalette(pal)
    app.setStyleSheet(stylesheet_for(mode))

    base_luma = 0.299 * pal.color(QPalette.ColorRole.Base).red() + 0.587 * pal.color(QPalette.ColorRole.Base).green() + 0.114 * pal.color(QPalette.ColorRole.Base).blue()
    if is_dark:
        assert base_luma < 60, f"Dark palette Base too bright: {base_luma}"
    else:
        assert base_luma > 220, f"Light palette Base too dark: {base_luma}"

    lw = QListWidget()
    lw.resize(260, 120)
    lw.show()
    app.processEvents()

    # 1) 空列表
    img_empty = lw.grab().toImage()
    # 2) 有内容
    lw.addItems(["Profile Alpha", "Profile Beta", "Profile Gamma"])
    app.processEvents()
    img_filled = lw.grab().toImage()
    # 3) 选中
    lw.setCurrentRow(1)
    app.processEvents()
    img_selected = lw.grab().toImage()
    # 4) 禁用
    lw.setEnabled(False)
    app.processEvents()
    img_disabled = lw.grab().toImage()

    lumas = {
        "empty": mean_luma(img_empty),
        "filled": mean_luma(img_filled),
        "selected": mean_luma(img_selected),
        "disabled": mean_luma(img_disabled),
    }
    for state_name, val in lumas.items():
        if is_dark:
            assert val < 75, f"Dark list {state_name} leaked bright/white background: luma={val:.1f}"
        else:
            assert val > 180, f"Light list {state_name} unexpectedly dark: luma={val:.1f}"

    # 确认 4 种状态视觉确实存在差异
    assert raw_bytes(img_empty) != raw_bytes(img_filled), f"{mode}: empty == filled"
    assert raw_bytes(img_filled) != raw_bytes(img_selected), f"{mode}: filled == selected"
    assert raw_bytes(img_selected) != raw_bytes(img_disabled), f"{mode}: selected == disabled"
    results[mode] = (lumas, raw_bytes(img_filled))
    lw.close()

assert results["dark"][1] != results["light"][1], "Dark and light list screenshots must differ"
print("LIST_VISUAL_4STATES_OK", results["dark"][0], results["light"][0])
"""
        out = self._run_qt_script(script)
        self.assertIn("LIST_VISUAL_4STATES_OK", out)


if __name__ == "__main__":
    unittest.main()
