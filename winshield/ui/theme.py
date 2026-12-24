"""
神盾 WinShield 深色专业主题 (QSS) 与应用图标
克制高级的安全控制中心风格：深炭底、细边框、唯一强调色翠绿。
"""

from __future__ import annotations
import ctypes
from functools import lru_cache
import json
import os
import sys
import tempfile
import time
from pathlib import Path

from PySide6.QtCore import QPointF
from PySide6.QtGui import (
    QColor,
    QFont,
    QIcon,
    QPainter,
    QPen,
)

from winshield.models import RiskLevel
from winshield.utils import get_data_dir, get_project_root


RISK_COLORS = {
    RiskLevel.CRITICAL: ("#F87171", "#2A1215"),
    RiskLevel.HIGH: ("#FB923C", "#2A1A10"),
    RiskLevel.MEDIUM: ("#FBBF24", "#2A2110"),
    RiskLevel.LOW: ("#94A3B8", "#161C26"),
    RiskLevel.SAFE: ("#34D399", "#0C211A"),
}

# 强调色预设：(名称, 主色, 按钮底色, 按下色)；状态语义色不随强调色变化
ACCENT_PRESETS = (
    ("翠绿", "#10B981", "#0E9F6E", "#0B8560"),
    ("青蓝", "#0EA5E9", "#0284C7", "#0369A1"),
    ("紫罗兰", "#8B5CF6", "#7C3AED", "#6D28D9"),
    ("琥珀", "#F59E0B", "#D97706", "#B45309"),
    ("玫瑰", "#F43F5E", "#E11D48", "#BE123C"),
)
DEFAULT_ACCENT = ACCENT_PRESETS[0][1]

# 内置皮肤包：程序化渐变（位置, 颜色）+ 建议搭配的强调色
SKIN_PRESETS = {
    "aurora": {"label": "极光", "accent": "#10B981",
               "stops": ((0.0, "#042F2E"), (0.55, "#065F46"), (1.0, "#0E7490"))},
    "deep_sea": {"label": "深海", "accent": "#0EA5E9",
                 "stops": ((0.0, "#020617"), (0.55, "#0C2D57"), (1.0, "#155E75"))},
    "sakura": {"label": "樱粉", "accent": "#F43F5E",
               "stops": ((0.0, "#2A1230"), (0.55, "#831843"), (1.0, "#9D4EDD"))},
    "graphite": {"label": "石墨", "accent": "#10B981",
                 "stops": ((0.0, "#09090B"), (0.55, "#27272A"), (1.0, "#3F3F46"))},
}

def _scaled_color(color: QColor, brightness: float) -> QColor:
    if brightness >= 1.0:
        return color.lighter(max(100, int(100 * brightness)))
    return color.darker(max(100, int(100 / max(brightness, 0.1))))


@lru_cache(maxsize=1)
def _brand_icon() -> QIcon:
    return QIcon(str(get_project_root() / "assets" / "winshield.ico"))


def create_shield_icon(code_red_active: bool = False, size: int = 64, *, guard: str = "",
                       brightness: float = 1.0) -> QIcon:
    """Use the fixed-exit shield and add a status badge for tray icons."""
    icon = _brand_icon()
    if not code_red_active and not guard:
        return icon
    pix = icon.pixmap(size, size)
    if pix.isNull():
        return icon

    if code_red_active:
        color = QColor("#F87171")
    else:
        color = QColor("#34D399" if guard == "green" else "#FBBF24")
    if brightness != 1.0:
        color = _scaled_color(color, brightness)
    extent = min(pix.width(), pix.height()) / pix.devicePixelRatio()
    painter = QPainter(pix)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.setBrush(color)
    painter.setPen(QPen(QColor("#102026"), max(1.0, extent * 0.045)))
    painter.drawEllipse(QPointF(extent * 0.79, extent * 0.79), extent * 0.15, extent * 0.15)
    painter.end()
    return QIcon(pix)


_DARK_QSS_TEMPLATE = """
QMainWindow, QWidget#RootContainer, QDialog#DeployDialog {
    background-color: #0B0F17;
    color: #E6EAF0;
    font-family: "Microsoft YaHei UI", "Segoe UI", sans-serif;
    font-size: @@FONT@@px;
}

/* 左侧导航栏 */
QFrame#Sidebar {
    background-color: rgba(13, 17, 25, 0.90);
    border-right: 1px solid #1F2733;
}

QLabel#BrandTitle {
    color: #F4F6F9;
    font-size: @@FONT_BRAND@@px;
    font-weight: 700;
    letter-spacing: 0.5px;
}

QLabel#BrandSub {
    color: #5C6779;
    font-size: @@FONT_XS@@px;
}

QLabel#NavSectionTitle {
    color: #C4CCD8;
    font-size: @@FONT@@px;
    font-weight: 800;
    letter-spacing: 1px;
    padding-left: 12px;
    padding-top: 14px;
    padding-bottom: 6px;
}

QPushButton.NavBtn {
    text-align: left;
    padding: 9px 14px 9px 12px;
    border-radius: @@RADIUS_S@@px;
    border: 1px solid transparent;
    border-left: 2px solid transparent;
    background-color: transparent;
    color: #8B95A7;
    font-size: @@FONT@@px;
    font-weight: 700;
}

QPushButton.NavBtn:hover {
    background-color: rgba(255, 255, 255, 0.04);
    color: #E6EAF0;
}

QPushButton.NavBtn[active="true"] {
    background-color: rgba(255, 255, 255, 0.06);
    border: 1px solid transparent;
    border-left: 2px solid @@ACCENT@@;
    color: #FFFFFF;
    font-weight: 600;
}

QPushButton#NavCodeRedBtn {
    text-align: left;
    padding: 10px 14px 10px 12px;
    border-radius: @@RADIUS_S@@px;
    border: 1px solid rgba(239, 68, 68, 0.35);
    border-left: 2px solid rgba(239, 68, 68, 0.6);
    background-color: rgba(239, 68, 68, 0.06);
    color: #FCA5A5;
    font-size: @@FONT@@px;
    font-weight: 600;
}

QPushButton#NavCodeRedBtn:hover {
    background-color: rgba(239, 68, 68, 0.12);
    border-color: rgba(239, 68, 68, 0.55);
    color: #FFFFFF;
}

QPushButton#NavCodeRedBtn[active="true"] {
    background-color: rgba(239, 68, 68, 0.18);
    border: 1px solid rgba(239, 68, 68, 0.6);
    border-left: 2px solid #EF4444;
    color: #FFFFFF;
}

/* 卡片容器 */
QFrame.Card {
    background-color: rgba(18, 22, 31, 0.88);
    border: 1px solid #1F2733;
    border-radius: @@RADIUS@@px;
}

QFrame.MetricCard {
    background-color: rgba(18, 22, 31, 0.88);
    border: 1px solid #1F2733;
    border-radius: @@RADIUS_M@@px;
}

QFrame.MetricCard:hover {
    border: 1px solid #2C3646;
    background-color: rgba(21, 27, 38, 0.94);
}

/* 顶部红色警戒横幅 */
QFrame#CodeRedBanner {
    background-color: #2A1215;
    border-bottom: 1px solid rgba(239, 68, 68, 0.5);
}

/* 按钮体系：主按钮翠绿，次按钮中性深灰 */
QPushButton.PrimaryBtn {
    background-color: @@ACCENT_BG@@;
    color: #FFFFFF;
    border: 1px solid @@ACCENT@@;
    border-radius: @@RADIUS_S@@px;
    padding: 8px 16px;
    font-weight: 600;
}

QPushButton.PrimaryBtn:hover {
    background-color: @@ACCENT@@;
}

QPushButton.PrimaryBtn:pressed {
    background-color: @@ACCENT_PRESSED@@;
}

QPushButton.PrimaryBtn:disabled {
    background-color: #171D28;
    border-color: #232C3B;
    color: #5C6779;
}

QPushButton.SecondaryBtn {
    background-color: #161C26;
    color: #C4CCD8;
    border: 1px solid #232C3B;
    border-radius: @@RADIUS_S@@px;
    padding: 7px 14px;
    font-weight: 500;
}

QPushButton.SecondaryBtn:hover {
    background-color: #1C2432;
    border-color: #2C3646;
    color: #FFFFFF;
}

QPushButton.SecondaryBtn:disabled {
    background-color: #12161F;
    color: #5C6779;
    border-color: #1F2733;
}

QPushButton.DangerBtn {
    background-color: #B91C1C;
    color: #FFFFFF;
    border: 1px solid #DC2626;
    border-radius: @@RADIUS_S@@px;
    padding: 9px 18px;
    font-weight: 700;
}

QPushButton.DangerBtn:hover {
    background-color: #DC2626;
}

QPushButton.SafeRestoreBtn {
    background-color: #0E9F6E;
    color: #FFFFFF;
    border: 1px solid #10B981;
    border-radius: @@RADIUS_S@@px;
    padding: 9px 18px;
    font-weight: 700;
}

QPushButton.SafeRestoreBtn:hover {
    background-color: #10B981;
}

/* 输入框与下拉框 */
QLineEdit, QComboBox, QSpinBox {
    background-color: #0E1219;
    border: 1px solid #232C3B;
    border-radius: @@RADIUS_S@@px;
    padding: 6px 11px;
    color: #E6EAF0;
    selection-background-color: rgba(@@ACCENT_RGB@@, 0.35);
}

QLineEdit:focus, QComboBox:focus, QSpinBox:focus {
    border: 1px solid @@ACCENT@@;
}

QSpinBox {
    padding: 4px 6px;
}

QSpinBox::up-button, QSpinBox::down-button {
    width: 14px;
    border: none;
    background-color: transparent;
}

QComboBox::drop-down {
    border: none;
    width: 24px;
}

QComboBox QAbstractItemView {
    background-color: #141A24;
    border: 1px solid #232C3B;
    border-radius: @@RADIUS_S@@px;
    selection-background-color: rgba(255, 255, 255, 0.08);
    selection-color: #FFFFFF;
    color: #E6EAF0;
    outline: none;
}

/* 托盘与上下文弹出菜单 */
QMenu {
    background-color: #141A24;
    border: 1px solid #232C3B;
    border-radius: @@RADIUS_S@@px;
    padding: 4px;
    color: #E6EAF0;
}

QMenu::item {
    background-color: transparent;
    color: #E6EAF0;
    padding: 6px 20px 6px 12px;
    border-radius: 4px;
}

QMenu::item:selected {
    background-color: rgba(255, 255, 255, 0.08);
    color: #E6EAF0;
}

QMenu::item:disabled {
    color: #5C6779;
}

QMenu::separator {
    height: 1px;
    background-color: #1F2733;
    margin: 4px 8px;
}

/* 通用视图基类（兜底列表 / 表格 / 树，防止新增视图控件在深色模式下白底） */
QAbstractItemView {
    background-color: rgba(16, 20, 29, 0.88);
    alternate-background-color: rgba(18, 22, 31, 0.88);
    border: 1px solid #1F2733;
    border-radius: @@RADIUS_M@@px;
    color: #D8DEE8;
    selection-background-color: rgba(255, 255, 255, 0.08);
    selection-color: #FFFFFF;
    outline: none;
}

QAbstractItemView:disabled {
    background-color: #12161F;
    color: #5C6779;
    border-color: #1F2733;
}

QAbstractItemView::item {
    padding: 4px 8px;
    border: none;
}

QAbstractItemView::item:hover {
    background-color: rgba(255, 255, 255, 0.04);
}

QAbstractItemView::item:selected {
    background-color: rgba(255, 255, 255, 0.09);
    color: #FFFFFF;
}

QAbstractItemView::item:disabled {
    color: #5C6779;
}

/* 表格 */
QTableWidget {
    background-color: rgba(16, 20, 29, 0.88);
    alternate-background-color: rgba(18, 22, 31, 0.88);
    border: 1px solid #1F2733;
    border-radius: @@RADIUS_M@@px;
    gridline-color: #1A212E;
    color: #D8DEE8;
    selection-background-color: rgba(255, 255, 255, 0.07);
    selection-color: #FFFFFF;
    outline: none;
}

QTableWidget::item {
    padding: 4px 8px;
    border: none;
}

/* 列表（共享目录 / 指纹档案） */
QListWidget {
    background-color: rgba(16, 20, 29, 0.88);
    alternate-background-color: rgba(18, 22, 31, 0.88);
    border: 1px solid #1F2733;
    border-radius: @@RADIUS_M@@px;
    color: #D8DEE8;
    selection-background-color: rgba(255, 255, 255, 0.07);
    selection-color: #FFFFFF;
    outline: none;
}

QListWidget:disabled {
    background-color: #12161F;
    color: #5C6779;
    border-color: #1F2733;
}

QListWidget::item {
    padding: 4px 8px;
    border: none;
}

QListWidget::item:hover {
    background-color: rgba(255, 255, 255, 0.04);
}

QListWidget::item:selected {
    background-color: rgba(255, 255, 255, 0.07);
    color: #E6EAF0;
}

QHeaderView::section {
    background-color: #0D1119;
    color: #8B95A7;
    font-weight: 600;
    font-size: @@FONT_S@@px;
    padding: 8px 10px;
    border: none;
    border-bottom: 1px solid #1F2733;
}

/* 文本框与滚动条 */
QTextEdit, QPlainTextEdit {
    background-color: #0E1219;
    border: 1px solid #1F2733;
    border-radius: @@RADIUS_M@@px;
    color: #C4CCD8;
    padding: 8px;
    selection-background-color: rgba(@@ACCENT_RGB@@, 0.35);
}

QProgressBar {
    background-color: #171D28;
    border: 1px solid #1F2733;
    border-radius: 5px;
    height: 8px;
    text-align: center;
    color: transparent;
}

QProgressBar::chunk {
    background-color: @@ACCENT@@;
    border-radius: 4px;
}

QCheckBox, QRadioButton {
    color: #D8DEE8;
    spacing: 8px;
    font-size: @@FONT@@px;
}

QCheckBox:disabled, QRadioButton:disabled {
    color: #5C6779;
}

QCheckBox::indicator, QRadioButton::indicator {
    width: 15px;
    height: 15px;
    border-radius: 4px;
    border: 1px solid #3A4557;
    background-color: #0E1219;
}

QRadioButton::indicator {
    border-radius: @@RADIUS_S@@px;
}

QCheckBox::indicator:hover, QRadioButton::indicator:hover {
    border-color: @@ACCENT@@;
}

QCheckBox::indicator:checked {
    border: 1px solid @@ACCENT@@;
    background-color: @@ACCENT@@;
    image: url(@@CHECK_ICON@@);
}

QRadioButton::indicator:checked {
    border: 1px solid @@ACCENT@@;
    background-color: @@ACCENT@@;
    image: url(@@CHECK_ICON@@);
}

/* 滚动条：细、克制 */
QScrollBar:vertical {
    background: transparent;
    width: 8px;
    margin: 2px;
}

QScrollBar::handle:vertical {
    background: #232C3B;
    min-height: 32px;
    border-radius: 4px;
}

QScrollBar::handle:vertical:hover {
    background: #2C3646;
}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}

QScrollBar:horizontal {
    background: transparent;
    height: 8px;
    margin: 2px;
}

QScrollBar::handle:horizontal {
    background: #232C3B;
    min-width: 32px;
    border-radius: 4px;
}

QScrollBar::handle:horizontal:hover {
    background: #2C3646;
}

QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
    width: 0px;
}

/* 滚动区透明，透出主题底色/自定义背景，避免 viewport 默认白底 */
QScrollArea, QScrollArea > QWidget > QWidget {
    background-color: transparent;
    border: none;
}

/* Claude 护盾标签页 */
QWidget#ClaudeTabContents, QTabWidget#ClaudeTabs::pane {
    background-color: transparent;
    border: none;
}

QTabBar::tab {
    background-color: transparent;
    color: #8B95A7;
    border: 1px solid transparent;
    border-bottom: 2px solid transparent;
    padding: 8px 16px;
    margin-right: 4px;
}

QTabBar::tab:hover {
    color: #E6EAF0;
}

QTabBar::tab:selected {
    background-color: rgba(255, 255, 255, 0.05);
    color: #FFFFFF;
    border: 1px solid #1F2733;
    border-bottom: 2px solid @@ACCENT@@;
    border-top-left-radius: @@RADIUS_S@@px;
    border-top-right-radius: @@RADIUS_S@@px;
}

/* 通用状态徽章（新增，可选使用） */
QLabel.StatusSafe {
    color: #34D399;
    background-color: rgba(16, 185, 129, 0.10);
    border: 1px solid rgba(16, 185, 129, 0.35);
    border-radius: 999px;
    padding: 2px 10px;
    font-size: @@FONT_S@@px;
    font-weight: 600;
}

QLabel.StatusWarn {
    color: #FBBF24;
    background-color: rgba(245, 158, 11, 0.10);
    border: 1px solid rgba(245, 158, 11, 0.35);
    border-radius: 999px;
    padding: 2px 10px;
    font-size: @@FONT_S@@px;
    font-weight: 600;
}

QLabel.StatusDanger {
    color: #F87171;
    background-color: rgba(239, 68, 68, 0.10);
    border: 1px solid rgba(239, 68, 68, 0.35);
    border-radius: 999px;
    padding: 2px 10px;
    font-size: @@FONT_S@@px;
    font-weight: 600;
}

QToolTip {
    background-color: #161C26;
    color: #E6EAF0;
    border: 1px solid #2C3646;
    border-radius: 6px;
    padding: 5px 9px;
    font-size: @@FONT_S@@px;
}

/* 主题感知文字（内联样式只管字号/字重，颜色走这里，切换主题自动适配） */
QLabel.HeadingText { color: #F4F6F9; }
QLabel.BodyText { color: #D8DEE8; }
QLabel.MutedText { color: #8B95A7; }
QLabel.FaintText { color: #5C6779; }
QLabel#BannerText { color: #FCA5A5; }

QSlider::groove:horizontal {
    height: 4px;
    border-radius: 2px;
    background-color: #232C3B;
}
QSlider::handle:horizontal {
    width: 16px;
    height: 16px;
    margin: -6px 0;
    border-radius: @@RADIUS_S@@px;
    background-color: @@ACCENT@@;
    border: 1px solid @@ACCENT_BG@@;
}
QSlider::sub-page:horizontal {
    background-color: @@ACCENT@@;
    border-radius: 2px;
}

QMessageBox {
    background-color: #12161F;
}
QMessageBox QLabel {
    color: #E6EAF0;
}
"""



def _accent_triple(accent: str) -> tuple[str, str, str]:
    """校验强调色并返回 (主色, 按钮底色, 按下色)；非法值回退翠绿。"""
    for _name, main, bg, pressed in ACCENT_PRESETS:
        if str(accent).upper() == main:
            return main, bg, pressed
    return ACCENT_PRESETS[0][1], ACCENT_PRESETS[0][2], ACCENT_PRESETS[0][3]


def _render_qss(template: str, accent: str = DEFAULT_ACCENT,
                radius: int = 12, font_size: int = 13) -> str:
    """把强调色/圆角/字号参数填入 QSS 模板。"""
    main, bg, pressed = _accent_triple(accent)
    rgb = ", ".join(str(int(main[i:i + 2], 16)) for i in (1, 3, 5))
    radius = max(6, min(20, int(radius)))
    font_size = max(12, min(16, int(font_size)))
    check_icon = (Path(__file__).resolve().parents[2] / "assets" / "check.png").as_posix()
    return (template
            .replace("@@CHECK_ICON@@", check_icon)
            .replace("@@ACCENT_RGB@@", rgb)
            .replace("@@ACCENT_BG@@", bg)
            .replace("@@ACCENT_PRESSED@@", pressed)
            .replace("@@ACCENT@@", main)
            .replace("@@RADIUS_M@@", str(max(4, radius - 2)))
            .replace("@@RADIUS_S@@", str(max(4, radius - 4)))
            .replace("@@RADIUS@@", str(radius))
            .replace("@@FONT_BRAND@@", str(font_size + 4))
            .replace("@@FONT_XS@@", str(font_size - 2))
            .replace("@@FONT_S@@", str(font_size - 1))
            .replace("@@FONT@@", str(font_size)))


APP_STYLESHEET = _render_qss(_DARK_QSS_TEMPLATE)


def default_app_font() -> QFont:
    font = QFont("Microsoft YaHei UI", 10)
    font.setHintingPreference(QFont.HintingPreference.PreferFullHinting)
    return font


# ---------------------------------------------------------------------------
# 界面设置：主题（深/浅/跟随系统）、自定义背景、标题栏同色
# ---------------------------------------------------------------------------

THEME_MODES = ("dark", "light", "system")
CAPTION_COLORS = {"dark": "#0B0F17", "light": "#F5F7FA"}
DEFAULT_UI_SETTINGS = {
    "theme_mode": "dark", "background_image": "", "background_overlay": 55,
    "accent": DEFAULT_ACCENT, "skin_preset": "", "corner_radius": 12,
    "font_size": 13, "window_opacity": 100, "background_blur": 0,
    "close_behavior": "tray", "hotkey_enabled": True,
    "notify_on_trip": True, "notify_sound": False,
    "recheck_interval": 25, "auto_arm_on_start": False,
    "start_minimized": False,
    "launch_clash_on_start": True,
    "sync_locale_with_exit": False,
    "sync_locale_user_set": False,
    "auto_code_red_on_trip": True,
    "tray_breathing": True, "daily_tip": True,
    # 自动检查更新：开关默认开；清单地址双源可配置（GitHub 主源 + 镜像）；
    # update_last_check 为上次检查的 epoch 秒，update_ignored_version 为忽略的版本
    "update_auto_check": True,
    "update_manifest_urls": [
        "https://raw.githubusercontent.com/LikY0419/WinShield/main/update.json",
    ],
    "update_last_check": 0,
    "update_ignored_version": "",
}
CLOSE_BEHAVIORS = ("tray", "quit")
RECHECK_INTERVALS = (15, 25, 60)
_current_dark = True


def is_dark_theme() -> bool:
    """当前实际生效的是否为深色（供自绘控件取色）。"""
    return _current_dark


def ui_settings_path() -> Path:
    # theme.py 位于 winshield/ui/，项目根为上两级
    return Path(__file__).resolve().parents[2] / "data" / "ui_settings.json"


def _normalize_settings(raw: object) -> dict:
    settings = dict(DEFAULT_UI_SETTINGS)
    if isinstance(raw, dict):
        if raw.get("theme_mode") in THEME_MODES:
            settings["theme_mode"] = raw["theme_mode"]
        if isinstance(raw.get("background_image"), str):
            settings["background_image"] = raw["background_image"]
        try:
            settings["background_overlay"] = max(0, min(80, int(raw.get("background_overlay", 55))))
        except (TypeError, ValueError):
            pass
        settings["accent"] = _accent_triple(str(raw.get("accent", DEFAULT_ACCENT)))[0]
        if raw.get("skin_preset") in SKIN_PRESETS:
            settings["skin_preset"] = raw["skin_preset"]
        for field, low, high in (("corner_radius", 6, 20), ("font_size", 12, 16),
                                 ("window_opacity", 70, 100), ("background_blur", 0, 30)):
            try:
                settings[field] = max(low, min(high, int(raw.get(field, settings[field]))))
            except (TypeError, ValueError):
                pass
        if raw.get("close_behavior") in CLOSE_BEHAVIORS:
            settings["close_behavior"] = raw["close_behavior"]
        for field in ("hotkey_enabled", "notify_on_trip", "notify_sound",
                      "auto_arm_on_start", "start_minimized", "launch_clash_on_start", "auto_code_red_on_trip",
                      "tray_breathing", "daily_tip", "update_auto_check"):
            if isinstance(raw.get(field), bool):
                settings[field] = raw[field]
        # 旧版 v1.2.3 默认将 sync_locale_with_exit 置为 True 并随其他设置落盘；
        # 仅当存在显式用户授权标记 sync_locale_user_set=True 时才采纳布尔开关，否则安全迁移为关闭。
        explicit_locale = bool(raw.get("sync_locale_user_set") is True)
        settings["sync_locale_user_set"] = explicit_locale
        if explicit_locale and isinstance(raw.get("sync_locale_with_exit"), bool):
            settings["sync_locale_with_exit"] = raw["sync_locale_with_exit"]
        else:
            settings["sync_locale_with_exit"] = False
        try:
            interval = int(raw.get("recheck_interval", 25))
        except (TypeError, ValueError):
            interval = 25
        settings["recheck_interval"] = interval if interval in RECHECK_INTERVALS else 25
        # 更新清单地址：只保留 https、去重、最多 4 个；全非法时回退默认源
        urls = raw.get("update_manifest_urls")
        cleaned: list = []
        if isinstance(urls, list):
            for url in urls:
                if (isinstance(url, str) and url.strip().startswith("https://")
                        and url.strip() not in cleaned):
                    cleaned.append(url.strip())
        settings["update_manifest_urls"] = (
            cleaned[:4] if cleaned else list(DEFAULT_UI_SETTINGS["update_manifest_urls"]))
        try:
            settings["update_last_check"] = max(0, int(raw.get("update_last_check", 0)))
        except (TypeError, ValueError):
            settings["update_last_check"] = 0
        ignored = raw.get("update_ignored_version")
        settings["update_ignored_version"] = (
            ignored.strip()[:32] if isinstance(ignored, str) else "")
    else:
        settings["update_manifest_urls"] = list(DEFAULT_UI_SETTINGS["update_manifest_urls"])
    return settings


def load_ui_settings(path: Path | None = None) -> dict:
    """读取 data/ui_settings.json；缺失/损坏时返回默认值，绝不抛错。"""
    try:
        target = path or ui_settings_path()
        return _normalize_settings(json.loads(target.read_text(encoding="utf-8")))
    except Exception:
        return _normalize_settings(None)


def save_ui_settings(settings: dict, path: Path | None = None) -> bool:
    """保存界面设置；失败返回 False，不抛错。"""
    try:
        target = path or ui_settings_path()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(_normalize_settings(settings), ensure_ascii=False, indent=2),
                          encoding="utf-8")
        return True
    except Exception:
        return False


def system_prefers_light() -> bool:
    """读 Windows AppsUseLightTheme（1=浅色）；读不到默认深色。"""
    if sys.platform != "win32":
        return False
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        ) as key:
            value, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
        return int(value) == 1
    except Exception:
        return False


def resolve_theme_mode(mode: str) -> str:
    """把 dark/light/system 解析为实际生效的 dark 或 light。"""
    if mode == "light":
        return "light"
    if mode == "system":
        return "light" if system_prefers_light() else "dark"
    return "dark"


def _build_light_stylesheet(dark_qss: str = APP_STYLESHEET, accent: str = DEFAULT_ACCENT) -> str:
    """由深色 QSS 按颜色映射生成白色主题，保留全部选择器。"""
    mapping = [
        ("rgba(13, 17, 25, 0.90)", "rgba(238, 242, 246, 0.92)"),
        ("rgba(18, 22, 31, 0.88)", "rgba(255, 255, 255, 0.86)"),
        ("rgba(21, 27, 38, 0.94)", "rgba(255, 255, 255, 0.96)"),
        ("rgba(16, 20, 29, 0.88)", "rgba(255, 255, 255, 0.80)"),
        ("rgba(255, 255, 255, 0.04)", "rgba(15, 23, 42, 0.04)"),
        ("rgba(255, 255, 255, 0.05)", "rgba(15, 23, 42, 0.05)"),
        ("rgba(255, 255, 255, 0.06)", "rgba(15, 23, 42, 0.06)"),
        ("rgba(255, 255, 255, 0.07)", "rgba(15, 23, 42, 0.07)"),
        ("rgba(255, 255, 255, 0.08)", "rgba(15, 23, 42, 0.08)"),
        ("#0B0F17", "#F5F7FA"),
        ("#0D1119", "#EEF2F6"),
        ("#0E1219", "#FFFFFF"),
        ("#12161F", "#FFFFFF"),
        ("#141A24", "#FFFFFF"),
        ("#161C26", "#EEF2F6"),
        ("#171D28", "#E8EDF3"),
        ("#1C2432", "#E2E8F0"),
        ("#1F2733", "#E2E8F0"),
        ("#232C3B", "#D7DEE8"),
        ("#2C3646", "#C3CEDD"),
        ("#3A4557", "#94A3B8"),
        ("#1A212E", "#E8EDF3"),
        ("#F4F6F9", "#0F172A"),
        ("#E6EAF0", "#1E293B"),
        ("#D8DEE8", "#334155"),
        ("#C4CCD8", "#334155"),
        ("#8B95A7", "#64748B"),
        ("#5C6779", "#94A3B8"),
        ("#4B5568", "#94A3B8"),
        ("#34D399", "#047857"),
        ("#FBBF24", "#B45309"),
        ("#F87171", "#DC2626"),
        ("#FCA5A5", "#B91C1C"),
        ("#2A1215", "#FEF2F2"),
    ]
    qss = dark_qss
    accent = _accent_triple(accent)[0]
    for dark_hex, light_hex in mapping:
        qss = qss.replace(dark_hex, light_hex)
    # 深色主题里靠白色文字的选中/悬停态，浅色下改深石板（按钮白字保留）
    qss = qss.replace(f"border-left: 2px solid {accent};\n    color: #FFFFFF;",
                      f"border-left: 2px solid {accent};\n    color: #0F172A;")
    qss = qss.replace("background-color: rgba(15, 23, 42, 0.04);\n    color: #1E293B;",
                      "background-color: rgba(15, 23, 42, 0.04);\n    color: #0F172A;")
    qss = qss.replace("border-color: #C3CEDD;\n    color: #FFFFFF;",
                      "border-color: #C3CEDD;\n    color: #0F172A;")
    qss = qss.replace("selection-color: #FFFFFF;", "selection-color: #0F172A;")
    qss = qss.replace(f"border-bottom: 2px solid {accent};\n    border-top-left-radius",
                      f"border-bottom: 2px solid {accent};\n    color: #0F172A;\n    border-top-left-radius")
    qss = qss.replace("QTabBar::tab:selected {\n    background-color: rgba(15, 23, 42, 0.05);\n    color: #FFFFFF;",
                      "QTabBar::tab:selected {\n    background-color: rgba(15, 23, 42, 0.05);\n    color: #0F172A;")
    qss = qss.replace("background-color: rgba(239, 68, 68, 0.12);\\n    border-color: rgba(239, 68, 68, 0.55);\\n    color: #FFFFFF;",
                      "background-color: rgba(239, 68, 68, 0.12);\\n    border-color: rgba(239, 68, 68, 0.55);\\n    color: #B91C1C;")
    qss = qss.replace("background-color: rgba(239, 68, 68, 0.18);\\n    border: 1px solid rgba(239, 68, 68, 0.6);\\n    border-left: 2px solid #EF4444;\\n    color: #FFFFFF;",
                      "background-color: rgba(239, 68, 68, 0.18);\\n    border: 1px solid rgba(239, 68, 68, 0.6);\\n    border-left: 2px solid #EF4444;\\n    color: #991B1B;")
    return qss


LIGHT_STYLESHEET = _build_light_stylesheet()


def build_palette(dark: bool, accent: str = DEFAULT_ACCENT):
    """构建深/浅色 QPalette 作为 QSS 之外的底层配色兜底，防止任意未覆盖控件退回系统白底。"""
    from PySide6.QtGui import QColor, QPalette

    pal = QPalette()
    if dark:
        pal.setColor(QPalette.ColorRole.Window, QColor("#0B0E14"))
        pal.setColor(QPalette.ColorRole.WindowText, QColor("#E6EAF0"))
        pal.setColor(QPalette.ColorRole.Base, QColor("#10141D"))
        pal.setColor(QPalette.ColorRole.AlternateBase, QColor("#12161F"))
        pal.setColor(QPalette.ColorRole.ToolTipBase, QColor("#141A24"))
        pal.setColor(QPalette.ColorRole.ToolTipText, QColor("#E6EAF0"))
        pal.setColor(QPalette.ColorRole.Text, QColor("#D8DEE8"))
        pal.setColor(QPalette.ColorRole.Button, QColor("#161C26"))
        pal.setColor(QPalette.ColorRole.ButtonText, QColor("#C4CCD8"))
        pal.setColor(QPalette.ColorRole.Highlight, QColor(accent))
        pal.setColor(QPalette.ColorRole.HighlightedText, QColor("#FFFFFF"))
        pal.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Base, QColor("#11151E"))
        pal.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Text, QColor("#5C6779"))
        pal.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.ButtonText, QColor("#5C6779"))
    else:
        pal.setColor(QPalette.ColorRole.Window, QColor("#F3F6FA"))
        pal.setColor(QPalette.ColorRole.WindowText, QColor("#0F172A"))
        pal.setColor(QPalette.ColorRole.Base, QColor("#FFFFFF"))
        pal.setColor(QPalette.ColorRole.AlternateBase, QColor("#F8FAFC"))
        pal.setColor(QPalette.ColorRole.ToolTipBase, QColor("#FFFFFF"))
        pal.setColor(QPalette.ColorRole.ToolTipText, QColor("#0F172A"))
        pal.setColor(QPalette.ColorRole.Text, QColor("#1E293B"))
        pal.setColor(QPalette.ColorRole.Button, QColor("#FFFFFF"))
        pal.setColor(QPalette.ColorRole.ButtonText, QColor("#1E293B"))
        pal.setColor(QPalette.ColorRole.Highlight, QColor(accent))
        pal.setColor(QPalette.ColorRole.HighlightedText, QColor("#FFFFFF"))
        pal.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Base, QColor("#F1F5F9"))
        pal.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Text, QColor("#94A3B8"))
        pal.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.ButtonText, QColor("#94A3B8"))
    return pal


def stylesheet_for(mode: str, accent: str = DEFAULT_ACCENT,
                   radius: int = 12, font_size: int = 13) -> str:
    """按主题模式+外观参数返回 QSS，并记录当前实际深浅供自绘控件取色。"""
    global _current_dark
    resolved = resolve_theme_mode(mode)
    _current_dark = resolved == "dark"
    dark_qss = _render_qss(_DARK_QSS_TEMPLATE, accent, radius, font_size)
    return dark_qss if _current_dark else _build_light_stylesheet(dark_qss, accent)


def _colorref(hex_color: str) -> int:
    """#RRGGBB 转 Win32 COLORREF（0x00BBGGRR）。"""
    value = hex_color.lstrip("#")
    r, g, b = int(value[0:2], 16), int(value[2:4], 16), int(value[4:6], 16)
    return (b << 16) | (g << 8) | r


def apply_titlebar_theme(window, dark: bool, caption_hex: str) -> None:
    """让 Windows 标题栏与面板同色；非 Windows / 旧系统静默跳过。"""
    if sys.platform != "win32":
        return
    try:
        hwnd = int(window.winId())
        if not hwnd:
            return
        dwm = ctypes.windll.dwmapi
        # DWMWA_USE_IMMERSIVE_DARK_MODE：20 为现行值，旧版 Windows 10 用 19
        dark_value = ctypes.c_int(1 if dark else 0)
        if dwm.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(dark_value),
                                     ctypes.sizeof(dark_value)) != 0:
            dwm.DwmSetWindowAttribute(hwnd, 19, ctypes.byref(dark_value),
                                      ctypes.sizeof(dark_value))
        # DWMWA_CAPTION_COLOR / DWMWA_TEXT_COLOR（Windows 11+，旧系统忽略失败）
        caption = ctypes.c_uint(_colorref(caption_hex))
        dwm.DwmSetWindowAttribute(hwnd, 35, ctypes.byref(caption), ctypes.sizeof(caption))
        text = ctypes.c_uint(_colorref("#E6EAF0" if dark else "#1E293B"))
        dwm.DwmSetWindowAttribute(hwnd, 36, ctypes.byref(text), ctypes.sizeof(text))
    except Exception:
        pass


# ---------------------------------------------------------------------------
# 好玩类：每日安全贴士与守护统计（纯逻辑，便于抽测）
# ---------------------------------------------------------------------------

DAILY_TIPS = (
    "固定出口先看实测回显，节点标签写得再好也不算数。",
    "DNS 解析器突然变成国内运营商时，先停下来查分流规则。",
    "重要账号开启双重验证，验证码不要转发给任何人。",
    "系统与浏览器保持更新，很多入侵都利用已知漏洞。",
    "Claude 等重要服务尽量固定同一出口，频繁跳地区易触发风控。",
    "代理掉线时宁可断网，也不要让流量悄悄直连出去。",
    "密码管理器生成长随机密码，每个站点不要重复使用。",
    "看到出口 IP 漂移先熔断排查，不要急着重新布防。",
    "WebRTC 可能绕过代理泄露真实 IP，净室浏览器应禁用非代理 UDP。",
    "IPv6 也是一条出口通道，确认它没有绕过固定出口。",
    "订阅更新后复检专用入口和固定节点，规则可能被覆盖。",
    "陌生链接先看域名拼写，仿冒登录页最爱改一个字母。",
    "下载软件认准官网或官方商店，捆绑安装器风险高。",
    "防火墙规则要可回滚，改之前先留好恢复脚本。",
    "时区、语言与出口地区不一致，也会成为环境指纹。",
    "公共 Wi-Fi 下避免登录重要账号，必要时用可信代理。",
    "剪贴板里不要久留密码和验证码，用完及时清空。",
    "定期检查开机启动项，陌生驻留程序要查清来源。",
    "开放端口越少越好，不用的监听服务及时关闭。",
    "备份重要文件并偶尔验证能恢复，备份不验证等于没备份。",
    "管理员权限只给可信程序，日常使用标准账户更稳妥。",
    "收到「账号异常」邮件先去官网核对，不要点邮件里的链接。",
    "出口地区与 DNS 地区一致，环境看起来才自然。",
    "换节点或换订阅后，重新做一次出口与 DNS 双回显核验。",
    "浏览器扩展权限要克制，能读全部网页的扩展风险最高。",
    "远程桌面不用时关闭，开启时务必使用强密码与 NLA。",
    "重要操作前确认当前出口 IP，别在错误网络里登录。",
    "日志里出现熔断记录要看原因，同因反复出现说明配置有问题。",
    "给设备设锁屏密码，离开座位随手锁定屏幕。",
    "安全感来自可验证的状态，而不是图标一直是绿色。",
)


def tip_for_date(day, offset: int = 0) -> str:
    """按日期确定性选取贴士：同日不变，offset 供「换一条」轮换。"""
    return DAILY_TIPS[(day.toordinal() + int(offset)) % len(DAILY_TIPS)]


DEFAULT_GUARD_STATS = {
    "armed_seconds": 0.0, "trip_count": 0, "drift_count": 0,
    "armed_since": None,
}


def _legacy_frozen_guard_stats_path() -> Path:
    return Path(__file__).resolve().parents[2] / "data" / "guard_stats.json"


def guard_stats_path() -> Path:
    """返回与 IsolationPanel / 容器门禁一致的 guard_stats.json 路径（冻结态为 %LOCALAPPDATA%\\WinShield\\data）。"""
    return get_data_dir() / "guard_stats.json"


def _normalize_guard_stats(raw: object) -> dict:
    stats = dict(DEFAULT_GUARD_STATS)
    if isinstance(raw, dict):
        try:
            stats["armed_seconds"] = max(0.0, float(raw.get("armed_seconds", 0.0)))
        except (TypeError, ValueError):
            pass
        for field in ("trip_count", "drift_count"):
            try:
                stats[field] = max(0, int(raw.get(field, 0)))
            except (TypeError, ValueError):
                pass
        since = raw.get("armed_since")
        try:
            since = float(since) if since is not None else None
        except (TypeError, ValueError):
            since = None
        stats["armed_since"] = since if since and since > 0 else None
    return stats


def load_guard_stats(path: Path | None = None) -> dict:
    """读取守护统计；缺失/损坏返回默认值，绝不抛错。冻结态首次迁移旧安装目录累计统计（绝不继承旧 armed_since）。"""
    try:
        target = path or guard_stats_path()
        if target.is_file():
            return _normalize_guard_stats(json.loads(target.read_text(encoding="utf-8-sig")))
        if path is None and getattr(sys, "frozen", False):
            legacy = _legacy_frozen_guard_stats_path()
            if legacy != target and legacy.is_file():
                migrated = _normalize_guard_stats(json.loads(legacy.read_text(encoding="utf-8-sig")))
                migrated["armed_since"] = None
                return migrated
        return dict(DEFAULT_GUARD_STATS)
    except Exception:
        return dict(DEFAULT_GUARD_STATS)


def save_guard_stats(stats: dict, path: Path | None = None) -> bool:
    """原子保存守护统计（先写同目录临时文件再 os.replace，防心跳守护读到半截文件）；失败返回 False，不抛错。"""
    tmp_path: Path | None = None
    try:
        target = path or guard_stats_path()
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(_normalize_guard_stats(stats), ensure_ascii=False, indent=2)
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise
        for attempt in range(3):
            try:
                os.replace(tmp_path, target)
                tmp_path = None
                return True
            except PermissionError:
                if attempt == 2:
                    raise
                time.sleep(0.02)
        return False
    except Exception:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except Exception:
                pass
        return False


def clear_legacy_frozen_armed_since() -> None:
    """冻结态启动时若旧安装目录残留带 armed_since 的 guard_stats.json，顺手清空其 armed_since。"""
    if not getattr(sys, "frozen", False):
        return
    try:
        target = guard_stats_path()
        legacy = _legacy_frozen_guard_stats_path()
        if legacy == target or not legacy.is_file():
            return
        data = _normalize_guard_stats(json.loads(legacy.read_text(encoding="utf-8-sig")))
        if data.get("armed_since"):
            data["armed_since"] = None
            save_guard_stats(data, path=legacy)
    except Exception:
        pass


def format_guard_duration(seconds: float) -> str:
    total = max(0, int(seconds))
    if total < 60:
        return f"{total} 秒"
    if total < 3600:
        return f"{total // 60} 分钟"
    if total < 86400:
        return f"{total // 3600} 小时 {total % 3600 // 60} 分钟"
    return f"{total // 86400} 天 {total % 86400 // 3600} 小时"
