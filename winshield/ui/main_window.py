"""
神盾 WinShield 主窗口与 Windows 系统托盘守护
"""

from __future__ import annotations
from dataclasses import replace
from datetime import date
import math
import os
import time
from pathlib import Path
import sys
from typing import List, Optional

import psutil
from PySide6.QtCore import Qt, QThread, QTimer, Signal
from PySide6.QtGui import QAction, QCloseEvent, QColor, QImageReader, QLinearGradient, QPainter, QPixmap
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QProgressDialog,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QSlider,
    QSpinBox,
    QStackedWidget,
    QSystemTrayIcon,
    QTableWidget,
    QVBoxLayout,
    QWidget,
)

from winshield import __app_name__, __version__
from winshield.guards.claude_guard import GuardService, GuardStatus, lock_only_blocked, split_only_blocked
from winshield.guards.claude_policy import is_egress_drift_reason, is_probe_jitter_reason
from winshield.guards.clipboard_guard import ClipboardGuardService
from winshield.guards.code_red import CodeRedController, CodeRedMode
from winshield.instance_guard import default_installed_exe, detect_installed_version
from winshield.models import (
    AiAuditItem,
    ClipboardEvent,
    ConnectionEntry,
    Finding,
    LanDevice,
    PortEntry,
    RiskLevel,
    SmartScanReport,
    StartupEntry,
)
from winshield.scanners.ai_dev_safety import scan_ai_and_dev_safety, trust_current_mcp_baseline
from winshield.scanners.network_doors import (
    block_executable_in_firewall,
    scan_lan_devices,
    scan_open_doors_and_connections,
    unblock_winshield_firewall_rules,
)
from winshield.scanners.orchestrator import run_full_smart_check
from winshield.ui.claude_page import ClaudePage
from winshield.ui.theme import (
    ACCENT_PRESETS,
    CAPTION_COLORS,
    SKIN_PRESETS,
    apply_titlebar_theme,
    build_palette,
    create_shield_icon,
    clear_legacy_frozen_armed_since,
    format_guard_duration,
    load_guard_stats,
    load_ui_settings,
    save_guard_stats,
    tip_for_date,
    resolve_theme_mode,
    save_ui_settings,
    stylesheet_for,
)
from winshield.ui.widgets import ClickableMetricCard, ScoreRingWidget, make_risk_item, make_table_item
from winshield import updater
from winshield.locale_sync import LocaleSyncCoordinator
from winshield.utils import get_data_dir, get_project_root, open_windows_setting, run_elevated_wait


CLAUDE_WORKSPACE = 8
SETTINGS_WORKSPACE = 9


class NetworkActionWorker(QThread):
    result = Signal(bool, str)

    def __init__(self, operation, parent):
        super().__init__(parent)
        self.operation = operation

    def run(self) -> None:
        try:
            ok, message = self.operation()
        except Exception as exc:  # 必须回传结果，否则安全退出等流程会卡在进行中状态
            ok, message = False, str(exc) or type(exc).__name__
        self.result.emit(ok, message)


class UpdateCheckWorker(QThread):
    """后台检查更新：结果 (info_or_None, error_message, manual)。"""
    result = Signal(object, str, bool)

    def __init__(self, urls, ignored_version: str, manual: bool, parent):
        super().__init__(parent)
        self._urls = list(urls)
        self._ignored = ignored_version
        self._manual = manual

    def run(self) -> None:
        try:
            info = updater.check_for_update(
                __version__, self._urls,
                ignored_version=self._ignored, manual=self._manual)
            self.result.emit(info, "", self._manual)
        except updater.NoUpdateAvailable:
            self.result.emit(None, "", self._manual)
        except Exception as exc:  # 自动检查失败静默，手动检查才提示
            error = str(exc) or type(exc).__name__
            updater.log_update_diagnostic(error)
            self.result.emit(None, error, self._manual)


class UpdateDownloadWorker(QThread):
    """后台下载并校验更新安装包：progress(已下, 总量或-1)，result(路径或空, 错误)。"""
    progress = Signal(int, int)
    result = Signal(str, str)

    def __init__(self, info, parent):
        super().__init__(parent)
        self._info = info

    def run(self) -> None:
        try:
            path = updater.download_update(
                self._info, updater.default_update_dir(),
                progress=lambda done, total: self.progress.emit(done, total or -1))
            self.result.emit(str(path), "")
        except Exception as exc:
            error = str(exc) or type(exc).__name__
            updater.log_update_diagnostic(error)
            self.result.emit("", error)


def trip_alert_copy(message: str, *, auto_code_red: bool) -> tuple[str, str]:
    """根据熔断原因区分「出口漂移」与「探针抖动达阈值」，生成清晰弹窗标题与正文。"""
    iso = (
        "已自动断网隔离（防火墙锁定，右下角网线图标不会断，这是正常的）"
        if auto_code_red
        else "未自动断网隔离（自动红色警戒已关闭），请手动确认网络状态"
    )
    if is_egress_drift_reason(message):
        title = "Claude 护盾已熔断 · 出口漂移"
        category = "原因分类：出口漂移（检测到公网出口与锁定值不一致，已按安全底线立即熔断）"
    elif is_probe_jitter_reason(message):
        title = "Claude 护盾已熔断 · 探针持续异常"
        category = "原因分类：探针抖动（出口探针连续连接失败已达 fail-closed 阈值，未确认出口 IP 漂移）"
    else:
        title = "Claude 护盾已熔断"
        category = ""
    parts = [part for part in (category, message, f"隔离状态：{iso}") if part]
    return title, "\n\n".join(parts)


class FullScanWorker(QThread):
    progress = Signal(int, str)
    finished_report = Signal(object)

    def run(self) -> None:
        report = run_full_smart_check(on_progress=lambda p, m: self.progress.emit(p, m))
        self.finished_report.emit(report)


class QuickNetworkWorker(QThread):
    finished_net = Signal(object, object)

    def run(self) -> None:
        ports, conns, _ = scan_open_doors_and_connections()
        self.finished_net.emit(ports, conns)


class QuickLanWorker(QThread):
    finished_lan = Signal(object)

    def run(self) -> None:
        devs, _ = scan_lan_devices()
        self.finished_lan.emit(devs)


def _setup_standard_table(table: QTableWidget, headers: List[str]) -> None:
    table.setColumnCount(len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.setAlternatingRowColors(True)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.verticalHeader().setVisible(False)
    table.verticalHeader().setDefaultSectionSize(34)
    hh = table.horizontalHeader()
    hh.setStretchLastSection(True)
    hh.setHighlightSections(False)



class _BackgroundRoot(QWidget):
    """主窗口根容器：背景优先级 自定义图片 > 内置皮肤渐变 > 主题纯色，均叠遮罩。"""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._pixmap = QPixmap()
        self._overlay = 55
        self._dark = True
        self._skin_preset = ""
        self._blur = 0

    def set_background(self, image_path: str, overlay: int, dark: bool,
                       skin_preset: str = "", blur: int = 0) -> None:
        self._overlay = max(0, min(80, int(overlay)))
        self._dark = dark
        self._skin_preset = skin_preset if skin_preset in SKIN_PRESETS else ""
        self._blur = max(0, min(30, int(blur)))
        pixmap = QPixmap(image_path) if image_path else QPixmap()
        if not pixmap.isNull() and self._blur > 0:
            # 预模糊缓存：先缩小再由 paintEvent 平滑放大，避免逐帧高斯模糊卡顿
            factor = 1 + self._blur // 2
            pixmap = pixmap.scaled(
                max(1, pixmap.width() // factor), max(1, pixmap.height() // factor),
                Qt.AspectRatioMode.IgnoreAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
        self._pixmap = pixmap
        self.update()

    def paintEvent(self, _event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.fillRect(self.rect(), QColor("#0B0F17" if self._dark else "#F5F7FA"))
        has_background = False
        if not self._pixmap.isNull():
            # cover：等比放大铺满后居中裁剪，不拉伸变形
            scaled = self._pixmap.scaled(
                self.size(),
                Qt.AspectRatioMode.KeepAspectRatioByExpanding,
                Qt.TransformationMode.SmoothTransformation,
            )
            x = (self.width() - scaled.width()) // 2
            y = (self.height() - scaled.height()) // 2
            painter.drawPixmap(x, y, scaled)
            has_background = True
        elif self._skin_preset:
            gradient = QLinearGradient(0, 0, self.width(), self.height())
            for pos, color in SKIN_PRESETS[self._skin_preset]["stops"]:
                gradient.setColorAt(pos, QColor(color))
            painter.fillRect(self.rect(), gradient)
            has_background = True
        if has_background:
            shade = QColor(0, 0, 0) if self._dark else QColor(255, 255, 255)
            shade.setAlpha(int(self._overlay / 100 * 255))
            painter.fillRect(self.rect(), shade)
        painter.end()


_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
_RUN_VALUE = "WinShield"


def _autostart_command() -> str:
    """开机自启命令：pythonw.exe（无则 sys.executable）+ 项目根 main.py。"""
    exe = Path(sys.executable)
    if getattr(sys, "frozen", False):
        return f'"{exe}"'
    pythonw = exe.with_name("pythonw.exe")
    runner = pythonw if pythonw.exists() else exe
    main_py = Path(__file__).resolve().parents[2] / "main.py"
    return f'"{runner}" "{main_py}"'


def _read_autostart() -> bool:
    if sys.platform != "win32":
        return False
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_KEY) as key:
            value, _ = winreg.QueryValueEx(key, _RUN_VALUE)
        return bool(value)
    except Exception:
        return False


def _write_autostart(enabled: bool) -> None:
    """写/删 HKCU Run 自启项；失败抛 OSError 由调用方提示。"""
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
        if enabled:
            winreg.SetValueEx(key, _RUN_VALUE, 0, winreg.REG_SZ, _autostart_command())
        else:
            try:
                winreg.DeleteValue(key, _RUN_VALUE)
            except FileNotFoundError:
                pass


class MainWindow(QMainWindow):
    def __init__(self, *, smoke: bool = False, opening_deployment: bool = False) -> None:
        super().__init__()
        self._installed_version: str = "" if smoke else detect_installed_version()
        self._version_mismatch: bool = bool(
            self._installed_version and self._installed_version != __version__
        )
        if self._version_mismatch:
            self.setWindowTitle(
                f"{__app_name__} · 运行中 v{__version__}（已安装 v{self._installed_version} · 版本不一致！）"
            )
        else:
            self.setWindowTitle(f"{__app_name__} v{__version__} — AI 固定出口护盾 · Windows 安全中心")
        self.resize(1240, 800)
        self.setMinimumSize(1040, 680)

        self.code_red = CodeRedController(smoke=smoke)
        self.claude_status = GuardStatus()
        self.claude_guard = None if smoke else GuardService(get_data_dir(), self)
        self._locale_sync = LocaleSyncCoordinator(get_data_dir())
        self._locale_synced_target: tuple[str, str] | None = None
        self._network_action = None
        self.clipboard_guard = ClipboardGuardService(self)
        self.clipboard_guard.alert_triggered.connect(self._on_clipboard_event)

        self.current_report: Optional[SmartScanReport] = None
        self._scan_worker: Optional[FullScanWorker] = None
        self._net_worker: Optional[QuickNetworkWorker] = None
        self._lan_worker: Optional[QuickLanWorker] = None
        self._force_quit: bool = False
        self._safe_exit_in_progress: bool = False
        self._update_check_worker: Optional[UpdateCheckWorker] = None
        self._update_download_worker: Optional[UpdateDownloadWorker] = None
        self._update_launch_worker: Optional[NetworkActionWorker] = None
        self._update_diagnostic = ""
        self._update_progress: Optional[QProgressDialog] = None
        self._claude_busy: bool = False
        self._tray_notified_once: bool = False
        self._smoke = smoke
        self._hotkey_registered: bool = False
        self._hotkey_status: str = ""
        self._notify_last: dict[str, float] = {}
        self._was_tripped: bool = False
        self._auto_arm_pending: bool = bool(
            not smoke and load_ui_settings().get("auto_arm_on_start"))
        if opening_deployment and self._auto_arm_pending:
            from winshield.deploy import STAGES
            from winshield.deploy_journal import Journal

            try:
                deployment = Journal(get_data_dir() / "deploy_snapshot.json", STAGES)
                self._auto_arm_pending = bool(deployment.data and deployment.next is None
                                              and not deployment.data.get("rolling_back"))
            except (OSError, ValueError, RuntimeError):
                self._auto_arm_pending = False

        # 缓存各类数据用于搜索过滤
        self._findings: List[Finding] = []
        self._ai_items: List[AiAuditItem] = []
        self._ports: List[PortEntry] = []
        self._conns: List[ConnectionEntry] = []
        self._startups: List[StartupEntry] = []
        self._lan_devs: List[LanDevice] = []

        self._ui_settings = load_ui_settings()
        self._guard_stats = load_guard_stats()
        self._guard_stats_synced: bool = True
        # 上次进程遗留的 armed_since 无法确认结束时间，丢弃不计入时长并立即落盘清空（L-1）
        if self._guard_stats.get("armed_since"):
            self._guard_stats["armed_since"] = None
            if not self._smoke:
                self._guard_stats_synced = save_guard_stats(self._guard_stats)
        if not self._smoke:
            clear_legacy_frozen_armed_since()
        self._stats_was_armed: bool = False
        self._tip_offset: int = 0
        self._breath_phase: float = 0.0
        self._breath_icons: list = []
        self._live_conn_timer = QTimer(self)
        self._live_conn_timer.setInterval(6000)
        self._live_conn_timer.timeout.connect(self._refresh_network_only)

        self._breath_timer = QTimer(self)
        self._breath_timer.setInterval(80)
        self._breath_timer.timeout.connect(self._on_breath_tick)
        self._stats_timer = QTimer(self)
        self._stats_timer.setInterval(60000)
        self._stats_timer.timeout.connect(self._checkpoint_guard_stats)
        self._stats_timer.start()
        # 滑杆防抖：拖动中只更新数值，停顿 150ms 后再全窗应用+保存，避免跟不上鼠标
        self._slider_apply_timer = QTimer(self)
        self._slider_apply_timer.setSingleShot(True)
        self._slider_apply_timer.setInterval(150)
        self._slider_apply_timer.timeout.connect(
            lambda: self._apply_ui_settings(save=True))

        self._build_ui()
        self._apply_ui_settings()
        self._setup_tray()
        self._sync_code_red_visuals()
        if self.claude_guard:
            self.claude_page.isolation_panel.set_relay_port(self.claude_guard.gate.relay.port)
            self.claude_page.command.connect(self.claude_guard.request)
            self.claude_guard.worker.result.connect(self._on_claude_status)
            self.claude_guard.worker.event.connect(self._on_claude_event)
            self.claude_guard.worker.busy.connect(self._on_claude_busy)
            self.claude_guard.worker.deployed.connect(self.claude_page.update_deployment)
            self.claude_guard.watch.tripped.connect(self._on_watch_trip)
            self.claude_guard.start()

        self._recheck_timer = QTimer(self)
        self._recheck_timer.timeout.connect(self._on_recheck_timer)
        self._apply_recheck_interval()
        if self._ui_settings.get("hotkey_enabled", True):
            self._register_hotkey()
        self._sync_hotkey_label()

        # 启动后自动开始首次全量智能体检
        QTimer.singleShot(250, self.start_full_scan)
        # 启动约 30 秒后后台检查更新（smoke 不查；24 小时节流在方法内判断）
        if not smoke:
            QTimer.singleShot(30_000, lambda: self._start_update_check(manual=False))

    # ------------------------------------------------------------------
    # UI 构建
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        root = _BackgroundRoot()
        root.setObjectName("RootContainer")
        self._root = root
        self.setCentralWidget(root)

        outer_v = QVBoxLayout(root)
        outer_v.setContentsMargins(0, 0, 0, 0)
        outer_v.setSpacing(0)

        # 顶部全局红色警戒通告栏（仅在激活红色警戒时显示）
        self.banner_code_red = QFrame()
        self.banner_code_red.setObjectName("CodeRedBanner")
        banner_h = QHBoxLayout(self.banner_code_red)
        banner_h.setContentsMargins(20, 10, 20, 10)
        self.lbl_banner_text = QLabel("【红色警戒生效中】本机网络已被紧急隔离锁定！")
        self.lbl_banner_text.setObjectName("BannerText")
        self.lbl_banner_text.setStyleSheet("font-weight: 700; font-size: 13px;")
        btn_banner_restore = QPushButton("立即解除红色警戒 · 恢复正常网络")
        btn_banner_restore.setProperty("class", "SafeRestoreBtn")
        btn_banner_restore.clicked.connect(self._handle_code_red_restore)
        banner_h.addWidget(self.lbl_banner_text)
        banner_h.addStretch()
        banner_h.addWidget(btn_banner_restore)
        self.banner_code_red.setVisible(False)
        outer_v.addWidget(self.banner_code_red)

        # 顶部版本不一致红色告警条（当运行版本与已安装版本不一致时标红显示）
        self.banner_version_mismatch = QFrame()
        self.banner_version_mismatch.setObjectName("VersionMismatchBanner")
        self.banner_version_mismatch.setStyleSheet(
            "#VersionMismatchBanner { background-color: #991B1B; border-bottom: 1px solid #EF4444; }"
        )
        vm_h = QHBoxLayout(self.banner_version_mismatch)
        vm_h.setContentsMargins(20, 8, 20, 8)
        self.lbl_version_mismatch = QLabel(
            f"【版本不一致】当前运行 v{__version__}（PID {os.getpid()}），"
            f"但本机已安装 v{self._installed_version}！请重启切换到已安装版本。"
        )
        self.lbl_version_mismatch.setStyleSheet("color: #FFFFFF; font-weight: 700; font-size: 13px;")
        btn_switch_installed = QPushButton("重启到已安装版本")
        btn_switch_installed.setProperty("class", "SafeRestoreBtn")
        btn_switch_installed.clicked.connect(lambda: self.restart_application(prefer_installed=True))
        vm_h.addWidget(self.lbl_version_mismatch, 1)
        vm_h.addWidget(btn_switch_installed)
        self.banner_version_mismatch.setVisible(self._version_mismatch)
        outer_v.addWidget(self.banner_version_mismatch)

        body_h = QHBoxLayout()
        body_h.setContentsMargins(0, 0, 0, 0)
        body_h.setSpacing(0)
        outer_v.addLayout(body_h, 1)

        # 左侧导航栏
        sidebar = self._build_sidebar()
        body_h.addWidget(sidebar)

        # 右侧多工作区堆栈
        self.stack = QStackedWidget()
        body_h.addWidget(self.stack, 1)

        self.stack.addWidget(self._build_page_smart_check())    # 0
        self.stack.addWidget(self._build_page_ai_safety())      # 1
        self.stack.addWidget(self._build_page_open_doors())     # 2
        self.stack.addWidget(self._build_page_connections())    # 3
        self.stack.addWidget(self._build_page_clipboard())      # 4
        self.stack.addWidget(self._build_page_startup())        # 5
        self.stack.addWidget(self._build_page_lan_devices())    # 6
        self.stack.addWidget(self._build_page_code_red())       # 7
        self.claude_page = ClaudePage()
        self.claude_page.deployment_requested.connect(self.open_deployment)
        self.stack.addWidget(self.claude_page)                    # 8
        self.stack.addWidget(self._build_page_settings())         # 9

        self.switch_workspace(CLAUDE_WORKSPACE)

    def open_deployment(self, *, preserve_startup_arm: bool = False) -> None:
        from winshield.ui.deploy_dialog import DeployDialog

        if not preserve_startup_arm:
            self._auto_arm_pending = False
        existing = getattr(self, "deployment_dialog", None)
        if existing is not None:
            if existing.isMinimized():
                existing.showNormal()
            existing.raise_()
            existing.activateWindow()
            return
        dialog = DeployDialog(self, restart_callback=self.restart_application)
        self.deployment_dialog = dialog
        if self.claude_guard:
            dialog.request.connect(self.claude_guard.request)
            self.claude_guard.worker.deployed.connect(dialog.render)
        def dispose() -> None:
            self.deployment_dialog = None
            dialog.deleteLater()
        dialog.finished.connect(dispose)
        dialog.open()
        dialog.raise_()
        dialog.activateWindow()
        if self.claude_guard:
            dialog.initialize()

    def _build_sidebar(self) -> QFrame:
        sb = QFrame()
        sb.setObjectName("Sidebar")
        sb.setFixedWidth(232)

        lay = QVBoxLayout(sb)
        lay.setContentsMargins(14, 18, 14, 16)
        lay.setSpacing(5)

        # 品牌头部
        brand_box = QVBoxLayout()
        brand_box.setSpacing(2)
        lbl_title = QLabel("神盾 WinShield")
        lbl_title.setObjectName("BrandTitle")
        lbl_sub = QLabel("Windows 安全体检与 AI 护盾")
        lbl_sub.setObjectName("BrandSub")
        brand_box.addWidget(lbl_title)
        brand_box.addWidget(lbl_sub)
        lay.addLayout(brand_box)
        lay.addSpacing(10)

        self.nav_buttons: dict[int, QPushButton] = {}

        def add_section(sec_title: str) -> None:
            lbl = QLabel(sec_title)
            lbl.setObjectName("NavSectionTitle")
            lay.addWidget(lbl)

        def add_nav(text: str, idx: int, is_code_red: bool = False) -> None:
            btn = QPushButton(text)
            if is_code_red:
                btn.setObjectName("NavCodeRedBtn")
            else:
                btn.setProperty("class", "NavBtn")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _=False, i=idx: self.switch_workspace(i))
            lay.addWidget(btn)
            self.nav_buttons[idx] = btn

        add_section("总览与智能审计")
        add_nav("AI 固定出口护盾", CLAUDE_WORKSPACE)
        add_nav("智能体检总览", 0)
        add_nav("AI 与开发护盾", 1)

        add_section("网络可见性")
        add_nav("开放端口 (Doors)", 2)
        add_nav("实时外部连接", 3)
        add_nav("局域网同网设备", 6)

        add_section("实时主动防御")
        add_nav("剪贴板防劫持", 4)
        add_nav("启动项与反窃密", 5)

        lay.addStretch()

        # 底部常驻状态提示 + 红色警戒入口
        self.lbl_guard_pill = QLabel("● 剪贴板护盾已开启")
        self.lbl_guard_pill.setStyleSheet(
            "color: #10B981; background-color: rgba(16, 185, 129, 0.12); border: 1px solid rgba(16, 185, 129, 0.45); "
            "border-radius: 7px; padding: 6px 10px; font-size: 11px; font-weight: 600;"
        )
        lay.addWidget(self.lbl_guard_pill)
        lay.addSpacing(4)

        add_nav("设置", SETTINGS_WORKSPACE)
        add_nav("红色警戒 (断网)", 7, is_code_red=True)

        btn_quit = QPushButton("彻底退出程序")
        btn_quit.setProperty("class", "SecondaryBtn")
        btn_quit.setStyleSheet("font-size: 11px; padding: 5px 10px;")
        btn_quit.clicked.connect(self.quit_completely)
        lay.addWidget(btn_quit)

        return sb


    # ------------------------------------------------------------------
    # 工作区 9: 设置（开机自启 / 主题 / 自定义皮肤背景）
    # ------------------------------------------------------------------
    def _build_page_settings(self) -> QWidget:
        page = QWidget()
        outer = QVBoxLayout(page)
        outer.setContentsMargins(22, 18, 22, 18)
        outer.setSpacing(12)

        lbl_t = QLabel("设置")
        lbl_t.setProperty("class", "HeadingText")
        lbl_t.setStyleSheet("font-size: 17px; font-weight: 700;")
        outer.addWidget(lbl_t)
        lbl_d = QLabel("开机自启、页面主题与自定义皮肤背景，修改即时生效并自动保存。")
        lbl_d.setProperty("class", "MutedText")
        lbl_d.setStyleSheet("font-size: 12px;")
        outer.addWidget(lbl_d)

        scroll = QScrollArea()
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidgetResizable(True)
        scroll.viewport().setAutoFillBackground(False)  # 透出自定义背景
        content = QWidget()
        content.setAutoFillBackground(False)
        lay = QVBoxLayout(content)
        lay.setContentsMargins(0, 4, 4, 4)
        lay.setSpacing(12)
        scroll.setWidget(content)
        outer.addWidget(scroll, 1)

        def card(title: str) -> QVBoxLayout:
            frame = QFrame()
            frame.setProperty("class", "Card")
            box = QVBoxLayout(frame)
            box.setContentsMargins(16, 13, 16, 13)
            box.setSpacing(9)
            head = QLabel(title)
            head.setProperty("class", "HeadingText")
            head.setStyleSheet("font-size: 14px; font-weight: 700;")
            box.addWidget(head)
            lay.addWidget(frame)
            return box

        def muted(text: str) -> QLabel:
            lbl = QLabel(text)
            lbl.setWordWrap(True)
            lbl.setProperty("class", "MutedText")
            lbl.setStyleSheet("font-size: 12px;")
            return lbl

        # 开机自启
        box = card("开机自启")
        self.chk_autostart = QCheckBox("开机时自动启动神盾 WinShield")
        if sys.platform != "win32":
            self.chk_autostart.setEnabled(False)
            box.addWidget(self.chk_autostart)
            box.addWidget(muted("当前平台不支持开机自启设置（仅 Windows）。"))
        else:
            self.chk_autostart.setChecked(_read_autostart())
            self.chk_autostart.toggled.connect(self._on_autostart_toggled)
            box.addWidget(self.chk_autostart)
            box.addWidget(muted("写入当前用户注册表 Run 项，登录 Windows 后以无控制台方式启动。"))

        # 页面主题
        box = card("页面主题")
        self._theme_radios: dict[str, QRadioButton] = {}
        group = QButtonGroup(self)
        for mode, text in (("dark", "黑色（深色）"), ("light", "白色（浅色）"), ("system", "跟随系统")):
            radio = QRadioButton(text)
            radio.setChecked(self._ui_settings["theme_mode"] == mode)
            radio.toggled.connect(lambda checked, m=mode: checked and self._on_theme_mode_changed(m))
            group.addButton(radio)
            self._theme_radios[mode] = radio
            box.addWidget(radio)
        box.addWidget(muted("标题栏颜色会随主题与面板保持一致；跟随系统读取 Windows 应用主题设置。"))

        # 外观：强调色 / 内置皮肤 / 圆角 / 字号 / 透明度 / 背景模糊
        box = card("外观")
        lbl_accent = QLabel("强调色")
        lbl_accent.setProperty("class", "BodyText")
        box.addWidget(lbl_accent)
        accent_row = QHBoxLayout()
        accent_row.setSpacing(8)
        self._accent_buttons: dict[str, QPushButton] = {}
        accent_group = QButtonGroup(self)
        for name, hex_color, _bg, _pressed in ACCENT_PRESETS:
            btn = QPushButton(name)
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setStyleSheet(
                f"QPushButton {{ background-color: {hex_color}; color: #FFFFFF; font-weight: 600;"
                "border: 2px solid transparent; border-radius: 8px; padding: 6px 12px; }"
                "QPushButton:checked { border: 2px solid #FFFFFF; }"
            )
            btn.setChecked(self._ui_settings.get("accent") == hex_color)
            btn.toggled.connect(
                lambda checked, c=hex_color: checked and self._on_accent_changed(c))
            accent_group.addButton(btn)
            self._accent_buttons[hex_color] = btn
            accent_row.addWidget(btn)
        accent_row.addStretch()
        box.addLayout(accent_row)
        box.addWidget(muted("强调色只影响按钮、选中态、滑杆等装饰；安全绿/警告黄/危险红等状态色保持不变。"))

        lbl_skin = QLabel("内置皮肤包")
        lbl_skin.setProperty("class", "BodyText")
        box.addWidget(lbl_skin)
        skin_row = QHBoxLayout()
        skin_row.setSpacing(8)
        self._skin_buttons: dict[str, QPushButton] = {}
        skin_group = QButtonGroup(self)
        skin_options = [("", "无", None)] + [
            (key, preset["label"], preset["stops"]) for key, preset in SKIN_PRESETS.items()
        ]
        for key, label, stops in skin_options:
            btn = QPushButton(label)
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setMinimumSize(72, 40)
            if stops:
                stop_qss = ", ".join(f"stop:{pos} {color}" for pos, color in stops)
                bg_qss = f"background: qlineargradient(x1:0, y1:0, x2:1, y2:1, {stop_qss});"
            else:
                bg_qss = "background-color: #232C3B;"
            btn.setStyleSheet(
                "QPushButton { " + bg_qss + "color: #FFFFFF; font-weight: 600;"
                "border: 2px solid transparent; border-radius: 8px; padding: 6px 10px; }"
                "QPushButton:checked { border: 2px solid #FFFFFF; }"
            )
            btn.setChecked(self._ui_settings.get("skin_preset", "") == key)
            btn.toggled.connect(
                lambda checked, k=key: checked and self._on_skin_changed(k))
            skin_group.addButton(btn)
            self._skin_buttons[key] = btn
            skin_row.addWidget(btn)
        skin_row.addStretch()
        box.addLayout(skin_row)
        box.addWidget(muted("点选皮肤会自动搭配对应强调色（可再手动改）；自定义背景图片优先于内置皮肤。"))

        def appearance_slider(label_text: str, field: str, low: int, high: int,
                              suffix: str) -> None:
            row = QHBoxLayout()
            row.setSpacing(10)
            lbl = QLabel(label_text)
            lbl.setProperty("class", "BodyText")
            lbl.setMinimumWidth(96)
            row.addWidget(lbl)
            slider, spin = self._make_slider_spin(field, low, high, suffix)
            row.addWidget(slider, 1)
            row.addWidget(spin)
            box.addLayout(row)

        appearance_slider("界面圆角", "corner_radius", 6, 20, "px")
        appearance_slider("字体大小", "font_size", 12, 16, "px")
        appearance_slider("窗口透明度", "window_opacity", 70, 100, "%")
        appearance_slider("背景模糊", "background_blur", 0, 30, "")
        box.addWidget(muted("背景模糊仅对自定义背景图片生效（内置皮肤为柔和渐变，无需模糊）。"))

        # 自定义皮肤背景
        box = card("自定义皮肤背景")
        box.addWidget(muted(
            "推荐尺寸 1920×1080 或更高（16:9），最低 1280×720；格式 PNG/JPG/WebP；"
            "文件 ≤ 10MB；图片将铺满窗口并自动加遮罩保证文字可读"
        ))
        self.lbl_background = muted("")
        box.addWidget(self.lbl_background)
        row = QHBoxLayout()
        row.setSpacing(8)
        btn_pick = QPushButton("选择背景图片")
        btn_pick.setProperty("class", "PrimaryBtn")
        btn_pick.clicked.connect(self._on_pick_background)
        btn_clear = QPushButton("清除背景")
        btn_clear.setProperty("class", "SecondaryBtn")
        btn_clear.clicked.connect(self._on_clear_background)
        row.addWidget(btn_pick)
        row.addWidget(btn_clear)
        row.addStretch()
        box.addLayout(row)
        overlay_row = QHBoxLayout()
        overlay_row.setSpacing(10)
        lbl_overlay = QLabel("背景遮罩浓度")
        lbl_overlay.setProperty("class", "BodyText")
        overlay_row.addWidget(lbl_overlay)
        self.slider_overlay, self.spin_overlay = self._make_slider_spin(
            "background_overlay", 0, 80, "%")
        overlay_row.addWidget(self.slider_overlay, 1)
        overlay_row.addWidget(self.spin_overlay)
        box.addLayout(overlay_row)
        box.addWidget(muted("遮罩浓度越高，背景越淡、文字越清晰；深色主题加黑色遮罩，白色主题加白色遮罩。"))

        # 行为：关窗 / 快捷键 / 通知 / 复检 / 启动
        box = card("行为")
        lbl_close = QLabel("关闭窗口时")
        lbl_close.setProperty("class", "BodyText")
        box.addWidget(lbl_close)
        self._close_radios: dict[str, QRadioButton] = {}
        close_group = QButtonGroup(self)
        for mode, text in (("tray", "最小化到托盘（继续守护）"), ("quit", "直接退出神盾")):
            radio = QRadioButton(text)
            radio.setChecked(self._ui_settings.get("close_behavior", "tray") == mode)
            radio.toggled.connect(
                lambda checked, m=mode: checked and self._on_behavior_changed("close_behavior", m))
            close_group.addButton(radio)
            self._close_radios[mode] = radio
            box.addWidget(radio)
        box.addWidget(muted("布防或红色警戒状态下直接退出会先弹确认，不会绕过原有清理流程。"))

        self.chk_hotkey = QCheckBox("全局快捷键 Ctrl+Alt+S 唤出/隐藏主窗口")
        self.chk_hotkey.setChecked(bool(self._ui_settings.get("hotkey_enabled", True)))
        self.chk_hotkey.toggled.connect(
            lambda v: self._on_behavior_changed("hotkey_enabled", bool(v)))
        box.addWidget(self.chk_hotkey)
        self.lbl_hotkey_status = muted("")
        box.addWidget(self.lbl_hotkey_status)
        self._sync_hotkey_label()

        self.chk_notify = QCheckBox("护盾熔断/异常时弹 Windows 通知")
        self.chk_notify.setChecked(bool(self._ui_settings.get("notify_on_trip", True)))
        self.chk_notify.toggled.connect(
            lambda v: self._on_behavior_changed("notify_on_trip", bool(v)))
        box.addWidget(self.chk_notify)
        self.chk_notify_sound = QCheckBox("通知时播放提示音")
        self.chk_notify_sound.setChecked(bool(self._ui_settings.get("notify_sound", False)))
        self.chk_notify_sound.toggled.connect(
            lambda v: self._on_behavior_changed("notify_sound", bool(v)))
        box.addWidget(self.chk_notify_sound)
        box.addWidget(muted("同一原因 60 秒内只通知一次；恢复正常时会通知一次已恢复。"))

        lbl_recheck = QLabel("出口复检间隔")
        lbl_recheck.setProperty("class", "BodyText")
        box.addWidget(lbl_recheck)
        self._recheck_radios: dict[int, QRadioButton] = {}
        recheck_group = QButtonGroup(self)
        for seconds in (15, 25, 60):
            radio = QRadioButton(f"{seconds} 秒")
            radio.setChecked(int(self._ui_settings.get("recheck_interval", 25)) == seconds)
            radio.toggled.connect(
                lambda checked, v=seconds: checked and self._on_behavior_changed("recheck_interval", v))
            recheck_group.addButton(radio)
            self._recheck_radios[seconds] = radio
            box.addWidget(radio)
        box.addWidget(muted("由界面层定时触发「立即复检」；护盾内部的实时熔断监控不受此间隔影响。"))

        self.chk_auto_arm = QCheckBox("启动后安检通过自动布防")
        self.chk_auto_arm.setChecked(bool(self._ui_settings.get("auto_arm_on_start", False)))
        self.chk_auto_arm.toggled.connect(
            lambda v: self._on_behavior_changed("auto_arm_on_start", bool(v)))
        box.addWidget(self.chk_auto_arm)
        self.chk_start_min = QCheckBox("启动时最小化到托盘（不弹窗口）")
        self.chk_start_min.setChecked(bool(self._ui_settings.get("start_minimized", False)))
        self.chk_start_min.toggled.connect(
            lambda v: self._on_behavior_changed("start_minimized", bool(v)))
        box.addWidget(self.chk_start_min)
        self.chk_launch_clash = QCheckBox("启动神盾时一并拉起 Clash Verge（开机整套带出）")
        self.chk_launch_clash.setChecked(bool(self._ui_settings.get("launch_clash_on_start", True)))
        self.chk_launch_clash.toggled.connect(
            lambda v: self._on_behavior_changed("launch_clash_on_start", bool(v)))
        box.addWidget(self.chk_launch_clash)
        self.chk_sync_locale = QCheckBox("按固定出口位置自动校准系统时区与当前用户地区（默认关闭，安全退出与卸载时按所有权恢复）")
        self.chk_sync_locale.setChecked(
            bool(self._ui_settings.get("sync_locale_with_exit", False)
                 and self._ui_settings.get("sync_locale_user_set", False))
        )
        self.chk_sync_locale.toggled.connect(
            lambda v: self._on_behavior_changed("sync_locale_with_exit", bool(v)))
        box.addWidget(self.chk_sync_locale)
        self.chk_auto_code_red = QCheckBox("IP 不对或网络异常时自动断网彻底隔离（红色警戒）")
        self.chk_auto_code_red.setChecked(bool(self._ui_settings.get("auto_code_red_on_trip", True)))
        self.chk_auto_code_red.toggled.connect(
            lambda v: self._on_behavior_changed("auto_code_red_on_trip", bool(v)))
        box.addWidget(self.chk_auto_code_red)

        # 软件更新：自动检查开关 / 立即检查 / 错误诊断
        box = card("软件更新")
        self.chk_update_auto = QCheckBox("自动检查更新（启动后后台检查，每天最多一次）")
        self.chk_update_auto.setChecked(bool(self._ui_settings.get("update_auto_check", True)))
        self.chk_update_auto.toggled.connect(
            lambda v: self._on_behavior_changed("update_auto_check", bool(v)))
        box.addWidget(self.chk_update_auto)
        update_row = QHBoxLayout()
        update_row.setSpacing(8)
        self.btn_check_update = QPushButton("立即检查更新")
        self.btn_check_update.setProperty("class", "PrimaryBtn")
        self.btn_check_update.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_check_update.clicked.connect(lambda: self._start_update_check(manual=True))
        update_row.addWidget(self.btn_check_update)
        self.btn_copy_update_error = QPushButton("复制更新诊断")
        self.btn_copy_update_error.setProperty("class", "SecondaryBtn")
        self.btn_copy_update_error.clicked.connect(
            lambda: QApplication.clipboard().setText(self._update_diagnostic))
        self.btn_copy_update_error.hide()
        update_row.addWidget(self.btn_copy_update_error)
        update_row.addStretch()
        box.addLayout(update_row)
        self.lbl_update_status = muted("")
        box.addWidget(self.lbl_update_status)
        self._sync_update_status_label()
        box.addWidget(muted(
            "验签通过后提示新版，下载后校验大小和 SHA-256，确认后才覆盖升级并自动重启。"
            "升级保留直连锁与全部配置，装完重新布防。"))

        # 好玩：托盘呼吸灯 / 每日贴士 / 守护统计
        box = card("好玩")
        self.chk_breathing = QCheckBox("托盘呼吸灯（布防正常时图标平滑呼吸，熔断时红色常亮）")
        self.chk_breathing.setChecked(bool(self._ui_settings.get("tray_breathing", True)))
        self.chk_breathing.toggled.connect(
            lambda v: self._on_fun_changed("tray_breathing", bool(v)))
        box.addWidget(self.chk_breathing)
        self.chk_daily_tip = QCheckBox("智能体检总览页显示每日安全贴士")
        self.chk_daily_tip.setChecked(bool(self._ui_settings.get("daily_tip", True)))
        self.chk_daily_tip.toggled.connect(
            lambda v: self._on_fun_changed("daily_tip", bool(v)))
        box.addWidget(self.chk_daily_tip)

        lbl_stats_title = QLabel("守护统计")
        lbl_stats_title.setProperty("class", "BodyText")
        box.addWidget(lbl_stats_title)
        self.lbl_guard_stats = muted("")
        box.addWidget(self.lbl_guard_stats)
        self._refresh_guard_stats_label()
        btn_reset_stats = QPushButton("重置统计")
        btn_reset_stats.setProperty("class", "SecondaryBtn")
        btn_reset_stats.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_reset_stats.clicked.connect(self._on_reset_guard_stats)
        stats_row = QHBoxLayout()
        stats_row.addWidget(btn_reset_stats)
        stats_row.addStretch()
        box.addLayout(stats_row)
        box.addWidget(muted("累计布防时长、熔断次数与拦截出口漂移次数保存在 data/guard_stats.json。"))

        box = card("关于 WinShield")
        box.addWidget(muted(f"当前版本 v{__version__} · Ed25519 公钥 SHA-256 指纹"))
        roles = {updater.MAIN_UPDATE_KEY_ID: "主密钥", updater.BACKUP_UPDATE_KEY_ID: "备用密钥"}
        for key_id, fingerprint in updater.update_key_fingerprints().items():
            label = muted(f"{roles.get(key_id, '更新密钥')}（{key_id}）\n{fingerprint}")
            label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            box.addWidget(label)

        lay.addStretch()
        self._sync_background_label()
        return page

    def _sync_background_label(self) -> None:
        if not hasattr(self, "lbl_background"):
            return
        path = self._ui_settings.get("background_image", "")
        skin = self._ui_settings.get("skin_preset", "")
        if path:
            text = f"当前背景：{path}"
        elif skin in SKIN_PRESETS:
            text = f"当前背景：内置皮肤「{SKIN_PRESETS[skin]['label']}」"
        else:
            text = "当前背景：无（使用主题纯色）"
        self.lbl_background.setText(text)

    def _apply_ui_settings(self, *, save: bool = False) -> None:
        mode = self._ui_settings["theme_mode"]
        resolved = resolve_theme_mode(mode)
        dark = resolved == "dark"
        app = QApplication.instance()
        if app is not None:
            accent = self._ui_settings.get("accent", "#10B981")
            app.setPalette(build_palette(dark, accent))
            app.setStyleSheet(stylesheet_for(
                mode,
                accent=accent,
                radius=int(self._ui_settings.get("corner_radius", 12)),
                font_size=int(self._ui_settings.get("font_size", 13)),
            ))
        self.setWindowOpacity(int(self._ui_settings.get("window_opacity", 100)) / 100)
        if hasattr(self, "_root"):
            self._root.set_background(
                self._ui_settings.get("background_image", ""),
                int(self._ui_settings.get("background_overlay", 55)),
                dark,
                skin_preset=self._ui_settings.get("skin_preset", ""),
                blur=int(self._ui_settings.get("background_blur", 0)),
            )
        apply_titlebar_theme(self, dark, CAPTION_COLORS[resolved])
        if hasattr(self, "score_ring"):
            self.score_ring.update()
        if save:
            save_ui_settings(self._ui_settings)

    def _on_autostart_toggled(self, enabled: bool) -> None:
        try:
            _write_autostart(enabled)
        except Exception as exc:
            QMessageBox.warning(self, "开机自启", f"设置开机自启失败：{exc}")
            self.chk_autostart.blockSignals(True)
            self.chk_autostart.setChecked(_read_autostart())
            self.chk_autostart.blockSignals(False)


    # ------------------------------------------------------------------
    # 行为设置：关窗 / 快捷键 / 通知 / 复检 / 启动
    # ------------------------------------------------------------------
    def _on_behavior_changed(self, field: str, value) -> None:
        if field == "sync_locale_with_exit":
            self._ui_settings["sync_locale_user_set"] = True
            self._ui_settings["sync_locale_with_exit"] = bool(value)
        else:
            self._ui_settings[field] = value
        save_ui_settings(self._ui_settings)
        if field == "hotkey_enabled":
            if value:
                self._register_hotkey()
            else:
                self._unregister_hotkey()
                self._hotkey_status = "已关闭"
            self._sync_hotkey_label()
        elif field == "recheck_interval":
            self._apply_recheck_interval()
        elif field == "auto_arm_on_start" and not value:
            self._auto_arm_pending = False
        elif field == "launch_clash_on_start" and value:
            self._ensure_clash_on_start()
        elif field == "sync_locale_with_exit":
            self._locale_synced_target = None
            if value and self.claude_status.armed:
                self._sync_locale_with_exit(self.claude_status)

    # ------------------------------------------------------------------
    # 软件更新：后台检查（24h 节流）→ 弹框确认 → 下载校验 → 静默升级
    # ------------------------------------------------------------------
    def _sync_update_status_label(self, text: str = "") -> None:
        if not hasattr(self, "lbl_update_status"):
            return
        if text:
            self.lbl_update_status.setText(text)
            return
        last = int(self._ui_settings.get("update_last_check", 0) or 0)
        if last > 0:
            stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(last))
            self.lbl_update_status.setText(f"上次检查：{stamp}")
        else:
            self.lbl_update_status.setText("尚未检查过更新。")

    def _update_busy(self) -> bool:
        return any(worker and worker.isRunning() for worker in (
            self._update_check_worker, self._update_download_worker, self._update_launch_worker))

    def _show_update_error(self, title: str, message: str, error: str, *, manual: bool = True) -> None:
        self._update_diagnostic = error
        self.btn_copy_update_error.show()
        self._sync_update_status_label(message)
        if manual:
            box = QMessageBox(QMessageBox.Icon.Warning, title, message, parent=self)
            box.setTextFormat(Qt.TextFormat.PlainText)
            box.setDetailedText(error)
            box.exec()

    def _start_update_check(self, *, manual: bool) -> None:
        if self._smoke or self._force_quit or self._update_busy():
            return
        if not manual:
            if not self._ui_settings.get("update_auto_check", True):
                return
            if not updater.should_check(
                    self._ui_settings.get("update_last_check", 0), time.time()):
                return
        urls = self._ui_settings.get("update_manifest_urls") or updater.DEFAULT_MANIFEST_URLS
        worker = UpdateCheckWorker(
            urls, str(self._ui_settings.get("update_ignored_version", "")), manual, self)
        worker.result.connect(self._on_update_check_result)
        self._update_check_worker = worker
        if manual:
            self.btn_check_update.setEnabled(False)
            self._sync_update_status_label("正在检查更新…")
        worker.start()

    def _on_update_check_result(self, info, error: str, manual: bool) -> None:
        self._update_check_worker = None
        if hasattr(self, "btn_check_update"):
            self.btn_check_update.setEnabled(not self._update_busy())
        # 无论成败都记检查时间，自动检查 24 小时内不再打扰
        self._ui_settings["update_last_check"] = int(time.time())
        save_ui_settings(self._ui_settings)
        if error:
            self._show_update_error("检查更新", "更新清单验证失败，已跳过本次更新。", error, manual=manual)
            return
        if info is None:
            self._sync_update_status_label()
            if manual:
                QMessageBox.information(
                    self, "检查更新", f"当前已是最新版本 v{__version__}。")
            return
        self._sync_update_status_label(f"发现新版本 v{info.version}。")
        wizard = sys.modules.get("winshield.ui.deploy_dialog")
        if wizard and wizard.background_busy() and not manual:
            return  # 部署进行中不弹更新框打断，设置页状态行已有提示
        self._prompt_update(info)

    def _prompt_update(self, info) -> None:
        if not self.isVisible():
            self._restore_from_tray()
        box = QMessageBox(self)
        box.setWindowTitle("发现新版本")
        box.setIcon(QMessageBox.Icon.Information)
        mandatory = "（当前版本过低，建议尽快升级）" if info.mandatory else ""
        box.setText(f"神盾 WinShield v{info.version} 已发布{mandatory}，当前 v{__version__}。")
        notes = info.notes or "（无更新说明）"
        box.setInformativeText(
            f"{notes}\n\n点「立即更新」将后台下载并校验安装包，"
            "校验通过后再次确认才会重启升级；配置与直连锁保留。")
        update_btn = box.addButton("立即更新", QMessageBox.ButtonRole.AcceptRole)
        box.addButton("稍后", QMessageBox.ButtonRole.ActionRole)
        ignore_btn = box.addButton("忽略此版本", QMessageBox.ButtonRole.RejectRole)
        box.setDefaultButton(update_btn)
        box.exec()
        clicked = box.clickedButton()
        if clicked is update_btn:
            self._start_update_download(info)
        elif clicked is ignore_btn:
            self._ui_settings["update_ignored_version"] = info.version
            save_ui_settings(self._ui_settings)
            self._sync_update_status_label(f"已忽略 v{info.version}，手动检查仍可更新。")

    def _start_update_download(self, info) -> None:
        if self._update_busy():
            return
        progress = QProgressDialog(
            f"正在下载神盾 v{info.version}…", None, 0, 0, self)
        progress.setWindowTitle("下载更新")
        progress.setWindowModality(Qt.WindowModality.WindowModal)
        progress.setMinimumDuration(0)
        progress.setAutoClose(False)
        progress.setAutoReset(False)
        self._update_progress = progress
        worker = UpdateDownloadWorker(info, self)
        worker.progress.connect(self._on_update_download_progress)
        worker.result.connect(
            lambda path, error: self._on_update_download_result(info, path, error))
        self._update_download_worker = worker
        if hasattr(self, "btn_check_update"):
            self.btn_check_update.setEnabled(False)
        progress.show()
        worker.start()

    def _on_update_download_progress(self, done: int, total: int) -> None:
        if self._update_progress is None:
            return
        if total > 0:
            self._update_progress.setMaximum(100)
            self._update_progress.setValue(min(100, int(done * 100 / total)))
            self._update_progress.setLabelText(
                f"正在下载更新… {done / 1048576:.1f} / {total / 1048576:.1f} MB")
        else:
            self._update_progress.setLabelText(
                f"正在下载更新… 已下载 {done / 1048576:.1f} MB")

    def _on_update_download_result(self, info, path: str, error: str) -> None:
        self._update_download_worker = None
        if self._update_progress is not None:
            self._update_progress.close()
            self._update_progress = None
        if hasattr(self, "btn_check_update"):
            self.btn_check_update.setEnabled(True)
        if error or not path:
            self._show_update_error("下载更新失败", "更新未安装。", error)
            return
        box = QMessageBox(self)
        box.setWindowTitle("更新已就绪")
        box.setIcon(QMessageBox.Icon.Question)
        box.setText(f"神盾 v{info.version} 安装包已通过大小和 SHA-256 校验。")
        box.setInformativeText(
            "点「重启并升级」将静默覆盖安装并自动打开新版；"
            "升级期间保留直连锁，配置不丢，装完请确认重新布防。")
        go_btn = box.addButton("重启并升级", QMessageBox.ButtonRole.AcceptRole)
        box.addButton("稍后", QMessageBox.ButtonRole.RejectRole)
        box.setDefaultButton(go_btn)
        box.exec()
        if box.clickedButton() is not go_btn:
            self._sync_update_status_label(
                f"v{info.version} 安装包已下载校验，稍后可再次检查更新安装。")
            return

        def launch() -> tuple[bool, str]:
            try:
                updater.launch_installer(Path(path), info)
            except updater.UpdateError as exc:
                error = str(exc)
                updater.log_update_diagnostic(error)
                return False, error
            return True, ""

        self.btn_check_update.setEnabled(False)
        worker = NetworkActionWorker(launch, self)
        worker.result.connect(self._on_update_launch_result)
        self._update_launch_worker = worker
        worker.start()

    def _on_update_launch_result(self, ok: bool, error: str) -> None:
        self._update_launch_worker = None
        if not ok:
            self.btn_check_update.setEnabled(True)
            self._show_update_error("启动升级失败", "更新未安装。", error)
            return
        # 绕过退出三选弹框：保留锁定退出（不清锁），安装包覆盖后以 --deploy 打开新版
        QTimer.singleShot(500, self._begin_quit)

    # ------------------------------------------------------------------
    # 好玩设置：托盘呼吸灯 / 每日贴士 / 守护统计
    # ------------------------------------------------------------------
    def _on_fun_changed(self, field: str, value: bool) -> None:
        self._ui_settings[field] = value
        save_ui_settings(self._ui_settings)
        if field == "tray_breathing":
            self._sync_tray_icon()
        elif field == "daily_tip" and hasattr(self, "tip_frame"):
            self.tip_frame.setVisible(value)

    def _on_next_tip(self) -> None:
        self._tip_offset += 1
        self.lbl_daily_tip.setText(tip_for_date(date.today(), self._tip_offset))

    def _breathing_active(self) -> bool:
        state = self.claude_status
        return bool(self._ui_settings.get("tray_breathing", True)
                    and state.armed and not state.trip and not state.risk
                    and not self.code_red.active)

    def _breath_icon_cache(self) -> list:
        if not self._breath_icons:
            # 16 档亮度小图标预生成缓存，呼吸时只切换不重绘
            self._breath_icons = [
                create_shield_icon(False, 32, guard="green",
                                   brightness=0.72 + 0.53 * i / 15)
                for i in range(16)
            ]
        return self._breath_icons

    def _on_breath_tick(self) -> None:
        if not self._breathing_active() or not hasattr(self, "tray"):
            self._breath_timer.stop()
            return
        self._breath_phase += 0.16
        level = (math.sin(self._breath_phase) + 1) / 2
        icons = self._breath_icon_cache()
        self.tray.setIcon(icons[round(level * (len(icons) - 1))])

    def _armed_seconds_now(self) -> float:
        total = float(self._guard_stats.get("armed_seconds", 0.0))
        since = self._guard_stats.get("armed_since")
        if since:
            total += max(0.0, time.time() - float(since))
        return total

    def _refresh_guard_stats_label(self) -> None:
        if not hasattr(self, "lbl_guard_stats"):
            return
        stats = self._guard_stats
        self.lbl_guard_stats.setText(
            f"累计布防 {format_guard_duration(self._armed_seconds_now())} · "
            f"熔断 {int(stats.get('trip_count', 0))} 次 · "
            f"拦截出口漂移 {int(stats.get('drift_count', 0))} 次")

    def _checkpoint_guard_stats(self) -> None:
        # 布防中每分钟落盘一次，崩溃最多丢一分钟
        if self._guard_stats.get("armed_since"):
            self._guard_stats["armed_seconds"] = self._armed_seconds_now()
            self._guard_stats["armed_since"] = time.time()
            self._guard_stats_synced = save_guard_stats(self._guard_stats)
        self._refresh_guard_stats_label()

    def _finalize_guard_stats(self) -> None:
        if self._guard_stats.get("armed_since"):
            self._guard_stats["armed_seconds"] = self._armed_seconds_now()
            self._guard_stats["armed_since"] = None
            self._guard_stats_synced = save_guard_stats(self._guard_stats)
        self._refresh_guard_stats_label()

    def _record_guard_transition(self, status: GuardStatus, tripped: bool) -> None:
        changed = False
        if status.armed:
            if not self._stats_was_armed or not self._guard_stats.get("armed_since"):
                self._guard_stats["armed_since"] = time.time()
                changed = True
        elif self._stats_was_armed or self._guard_stats.get("armed_since"):
            self._finalize_guard_stats()
        self._stats_was_armed = bool(status.armed)
        if tripped and not self._was_tripped:
            self._guard_stats["trip_count"] = int(self._guard_stats.get("trip_count", 0)) + 1
            reason = status.risk or status.trip
            if is_egress_drift_reason(reason):
                self._guard_stats["drift_count"] = int(self._guard_stats.get("drift_count", 0)) + 1
            changed = True
        if changed or (status.armed and not self._guard_stats_synced):
            self._guard_stats_synced = save_guard_stats(self._guard_stats)
        self._refresh_guard_stats_label()

    def _on_reset_guard_stats(self) -> None:
        if QMessageBox.question(
                self, "重置统计",
                "确定清空累计布防时长、熔断次数与拦截漂移次数？") != QMessageBox.StandardButton.Yes:
            return
        armed = bool(self.claude_status.armed)
        self._guard_stats = {"armed_seconds": 0.0, "trip_count": 0,
                             "drift_count": 0,
                             "armed_since": time.time() if armed else None}
        save_guard_stats(self._guard_stats)
        self._refresh_guard_stats_label()

    def _sync_hotkey_label(self) -> None:
        if hasattr(self, "lbl_hotkey_status"):
            self.lbl_hotkey_status.setText(
                f"快捷键状态：{self._hotkey_status}" if self._hotkey_status else "")

    def _register_hotkey(self) -> None:
        if self._hotkey_registered or self._smoke:
            return
        if sys.platform != "win32":
            self._hotkey_status = "当前平台不支持（仅 Windows）"
            return
        try:
            import ctypes
            # MOD_CONTROL|MOD_ALT|MOD_NOREPEAT, VK_S
            ok = ctypes.windll.user32.RegisterHotKey(int(self.winId()), 1, 0x4003, 0x53)
        except Exception:
            ok = False
        self._hotkey_registered = bool(ok)
        self._hotkey_status = "已注册 Ctrl+Alt+S" if ok else "注册失败（可能被其他程序占用）"

    def _unregister_hotkey(self) -> None:
        if not self._hotkey_registered:
            return
        try:
            import ctypes
            ctypes.windll.user32.UnregisterHotKey(int(self.winId()), 1)
        except Exception:
            pass
        self._hotkey_registered = False

    def nativeEvent(self, event_type, message):  # noqa: N802
        try:
            if sys.platform == "win32" and self._hotkey_registered:
                import ctypes
                from ctypes import wintypes
                msg = wintypes.MSG.from_address(int(message))
                if msg.message == 0x0312 and msg.wParam == 1:  # WM_HOTKEY
                    if self.isVisible() and not self.isMinimized():
                        self.hide()
                    else:
                        self._restore_from_tray()
                    return True, 0
        except Exception:
            pass
        return super().nativeEvent(event_type, message)

    def _apply_recheck_interval(self) -> None:
        if not hasattr(self, "_recheck_timer"):
            return
        seconds = int(self._ui_settings.get("recheck_interval", 25))
        self._recheck_timer.setInterval(seconds * 1000)
        if self.claude_guard and not self._force_quit:
            self._recheck_timer.start()

    def _on_recheck_timer(self) -> None:
        if self._force_quit or not self.claude_guard:
            return
        if getattr(self.claude_page, "_busy", False):
            return
        self.claude_guard.request("check", None)

    def _notify_trip(self, kind: str, message: str) -> None:
        if not self._ui_settings.get("notify_on_trip", True):
            return
        now = time.monotonic()
        key = f"{kind}:{message}"
        if now - self._notify_last.get(key, -999.0) < 60:
            return
        self._notify_last[key] = now
        if hasattr(self, "tray") and self.tray.isVisible():
            icon = (QSystemTrayIcon.MessageIcon.Critical if kind == "熔断"
                    else QSystemTrayIcon.MessageIcon.Warning)
            self.tray.showMessage(f"{__app_name__} · {kind}", message, icon, 5000)
        if self._ui_settings.get("notify_sound", False):
            try:
                import winsound
                winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
            except Exception:
                pass

    def _on_theme_mode_changed(self, mode: str) -> None:
        self._ui_settings["theme_mode"] = mode
        self._apply_ui_settings(save=True)

    def _on_accent_changed(self, hex_color: str) -> None:
        self._ui_settings["accent"] = hex_color
        self._apply_ui_settings(save=True)

    def _on_skin_changed(self, key: str) -> None:
        self._ui_settings["skin_preset"] = key
        if key in SKIN_PRESETS:
            accent = SKIN_PRESETS[key]["accent"]
            self._ui_settings["accent"] = accent
            btn = getattr(self, "_accent_buttons", {}).get(accent)
            if btn is not None and not btn.isChecked():
                btn.blockSignals(True)
                btn.setChecked(True)
                btn.blockSignals(False)
        self._sync_background_label()
        self._apply_ui_settings(save=True)

    def _make_slider_spin(self, field: str, low: int, high: int,
                          suffix: str) -> tuple[QSlider, QSpinBox]:
        """滑杆 + 可手动输入的数字框，双向同步；拖动防抖应用避免卡顿。"""
        slider = QSlider(Qt.Orientation.Horizontal)
        slider.setRange(low, high)
        slider.setValue(int(self._ui_settings.get(field, low)))
        spin = QSpinBox()
        spin.setRange(low, high)
        spin.setSuffix(suffix)
        spin.setValue(slider.value())
        spin.setMinimumWidth(76)
        spin.setAlignment(Qt.AlignmentFlag.AlignRight)
        slider.valueChanged.connect(
            lambda v, f=field, sp=spin: self._on_slider_value(f, v, sp))
        slider.sliderReleased.connect(self._flush_slider_apply)
        spin.valueChanged.connect(
            lambda v, f=field, sl=slider: self._on_spin_value(f, v, sl))
        spin.editingFinished.connect(self._flush_slider_apply)
        return slider, spin

    def _on_slider_value(self, field: str, value: int, spin: QSpinBox) -> None:
        spin.blockSignals(True)
        spin.setValue(int(value))
        spin.blockSignals(False)
        self._ui_settings[field] = int(value)
        if field == "window_opacity":  # 便宜操作即时预览
            self.setWindowOpacity(int(value) / 100)
        self._slider_apply_timer.start()  # 防抖：停顿 150ms 再全窗应用+保存

    def _on_spin_value(self, field: str, value: int, slider: QSlider) -> None:
        slider.blockSignals(True)
        slider.setValue(int(value))
        slider.blockSignals(False)
        self._ui_settings[field] = int(value)
        if field == "window_opacity":
            self.setWindowOpacity(int(value) / 100)
        self._slider_apply_timer.start()

    def _flush_slider_apply(self) -> None:
        self._slider_apply_timer.stop()
        self._apply_ui_settings(save=True)

    def _on_pick_background(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "选择背景图片", "",
            "图片文件 (*.png *.jpg *.jpeg *.webp *.bmp)",
        )
        if not path:
            return
        problem = ""
        try:
            if Path(path).stat().st_size > 10 * 1024 * 1024:
                problem = "图片文件超过 10MB，请换一张更小的图片。"
            else:
                reader = QImageReader(path)
                size = reader.size()
                if not reader.canRead() or not size.isValid():
                    problem = "无法读取这张图片，请确认格式为 PNG/JPG/WebP/BMP。"
                elif size.width() < 1280 or size.height() < 720:
                    problem = (f"图片尺寸 {size.width()}×{size.height()} 低于最低要求 1280×720，"
                               "铺满窗口会模糊，请换更高清的图片。")
        except Exception as exc:
            problem = f"读取图片失败：{exc}"
        if problem:
            QMessageBox.warning(self, "自定义皮肤背景", problem)
            return
        self._ui_settings["background_image"] = path
        self._sync_background_label()
        self._apply_ui_settings(save=True)

    def _on_clear_background(self) -> None:
        self._ui_settings["background_image"] = ""
        self._sync_background_label()
        self._apply_ui_settings(save=True)

    def switch_workspace(self, idx: int) -> None:
        if idx == SETTINGS_WORKSPACE and hasattr(self, "chk_autostart"):
            self.chk_autostart.blockSignals(True)
            self.chk_autostart.setChecked(_read_autostart())
            self.chk_autostart.blockSignals(False)
        self.stack.setCurrentIndex(idx)
        for nav_idx, btn in self.nav_buttons.items():
            btn.setProperty("active", "true" if nav_idx == idx else "false")
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    # ------------------------------------------------------------------
    # 工作区 0: 智能体检 (Smart Check & Briefing)
    # ------------------------------------------------------------------
    def _build_page_smart_check(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(22, 18, 22, 18)
        lay.setSpacing(14)

        # 顶部仪表盘大卡片
        hero = QFrame()
        hero.setProperty("class", "Card")
        hero_h = QHBoxLayout(hero)
        hero_h.setContentsMargins(20, 16, 20, 16)
        hero_h.setSpacing(22)

        self.score_ring = ScoreRingWidget()
        hero_h.addWidget(self.score_ring)

        info_v = QVBoxLayout()
        info_v.setSpacing(6)

        title_row = QHBoxLayout()
        self.lbl_grade_headline = QLabel("正在初始化智能安全体检...")
        self.lbl_grade_headline.setProperty("class", "HeadingText"); self.lbl_grade_headline.setStyleSheet("font-size: 20px; font-weight: 700;")
        title_row.addWidget(self.lbl_grade_headline)
        title_row.addStretch()

        self.btn_run_scan = QPushButton("立即全量体检")
        self.btn_run_scan.setProperty("class", "PrimaryBtn")
        self.btn_run_scan.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_run_scan.clicked.connect(self.start_full_scan)
        title_row.addWidget(self.btn_run_scan)
        info_v.addLayout(title_row)

        self.lbl_scan_status = QLabel("只读无损核查 Windows 防火墙、Defender、AI/MCP 工具链、监听端口与驻留木马。")
        self.lbl_scan_status.setProperty("class", "MutedText"); self.lbl_scan_status.setStyleSheet("font-size: 12px;")
        info_v.addWidget(self.lbl_scan_status)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setFixedHeight(8)
        info_v.addWidget(self.progress_bar)

        # 系统环境快览胶囊行
        self.lbl_sys_facts = QLabel("环境检测中...")
        self.lbl_sys_facts.setWordWrap(True)
        self.lbl_sys_facts.setProperty("class", "BodyText")
        self.lbl_sys_facts.setStyleSheet(
            "background-color: rgba(127, 140, 160, 0.12); border: 1px solid rgba(127, 140, 160, 0.35); "
            "border-radius: 7px; padding: 7px 11px; font-size: 12px;"
        )
        info_v.addWidget(self.lbl_sys_facts)

        hero_h.addLayout(info_v, 1)
        lay.addWidget(hero)

        # 每日安全贴士（设置页「好玩」可关）
        self.tip_frame = QFrame()
        self.tip_frame.setProperty("class", "Card")
        tip_h = QHBoxLayout(self.tip_frame)
        tip_h.setContentsMargins(16, 10, 12, 10)
        tip_h.setSpacing(10)
        lbl_tip_tag = QLabel("每日安全贴士")
        lbl_tip_tag.setProperty("class", "BodyText")
        lbl_tip_tag.setStyleSheet("font-weight: 700; font-size: 12px;")
        tip_h.addWidget(lbl_tip_tag)
        self.lbl_daily_tip = QLabel(tip_for_date(date.today(), self._tip_offset))
        self.lbl_daily_tip.setWordWrap(True)
        self.lbl_daily_tip.setProperty("class", "MutedText")
        self.lbl_daily_tip.setStyleSheet("font-size: 12px;")
        tip_h.addWidget(self.lbl_daily_tip, 1)
        btn_next_tip = QPushButton("换一条")
        btn_next_tip.setProperty("class", "SecondaryBtn")
        btn_next_tip.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_next_tip.clicked.connect(self._on_next_tip)
        tip_h.addWidget(btn_next_tip)
        self.tip_frame.setVisible(bool(self._ui_settings.get("daily_tip", True)))
        lay.addWidget(self.tip_frame)

        # 4 个核心指标点击跳转卡
        cards_h = QHBoxLayout()
        cards_h.setSpacing(12)
        self.card_risks = ClickableMetricCard("高危 / 需关注项", "-", "点击查看下方安全简报", "#F59E0B")
        self.card_ai = ClickableMetricCard(
            "AI 与 MCP 审计", "-", "点击进入 AI 与开发护盾 →", "#34D399", on_click=lambda: self.switch_workspace(1)
        )
        self.card_ports = ClickableMetricCard(
            "局域网敞开端口", "-", "点击进入开放端口审计 →", "#94A3B8", on_click=lambda: self.switch_workspace(2)
        )
        self.card_conns = ClickableMetricCard(
            "实时外部连接", "-", "点击进入实时联网监控 →", "#10B981", on_click=lambda: self.switch_workspace(3)
        )
        cards_h.addWidget(self.card_risks)
        cards_h.addWidget(self.card_ai)
        cards_h.addWidget(self.card_ports)
        cards_h.addWidget(self.card_conns)
        lay.addLayout(cards_h)

        # 安全简报与风险清单表格
        hdr_row = QHBoxLayout()
        lbl_sec = QLabel("安全体检发现与加固简报 (Exposures & Briefing)")
        lbl_sec.setProperty("class", "HeadingText"); lbl_sec.setStyleSheet("font-size: 14px; font-weight: 700;")
        hdr_row.addWidget(lbl_sec)
        hdr_row.addStretch()

        self.btn_quick_fix = QPushButton("执行选中项快捷加固")
        self.btn_quick_fix.setProperty("class", "SecondaryBtn")
        self.btn_quick_fix.setEnabled(False)
        self.btn_quick_fix.clicked.connect(self._execute_finding_fix)
        hdr_row.addWidget(self.btn_quick_fix)
        lay.addLayout(hdr_row)

        self.tbl_findings = QTableWidget()
        _setup_standard_table(self.tbl_findings, ["级别", "安全领域", "发现结论", "加固与处置建议"])
        self.tbl_findings.setColumnWidth(0, 88)
        self.tbl_findings.setColumnWidth(1, 118)
        self.tbl_findings.setColumnWidth(2, 340)
        self.tbl_findings.itemSelectionChanged.connect(self._on_finding_selected)
        lay.addWidget(self.tbl_findings, 1)

        self.txt_finding_detail = QPlainTextEdit()
        self.txt_finding_detail.setReadOnly(True)
        self.txt_finding_detail.setFixedHeight(74)
        self.txt_finding_detail.setPlaceholderText("点击上方任意体检条目，查看详细证据与一键加固说明...")
        lay.addWidget(self.txt_finding_detail)

        return page

    # ------------------------------------------------------------------
    # 工作区 1: AI 与开发护盾 (AI & Dev Safety)
    # ------------------------------------------------------------------
    def _build_page_ai_safety(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(22, 18, 22, 18)
        lay.setSpacing(12)

        top_h = QHBoxLayout()
        title_v = QVBoxLayout()
        lbl_t = QLabel("AI 编码智能体与开发环境安全护盾 (AI & Dev Safety)")
        lbl_t.setProperty("class", "HeadingText"); lbl_t.setStyleSheet("font-size: 17px; font-weight: 700;")
        lbl_d = QLabel("专项审计 Claude / Cursor / Antigravity / VS Code / OpenClaw 的 MCP 服务权限、防篡改基线、本地模型裸奔端口与环境变量明文密钥。")
        lbl_d.setProperty("class", "MutedText"); lbl_d.setStyleSheet("font-size: 12px;")
        title_v.addWidget(lbl_t)
        title_v.addWidget(lbl_d)
        top_h.addLayout(title_v, 1)
        lay.addLayout(top_h)

        bar_h = QHBoxLayout()
        self.inp_ai_filter = QLineEdit()
        self.inp_ai_filter.setPlaceholderText("搜索客户端、MCP 服务名、端口或环境变量名...")
        self.inp_ai_filter.textChanged.connect(self._render_ai_table)

        btn_rescan_ai = QPushButton("重新审计 AI 环境")
        btn_rescan_ai.setProperty("class", "PrimaryBtn")
        btn_rescan_ai.clicked.connect(self._rescan_ai_only)

        btn_trust_mcp = QPushButton("信任并更新当前 MCP 指纹基线")
        btn_trust_mcp.setProperty("class", "SecondaryBtn")
        btn_trust_mcp.clicked.connect(self._handle_trust_mcp_baseline)

        btn_open_loc = QPushButton("打开选中配置目录")
        btn_open_loc.setProperty("class", "SecondaryBtn")
        btn_open_loc.clicked.connect(self._open_selected_ai_location)

        bar_h.addWidget(self.inp_ai_filter, 1)
        bar_h.addWidget(btn_trust_mcp)
        bar_h.addWidget(btn_open_loc)
        bar_h.addWidget(btn_rescan_ai)
        lay.addLayout(bar_h)

        self.tbl_ai = QTableWidget()
        _setup_standard_table(self.tbl_ai, ["风险", "来源工具", "类型", "项目名称", "状态摘要", "位置 / 监听端点"])
        self.tbl_ai.setColumnWidth(0, 86)
        self.tbl_ai.setColumnWidth(1, 130)
        self.tbl_ai.setColumnWidth(2, 130)
        self.tbl_ai.setColumnWidth(3, 190)
        self.tbl_ai.setColumnWidth(4, 155)
        self.tbl_ai.itemSelectionChanged.connect(self._on_ai_row_selected)
        lay.addWidget(self.tbl_ai, 1)

        self.txt_ai_inspector = QPlainTextEdit()
        self.txt_ai_inspector.setReadOnly(True)
        self.txt_ai_inspector.setFixedHeight(96)
        self.txt_ai_inspector.setPlaceholderText("选择上方条目查看完整审计分析与安全加固建议（所有敏感密钥均已自动脱敏）...")
        lay.addWidget(self.txt_ai_inspector)

        return page

    # ------------------------------------------------------------------
    # 工作区 2: 开放端口 (Open Doors)
    # ------------------------------------------------------------------
    def _build_page_open_doors(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(22, 18, 22, 18)
        lay.setSpacing(12)

        lbl_t = QLabel("本机开放端口与监听服务审计 (Open Doors)")
        lbl_t.setProperty("class", "HeadingText"); lbl_t.setStyleSheet("font-size: 17px; font-weight: 700;")
        lbl_d = QLabel("识别绑定在 0.0.0.0 / :: 向局域网敞开的网络大门，防范同 Wi-Fi 设备横向探测数据库、远程调试端口或未鉴权服务。")
        lbl_d.setProperty("class", "MutedText"); lbl_d.setStyleSheet("font-size: 12px;")
        lay.addWidget(lbl_t)
        lay.addWidget(lbl_d)

        bar = QHBoxLayout()
        self.cmb_port_scope = QComboBox()
        self.cmb_port_scope.addItems(["全部监听端口", "仅看外部/局域网可达 (0.0.0.0 / ::)", "仅看本机回环 (127.0.0.1)"])
        self.cmb_port_scope.currentIndexChanged.connect(self._render_ports_table)

        self.inp_port_filter = QLineEdit()
        self.inp_port_filter.setPlaceholderText("按端口号、进程名或服务类型过滤...")
        self.inp_port_filter.textChanged.connect(self._render_ports_table)

        btn_refresh = QPushButton("刷新监听端口")
        btn_refresh.setProperty("class", "PrimaryBtn")
        btn_refresh.clicked.connect(self._refresh_network_only)

        btn_kill = QPushButton("结束选中进程")
        btn_kill.setProperty("class", "SecondaryBtn")
        btn_kill.clicked.connect(lambda: self._kill_selected_table_pid(self.tbl_ports, pid_col=5, name_col=4))

        bar.addWidget(self.cmb_port_scope)
        bar.addWidget(self.inp_port_filter, 1)
        bar.addWidget(btn_kill)
        bar.addWidget(btn_refresh)
        lay.addLayout(bar)

        self.tbl_ports = QTableWidget()
        _setup_standard_table(
            self.tbl_ports,
            ["风险", "协议", "监听地址:端口", "可达范围", "所属进程", "PID", "服务识别", "风险研判与文件路径"],
        )
        self.tbl_ports.setColumnWidth(0, 84)
        self.tbl_ports.setColumnWidth(1, 60)
        self.tbl_ports.setColumnWidth(2, 145)
        self.tbl_ports.setColumnWidth(3, 136)
        self.tbl_ports.setColumnWidth(4, 145)
        self.tbl_ports.setColumnWidth(5, 68)
        self.tbl_ports.setColumnWidth(6, 175)
        lay.addWidget(self.tbl_ports, 1)
        return page

    # ------------------------------------------------------------------
    # 工作区 3: 实时连接 (Connections)
    # ------------------------------------------------------------------
    def _build_page_connections(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(22, 18, 22, 18)
        lay.setSpacing(12)

        lbl_t = QLabel("实时外部联网监控与出站拦截 (Live Connections)")
        lbl_t.setProperty("class", "HeadingText"); lbl_t.setStyleSheet("font-size: 17px; font-weight: 700;")
        lbl_d = QLabel("实时透视后台程序正在与哪些远端服务器通信，自动反向解析真实主机域名，支持一键添加防火墙出站封禁规则。")
        lbl_d.setProperty("class", "MutedText"); lbl_d.setStyleSheet("font-size: 12px;")
        lay.addWidget(lbl_t)
        lay.addWidget(lbl_d)

        bar = QHBoxLayout()
        self.chk_live_conn = QCheckBox("每 6 秒自动刷新")
        self.chk_live_conn.toggled.connect(self._toggle_live_conn_refresh)

        self.inp_conn_filter = QLineEdit()
        self.inp_conn_filter.setPlaceholderText("搜索进程名、目标域名或远端 IP...")
        self.inp_conn_filter.textChanged.connect(self._render_conns_table)

        btn_block_fw = QPushButton("防火墙封禁选中程序")
        btn_block_fw.setProperty("class", "SecondaryBtn")
        btn_block_fw.clicked.connect(self._block_selected_conn_app)

        btn_clear_fw = QPushButton("清空神盾封禁规则")
        btn_clear_fw.setProperty("class", "SecondaryBtn")
        btn_clear_fw.clicked.connect(self._clear_winshield_fw_blocks)

        btn_kill = QPushButton("结束进程")
        btn_kill.setProperty("class", "SecondaryBtn")
        btn_kill.clicked.connect(lambda: self._kill_selected_table_pid(self.tbl_conns, pid_col=2, name_col=1))

        btn_refresh = QPushButton("立即刷新")
        btn_refresh.setProperty("class", "PrimaryBtn")
        btn_refresh.clicked.connect(self._refresh_network_only)

        bar.addWidget(self.chk_live_conn)
        bar.addWidget(self.inp_conn_filter, 1)
        bar.addWidget(btn_block_fw)
        bar.addWidget(btn_clear_fw)
        bar.addWidget(btn_kill)
        bar.addWidget(btn_refresh)
        lay.addLayout(bar)

        self.tbl_conns = QTableWidget()
        _setup_standard_table(
            self.tbl_conns,
            ["风险", "进程名称", "PID", "远端主机域名 (Reverse DNS)", "目标 IP:端口", "状态", "安全研判与可执行路径"],
        )
        self.tbl_conns.setColumnWidth(0, 84)
        self.tbl_conns.setColumnWidth(1, 145)
        self.tbl_conns.setColumnWidth(2, 68)
        self.tbl_conns.setColumnWidth(3, 240)
        self.tbl_conns.setColumnWidth(4, 155)
        self.tbl_conns.setColumnWidth(5, 108)
        lay.addWidget(self.tbl_conns, 1)
        return page

    # ------------------------------------------------------------------
    # 工作区 4: 剪贴板护盾 (Paste Guard & Clipboard Guard)
    # ------------------------------------------------------------------
    def _build_page_clipboard(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(22, 18, 22, 18)
        lay.setSpacing(12)

        lbl_t = QLabel("剪贴板防劫持与命令粘贴护盾 (Paste Guard & Crypto Clipper Watch)")
        lbl_t.setProperty("class", "HeadingText"); lbl_t.setStyleSheet("font-size: 17px; font-weight: 700;")
        lbl_d = QLabel("实时拦截伪造网页「按 Win+R 粘贴验证命令」木马诈骗 (ClickFix)，监控加密货币收款地址瞬间篡改，并自动擦除滞留私钥。")
        lbl_d.setProperty("class", "MutedText"); lbl_d.setStyleSheet("font-size: 12px;")
        lay.addWidget(lbl_t)
        lay.addWidget(lbl_d)

        cfg_card = QFrame()
        cfg_card.setProperty("class", "Card")
        cfg_v = QVBoxLayout(cfg_card)
        cfg_v.setContentsMargins(16, 14, 16, 14)
        cfg_v.setSpacing(10)

        switches_h = QHBoxLayout()
        self.chk_cb_enable = QCheckBox("启用实时剪贴板主动守护 (事件驱动零轮询)")
        self.chk_cb_enable.setChecked(True)
        self.chk_cb_enable.toggled.connect(self._on_clipboard_settings_changed)

        self.chk_cb_autoblock = QCheckBox("自动拦截并净化高危诈骗终端指令")
        self.chk_cb_autoblock.setChecked(True)
        self.chk_cb_autoblock.toggled.connect(self._on_clipboard_settings_changed)

        self.chk_cb_autoscrub = QCheckBox("API 密钥 / 私钥复制 60 秒后自动无痕焚毁")
        self.chk_cb_autoscrub.setChecked(True)
        self.chk_cb_autoscrub.toggled.connect(self._on_clipboard_settings_changed)

        switches_h.addWidget(self.chk_cb_enable)
        switches_h.addWidget(self.chk_cb_autoblock)
        switches_h.addWidget(self.chk_cb_autoscrub)
        switches_h.addStretch()
        cfg_v.addLayout(switches_h)

        drill_h = QHBoxLayout()
        drill_h.setSpacing(10)
        btn_drill_cmd = QPushButton("演练：恶意命令诈骗拦截")
        btn_drill_cmd.setProperty("class", "SecondaryBtn")
        btn_drill_cmd.clicked.connect(lambda: self.clipboard_guard.simulate_drill_payload("clickfix"))

        btn_drill_wallet = QPushButton("演练：ETH 钱包地址守护")
        btn_drill_wallet.setProperty("class", "SecondaryBtn")
        btn_drill_wallet.clicked.connect(lambda: self.clipboard_guard.simulate_drill_payload("wallet"))

        btn_drill_key = QPushButton("演练：明文 API 密钥保护")
        btn_drill_key.setProperty("class", "SecondaryBtn")
        btn_drill_key.clicked.connect(lambda: self.clipboard_guard.simulate_drill_payload("secret"))

        btn_scrub_now = QPushButton("立即清空剪贴板")
        btn_scrub_now.setProperty("class", "PrimaryBtn")
        btn_scrub_now.clicked.connect(self._manual_scrub_clipboard)

        drill_h.addWidget(btn_drill_cmd)
        drill_h.addWidget(btn_drill_wallet)
        drill_h.addWidget(btn_drill_key)
        drill_h.addStretch()
        drill_h.addWidget(btn_scrub_now)
        cfg_v.addLayout(drill_h)
        lay.addWidget(cfg_card)

        self.tbl_clipboard = QTableWidget()
        _setup_standard_table(
            self.tbl_clipboard,
            ["时间", "风险", "防护事件类型", "脱敏内容快照", "安全处置动作", "威胁原因解析"],
        )
        self.tbl_clipboard.setColumnWidth(0, 82)
        self.tbl_clipboard.setColumnWidth(1, 84)
        self.tbl_clipboard.setColumnWidth(2, 200)
        self.tbl_clipboard.setColumnWidth(3, 210)
        self.tbl_clipboard.setColumnWidth(4, 195)
        lay.addWidget(self.tbl_clipboard, 1)
        return page

    # ------------------------------------------------------------------
    # 工作区 5: 启动项与反窃密 (Stealer & Persistence Watch)
    # ------------------------------------------------------------------
    def _build_page_startup(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(22, 18, 22, 18)
        lay.setSpacing(12)

        lbl_t = QLabel("启动项持久化与反窃密木马审计 (Stealer & Persistence Watch)")
        lbl_t.setProperty("class", "HeadingText"); lbl_t.setStyleSheet("font-size: 17px; font-weight: 700;")
        lbl_d = QLabel("全面核查注册表 Run/RunOnce、启动目录、非系统计划任务以及内存中可疑的混淆脚本或临时目录驻留进程。")
        lbl_d.setProperty("class", "MutedText"); lbl_d.setStyleSheet("font-size: 12px;")
        lay.addWidget(lbl_t)
        lay.addWidget(lbl_d)

        bar = QHBoxLayout()
        self.cmb_startup_type = QComboBox()
        self.cmb_startup_type.addItems(["全部持久化与进程项", "注册表启动", "启动文件夹", "计划任务", "可疑内存进程"])
        self.cmb_startup_type.currentIndexChanged.connect(self._render_startup_table)

        self.inp_startup_filter = QLineEdit()
        self.inp_startup_filter.setPlaceholderText("搜索启动项名称、路径或命令参数...")
        self.inp_startup_filter.textChanged.connect(self._render_startup_table)

        btn_win_startup = QPushButton("打开 Windows 启动应用管理")
        btn_win_startup.setProperty("class", "SecondaryBtn")
        btn_win_startup.clicked.connect(lambda: open_windows_setting("ms-settings:startupapps"))

        bar.addWidget(self.cmb_startup_type)
        bar.addWidget(self.inp_startup_filter, 1)
        bar.addWidget(btn_win_startup)
        lay.addLayout(bar)

        self.tbl_startup = QTableWidget()
        _setup_standard_table(self.tbl_startup, ["风险", "驻留类型", "名称", "注册表位置 / 作用域", "风险研判", "完整执行命令或路径"])
        self.tbl_startup.setColumnWidth(0, 84)
        self.tbl_startup.setColumnWidth(1, 110)
        self.tbl_startup.setColumnWidth(2, 185)
        self.tbl_startup.setColumnWidth(3, 165)
        self.tbl_startup.setColumnWidth(4, 230)
        self.tbl_startup.itemSelectionChanged.connect(self._on_startup_row_selected)
        lay.addWidget(self.tbl_startup, 1)

        self.txt_startup_inspector = QPlainTextEdit()
        self.txt_startup_inspector.setReadOnly(True)
        self.txt_startup_inspector.setFixedHeight(78)
        self.txt_startup_inspector.setPlaceholderText("点击上方启动项查看完整未截断的命令行参数...")
        lay.addWidget(self.txt_startup_inspector)
        return page

    # ------------------------------------------------------------------
    # 工作区 6: 局域网同网设备 (LAN Devices)
    # ------------------------------------------------------------------
    def _build_page_lan_devices(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(22, 18, 22, 18)
        lay.setSpacing(12)

        lbl_t = QLabel("局域网同网设备与 ARP 嗅探检测 (LAN Devices Radar)")
        lbl_t.setProperty("class", "HeadingText"); lbl_t.setStyleSheet("font-size: 17px; font-weight: 700;")
        lbl_d = QLabel("列出当前与您共享同一 Wi-Fi / 局域网的活跃网关与邻居设备，自动检测同一 MAC 绑定多 IP 的 ARP 中间人欺骗异常。")
        lbl_d.setProperty("class", "MutedText"); lbl_d.setStyleSheet("font-size: 12px;")
        lay.addWidget(lbl_t)
        lay.addWidget(lbl_d)

        bar = QHBoxLayout()
        self.inp_lan_filter = QLineEdit()
        self.inp_lan_filter.setPlaceholderText("按 IP 地址、MAC 地址或设备厂商过滤...")
        self.inp_lan_filter.textChanged.connect(self._render_lan_table)

        btn_refresh_lan = QPushButton("重新探测局域网邻居")
        btn_refresh_lan.setProperty("class", "PrimaryBtn")
        btn_refresh_lan.clicked.connect(self._refresh_lan_only)

        bar.addWidget(self.inp_lan_filter, 1)
        bar.addWidget(btn_refresh_lan)
        lay.addLayout(bar)

        self.tbl_lan = QTableWidget()
        _setup_standard_table(self.tbl_lan, ["风险", "局域网 IP", "物理 MAC 地址", "厂商 / OUI 识别", "设备角色", "所属本机网卡", "备注"])
        self.tbl_lan.setColumnWidth(0, 84)
        self.tbl_lan.setColumnWidth(1, 140)
        self.tbl_lan.setColumnWidth(2, 165)
        self.tbl_lan.setColumnWidth(3, 195)
        self.tbl_lan.setColumnWidth(4, 150)
        self.tbl_lan.setColumnWidth(5, 135)
        lay.addWidget(self.tbl_lan, 1)
        return page

    # ------------------------------------------------------------------
    # 工作区 7: 红色警戒 (Code Red — 紧急断网隔离)
    # ------------------------------------------------------------------
    def _build_page_code_red(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(26, 22, 26, 22)
        lay.setSpacing(16)

        lbl_t = QLabel("红色警戒 · 一键紧急断网隔离中心 (Code Red Lockdown)")
        lbl_t.setProperty("class", "HeadingText"); lbl_t.setStyleSheet("font-size: 19px; font-weight: 700;")
        lbl_d = QLabel(
            "致敬 Mac Shield 最核心的免费应急功能：当您怀疑误运行了恶意程序、AI Agent 正在失控外传隐私数据、"
            "或处于高危公共网络遭攻击时，一键瞬间切断本机一切外部网络通信！"
        )
        lbl_d.setWordWrap(True)
        lbl_d.setProperty("class", "MutedText"); lbl_d.setStyleSheet("font-size: 13px;")
        lay.addWidget(lbl_t)
        lay.addWidget(lbl_d)

        # 状态显示大卡
        self.card_cr_status = QFrame()
        self.card_cr_status.setProperty("class", "Card")
        st_v = QVBoxLayout(self.card_cr_status)
        st_v.setContentsMargins(22, 18, 22, 18)
        st_v.setSpacing(8)

        self.lbl_cr_state_title = QLabel("当前状态：常规联网防护模式（网络畅通）")
        self.lbl_cr_state_title.setStyleSheet("color: #10B981; font-size: 17px; font-weight: 700;")
        self.lbl_cr_state_desc = QLabel("需要紧急止损时，请选择下方隔离级别并点击「启动红色警戒」。所有操作均会自动保存快照，随时一键无损恢复联网。")
        self.lbl_cr_state_desc.setWordWrap(True)
        self.lbl_cr_state_desc.setProperty("class", "BodyText"); self.lbl_cr_state_desc.setStyleSheet("font-size: 13px;")

        st_v.addWidget(self.lbl_cr_state_title)
        st_v.addWidget(self.lbl_cr_state_desc)
        lay.addWidget(self.card_cr_status)

        # 模式选择卡
        mode_card = QFrame()
        mode_card.setProperty("class", "Card")
        mv = QVBoxLayout(mode_card)
        mv.setContentsMargins(22, 18, 22, 18)
        mv.setSpacing(12)

        lbl_m = QLabel("选择断网隔离级别：")
        lbl_m.setProperty("class", "HeadingText"); lbl_m.setStyleSheet("font-size: 14px; font-weight: 700;")
        mv.addWidget(lbl_m)

        self.cr_mode_group = QButtonGroup(self)
        self.rb_cr_firewall = QRadioButton(
            "模式一：Windows 防火墙全向封锁（推荐 · 毫秒级阻断一切入站与出站数据包，恢复最快最稳，需 UAC 授权）"
        )
        self.rb_cr_adapter = QRadioButton(
            "模式二：物理网卡紧急熔断（自动记录并直接禁用所有已连接 Wi-Fi / 以太网适配器，物理级下线，需 UAC 授权）"
        )
        self.rb_cr_drill = QRadioButton(
            "模式三：安全演练模式（Safe Drill · 不切断真实网络，仅完整体验红色警戒 UI 锁定、托盘变红与解除流程）"
        )
        self.rb_cr_firewall.setChecked(True)

        self.cr_mode_group.addButton(self.rb_cr_firewall, 1)
        self.cr_mode_group.addButton(self.rb_cr_adapter, 2)
        self.cr_mode_group.addButton(self.rb_cr_drill, 3)

        mv.addWidget(self.rb_cr_firewall)
        mv.addWidget(self.rb_cr_adapter)
        mv.addWidget(self.rb_cr_drill)
        lay.addWidget(mode_card)

        # 操作按钮区
        act_h = QHBoxLayout()
        act_h.setSpacing(14)

        self.btn_cr_trigger = QPushButton("立即启动红色警戒 (一键断网隔离)")
        self.btn_cr_trigger.setProperty("class", "DangerBtn")
        self.btn_cr_trigger.setMinimumHeight(48)
        self.btn_cr_trigger.setStyleSheet("font-size: 15px;")
        self.btn_cr_trigger.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_cr_trigger.clicked.connect(self._handle_code_red_toggle)

        btn_open_rescue = QPushButton("查看应急恢复脚本 (恢复网络_应急脚本.bat)")
        btn_open_rescue.setProperty("class", "SecondaryBtn")
        btn_open_rescue.setMinimumHeight(48)
        btn_open_rescue.clicked.connect(self._open_project_folder)

        act_h.addWidget(self.btn_cr_trigger, 1)
        act_h.addWidget(btn_open_rescue)
        lay.addLayout(act_h)

        tip_card = QFrame()
        tip_card.setProperty("class", "Card")
        tv = QVBoxLayout(tip_card)
        tv.setContentsMargins(18, 14, 18, 14)
        lbl_tip = QLabel(
            "双重安全兜底设计：\n"
            "1. 即使在红色警戒开启期间关闭了本软件或重启了电脑，重新打开神盾仍会自动读取 data/code_red_state.json 快照并在顶部展示绿色「一键恢复正常网络」按钮。\n"
            "2. 项目根目录内置了独立的《恢复网络_应急脚本.bat》，无需打开 Python，任何时候右键以管理员身份运行即可瞬间重置防火墙与启用所有网卡。"
        )
        lbl_tip.setWordWrap(True)
        lbl_tip.setProperty("class", "MutedText"); lbl_tip.setStyleSheet("font-size: 12px; line-height: 1.5;")
        tv.addWidget(lbl_tip)
        lay.addWidget(tip_card)

        lay.addStretch()
        return page

    # ------------------------------------------------------------------
    # 系统托盘集成
    # ------------------------------------------------------------------
    def _setup_tray(self) -> None:
        self.tray = QSystemTrayIcon(self)
        self.tray.setIcon(create_shield_icon(self.code_red.active, guard="amber"))
        self.tray.setToolTip(f"{__app_name__} — 实时安全守护中")

        menu = QMenu()
        act_show = QAction("打开神盾主控制台", self)
        act_show.triggered.connect(self._restore_from_tray)
        act_claude = QAction("打开 AI 固定出口护盾", self)
        act_claude.triggered.connect(lambda: (self._restore_from_tray(), self.switch_workspace(CLAUDE_WORKSPACE)))

        act_scan = QAction("立即执行智能体检", self)
        act_scan.triggered.connect(lambda: (self._restore_from_tray(), self.start_full_scan()))

        act_scrub = QAction("一键清空剪贴板", self)
        act_scrub.triggered.connect(self._manual_scrub_clipboard)

        menu.addAction(act_show)
        menu.addAction(act_claude)
        menu.addAction(act_scan)
        menu.addAction(act_scrub)
        menu.addSeparator()

        self.act_tray_code_red = QAction("启动「红色警戒」断网", self)
        self.act_tray_code_red.triggered.connect(self._handle_tray_code_red)
        menu.addAction(self.act_tray_code_red)

        menu.addSeparator()
        act_quit = QAction("彻底退出神盾", self)
        act_quit.triggered.connect(self.quit_completely)
        menu.addAction(act_quit)

        self.tray.setContextMenu(menu)
        self.tray.activated.connect(self._on_tray_activated)
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray.show()

    def _restore_from_tray(self) -> None:
        self.setWindowState(self.windowState() & ~Qt.WindowState.WindowMinimized | Qt.WindowState.WindowActive)
        self.showNormal()
        self.raise_()
        self.activateWindow()
        try:
            import ctypes
            hwnd = int(self.winId())
            ctypes.windll.user32.ShowWindow(hwnd, 1)
            ctypes.windll.user32.ShowWindow(hwnd, 9)
            ctypes.windll.user32.SetForegroundWindow(hwnd)
        except Exception:
            pass

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (QSystemTrayIcon.ActivationReason.Trigger, QSystemTrayIcon.ActivationReason.DoubleClick):
            self._restore_from_tray()

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802
        if (not self._force_quit
                and self._ui_settings.get("close_behavior", "tray") == "quit"):
            # 退出确认统一由 quit_completely 的三选对话框处理，避免双重弹框；
            # 用户在对话框取消时窗口保持打开。
            event.ignore()
            self.quit_completely()
            return
        if self._force_quit or not QSystemTrayIcon.isSystemTrayAvailable() or not self.tray.isVisible():
            self._live_conn_timer.stop()
            event.accept()
            return

        event.ignore()
        self.hide()
        if not self._tray_notified_once:
            self._tray_notified_once = True
            self.tray.showMessage(
                __app_name__,
                "神盾已最小化到系统托盘，继续为您提供剪贴板防劫持与一键「红色警戒」守护。",
                QSystemTrayIcon.MessageIcon.Information,
                3000,
            )

    def quit_completely(self) -> None:
        if self._force_quit or self._safe_exit_in_progress:
            return
        if self._smoke:
            self._begin_quit()
            return
        if not self.isVisible():
            self._restore_from_tray()  # 托盘退出时确认框不能藏在隐藏窗口后面
        box = QMessageBox(self)
        box.setWindowTitle("退出神盾")
        box.setIcon(QMessageBox.Icon.Question)
        box.setText("退出神盾时，网络规则如何处理？")
        box.setInformativeText(
            "「安全退出并恢复正常网络」：解除红色警戒与客户端直连锁，恢复神盾保存的网络快照，"
            "Edge 恢复直连且不再受保护——退出后不要在 Edge 打开 Claude。容器档将停止/断开。"
            "下次打开神盾或开机自启会重新布防上锁。\n\n"
            "「仅退出，保留锁定」：只退出程序，Edge 仍被直连锁拦截，"
            "必须经 Clash/神盾才能上网；适合临时重启神盾。"
        )
        safe_btn = box.addButton("安全退出并恢复正常网络", QMessageBox.ButtonRole.AcceptRole)
        keep_btn = box.addButton("仅退出，保留锁定", QMessageBox.ButtonRole.ActionRole)
        box.addButton("取消", QMessageBox.ButtonRole.RejectRole)
        box.setDefaultButton(safe_btn)
        box.exec()
        clicked = box.clickedButton()
        if clicked is safe_btn:
            self._start_safe_exit()
        elif clicked is keep_btn:
            self._begin_quit()

    def _reopen_locale_sync(self) -> None:
        """程序继续运行时恢复时区同步协调器并清除出口同步缓存，避免退出失败后卡死。"""
        coord = getattr(self, "_locale_sync", None)
        if coord is not None:
            coord.reopen()
        self._locale_synced_target = None

    def _perform_safe_exit_restore(self) -> tuple[bool, str]:
        coord = getattr(self, "_locale_sync", None)
        if coord is not None:
            coord.begin_closing()
        net_ok, net_msg = self.code_red.safe_exit_restore()
        loc_res = coord.shutdown_restore() if coord is not None else {"ok": True, "message": ""}
        loc_ok = bool(loc_res.get("ok", True))
        loc_msg = str(loc_res.get("message") or "")
        if not net_ok and not loc_ok:
            return (
                False,
                f"1) 网络恢复失败：{net_msg or '未知错误'}\n"
                f"2) 系统时区/地区恢复失败：{loc_msg or '恢复未完成'}",
            )
        if not net_ok:
            extra = (f"\n（系统时区/地区状态：{loc_msg}）"
                     if loc_msg and loc_msg != "无需恢复系统时区与地区" else "")
            return False, f"网络恢复失败：{net_msg or '未知错误'}{extra}"
        if not loc_ok:
            return (
                False,
                f"系统时区/地区恢复失败：{loc_msg or '恢复原始系统时区或当前用户地区未完成'}"
                f"\n（网络状态：{net_msg or '已恢复'}）",
            )
        if loc_msg and loc_msg != "无需恢复系统时区与地区":
            return True, f"{net_msg}；{loc_msg}" if net_msg else loc_msg
        return True, net_msg

    def _start_safe_exit(self) -> None:
        wizard = sys.modules.get("winshield.ui.deploy_dialog")
        if ((self._network_action and self._network_action.isRunning())
                or self._claude_busy or (wizard and wizard.background_busy())):
            # 与护盾 worker/部署向导的防火墙操作并发执行 recover 会竞态改规则；
            # 若此前已进入 closing（例如失败后重试刚好撞上巡检），必须重新打开协调器避免卡死。
            self._reopen_locale_sync()
            QMessageBox.information(self, "退出神盾", "已有一项网络设置正在处理，请稍候再退出。")
            return
        self._safe_exit_in_progress = True
        self._auto_arm_pending = False
        coord = getattr(self, "_locale_sync", None)
        if coord is not None:
            coord.begin_closing()
        # recover 与时区/地区按所有权恢复统一在后台线程执行，不阻塞 UI；成功才真正退出。
        # 期间巡检可能因锁被移除而熔断，_on_claude_event/_auto_code_red 已按
        # _safe_exit_in_progress 抑制自动红色警戒与熔断弹窗，避免刚恢复又被隔离。
        if not self._run_network_action(self._perform_safe_exit_restore, self._on_safe_exit_result):
            self._safe_exit_in_progress = False
            self._reopen_locale_sync()

    def _on_safe_exit_result(self, ok: bool, message: str) -> None:
        self._safe_exit_in_progress = False
        self._sync_code_red_visuals()
        if ok:
            self._begin_quit()
            return
        box = QMessageBox(self)
        box.setWindowTitle("安全退出未完成")
        box.setIcon(QMessageBox.Icon.Warning)
        box.setText("恢复正常网络或原始系统时区/地区未完成，神盾仍在运行。")
        box.setInformativeText(f"{message}\n\n可重试安全退出，或改选仅退出并保留锁定。")
        retry_btn = box.addButton("重试安全退出", QMessageBox.ButtonRole.AcceptRole)
        keep_btn = box.addButton("仅退出，保留锁定", QMessageBox.ButtonRole.ActionRole)
        box.addButton("留在程序内", QMessageBox.ButtonRole.RejectRole)
        box.setDefaultButton(retry_btn)
        box.exec()
        clicked = box.clickedButton()
        if clicked is retry_btn:
            self._start_safe_exit()
        elif clicked is keep_btn:
            self._begin_quit()
        else:
            self._reopen_locale_sync()
            if self.claude_guard:
                self.claude_guard.request.emit("refresh", None)

    def restart_application(self, *, prefer_installed: bool = False) -> None:
        """温和退出当前实例并重新启动当前程序（或已安装版 WinShield.exe）。"""
        import subprocess

        installed = default_installed_exe()
        if prefer_installed and installed.is_file():
            cmd = [str(installed), "--restart-from", str(os.getpid())]
        elif getattr(sys, "frozen", False):
            cmd = [str(Path(sys.executable).resolve()), "--restart-from", str(os.getpid())]
        else:
            pyw = Path(sys.executable).with_name("pythonw.exe")
            launcher = pyw if pyw.is_file() else Path(sys.executable)
            cmd = [str(launcher), str(Path(__file__).resolve().parent.parent.parent / "main.py"),
                   "--restart-from", str(os.getpid())]
        try:
            subprocess.Popen(cmd, close_fds=True)
        except OSError:
            pass
        self._begin_quit()

    def _begin_quit(self) -> None:
        if self._force_quit:
            return
        self._force_quit = True
        coord = getattr(self, "_locale_sync", None)
        if coord is not None:
            coord.begin_closing()
        self._finalize_guard_stats()
        if hasattr(self, "_breath_timer"):
            self._breath_timer.stop()
        if hasattr(self, "_stats_timer"):
            self._stats_timer.stop()
        self._live_conn_timer.stop()
        if hasattr(self, "_recheck_timer"):
            self._recheck_timer.stop()
        self._unregister_hotkey()
        if hasattr(self, "claude_page") and hasattr(self.claude_page, "isolation_panel"):
            self.claude_page.isolation_panel.release_on_exit()
        if self.claude_guard:
            self.claude_guard.stopped.connect(self._finish_quit)
            self.claude_guard.stop()
        else:
            self._finish_quit()

    def _finish_quit(self) -> None:
        workers = (self._scan_worker, self._net_worker, self._lan_worker, self._network_action,
                   self._update_check_worker, self._update_download_worker, self._update_launch_worker)
        wizard = sys.modules.get("winshield.ui.deploy_dialog")
        coord = getattr(self, "_locale_sync", None)
        if (any(worker and worker.isRunning() for worker in workers)
                or (wizard and wizard.background_busy())
                or (coord is not None and coord.is_busy())):
            QTimer.singleShot(100, self._finish_quit)
        else:
            self.tray.hide()
            QApplication.quit()

    def _on_claude_status(self, status: GuardStatus) -> None:
        self.claude_status = status
        self.claude_page.update_status(status)
        self._sync_tray_icon()
        tripped = bool(status.trip or status.risk)
        self._record_guard_transition(status, tripped)
        if self._was_tripped and not tripped and (status.armed or status.ready):
            self._notify_trip("已恢复", "护盾状态已恢复正常。")
        self._was_tripped = tripped
        if status.armed:
            self._auto_arm_pending = False
            self._sync_locale_with_exit(status)

    def _ensure_clash_on_start(self) -> None:
        if not self._ui_settings.get("launch_clash_on_start", True):
            return
        def _run():
            try:
                from winshield.startup import ensure_clash_running
                ensure_clash_running(enabled=True)
            except Exception:
                pass
        import threading
        threading.Thread(target=_run, daemon=True).start()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if not getattr(self, "_clash_launch_tried", False):
            self._clash_launch_tried = True
            QTimer.singleShot(800, self._ensure_clash_on_start)

    def _report_locale_sync_issue(self, detail: str) -> None:
        if self._force_quit or not detail:
            return
        self._on_claude_event("时区同步", detail)

    def _sync_locale_with_exit(self, status) -> None:
        if (self._smoke or self._force_quit or self._safe_exit_in_progress
                or not (self._ui_settings.get("sync_locale_with_exit", False)
                        and self._ui_settings.get("sync_locale_user_set", False))):
            return
        coord = getattr(self, "_locale_sync", None)
        if coord is None:
            return
        if coord.is_closing():
            self._report_locale_sync_issue("时区/地区同步未执行：同步协调器处于退出锁定状态（cancelled_closing）")
            return
        exits = [x for x in status.exits if x.timezone and x.country]
        if not exits:
            return
        target = (exits[0].timezone, exits[0].country)
        if getattr(self, "_locale_synced_target", None) == target:
            return
        self._locale_synced_target = target

        def _apply():
            issue = ""
            try:
                res = coord.apply_for_exit(target[0], target[1])
                tz_detail = res.get("tz_detail") or {}
                geo_detail = res.get("geo_detail") or {}
                tz_failed = tz_detail.get("status") in ("read_failed", "write_failed")
                geo_failed = geo_detail.get("status") in ("read_failed", "write_failed")
                if res.get("status") == "cancelled_closing":
                    self._locale_synced_target = None
                    issue = "时区/地区同步已取消：协调器处于退出锁定状态（cancelled_closing）"
                elif tz_failed or geo_failed:
                    self._locale_synced_target = None
                    parts = []
                    if tz_failed:
                        parts.append(f"系统时区 {tz_detail.get('target') or target[0]} ({tz_detail.get('status')})")
                    if geo_failed:
                        parts.append(f"当前用户地区 {geo_detail.get('target') or target[1]} ({geo_detail.get('status')})")
                    issue = "时区/地区同步未完全生效：" + "；".join(parts)
            except Exception as exc:
                self._locale_synced_target = None
                issue = f"时区/地区同步异常：{exc}"
            if issue:
                QTimer.singleShot(0, self, lambda msg=issue: self._report_locale_sync_issue(msg))

        import threading
        threading.Thread(target=_apply, name="WinShield-LocaleSync", daemon=True).start()

    def _on_claude_busy(self, busy: bool) -> None:
        self._claude_busy = busy
        self.claude_page.set_busy(busy)
        # 自动布防与手动布防走同一 rearm 路径：仅因直连锁缺失未 ready 时
        # rearm 文案为「安装直连锁并布防」，worker 会自愈装锁后布防。
        if (not busy and self._auto_arm_pending
                and (self.claude_status.ready or lock_only_blocked(self.claude_status) or split_only_blocked(self.claude_status))
                and not self.claude_status.armed and not self.code_red.active
                and not self._force_quit and not self._safe_exit_in_progress
                and self.claude_page.rearm.isEnabled()):
            self._auto_arm_pending = False
            self.claude_page.rearm.click()

    def _on_watch_trip(self, message: str) -> None:
        self._on_claude_status(replace(self.claude_status, armed=False, ready=False, trip=message))
        self._on_claude_event("熔断", message)

    def _on_claude_event(self, kind: str, message: str) -> None:
        if self._safe_exit_in_progress and kind == "熔断":
            # 安全退出恢复网络期间锁被移除引发的熔断是预期内的，
            # 不弹熔断窗、不触发自动红色警戒，避免刚恢复又被隔离。
            return
        self._notify_trip(kind, message)
        if kind == "熔断":
            self._auto_code_red(message)
        if kind == "熔断" and not self._force_quit:
            self._restore_from_tray()
            self.switch_workspace(CLAUDE_WORKSPACE)
            title, body = trip_alert_copy(
                message, auto_code_red=bool(self._ui_settings.get("auto_code_red_on_trip", True)),
            )
            alert = QMessageBox(QMessageBox.Icon.Critical, title, body,
                                QMessageBox.StandardButton.Ok, self)
            alert.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint)
            alert.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
            alert.open()

    def _sync_tray_icon(self) -> None:
        state = self.claude_status
        critical = bool(self.code_red.active or state.trip or state.risk)
        if not hasattr(self, "tray"):
            return
        if self._breathing_active():
            if not self._breath_timer.isActive():
                self._breath_timer.start()
            self._on_breath_tick()
        else:
            # 熔断/警戒/未布防/关闭呼吸：停表并恢复常亮状态图标
            self._breath_timer.stop()
            self.tray.setIcon(create_shield_icon(critical, guard="green" if state.armed else "amber"))
        tooltip = ("红色警戒 · 已断网隔离（网线图标不断属正常）" if self.code_red.active
                   else state.trip or state.risk or state.probe_jitter
                   or ("固定出口监控中" if state.armed else "待布防或安检未通过"))
        self.tray.setToolTip(f"{__app_name__} · {tooltip}")

    def _run_network_action(self, operation, on_result) -> bool:
        if self._network_action and self._network_action.isRunning():
            QMessageBox.information(self, "网络设置", "已有一项网络设置正在处理")
            return False
        self._network_action = NetworkActionWorker(operation, self)
        self._network_action.result.connect(on_result, Qt.ConnectionType.QueuedConnection)
        self._network_action.start()
        return True

    # ------------------------------------------------------------------
    # 扫描与数据渲染逻辑
    # ------------------------------------------------------------------
    def start_full_scan(self) -> None:
        if self._scan_worker is not None and self._scan_worker.isRunning():
            return
        self.btn_run_scan.setEnabled(False)
        self.btn_run_scan.setText("⏳ 正在深度体检...")
        self.progress_bar.setValue(5)
        self.lbl_scan_status.setText("正在启动多线程只读安全扫描...")

        self._scan_worker = FullScanWorker()
        self._scan_worker.progress.connect(self._on_scan_progress)
        self._scan_worker.finished_report.connect(self._on_scan_finished)
        self._scan_worker.start()

    def _on_scan_progress(self, pct: int, msg: str) -> None:
        self.progress_bar.setValue(pct)
        self.lbl_scan_status.setText(msg)

    def _on_scan_finished(self, report: SmartScanReport) -> None:
        self.current_report = report
        self.btn_run_scan.setEnabled(True)
        self.btn_run_scan.setText("重新全量体检")
        self.progress_bar.setValue(100)
        self.lbl_scan_status.setText(f"最近一次全量体检时间：{report.scanned_at}")

        self.score_ring.set_score(report.score, "安全健康分")
        self.lbl_grade_headline.setText(f"{report.grade_label}（{report.score} / 100）")

        f = report.system_facts
        self.lbl_sys_facts.setText(
            f"系统: {f.get('os_version', '-')}  |  "
            f"防火墙: {f.get('firewall', '-')}  |  "
            f"实时防护: {f.get('defender', '-')}  |  "
            f"UAC隔离: {f.get('uac', '-')}  |  "
            f"远程桌面: {f.get('rdp', '-')}  |  "
            f"当前模式: {f.get('is_admin', '-')}"
        )

        self._findings = report.findings
        self._ai_items = report.ai_items
        self._ports = report.open_ports
        self._conns = report.connections
        self._startups = report.startup_items
        self._lan_devs = report.lan_devices

        # 更新 4 张指标卡片
        actionable_count = sum(1 for x in self._findings if x.risk != RiskLevel.SAFE)
        crit_high_count = sum(1 for x in self._findings if x.risk in (RiskLevel.CRITICAL, RiskLevel.HIGH))
        self.card_risks.update_metric(
            f"{actionable_count} 项",
            f"含 {crit_high_count} 项高危/严重发现" if crit_high_count else "全部为中低风险提示或安全",
            "#EF4444" if crit_high_count else ("#F59E0B" if actionable_count else "#10B981"),
        )

        ai_warn = sum(1 for x in self._ai_items if x.risk != RiskLevel.SAFE)
        self.card_ai.update_metric(
            f"{len(self._ai_items)} 项",
            f"发现 {ai_warn} 项 MCP / 密钥风险" if ai_warn else "AI 与开发工具链状态良好",
            "#F59E0B" if ai_warn else "#10B981",
        )

        ext_ports = sum(1 for p in self._ports if "外部" in p.exposure_scope)
        self.card_ports.update_metric(
            f"{ext_ports} / {len(self._ports)}",
            f"{ext_ports} 个端口局域网可达，共 {len(self._ports)} 个监听",
            "#F97316" if ext_ports > 8 else "#34D399",
        )

        susp_conns = sum(1 for c in self._conns if c.risk in (RiskLevel.CRITICAL, RiskLevel.HIGH))
        self.card_conns.update_metric(
            f"{len(self._conns)} 条",
            f"含 {susp_conns} 条可疑脚本外联！" if susp_conns else "外部连接已解析主机域名",
            "#EF4444" if susp_conns else "#10B981",
        )

        self._render_findings_table()
        self._render_ai_table()
        self._render_ports_table()
        self._render_conns_table()
        self._render_startup_table()
        self._render_lan_table()

    def _render_findings_table(self) -> None:
        self.tbl_findings.setRowCount(len(self._findings))
        for row, item in enumerate(self._findings):
            self.tbl_findings.setItem(row, 0, make_risk_item(item.risk))
            self.tbl_findings.setItem(row, 1, make_table_item(item.category, align_center=True))
            self.tbl_findings.setItem(row, 2, make_table_item(item.title, tooltip=item.detail))
            self.tbl_findings.setItem(row, 3, make_table_item(item.recommendation, tooltip=item.recommendation))

    def _on_finding_selected(self) -> None:
        row = self.tbl_findings.currentRow()
        if row < 0 or row >= len(self._findings):
            self.btn_quick_fix.setEnabled(False)
            return
        f = self._findings[row]
        self.txt_finding_detail.setPlainText(
            f"【{f.category} · {f.risk.value}】{f.title}\n"
            f"详情说明：{f.detail}\n"
            f"检测依据：{f.evidence}   |   处置建议：{f.recommendation}"
        )
        self.btn_quick_fix.setEnabled(bool(f.fix_action_key))

    def _execute_finding_fix(self) -> None:
        row = self.tbl_findings.currentRow()
        if row < 0 or row >= len(self._findings):
            return
        action = self._findings[row].fix_action_key
        if action == "enable_firewall":
            def done(ok, message):
                QMessageBox.information(self, "防火墙加固", message if ok else f"未能开启防火墙：{message}")
                if ok:
                    self.start_full_scan()
            self._run_network_action(
                lambda: run_elevated_wait("netsh.exe", "advfirewall set allprofiles state on"), done,
            )
        elif action == "open_defender":
            open_windows_setting("windowsdefender:")
        elif action == "trust_mcp_baseline":
            self._handle_trust_mcp_baseline()

    def _render_ai_table(self) -> None:
        kw = self.inp_ai_filter.text().strip().lower()
        filtered = [
            x
            for x in self._ai_items
            if not kw or kw in f"{x.source} {x.item_type} {x.name} {x.location} {x.detail}".lower()
        ]
        self._filtered_ai = filtered
        self.tbl_ai.setRowCount(len(filtered))
        for row, x in enumerate(filtered):
            self.tbl_ai.setItem(row, 0, make_risk_item(x.risk))
            self.tbl_ai.setItem(row, 1, make_table_item(x.source))
            self.tbl_ai.setItem(row, 2, make_table_item(x.item_type, align_center=True))
            self.tbl_ai.setItem(row, 3, make_table_item(x.name))
            self.tbl_ai.setItem(row, 4, make_table_item(x.status_text))
            self.tbl_ai.setItem(row, 5, make_table_item(x.location, tooltip=x.location))

    def _on_ai_row_selected(self) -> None:
        row = self.tbl_ai.currentRow()
        items = getattr(self, "_filtered_ai", self._ai_items)
        if row < 0 or row >= len(items):
            return
        x = items[row]
        self.txt_ai_inspector.setPlainText(
            f"【{x.source} · {x.name}】({x.status_text})\n"
            f"位置：{x.location}\n"
            f"风险分析：{x.detail}\n"
            f"加固建议：{x.recommendation}"
        )

    def _rescan_ai_only(self) -> None:
        self._ai_items, _ = scan_ai_and_dev_safety()
        self._render_ai_table()

    def _handle_trust_mcp_baseline(self) -> None:
        cnt = trust_current_mcp_baseline()
        QMessageBox.information(self, "MCP 防篡改基线", f"已将当前 {cnt} 份本地 AI 客户端 MCP 配置文件写入 SHA-256 可信基线。")
        self._rescan_ai_only()

    def _open_selected_ai_location(self) -> None:
        row = self.tbl_ai.currentRow()
        items = getattr(self, "_filtered_ai", self._ai_items)
        if row < 0 or row >= len(items):
            return
        loc = items[row].location
        if os.path.exists(loc):
            folder = os.path.dirname(loc) if os.path.isfile(loc) else loc
            open_windows_setting(folder)

    def _render_ports_table(self) -> None:
        scope_idx = self.cmb_port_scope.currentIndex()
        kw = self.inp_port_filter.text().strip().lower()
        rows: List[PortEntry] = []
        for p in self._ports:
            if scope_idx == 1 and "外部" not in p.exposure_scope:
                continue
            if scope_idx == 2 and "回环" not in p.exposure_scope:
                continue
            if kw and kw not in f"{p.port} {p.process_name} {p.service_hint} {p.local_ip} {p.exe_path}".lower():
                continue
            rows.append(p)

        self.tbl_ports.setRowCount(len(rows))
        for r, p in enumerate(rows):
            self.tbl_ports.setItem(r, 0, make_risk_item(p.risk))
            self.tbl_ports.setItem(r, 1, make_table_item(p.protocol, align_center=True))
            self.tbl_ports.setItem(r, 2, make_table_item(f"{p.local_ip}:{p.port}"))
            self.tbl_ports.setItem(r, 3, make_table_item(p.exposure_scope, align_center=True))
            self.tbl_ports.setItem(r, 4, make_table_item(p.process_name))
            self.tbl_ports.setItem(r, 5, make_table_item(str(p.pid), align_center=True))
            self.tbl_ports.setItem(r, 6, make_table_item(p.service_hint))
            desc = f"{p.risk_reason}" + (f"  [{p.exe_path}]" if p.exe_path else "")
            self.tbl_ports.setItem(r, 7, make_table_item(desc, tooltip=desc))

    def _render_conns_table(self) -> None:
        kw = self.inp_conn_filter.text().strip().lower()
        rows = [
            c
            for c in self._conns
            if not kw or kw in f"{c.process_name} {c.remote_host} {c.remote_ip} {c.remote_port} {c.exe_path}".lower()
        ]
        self._filtered_conns = rows
        self.tbl_conns.setRowCount(len(rows))
        for r, c in enumerate(rows):
            self.tbl_conns.setItem(r, 0, make_risk_item(c.risk))
            self.tbl_conns.setItem(r, 1, make_table_item(c.process_name))
            self.tbl_conns.setItem(r, 2, make_table_item(str(c.pid), align_center=True))
            self.tbl_conns.setItem(r, 3, make_table_item(c.remote_host, tooltip=c.remote_host))
            self.tbl_conns.setItem(r, 4, make_table_item(f"{c.remote_ip}:{c.remote_port}"))
            self.tbl_conns.setItem(r, 5, make_table_item(c.status, align_center=True))
            desc = f"{c.risk_reason}" + (f"  [{c.exe_path}]" if c.exe_path else "")
            self.tbl_conns.setItem(r, 6, make_table_item(desc, tooltip=desc))

    def _toggle_live_conn_refresh(self, checked: bool) -> None:
        if checked:
            self._live_conn_timer.start()
        else:
            self._live_conn_timer.stop()

    def _refresh_network_only(self) -> None:
        if self._net_worker is not None and self._net_worker.isRunning():
            return
        self._net_worker = QuickNetworkWorker()
        self._net_worker.finished_net.connect(self._on_quick_net_done)
        self._net_worker.start()

    def _on_quick_net_done(self, ports: List[PortEntry], conns: List[ConnectionEntry]) -> None:
        self._ports = ports
        self._conns = conns
        self._render_ports_table()
        self._render_conns_table()

    def _kill_selected_table_pid(self, table: QTableWidget, pid_col: int, name_col: int) -> None:
        row = table.currentRow()
        if row < 0:
            QMessageBox.information(self, "提示", "请先在表格中选中要终止的进程行。")
            return
        pid_item = table.item(row, pid_col)
        name_item = table.item(row, name_col)
        if not pid_item:
            return
        pid = int(pid_item.text() or "0")
        pname = name_item.text() if name_item else str(pid)
        if pid in (0, 4, os.getpid()):
            QMessageBox.warning(self, "受保护进程", "系统内核或神盾自身进程不可终止。")
            return
        ans = QMessageBox.question(
            self,
            "确认终止进程",
            f"确定要强制终止进程 `{pname}` (PID: {pid}) 吗？",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if ans == QMessageBox.StandardButton.Yes:
            try:
                psutil.Process(pid).terminate()
                QTimer.singleShot(500, self._refresh_network_only)
            except Exception as exc:
                QMessageBox.warning(self, "终止失败", f"未能结束该进程（可能需要管理员权限）：{exc}")

    def _block_selected_conn_app(self) -> None:
        row = self.tbl_conns.currentRow()
        rows = getattr(self, "_filtered_conns", self._conns)
        if row < 0 or row >= len(rows):
            QMessageBox.information(self, "提示", "请先在表格中选择一条要封禁的程序连接。")
            return
        target = rows[row]
        if not target.exe_path:
            QMessageBox.warning(self, "无法封禁", "无法获取该系统内核服务的独立可执行文件路径。")
            return
        ans = QMessageBox.question(
            self,
            "防火墙出站拦截",
            f"确定要在 Windows 防火墙中禁止此程序访问外部网络吗？\n\n程序：{target.process_name}\n路径：{target.exe_path}",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if ans == QMessageBox.StandardButton.Yes:
            self._run_network_action(lambda: block_executable_in_firewall(target.exe_path),
                                     lambda _, msg: QMessageBox.information(self, "防火墙规则", msg))

    def _clear_winshield_fw_blocks(self) -> None:
        self._run_network_action(unblock_winshield_firewall_rules,
                                 lambda _, msg: QMessageBox.information(self, "防火墙规则清理", msg))

    # ------------------------------------------------------------------
    # 剪贴板护盾交互
    # ------------------------------------------------------------------
    def _on_clipboard_settings_changed(self) -> None:
        en = self.chk_cb_enable.isChecked()
        self.clipboard_guard.enabled = en
        self.clipboard_guard.auto_block_malicious_cmd = self.chk_cb_autoblock.isChecked()
        self.clipboard_guard.auto_scrub_secrets = self.chk_cb_autoscrub.isChecked()

        if en:
            self.lbl_guard_pill.setText("● 剪贴板护盾已开启")
            self.lbl_guard_pill.setStyleSheet(
                "color: #10B981; background-color: rgba(16, 185, 129, 0.12); border: 1px solid rgba(16, 185, 129, 0.45); "
                "border-radius: 7px; padding: 6px 10px; font-size: 11px; font-weight: 600;"
            )
        else:
            self.lbl_guard_pill.setText("○ 剪贴板护盾已暂停")
            self.lbl_guard_pill.setStyleSheet(
                "color: #64748B; background-color: rgba(100, 116, 139, 0.12); border: 1px solid rgba(100, 116, 139, 0.40); "
                "border-radius: 7px; padding: 6px 10px; font-size: 11px; font-weight: 600;"
            )

    def _manual_scrub_clipboard(self) -> None:
        self.clipboard_guard.scrub_clipboard_now()
        if self.tray.isVisible():
            self.tray.showMessage(__app_name__, "系统剪贴板已安全无痕清空。", QSystemTrayIcon.MessageIcon.Information, 1800)

    def _on_clipboard_event(self, ev: ClipboardEvent) -> None:
        hist = self.clipboard_guard.history
        self.tbl_clipboard.setRowCount(len(hist))
        for r, item in enumerate(hist):
            self.tbl_clipboard.setItem(r, 0, make_table_item(item.timestamp, align_center=True))
            self.tbl_clipboard.setItem(r, 1, make_risk_item(item.risk))
            self.tbl_clipboard.setItem(r, 2, make_table_item(item.event_type))
            self.tbl_clipboard.setItem(r, 3, make_table_item(item.preview_masked))
            self.tbl_clipboard.setItem(r, 4, make_table_item(item.action_taken))
            self.tbl_clipboard.setItem(r, 5, make_table_item(item.detail, tooltip=item.detail))

        if ev.risk in (RiskLevel.CRITICAL, RiskLevel.HIGH) and self.tray.isVisible():
            self.tray.showMessage(
                f"神盾拦截警报：{ev.event_type}",
                f"{ev.action_taken}\n{ev.detail}",
                QSystemTrayIcon.MessageIcon.Warning,
                4500,
            )

    # ------------------------------------------------------------------
    # 启动项与局域网渲染
    # ------------------------------------------------------------------
    def _render_startup_table(self) -> None:
        t_idx = self.cmb_startup_type.currentIndex()
        type_filter = self.cmb_startup_type.currentText()
        kw = self.inp_startup_filter.text().strip().lower()

        rows: List[StartupEntry] = []
        for s in self._startups:
            if t_idx > 0 and s.source_type != type_filter:
                continue
            if kw and kw not in f"{s.name} {s.command_or_path} {s.location} {s.reason}".lower():
                continue
            rows.append(s)

        self._filtered_startups = rows
        self.tbl_startup.setRowCount(len(rows))
        for r, s in enumerate(rows):
            self.tbl_startup.setItem(r, 0, make_risk_item(s.risk))
            self.tbl_startup.setItem(r, 1, make_table_item(s.source_type, align_center=True))
            self.tbl_startup.setItem(r, 2, make_table_item(s.name))
            self.tbl_startup.setItem(r, 3, make_table_item(s.location))
            self.tbl_startup.setItem(r, 4, make_table_item(s.reason, tooltip=s.reason))
            self.tbl_startup.setItem(r, 5, make_table_item(s.command_or_path, tooltip=s.command_or_path))

    def _on_startup_row_selected(self) -> None:
        row = self.tbl_startup.currentRow()
        rows = getattr(self, "_filtered_startups", self._startups)
        if row < 0 or row >= len(rows):
            return
        s = rows[row]
        self.txt_startup_inspector.setPlainText(
            f"[{s.source_type}] {s.name}  ({s.location})\n"
            f"风险评估：{s.reason}\n"
            f"执行命令：{s.command_or_path}"
        )

    def _refresh_lan_only(self) -> None:
        if self._lan_worker is not None and self._lan_worker.isRunning():
            return
        self._lan_worker = QuickLanWorker()
        self._lan_worker.finished_lan.connect(self._on_quick_lan_done)
        self._lan_worker.start()

    def _on_quick_lan_done(self, devs: List[LanDevice]) -> None:
        self._lan_devs = devs
        self._render_lan_table()

    def _render_lan_table(self) -> None:
        kw = self.inp_lan_filter.text().strip().lower()
        rows = [
            d
            for d in self._lan_devs
            if not kw or kw in f"{d.ip} {d.mac} {d.vendor_hint} {d.device_type}".lower()
        ]
        self.tbl_lan.setRowCount(len(rows))
        for r, d in enumerate(rows):
            self.tbl_lan.setItem(r, 0, make_risk_item(d.risk))
            self.tbl_lan.setItem(r, 1, make_table_item(d.ip))
            self.tbl_lan.setItem(r, 2, make_table_item(d.mac, align_center=True))
            self.tbl_lan.setItem(r, 3, make_table_item(d.vendor_hint))
            self.tbl_lan.setItem(r, 4, make_table_item(d.device_type))
            self.tbl_lan.setItem(r, 5, make_table_item(d.interface_ip, align_center=True))
            self.tbl_lan.setItem(r, 6, make_table_item(d.note))

    # ------------------------------------------------------------------
    # 红色警戒 (Code Red) 控制中心
    # ------------------------------------------------------------------
    def _selected_code_red_mode(self) -> str:
        if self.rb_cr_adapter.isChecked():
            return CodeRedMode.ADAPTER_CUTOFF
        if self.rb_cr_drill.isChecked():
            return CodeRedMode.SAFE_DRILL
        return CodeRedMode.FIREWALL_LOCKDOWN

    def _auto_code_red(self, reason: str) -> None:
        if not self._ui_settings.get("auto_code_red_on_trip", True):
            return
        if self.code_red.active or self._force_quit or self._safe_exit_in_progress:
            return
        mode = CodeRedMode.FIREWALL_LOCKDOWN
        self.claude_page.set_code_red(True)
        if self.claude_guard:
            self.claude_guard.request.emit("red", None)
        def done(ok, msg):
            self._sync_code_red_visuals()
            if ok:
                self.tray.showMessage("已自动断网隔离", f"{reason}；网络已彻底隔离，排查后点解除红色警戒恢复。",
                                      QSystemTrayIcon.MessageIcon.Critical, 6000)
            else:
                QMessageBox.warning(self, "自动断网未完成", msg)
        self._run_network_action(lambda: self.code_red.activate_code_red(mode), done)

    def _handle_code_red_toggle(self) -> None:
        if self.code_red.active:
            self._handle_code_red_restore()
            return

        mode = self._selected_code_red_mode()
        if mode != CodeRedMode.SAFE_DRILL:
            mode_desc = "防火墙全向封锁断网" if mode == CodeRedMode.FIREWALL_LOCKDOWN else "禁用所有活动物理网卡"
            ans = QMessageBox.warning(
                self,
                "确认启动红色警戒",
                f"即将执行【{mode_desc}】！\n\n"
                "生效后本机所有网页、聊天软件与远程连接将立即中断，直到您点击「解除红色警戒」。\n"
                "是否立即锁死网络？",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            )
            if ans != QMessageBox.StandardButton.Yes:
                return

        self.claude_page.set_code_red(True)
        if self.claude_guard and mode != CodeRedMode.SAFE_DRILL:
            self.claude_guard.request.emit("red", None)

        def done(ok, msg):
            self._sync_code_red_visuals()
            if ok:
                self.tray.showMessage("红色警戒已激活", msg, QSystemTrayIcon.MessageIcon.Critical, 4000)
            else:
                QMessageBox.warning(self, "红色警戒未完成", msg)

        self._run_network_action(lambda: self.code_red.activate_code_red(mode), done)

    def _handle_code_red_restore(self) -> None:
        def done(ok, msg):
            self._sync_code_red_visuals()
            if self.claude_guard:
                self.claude_guard.request.emit("refresh", None)
            if ok:
                QMessageBox.information(self, "网络已恢复", msg)
            else:
                QMessageBox.warning(self, "恢复提示", msg)
        self._run_network_action(self.code_red.deactivate_code_red, done)

    def _handle_tray_code_red(self) -> None:
        if self.code_red.active:
            self._handle_code_red_restore()
        else:
            self._restore_from_tray()
            self.switch_workspace(7)

    def _sync_code_red_visuals(self) -> None:
        active = self.code_red.active
        self._sync_tray_icon()
        self.claude_page.set_code_red(active)

        self.banner_code_red.setVisible(active)
        if active:
            mode_tag = {
                CodeRedMode.FIREWALL_LOCKDOWN: "防火墙全向流量封锁中",
                CodeRedMode.ADAPTER_CUTOFF: "活动物理网卡已紧急熔断下线",
                CodeRedMode.SAFE_DRILL: "安全演练模拟隔离中 (真实网络未切断)",
            }.get(self.code_red.active_mode, "紧急隔离中")
            self.lbl_banner_text.setText(f"【红色警戒生效中 · {mode_tag}】激活时间：{self.code_red.activated_at}")
            self.lbl_cr_state_title.setText(f"当前状态：红色警戒紧急隔离已生效（{mode_tag}）")
            self.lbl_cr_state_title.setStyleSheet("color: #F87171; font-size: 17px; font-weight: 700;")
            self.lbl_cr_state_desc.setText(f"激活于 {self.code_red.activated_at}。排查完威胁后，点击下方绿色按钮即可一键恢复正常联网。")

            self.btn_cr_trigger.setText("解除红色警戒 · 立即恢复正常网络")
            self.btn_cr_trigger.setProperty("class", "SafeRestoreBtn")
            if hasattr(self, "act_tray_code_red"):
                self.act_tray_code_red.setText("解除「红色警戒」恢复联网")
        else:
            self.lbl_cr_state_title.setText("当前状态：常规联网防护模式（网络畅通）")
            self.lbl_cr_state_title.setStyleSheet("color: #10B981; font-size: 17px; font-weight: 700;")
            self.lbl_cr_state_desc.setText(
                "需要紧急止损时，请选择下方隔离级别并点击「启动红色警戒」。所有操作均会自动保存快照，随时一键无损恢复联网。"
            )
            self.btn_cr_trigger.setText("立即启动红色警戒 (一键断网隔离)")
            self.btn_cr_trigger.setProperty("class", "DangerBtn")
            if hasattr(self, "act_tray_code_red"):
                self.act_tray_code_red.setText("启动「红色警戒」断网")

        self.btn_cr_trigger.style().unpolish(self.btn_cr_trigger)
        self.btn_cr_trigger.style().polish(self.btn_cr_trigger)
        self.rb_cr_firewall.setEnabled(not active)
        self.rb_cr_adapter.setEnabled(not active)
        self.rb_cr_drill.setEnabled(not active)

    def _open_project_folder(self) -> None:
        open_windows_setting(str(get_project_root()))
