"""One-click deployment UI. Work is queued to the existing guard thread."""
from __future__ import annotations

import os
from pathlib import Path
import time

from PySide6.QtCore import QObject, QThread, QTimer, Signal, Slot, Qt
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QFrame, QGridLayout, QHBoxLayout,
    QLabel, QLineEdit, QMessageBox, QProgressBar, QPushButton, QScrollArea, QTextEdit, QVBoxLayout,
    QWidget,
)

from winshield import __version__

from winshield.acceptance import format_acceptance_report, kernel_stop_plan, run_acceptance
from winshield.acceptance_probes import build_probes
from winshield.deploy import STAGES, STAGE_NAMES, preview_local_profile
from winshield.guide import build_ai_guide, save_guides
from winshield.preflight import collect_preflight, format_preflight_report, recommend_mode


def stage_estimate(stage: str | None, topology: str, e_bootstrap: bool = False) -> str:
    estimates = {
        "preflight": "约 5–20 秒",
        "components": "约 1–3 分钟（首次安装）" if topology != "E" or e_bootstrap else "约 1–5 秒",
        "profile": "约 10–60 秒（含启动内核）" if e_bootstrap else "约 5–30 秒",
        "node": {"B": "手动选择后约 20–60 秒", "D": "约 20–60 秒"}.get(topology, "手动选择"),
        "route": "约 30–120 秒" if topology == "C" else "约 10–60 秒",
        "pin": "手动确认后约 10–45 秒",
        "firewall": "约 10–45 秒（另计授权等待）",
        "shortcuts": "约 2–10 秒",
        "arm": "约 15–90 秒",
    }
    return estimates.get(stage, "")


def current_estimate(status: dict) -> str:
    if status.get("rolling_back"):
        return ""
    return stage_estimate(status.get("working_stage") or status.get("next"), status.get("topology", ""),
                          bool(status.get("e_bootstrap")))


def progress_summary(status: dict) -> tuple[int, str]:
    steps = status.get("steps", {})
    done = sum(steps.get(stage) in ("done", "skipped") for stage in STAGES)
    working = status.get("working_stage")
    next_stage = status.get("next")
    names = dict(zip(STAGES, STAGE_NAMES))
    topology = status.get("topology")
    if topology in ("B", "D"):
        names["node"] = "前置与 VPS 连通性" if topology == "B" else "VPS 连通性"
    if working in names:
        verb = "正在回滚" if status.get("rolling_back") else "正在执行"
        return done, f"{verb} · {names[working]}"
    if status.get("rolling_back"):
        return done, "回滚暂停 · 可继续回滚"
    if next_stage is None:
        return done, status.get("message") or "部署已完成"
    if steps.get(next_stage) == "failed":
        return done, f"{names[next_stage]}未完成 · 可重试"
    if steps.get(next_stage) == "running":
        return done, f"{names[next_stage]}中断 · 可继续"
    if next_stage == "node":
        return done, {"B": "等待选择机场前置节点", "D": "等待验证 VPS"}.get(topology, "等待选择固定节点")
    if next_stage == "pin":
        return done, "等待确认实测出口"
    return done, f"下一步 · {names[next_stage]}" if next_stage in names else ""


def label(text: str, style: str = "BodyText") -> QLabel:
    widget = QLabel(text)
    widget.setWordWrap(True)
    widget.setTextFormat(Qt.TextFormat.PlainText)
    widget.setProperty("class", style)
    return widget


class _TaskWorker(QObject):
    """Run a callable off the UI thread; result delivered via signals."""

    finished = Signal(object)
    failed = Signal(str)

    def __init__(self, fn):
        super().__init__()
        self._fn = fn

    def run(self):
        try:
            self.finished.emit(self._fn())
        except Exception as exc:  # surfaced in UI, never raised across threads
            self.failed.emit(str(exc))


class _UiCallback(QObject):
    """Lives in the UI thread so queued signals land there (plain closures would run on the worker).

    Parented to the dialog: if the dialog is destroyed first, Qt drops the pending delivery.
    """

    def __init__(self, parent, on_done, on_failed):
        super().__init__(parent)
        self._on_done = on_done
        self._on_failed = on_failed

    @Slot(object)
    def done(self, result):
        self._on_done(result)
        self.deleteLater()

    @Slot(str)
    def failed(self, error):
        self._on_failed(error)
        self.deleteLater()


# Threads are deliberately unparented and kept alive here, so closing/deleting the dialog
# never destroys a running QThread (which aborts the process with 0xC0000409).
_ACTIVE_TASKS: dict[QThread, _TaskWorker] = {}


def start_background(owner: QObject, fn, on_done, on_failed) -> QThread:
    thread = QThread()
    worker = _TaskWorker(fn)
    worker.moveToThread(thread)
    callback = _UiCallback(owner, on_done, on_failed)
    thread.started.connect(worker.run)
    worker.finished.connect(callback.done)
    worker.failed.connect(callback.failed)
    worker.finished.connect(thread.quit)
    worker.failed.connect(thread.quit)
    _ACTIVE_TASKS[thread] = worker
    thread.finished.connect(lambda: _ACTIVE_TASKS.pop(thread, None))
    thread.start()
    return thread


def background_busy() -> bool:
    """True while any wizard background task is still running; app quit must wait for it."""
    return any(thread.isRunning() for thread in list(_ACTIVE_TASKS))


def _card() -> tuple[QFrame, QVBoxLayout]:
    frame = QFrame()
    frame.setProperty("class", "Card")
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(16, 14, 16, 14)
    layout.setSpacing(8)
    return frame, layout


class DeployDialog(QDialog):
    request = Signal(str, object)
    STEP_TIMEOUT_MS = 30_000

    def __init__(self, parent=None, *, scan_environment: bool = True,
                 restart_callback=None, step_timeout_ms: int | None = None):
        super().__init__(parent)
        self.setObjectName("DeployDialog")
        self.setWindowTitle(f"一键部署 · 神盾 WinShield v{__version__}")
        self.setWindowFlag(Qt.WindowType.WindowMaximizeButtonHint, True)
        self.setWindowOpacity(1.0)
        self.setMinimumSize(670, 400)
        self.setSizeGripEnabled(True)
        available = (parent.screen() if parent else self.screen()).availableGeometry()
        self.resize(min(1050, available.width() - 48), min(860, available.height() - 48))
        self.state: dict = {}
        self.waiting = False
        self.loading = False
        self.migration = ""
        self._preflight: dict = {}
        self._acceptance_text = ""
        self._local_source: Path | None = None
        self._preview_generation = 0
        self._preview_ready = False
        self._restart_callback = restart_callback
        self._step_timeout_ms = int(step_timeout_ms if step_timeout_ms is not None else self.STEP_TIMEOUT_MS)
        self._wait_started_at = 0.0
        self._watchdog_timer = QTimer(self)
        self._watchdog_timer.setSingleShot(True)
        self._watchdog_timer.timeout.connect(self._on_step_timeout)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.viewport().setAutoFillBackground(False)
        content = QWidget()
        content.setAutoFillBackground(False)
        box = QVBoxLayout(content)
        box.setContentsMargins(24, 20, 24, 20)
        box.setSpacing(12)
        scroll.setWidget(content)
        outer.addWidget(scroll)
        header, header_box = _card()
        outer.insertWidget(0, header)
        heading = label(f"固定出口部署向导（运行中 v{__version__} · PID {os.getpid()}）", "HeadingText")
        heading.setStyleSheet("font-size: 21px; font-weight: 700;")
        header_box.addWidget(heading)
        # 步骤超时 / 后台无响应提示栏
        self.stall_banner = QFrame()
        self.stall_banner.setObjectName("WizardStallBanner")
        self.stall_banner.setStyleSheet(
            "#WizardStallBanner { background-color: rgba(239, 68, 68, 0.16); "
            "border: 1px solid #EF4444; border-radius: 8px; }"
        )
        stall_row = QHBoxLayout(self.stall_banner)
        stall_row.setContentsMargins(12, 8, 12, 8)
        stall_row.setSpacing(10)
        self.stall_label = label("", "BodyText")
        self.stall_label.setStyleSheet("color: #F87171; font-weight: 700; font-size: 13px;")
        self.btn_stall_wait = QPushButton("继续等待")
        self.btn_stall_wait.setProperty("class", "SecondaryBtn")
        self.btn_stall_wait.clicked.connect(self._continue_waiting)
        self.btn_stall_restart = QPushButton("重启神盾")
        self.btn_stall_restart.setProperty("class", "DangerBtn")
        self.btn_stall_restart.clicked.connect(self._trigger_restart)
        stall_row.addWidget(self.stall_label, 1)
        stall_row.addWidget(self.btn_stall_wait)
        stall_row.addWidget(self.btn_stall_restart)
        self.stall_banner.setVisible(False)
        header_box.addWidget(self.stall_banner)
        # 环境预检卡片（顶部，后台采集）
        preflight_card, preflight_box = _card()
        preflight_head = QHBoxLayout()
        preflight_title = label("1. 运行环境、工作模式与硬件预检", "HeadingText")
        self.rescan = QPushButton("重新扫描")
        self.rescan.setProperty("class", "SecondaryBtn")
        self.rescan.clicked.connect(self.scan_preflight)
        preflight_head.addWidget(preflight_title, 1)
        preflight_head.addWidget(self.rescan)
        preflight_box.addLayout(preflight_head)
        self.preflight_mode = label("正在后台扫描运行环境…", "BodyText")
        self.preflight_detail = label("", "MutedText")
        self.preflight_detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        preflight_box.addWidget(self.preflight_mode)
        preflight_box.addWidget(self.preflight_detail)
        box.addWidget(preflight_card)
        self.topology = QComboBox()
        self.topology.addItem("A · 订阅自带链式节点和家宽落地", "A")
        self.topology.addItem("B · 机场前置 + 自有 VPS", "B")
        self.topology.addItem("C · 单订阅固定节点", "C")
        self.topology.addItem("D · 自有 VPS 直连", "D")
        self.topology.addItem("E · 自动准备或接管 Clash Verge", "E")
        self.topology.setCurrentIndex(self.topology.findData("E"))
        self.topology.currentIndexChanged.connect(self._source_topology_changed)
        header_box.addWidget(self.topology)
        self.explanation = label("", "MutedText")
        box.addWidget(self.explanation)
        row = QHBoxLayout()
        self.source = QLineEdit()
        self.source.setEchoMode(QLineEdit.EchoMode.Password)
        self.source.setPlaceholderText("HTTPS 订阅链接")
        self.browse = QPushButton("选取 YAML")
        self.browse.setProperty("class", "SecondaryBtn")
        self.browse.clicked.connect(self.choose_file)
        self.local_name = QLineEdit()
        self.local_name.setReadOnly(True)
        self.clear_file = QPushButton("清除本地文件")
        self.clear_file.setProperty("class", "SecondaryBtn")
        self.clear_file.clicked.connect(self.clear_local_source)
        row.addWidget(self.source, 1)
        row.addWidget(self.local_name, 1)
        row.addWidget(self.browse)
        row.addWidget(self.clear_file)
        header_box.addLayout(row)
        self.source_feedback = label("", "MutedText")
        header_box.addWidget(self.source_feedback)
        self.vps_card, vps_box = _card()
        vps_box.addWidget(label("自有 VPS", "HeadingText"))
        vps_fields = QGridLayout()
        self.vps_protocol = QComboBox()
        self.vps_protocol.addItem("VLESS + TLS", "vless")
        self.vps_protocol.addItem("Trojan + TLS", "trojan")
        self.vps_server = QLineEdit()
        self.vps_server.setPlaceholderText("公网地址或域名")
        self.vps_port = QLineEdit("443")
        self.vps_exit = QLineEdit()
        self.vps_exit.setPlaceholderText("服务器地址为域名时必填")
        self.vps_tls = QLineEdit()
        self.vps_tls.setPlaceholderText("证书对应的域名，留空使用服务器地址")
        self.vps_secret = QLineEdit()
        self.vps_secret.setEchoMode(QLineEdit.EchoMode.Password)
        self.vps_secret.setPlaceholderText("VLESS UUID 或 Trojan 密码")
        for index, (caption, widget) in enumerate((
            ("协议", self.vps_protocol), ("服务器地址", self.vps_server), ("端口", self.vps_port),
            ("固定公网出口 IP", self.vps_exit), ("TLS 证书名称", self.vps_tls), ("密钥", self.vps_secret),
        )):
            vps_fields.addWidget(label(caption), index, 0)
            vps_fields.addWidget(widget, index, 1)
        vps_fields.setColumnStretch(1, 1)
        vps_box.addLayout(vps_fields)
        self.vps_notice = label("网站可能对数据中心 IP 另作验证或限制。密钥只存本机。", "MutedText")
        vps_box.addWidget(self.vps_notice)
        box.addWidget(self.vps_card)
        self.node = QComboBox()
        self.node.setPlaceholderText("选择固定节点")
        header_box.addWidget(self.node)
        self.firewall = QCheckBox("安装 Edge 直连锁（需管理员授权，也影响日常 Edge 窗口）")
        self.firewall.setChecked(True)
        self.autostart = QCheckBox("随 Windows 启动 WinShield")
        box.addWidget(self.firewall)
        box.addWidget(self.autostart)
        self.migrate = QPushButton("迁移旧绑定和界面设置（可选）")
        self.migrate.clicked.connect(self.choose_migration)
        box.addWidget(self.migrate, alignment=Qt.AlignmentFlag.AlignLeft)
        self.progress_title = label("", "HeadingText")
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, len(STAGES))
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setFixedHeight(10)
        progress_row = QHBoxLayout()
        progress_row.addWidget(self.progress_bar, 1)
        progress_row.addWidget(self.progress_title, 2)
        progress = QGridLayout()
        self.stage_labels = []
        for number, name in enumerate(STAGE_NAMES):
            stage = label(name, "MutedText")
            self.stage_labels.append(stage)
            progress.addWidget(stage, number // 3, number % 3)
        box.addLayout(progress)
        self.package_card, package_box = _card()
        self.package_label = label("", "BodyText")
        self.package_bar = QProgressBar()
        self.package_bar.setRange(0, 100)
        self.package_bar.setTextVisible(True)
        self.package_bar.setFixedHeight(14)
        self.package_meta = label("", "MutedText")
        self.package_meta.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        package_box.addWidget(self.package_label)
        package_box.addWidget(self.package_bar)
        package_box.addWidget(self.package_meta)
        self.package_card.hide()
        box.addWidget(self.package_card)
        desktop_row = QHBoxLayout()
        desktop_row.addWidget(label("受保护会话默认使用网页版。Claude Desktop 为可选原生组件。", "MutedText"), 1)
        self.install_desktop = QPushButton("安装 Claude Desktop（受限）")
        self.install_desktop.setProperty("class", "SecondaryBtn")
        self.install_desktop.clicked.connect(self.confirm_desktop_install)
        self.installing_desktop = False
        desktop_row.addWidget(self.install_desktop)
        box.addLayout(desktop_row)
        self.pins = label("", "HeadingText")
        self.pins.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        footer, footer_box = _card()
        footer_box.addWidget(self.pins)
        footer_box.addLayout(progress_row)
        self.message = label("每个阶段会先保存快照，失败后可以重试或回滚。", "BodyText")
        footer_box.addWidget(self.message)
        # 四维验收区（底部，后台执行）
        acceptance_card, acceptance_box = _card()
        acceptance_box.addWidget(label("四维网络防泄露实测", "HeadingText"))
        acceptance_box.addWidget(label(
            "防火墙 / IP 一致性 / DNS 解析路径 / 断核阻断。经神盾专用入口实测，不访问 claude.ai；报告已脱敏。",
            "MutedText"))
        acceptance_row = QHBoxLayout()
        self.acceptance_basic = QPushButton("基础三维核查")
        self.acceptance_basic.setProperty("class", "SecondaryBtn")
        self.acceptance_basic.clicked.connect(lambda: self.run_acceptance_ui("basic"))
        self.acceptance_standard = QPushButton("标准四维验收（含断核阻断）")
        self.acceptance_standard.setProperty("class", "SecondaryBtn")
        self.acceptance_standard.clicked.connect(lambda: self.run_acceptance_ui("standard"))
        self.acceptance_copy = QPushButton("一键复制报告")
        self.acceptance_copy.setProperty("class", "SecondaryBtn")
        self.acceptance_copy.setEnabled(False)
        self.acceptance_copy.clicked.connect(self.copy_acceptance_report)
        for button in (self.acceptance_basic, self.acceptance_standard, self.acceptance_copy):
            acceptance_row.addWidget(button)
        acceptance_box.addLayout(acceptance_row)
        self.acceptance_report = QTextEdit()
        self.acceptance_report.setReadOnly(True)
        self.acceptance_report.setPlaceholderText("验收报告将显示在这里（已脱敏，可复制给 AI 定位问题）。")
        self.acceptance_report.setMinimumHeight(110)
        acceptance_box.addWidget(self.acceptance_report)
        box.addWidget(acceptance_card)
        # 说明书导出
        guide_row = QHBoxLayout()
        self.guide_save = QPushButton("保存说明书双版本到桌面")
        self.guide_save.setProperty("class", "SecondaryBtn")
        self.guide_save.clicked.connect(self.save_guides_to_desktop)
        self.guide_copy_ai = QPushButton("一键复制 AI 版说明书")
        self.guide_copy_ai.setProperty("class", "SecondaryBtn")
        self.guide_copy_ai.clicked.connect(self.copy_ai_guide)
        guide_row.addWidget(self.guide_save)
        guide_row.addWidget(self.guide_copy_ai)
        guide_row.addStretch(1)
        box.addLayout(guide_row)
        actions = QHBoxLayout()
        self.yaml_fallback = QPushButton("改用选取 YAML 导入")
        self.yaml_fallback.setProperty("class", "SecondaryBtn")
        self.yaml_fallback.clicked.connect(self.choose_file)
        self.rollback = QPushButton("回滚本次部署")
        self.rollback.clicked.connect(self.confirm_rollback)
        self.forget = QPushButton("保留配置，开始新部署")
        self.forget.clicked.connect(lambda: self.send("forget", {}))
        self.secondary = QPushButton()
        self.secondary.clicked.connect(self.secondary_action)
        self.close_button = QPushButton("关闭")
        self.close_button.clicked.connect(self.reject)
        self.advance = QPushButton("开始部署")
        self.advance.setProperty("class", "PrimaryBtn")
        self.advance.clicked.connect(self.advance_stage)
        for button in (self.yaml_fallback, self.rollback, self.forget, self.secondary, self.close_button, self.advance):
            actions.addWidget(button)
        footer_box.addLayout(actions)
        outer.addWidget(footer)
        self.refresh_controls()
        if scan_environment:
            self.scan_preflight()

    # -- background helpers -------------------------------------------------
    def _run_background(self, fn, on_done, on_failed=None):
        return start_background(
            self, fn, on_done,
            on_failed or (lambda error: self.message.setText(f"后台任务失败：{error}")))

    def scan_preflight(self):
        self.rescan.setEnabled(False)
        self.preflight_mode.setText("正在后台扫描运行环境…")

        def done(preflight):
            self._preflight = preflight or {}
            mode = recommend_mode(self._preflight)
            self.preflight_mode.setText(f"✓ 当前推荐：{mode['label']}。{mode['reason']}")
            self.preflight_detail.setText(format_preflight_report(self._preflight))
            self.rescan.setEnabled(True)
            self.refresh_controls()

        def failed(error):
            self.preflight_mode.setText(f"环境预检失败：{error}（不影响手动部署）")
            self.rescan.setEnabled(True)

        self._run_background(collect_preflight, done, failed)

    def _guard(self):
        return getattr(self.parent(), "claude_guard", None)

    def run_acceptance_ui(self, level: str):
        confirm = False
        if level == "standard":
            plan = "\n".join(f"{i}. {step}" for i, step in enumerate(kernel_stop_plan(), 1))
            answer = QMessageBox.question(
                self, "确认断核阻断测试",
                "标准四维会经 Clash Verge 本地控制器临时撤下神盾专用入口 17896，模拟内核掉线。"
                "期间受保护会话会中断并触发熔断，其余上网不受影响；测试后自动恢复并重新布防。"
                f"\n\n{plan}\n\n继续执行吗？")
            if answer != QMessageBox.StandardButton.Yes:
                return
            confirm = True
        guard = self._guard()
        worker = getattr(guard, "worker", None)
        pins = tuple(getattr(worker, "pins", ()) or ()) or tuple(self.state.get("pins") or ())
        probes = build_probes(pins=pins, port=getattr(worker, "port", 0) or 0,
                              gate=getattr(guard, "gate", None))
        for button in (self.acceptance_basic, self.acceptance_standard):
            button.setEnabled(False)
        self.acceptance_report.setPlainText("正在后台执行验收（出口/DNS 回显约 20–60 秒）…")

        def done(report):
            self._acceptance_text = format_acceptance_report(report)
            self.acceptance_report.setPlainText(self._acceptance_text)
            self.acceptance_copy.setEnabled(True)
            for button in (self.acceptance_basic, self.acceptance_standard):
                button.setEnabled(True)
            kernel = report.get("dimensions", {}).get("kernel_stop", {})
            evidence = kernel.get("evidence") or {}
            if evidence.get("was_armed") and evidence.get("recovered") and evidence.get("exit_ok") is not False and guard:
                guard.request.emit("arm", None)
                self.message.setText("断核测试已恢复专用入口，已请求护盾重新安检并布防。")

        def failed(error):
            self.acceptance_report.setPlainText(f"验收执行失败：{error}")
            for button in (self.acceptance_basic, self.acceptance_standard):
                button.setEnabled(True)

        self._run_background(
            lambda: run_acceptance(level, probes=probes, pin=pins or None, confirm_kernel_stop=confirm),
            done, failed)

    def copy_acceptance_report(self):
        if self._acceptance_text:
            QApplication.clipboard().setText(self._acceptance_text)
            self.message.setText("验收报告已复制（已脱敏，可发给 AI 定位问题）。")

    def _guide_context(self) -> dict:
        return {
            "topology": self.topology.currentData(),
            "pin": self.state.get("pins") or None,
            "version": self.state.get("version") or "",
        }

    def save_guides_to_desktop(self):
        desktop = Path.home() / "Desktop"
        context = self._guide_context()
        self.guide_save.setEnabled(False)

        def done(paths):
            self.guide_save.setEnabled(True)
            self.message.setText(
                f"说明书已保存到桌面：{Path(paths['user_guide']).name} / {Path(paths['ai_guide']).name}")

        def failed(error):
            self.guide_save.setEnabled(True)
            self.message.setText(f"说明书保存失败：{error}")

        self._run_background(lambda: save_guides(desktop, context), done, failed)

    def copy_ai_guide(self):
        QApplication.clipboard().setText(build_ai_guide(self._guide_context()))
        self.message.setText("AI 版说明书已复制，可发给你的 AI 配合安装。")

    def choose_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "选取 Clash 配置", "", "Clash YAML (*.yaml *.yml)")
        if path:
            self.select_local_source(Path(path))

    def select_local_source(self, path: Path) -> None:
        self.source.clear()
        self._local_source = path
        self.local_name.setText(f"本地文件 · {path.name}")
        self._preview_local_source()

    def clear_local_source(self) -> None:
        self._reset_local_source()
        self.refresh_controls()
        self.source.setFocus()

    def _reset_local_source(self) -> None:
        self._preview_generation += 1
        self._local_source = None
        self._preview_ready = False
        self.local_name.clear()
        self.source_feedback.clear()

    def _source_topology_changed(self) -> None:
        if self.loading:
            return
        self._preview_local_source()

    def _e_needs_source(self) -> bool:
        bootstrap = self.state.get("e_bootstrap")
        return bool(bootstrap) if bootstrap is not None else not self._preflight.get("clash_verge")

    def _preview_local_source(self) -> None:
        path, topology = self._local_source, self.topology.currentData()
        self._preview_generation += 1
        generation = self._preview_generation
        self._preview_ready = False
        if path is None or topology not in {"A", "B", "C", "E"}:
            self.refresh_controls()
            return
        self.source_feedback.setText("正在预检本地 YAML…")
        self.refresh_controls()

        def finish(message: str, ready: bool) -> None:
            if generation != self._preview_generation:
                return
            self._preview_ready = ready
            self.source_feedback.setText(message)
            self.refresh_controls()

        self._run_background(
            lambda: preview_local_profile(path, topology),
            lambda count: finish(f"YAML 预检通过 · {count} 个可选节点", True),
            lambda error: finish(str(error), False),
        )

    def initialize(self):
        self.send("status", {})

    def choose_migration(self):
        self.migration = QFileDialog.getExistingDirectory(self, "选择旧 WinShield 的 data 文件夹")
        text = f"迁移来源 · {Path(self.migration).name}" if self.migration else "迁移旧绑定和界面设置（可选）"
        self.migrate.setText(text)

    def _arm_step_watchdog(self) -> None:
        self._wait_started_at = time.monotonic()
        self.stall_banner.setVisible(False)
        if self._step_timeout_ms > 0:
            self._watchdog_timer.start(self._step_timeout_ms)

    def _stop_step_watchdog(self) -> None:
        self._watchdog_timer.stop()
        self.stall_banner.setVisible(False)

    def _on_step_timeout(self) -> None:
        if not self.waiting:
            return
        elapsed = int(max(1, round(time.monotonic() - self._wait_started_at)))
        stage = self.state.get("working_stage") or self.state.get("next") or "初始化"
        self.stall_label.setText(
            f"后台无响应（已等待 {elapsed} 秒 · 阶段：{stage}）· 运行版本 v{__version__} · PID {os.getpid()}。"
            "若刚刚升级过，可能是旧实例残留导致，请点击「重启神盾」。"
        )
        self.stall_banner.setVisible(True)

    def _continue_waiting(self) -> None:
        if self.waiting:
            self._arm_step_watchdog()

    def _trigger_restart(self) -> None:
        self._stop_step_watchdog()
        if callable(self._restart_callback):
            self._restart_callback()
            return
        parent = self.parent()
        if parent is not None and hasattr(parent, "restart_application"):
            parent.restart_application()

    def send(self, action: str, values: dict):
        self.waiting = True
        self.message.setText("正在后台处理。需要提权时，Windows 会显示授权提示。")
        self._arm_step_watchdog()
        self.refresh_controls()
        self.request.emit("deploy", (action, values))

    def advance_stage(self):
        stage = self.state.get("next")
        if stage == "node" and self.topology.currentData() != "D" and self.node.currentIndex() < 0:
            self.message.setText("请先在节点列表中选择一个固定节点。")
            return
        self.send("advance", {
            "topology": self.topology.currentData(),
            "source": str(self._local_source) if self._local_source else self.source.text(),
            "node": self.node.currentData(), "confirm": self.state.get("pins") if stage == "pin" else None,
            "firewall": self.firewall.isChecked(), "autostart": self.autostart.isChecked(), "migration": self.migration,
            "vps": {"protocol": self.vps_protocol.currentData(), "server": self.vps_server.text(),
                    "port": self.vps_port.text(), "expected_ip": self.vps_exit.text(),
                    "servername": self.vps_tls.text(), "secret": self.vps_secret.text()},
        })

    def confirm_rollback(self):
        if QMessageBox.question(self, "回滚一键部署", "将恢复本次部署保存的配置，并断开当前受保护会话。继续回滚吗？") == QMessageBox.StandardButton.Yes:
            self.send("rollback", {})

    def confirm_desktop_install(self):
        from winshield.claude_desktop import install_claude_desktop
        from winshield.deploy import _host_arch

        title = "可选安装 Claude Desktop"
        prompt = "将下载匹配当前 Windows 架构的官方安装包，核验 SHA-256 和 Anthropic 签名后运行。受保护会话请继续使用网页版。"
        if QMessageBox.question(self, title, prompt) != QMessageBox.StandardButton.Yes:
            return
        self.installing_desktop = True
        self.refresh_controls()
        self.message.setText("正在后台下载并核验 Claude Desktop 安装包…")

        def complete(message):
            self.installing_desktop = False
            self.refresh_controls()
            self.message.setText(str(message))

        self._run_background(lambda: install_claude_desktop(_host_arch()), complete, complete)

    def secondary_action(self):
        stage = self.state.get("next")
        self.send("choose" if stage == "route" else "skip", {})

    def render(self, status: dict):
        self.state = status
        self.waiting = bool(status.get("working_stage"))
        if self.waiting:
            self._arm_step_watchdog()
        else:
            self._stop_step_watchdog()
        completed, summary = progress_summary(status)
        self.progress_title.setText(" · ".join(filter(None, (f"{completed}/{len(STAGES)}", summary, current_estimate(status)))))
        self.progress_bar.setValue(completed)
        self.loading = True
        try:
            if topology := status.get("topology"):
                self.topology.setCurrentIndex(self.topology.findData(topology))
                if "firewall" in status:
                    self.firewall.setChecked(status["firewall"])
                if "autostart" in status:
                    self.autostart.setChecked(status["autostart"])
            selected = self.node.currentData() or status.get("node")
            self.node.clear()
            for name, chained in status.get("nodes", {}).items():
                self.node.addItem(f"{name}  ·  链式" if chained else name, name)
            self.node.setCurrentIndex(self.node.findData(selected))
        finally:
            self.loading = False
        if status.get("steps", {}).get("profile") == "done":
            self.source.clear()
            self._reset_local_source()
        if status.get("steps", {}).get("node") == "done":
            self.vps_secret.clear()
        prefixes = {"pending": "待执行", "running": "处理中", "failed": "需重试", "done": "已完成", "skipped": "已跳过"}
        for stage, name, widget in zip(STAGES, STAGE_NAMES, self.stage_labels):
            state = status.get("steps", {}).get(stage, "pending")
            estimate = stage_estimate(stage, status.get("topology", ""), bool(status.get("e_bootstrap")))
            widget.setText(f"{prefixes[state]} · {name}\n{estimate}")
        pins = status.get("pins", [])
        self.pins.setText("实测最终出口  " + " / ".join(pins) if pins else "")
        self.pins.setVisible(bool(pins))
        pkg_prog = status.get("package_progress")
        pkg_report = str(status.get("package_report") or "").strip()
        if isinstance(pkg_prog, dict):
            self.package_label.setText(pkg_prog.get("text") or "正在下载并校验官方组件包…")
            if pkg_prog.get("indeterminate"):
                self.package_bar.setRange(0, 0)
            else:
                self.package_bar.setRange(0, 100)
                self.package_bar.setValue(int(pkg_prog.get("percent", 0)))
            self.package_bar.setVisible(True)
            meta = " · ".join(filter(None, (
                pkg_prog.get("name"),
                f"v{pkg_prog['version']}" if pkg_prog.get("version") else "",
                pkg_prog.get("arch"),
                "SHA-256 强制校验，不过绝不执行",
            )))
            self.package_meta.setText(meta)
            self.package_meta.setVisible(bool(meta))
            self.package_card.setVisible(True)
        elif pkg_report:
            lines = [line for line in pkg_report.splitlines() if line.strip()]
            self.package_label.setText(lines[-1] if lines else pkg_report)
            self.package_bar.setVisible(False)
            self.package_meta.setText("官方清单锁定版本与 SHA-256 校验记录")
            self.package_meta.setVisible(True)
            self.package_card.setVisible(True)
        else:
            self.package_card.setVisible(False)
        self.message.setText(status.get("message") or (
            "如 Windows 弹出授权提示，请核对当前部署阶段。" if status.get("working_stage") == "firewall"
            else "每个阶段会先保存快照，失败后可以重试或回滚。"
        ))
        self.refresh_controls()

    def refresh_controls(self):
        if self.loading:
            return
        topology = self.topology.currentData()
        active = bool(self.state.get("topology"))
        stage = self.state.get("next")
        rolling = self.state.get("rolling_back", False)
        finished = active and stage is None
        e_bootstrap = topology == "E" and self._e_needs_source()
        if self.state.get("e_bootstrap") is None and not self._preflight:
            e_description = "E 会检测本机 Clash Verge。干净环境会安装随包组件并导入配置，已有安装会使用当前订阅。"
        elif e_bootstrap:
            e_description = "首次部署 · 校验并安装随包 Clash Verge，导入订阅或本地 YAML，验证规则模式后接管 17896。"
        else:
            e_description = "接管现有链路 · 保留当前订阅。请保持 Clash Verge 在规则模式运行，向导会验证或配置 17896。"
        self.progress_title.setVisible(active)
        self.progress_bar.setVisible(active)
        self.explanation.setText({
            "A": "使用订阅自带的链式结构。Clash Verge 正在运行时，先从托盘退出。首次安装 Clash Verge 需要管理员授权。",
            "B": "提供机场订阅和自有 VPS，再选择机场前置节点。向导先验证两段链路，再保存配置。请先从托盘退出 Clash Verge。",
            "C": "多次验证节点出口再绑定。Clash Verge 正在运行时，先从托盘退出。首次安装 Clash Verge 需要管理员授权。",
            "D": "直接连接自有 VPS。向导先验证固定出口，再保存配置。请先从托盘退出 Clash Verge。",
            "E": e_description,
        }.get(topology, "请选择拓扑"))
        source_required = topology in {"A", "B", "C"} or (e_bootstrap and not self.state.get("e_profile_ready"))
        show_source = source_required and (not active or stage in ("preflight", "components", "profile"))
        local = show_source and self._local_source is not None
        self.source.setVisible(show_source and not local)
        self.local_name.setVisible(local)
        self.clear_file.setVisible(local)
        self.source_feedback.setVisible(local)
        self.browse.setVisible(show_source)
        self.yaml_fallback.setVisible(
            show_source and stage == "profile" and self.state.get("steps", {}).get("profile") == "failed"
        )
        self.vps_card.setVisible(topology in {"B", "D"} and (not active or stage in ("preflight", "components", "profile", "node")))
        self.vps_card.setEnabled(not self.waiting)
        if topology == "D":
            self.vps_notice.setText("⚠ 直连 VPS 不含机场前置加速。网站可能对数据中心 IP 另作验证或限制。密钥只存本机。")
            self.vps_notice.setStyleSheet("color: #B5791E; font-weight: 600;")
        else:
            self.vps_notice.setText("网站可能对数据中心 IP 另作验证或限制。密钥只存本机。")
            self.vps_notice.setStyleSheet("")
        self.migrate.setVisible(not active)
        self.migrate.setEnabled(not self.waiting)
        self.node.setVisible(stage == "node" and topology != "D")
        self.pins.setVisible(bool(self.state.get("pins")))
        if not active:
            self.package_card.setVisible(False)
            for step, name, widget in zip(STAGES, STAGE_NAMES, self.stage_labels):
                widget.setText(f"待执行 · {name}\n{stage_estimate(step, topology, e_bootstrap)}")
        for widget in (self.topology, self.firewall, self.autostart):
            widget.setEnabled(not active and not self.waiting)
        for widget in (self.source, self.browse, self.yaml_fallback, self.clear_file, self.node, self.close_button):
            widget.setEnabled(not self.waiting)
        self.install_desktop.setEnabled(not self.waiting and not self.installing_desktop)
        self.rollback.setEnabled(active and not self.waiting)
        can_change_topology = stage == "preflight" and self.state.get("steps", {}).get("preflight") == "failed"
        self.rollback.setText("回滚并改选拓扑" if can_change_topology else "回滚本次部署")
        self.forget.setVisible(finished and not rolling)
        self.forget.setEnabled(not self.waiting)
        alternative = {"firewall": "跳过直连锁", "shortcuts": "跳过快捷方式", "route": "重选节点"}.get(stage)
        if topology == "D" and stage == "route":
            alternative = None
        self.secondary.setVisible(bool(alternative and self.state.get("steps", {}).get(stage) == "failed" and not rolling))
        self.secondary.setEnabled(not self.waiting)
        self.secondary.setText(alternative or "")
        self.advance.setEnabled(not self.waiting and not rolling and not finished and not self.state.get("unavailable")
                                and (not local or self._preview_ready))
        if not active:
            text = "开始部署"
        elif stage == "pin":
            text = "确认并绑定出口"
        elif stage == "node":
            text = "验证 VPS" if topology == "D" else "使用此节点"
        else:
            text = "继续 / 重试"
        self.advance.setText(text)

    def reject(self):
        if not self.waiting:
            super().reject()
