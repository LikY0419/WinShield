"""Claude 护盾工作区：起飞安检、网页/原生入口分离、传输封堵与四段式应用分流。"""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QIntValidator
from PySide6.QtWidgets import (
    QComboBox, QFrame, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QMessageBox,
    QPlainTextEdit, QProgressBar, QPushButton, QScrollArea, QTabWidget, QVBoxLayout, QWidget,
)

from winshield.deploy import STAGES
from winshield.guards.app_split import DOMESTIC_APPS, SPLIT_PORT, WEB_ENTRIES
from winshield.guards.claude_guard import (
    ALL_CLIENT_ACTIONS, CHECK_NAMES, GuardStatus, lock_missing, lock_only_blocked, split_only_blocked,
)
from winshield.guards.claude_policy import is_egress_drift_reason, is_probe_jitter_reason
from winshield.ui.deploy_dialog import current_estimate, progress_summary
from winshield.ui.isolation_panel import IsolationPanel
from winshield.utils import get_data_dir, open_windows_setting


SPLIT_STAGE_NAMES = (
    "1. 扩展脚本已保存",
    f"2. Mihomo 已加载专用入口 (127.0.0.1:{SPLIT_PORT})",
    "3. 专用入口命中固定节点",
    "4. 国内直连规则已生效",
)


def corrected_deploy_summary(summary: str, deployment: dict, status: GuardStatus) -> str:
    """部署完成摘要是完成时刻的快照，当前未布防时不得继续显示「成功布防」。

    仅修正护盾页展示层；部署向导内仍用 progress_summary 原文。
    当前状态未知（尚无安检结果）时保持原文，避免闪烁误报。
    """
    if not deployment.get("topology") or deployment.get("next") or deployment.get("rolling_back"):
        return summary
    if status.armed:
        return summary
    if lock_missing(status):
        return "部署已完成 · 直连锁未安装，点「安装直连锁并布防」"
    if status.ready:
        return "部署已完成 · 安检通过，等待布防"
    if status.checks:
        return "部署已完成 · 当前未布防，请按安检提示处理后复检并布防"
    return summary


def guard_headline(status: GuardStatus, deployment: dict | None = None, *, code_red: bool = False) -> tuple[str, str]:
    """生成护盾页主状态标题与颜色，严格区分「探针抖动」与「出口漂移」。"""
    deployment = deployment or {}
    in_deployment = bool(deployment.get("topology") and (deployment.get("next") or deployment.get("rolling_back")))
    headline, color = ("未绑定固定出口" if not status.pins else "等待安检通过"), "#FBBF24"
    if status.armed:
        if status.probe_jitter:
            if status.probe_failure_streak > 0:
                headline = f"护盾监控中 · 探针抖动（连续失败 {status.probe_failure_streak} 次，未触发熔断）"
            else:
                headline = "固定出口已验证 · 护盾监控中（单源探针抖动）"
            color = "#FBBF24"
        else:
            headline, color = "固定出口已验证 · 护盾监控中", "#34D399"
    elif status.ready:
        headline = "安检通过 · 等待布防"
    elif status.pins and lock_missing(status):
        headline = "等待安检通过 · 直连锁未安装"
    elif status.probe_jitter and not status.risk and not status.trip:
        headline, color = "探针抖动 · 暂未完成出口核验（未发现出口漂移），请复检", "#FBBF24"
    if in_deployment and not code_red:
        headline = "部署尚未完成 · 受保护会话保持关闭"
    if status.risk or (status.trip and (not in_deployment or code_red)):
        reason = status.risk or status.trip
        if is_egress_drift_reason(reason) and not reason.startswith("出口漂移"):
            headline = f"出口漂移 · {reason}"
        elif is_probe_jitter_reason(reason):
            headline = reason
        else:
            headline = reason
        color = "#F87171"
    return headline, color


_NEUTRAL_TEXT_CLASSES = {
    "#F8FAFC": "HeadingText",
    "#F1F5F9": "HeadingText",
    "#CBD5E1": "BodyText",
    "#E2E8F0": "BodyText",
    "#94A3B8": "MutedText",
    "#64748B": "FaintText",
}


def _label(text: str, color: str = "#CBD5E1", size: int = 13, bold: bool = False) -> QLabel:
    label = QLabel(text)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setWordWrap(True)
    # 中性文字颜色走主题类（深/浅自动适配），状态色保持内联
    text_class = _NEUTRAL_TEXT_CLASSES.get(color)
    if text_class:
        label.setProperty("class", text_class)
        label.setStyleSheet(f"font-size: {size}px;" + ("font-weight: 700;" if bold else ""))
    else:
        label.setStyleSheet(f"color: {color}; font-size: {size}px;" + ("font-weight: 700;" if bold else ""))
    return label


def _card() -> tuple[QFrame, QVBoxLayout]:
    frame = QFrame()
    frame.setProperty("class", "Card")
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(13, 8, 13, 8)
    layout.setSpacing(4)
    return frame, layout


class ClaudePage(QWidget):
    command = Signal(str, object)
    deployment_requested = Signal()

    def __init__(self, data_dir: Path | None = None):
        super().__init__()
        self._data_dir = Path(data_dir) if data_dir is not None else get_data_dir()
        self._busy = False
        self._red = False
        self._status = GuardStatus()
        self._deployment: dict = {}
        self._buttons: list[QPushButton] = []

        outer = QVBoxLayout(self)
        outer.setContentsMargins(18, 10, 18, 8)
        outer.setSpacing(6)
        title = QHBoxLayout()
        title.addWidget(_label("AI 固定出口护盾", "#F8FAFC", 23, True))
        title.addStretch()
        self.deploy_button = QPushButton("一键部署")
        self.deploy_button.setProperty("class", "SecondaryBtn")
        self.deploy_button.clicked.connect(self.deployment_requested.emit)
        title.addWidget(self.deploy_button)
        self.rearm = self._button("复检并布防", "arm")
        title.addWidget(self.rearm)
        title.addWidget(self._button("立即复检", "check", primary=True))
        outer.addLayout(title)

        header, body = _card()
        self.state = _label("等待检测", "#FBBF24", 18, True)
        self.links = _label("正在等待本地代理与网卡检查", "#94A3B8", 12)
        self.links.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        body.addWidget(self.state)
        body.addWidget(self.links)
        self.deploy_bar = QProgressBar()
        self.deploy_bar.setRange(0, len(STAGES))
        self.deploy_bar.setTextVisible(False)
        self.deploy_bar.setFixedHeight(10)
        self.deploy_bar.hide()
        self.deploy_summary = _label("", "#94A3B8", 13, True)
        self.deploy_summary.hide()
        deploy_row = QHBoxLayout()
        deploy_row.addWidget(self.deploy_bar, 1)
        deploy_row.addWidget(self.deploy_summary, 2)
        body.addLayout(deploy_row)
        self.deploy_exit = _label("", "#94A3B8", 12)
        self.deploy_exit.hide()
        body.addWidget(self.deploy_exit)
        outer.addWidget(header)

        route = QHBoxLayout()
        route.setSpacing(10)
        self.exit_labels = []
        for family in ("探针实测公网出口 · IPv4", "探针实测公网出口 · IPv6"):
            card, box = _card()
            value = _label("待检测", "#F1F5F9", 16, True)
            detail = _label("国家 / 城市 · ASN", "#94A3B8", 12)
            chain = _label("", "#94A3B8", 12)
            chain.setAlignment(Qt.AlignmentFlag.AlignTop)
            chain.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            chain.hide()
            value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            box.addWidget(_label(family, "#94A3B8", 12, True))
            box.addWidget(value)
            box.addWidget(detail)
            box.addWidget(chain)
            self.exit_labels.append((value, detail, chain))
            route.addWidget(card, 1)
        outer.addLayout(route)

        self.tabs = QTabWidget()
        self.tabs.setObjectName("ClaudeTabs")
        self.tabs.addTab(self._scrolled(self._flight), "起飞安检")
        self.tabs.addTab(self._scrolled(self._transport), "泄露检测与封堵")
        self.tabs.addTab(self._scrolled(self._events), "事件记录")
        self.tabs.addTab(self._scrolled(self._app_split), "应用分流")
        self.tabs.addTab(self._scrolled(self._isolation), "轻量隔离")
        outer.addWidget(self.tabs, 1)
        self.feedback = _label("", "#FBBF24", 12)
        self.feedback.hide()
        outer.addWidget(self.feedback)

    def _scrolled(self, fill) -> QScrollArea:
        scroll = QScrollArea()
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidgetResizable(True)
        scroll.viewport().setAutoFillBackground(False)  # 透出自定义背景
        content = QWidget()
        content.setObjectName("ClaudeTabContents")
        layout = QVBoxLayout(content)
        layout.setContentsMargins(0, 6, 4, 2)
        layout.setSpacing(6)
        fill(layout)
        scroll.setWidget(content)
        return scroll

    def _button(self, text: str, action: str, *, primary: bool = False) -> QPushButton:
        button = QPushButton(text)
        button.setProperty("class", "PrimaryBtn" if primary else "SecondaryBtn")
        button.clicked.connect(lambda: self._send(action))
        self._buttons.append(button)
        return button

    def _flight(self, layout: QVBoxLayout) -> None:
        frame, box = _card()
        settings = QGridLayout()
        settings.setHorizontalSpacing(9)
        settings.setVerticalSpacing(6)
        self.pins = QLineEdit()
        self.pins.setPlaceholderText("单个 IP 或 CIDR，多个条目用空格分隔")
        self.port = QLineEdit()
        self.port.setPlaceholderText("自动")
        self.port.setValidator(QIntValidator(1, 65535, self))
        self.port.setMaximumWidth(84)
        self.browser = QComboBox()
        self.browser.addItems(("Edge", "Chrome"))
        self._dirty = False
        self.pins.textEdited.connect(self._mark_dirty)
        self.port.textEdited.connect(self._mark_dirty)
        self.browser.activated.connect(self._mark_dirty)
        settings.addWidget(_label("锁定公网出口"), 0, 0)
        settings.addWidget(self.pins, 0, 1, 1, 4)
        pin = self._button("绑定实测出口", "pin")
        pin.setToolTip("仅绑定中立回显探针实测到的公网 IP；节点名称标签中的 IP 单独显示，不作为放行依据。")
        settings.addWidget(pin, 0, 5)
        settings.addWidget(_label("代理端口"), 1, 0)
        settings.addWidget(self.port, 1, 1)
        settings.addWidget(_label("净室浏览器"), 1, 2)
        settings.addWidget(self.browser, 1, 3)
        settings.setColumnStretch(4, 1)
        settings.addWidget(self._button("保存设置", "save"), 1, 5)
        box.addLayout(settings)
        layout.addWidget(frame)

        checks = QGridLayout()
        checks.setSpacing(7)
        self.checks = []
        for index, name in enumerate(CHECK_NAMES):
            check, lines = _card()
            caption = _label(f"○  {name}", "#FBBF24", 13, True)
            detail = _label("待检测", "#94A3B8", 12)
            lines.addWidget(caption)
            lines.addWidget(detail)
            self.checks.append((caption, detail))
            checks.addWidget(check, index // 3, index % 3)
        for column in range(3):
            checks.setColumnStretch(column, 1)
        layout.addLayout(checks)

        meta_row = QHBoxLayout()
        self.fingerprint = _label("等待出口时区信息", "#94A3B8", 12)
        self.firewall_summary = _label("出站直连锁待验证 · 在泄露检测与封堵页安装", "#94A3B8", 12)
        meta_row.addWidget(self.fingerprint, 1)
        meta_row.addWidget(self.firewall_summary, 1)
        layout.addLayout(meta_row)

        self.launch_buttons: dict[str, QPushButton] = {}

        # 分区一：受保护净室网页入口
        web_card, web_box = _card()
        web_box.addWidget(_label("已受保护的净室网页入口（独立配置 · 关闭扩展与浏览器同步 · 强制本地中继）", "#34D399", 13, True))
        web_actions = QHBoxLayout()
        web_actions.setSpacing(8)
        for kind, (name, _, _) in WEB_ENTRIES.items():
            button = self._button(f"{name} 网页版", kind, primary=kind == "browser")
            self.launch_buttons[kind] = button
            web_actions.addWidget(button)
        web_actions.addStretch()
        web_box.addLayout(web_actions)
        layout.addWidget(web_card)

        # 分区二：原生桌面与终端客户端（严格隔离核验）
        native_card, native_box = _card()
        native_box.addWidget(_label(
            "原生桌面与终端客户端（仅在全部实际网络进程受控且无回环系统代理旁路时启用；Gemini 仅保留网页入口）",
            "#F8FAFC", 13, True,
        ))
        native_actions = QHBoxLayout()
        native_actions.setSpacing(8)
        for kind, name in (
            ("desktop", "Claude Desktop"),
            ("cli", "Claude Code"),
            ("muse_desktop", "Muse 桌面版 (受限)"),
            ("chatgpt_desktop", "ChatGPT 桌面版 (受限)"),
        ):
            button = self._button(name, kind)
            self.launch_buttons[kind] = button
            native_actions.addWidget(button)
        self.isolation_jump = QPushButton("轻量隔离终端 / 编辑器 →")
        self.isolation_jump.setProperty("class", "SecondaryBtn")
        self.isolation_jump.clicked.connect(lambda: self.tabs.setCurrentIndex(4))
        native_actions.addWidget(self.isolation_jump)
        native_actions.addStretch()
        native_box.addLayout(native_actions)

        self.native_summary = _label("正在核查本机原生客户端包身份与 WebView2 / 辅助进程隔离可行性…", "#94A3B8", 12)
        self.native_summary.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        native_box.addWidget(self.native_summary)
        layout.addWidget(native_card)
        layout.addStretch()

    def _transport(self, layout: QVBoxLayout) -> None:
        frame, box = _card()
        box.addWidget(_label("直连锁与传输防护", "#F8FAFC", 17, True))
        self.windows = _label("待验证 Windows 防火墙与 DNS 策略")
        self.transport_detail = _label("远端 DNS、IPv6 与本地路由等待复检", "#94A3B8", 12)
        box.addWidget(self.windows)
        box.addWidget(self.transport_detail)
        box.addWidget(_label(
            "直连锁按可执行文件拦截非 127.0.0.1 直连流量，所选浏览器的日常窗口和共用的 Node.js 也会受影响。"
            "净室浏览器使用独立数据目录并显式指向神盾本地中继（异常时立即断开现有 CONNECT 隧道）。",
            "#94A3B8", 12,
        ))
        row = QHBoxLayout()
        row.addWidget(self._button("安装直连锁 · IPv4 / IPv6", "install", primary=True))
        row.addWidget(self._button("卸载全部神盾防护规则", "remove"))
        row.addStretch()
        box.addLayout(row)
        layout.addWidget(frame)

        frame, box = _card()
        box.addWidget(_label("系统 DNS", "#F8FAFC", 17, True))
        box.addWidget(_label("权威回显检查解析器与 EDNS 事件。Windows SMHNR 策略独立保存回滚点，写入或还原后需重启。", "#94A3B8", 12))
        self.resolvers = _label("", "#94A3B8", 12)
        self.resolvers.hide()
        box.addWidget(self.resolvers)
        row = QHBoxLayout()
        for caption, action in (("检测 DNS", "check"), ("关闭 SMHNR", "dns"), ("还原 SMHNR", "undo-dns"), ("清空 DNS 缓存", "flush")):
            row.addWidget(self._button(caption, action))
        row.addStretch()
        box.addLayout(row)
        layout.addWidget(frame)
        location = QPushButton("打开 Windows 定位设置")
        location.setProperty("class", "SecondaryBtn")
        location.clicked.connect(lambda: open_windows_setting("ms-settings:privacy-location"))
        layout.addWidget(location, alignment=Qt.AlignmentFlag.AlignLeft)
        layout.addStretch()

    def _events(self, layout: QVBoxLayout) -> None:
        self.events = QPlainTextEdit()
        self.events.setReadOnly(True)
        self.events.setPlaceholderText("出口漂移、探针抖动、启动拦截、DNS 告警和熔断记录将显示在这里。")
        layout.addWidget(self.events)

    def _app_split(self, layout: QVBoxLayout) -> None:
        frame, box = _card()
        box.addWidget(_label("Clash Verge 应用分流与四段式生效核验", "#F8FAFC", 17, True))
        self.split_status = _label("等待核验分流规则", "#FBBF24", 13, True)
        box.addWidget(self.split_status)
        box.addWidget(_label(
            f"国内应用（{'、'.join(DOMESTIC_APPS)}）及 CN 站点/IP 按 DIRECT 规则自动直连；"
            f"ChatGPT、Gemini、Claude 与 Muse 受保护会话经神盾中继连入专用入口 127.0.0.1:{SPLIT_PORT}。",
            "#94A3B8", 12,
        ))
        box.addWidget(_label(
            "配置重载、代理掉线或脚本回滚期间，以下任一环节未通过均保持失效关闭（阻断 AI 启动并断开中继），国内应用直连不受影响。",
            "#94A3B8", 12,
        ))
        row = QHBoxLayout()
        row.addWidget(_label("固定节点"))
        self.split_node = QComboBox()
        self.split_node.setMinimumWidth(210)
        self.split_node.setPlaceholderText("选择一个固定代理节点")
        self.split_node.currentIndexChanged.connect(self._enable_buttons)
        row.addWidget(self.split_node, 1)
        self.split_install = self._button("写入分流规则", "split-install", primary=True)
        self.split_remove = self._button("撤销分流规则", "split-remove")
        row.addWidget(self.split_install)
        row.addWidget(self.split_remove)
        box.addLayout(row)
        layout.addWidget(frame)

        grid = QGridLayout()
        grid.setSpacing(8)
        self.split_stage_widgets: list[tuple[QLabel, QLabel]] = []
        for idx, stage_title in enumerate(SPLIT_STAGE_NAMES):
            st_card, st_box = _card()
            cap = _label(f"○  {stage_title}", "#FBBF24", 13, True)
            det = _label("待核验", "#94A3B8", 12)
            st_box.addWidget(cap)
            st_box.addWidget(det)
            self.split_stage_widgets.append((cap, det))
            grid.addWidget(st_card, idx // 2, idx % 2)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        layout.addLayout(grid)
        layout.addStretch()

    def _isolation(self, layout: QVBoxLayout) -> None:
        self.isolation_panel = IsolationPanel(self._data_dir, parent=self)
        layout.addWidget(self.isolation_panel)

    def _mark_dirty(self, *_args) -> None:
        self._dirty = True

    def _send(self, action: str) -> None:
        value = None
        if action == "save":
            if self.port.text() and not self.port.hasAcceptableInput():
                self._feedback("请输入 1–65535 范围内的端口，或留空自动检测")
                return
            value = self.pins.text(), int(self.port.text() or 0), self.browser.currentText().lower()
        elif action == "pin" and self._dirty:
            self._feedback("请先保存修改过的代理与浏览器设置")
            return
        elif action == "install":
            if self._dirty:
                self._feedback("请先保存所选浏览器与代理设置")
                return
            prompt = "直连锁会启用全部 Windows 防火墙配置文件，并阻止所选浏览器、Claude Desktop 和已发现 CLI 网络进程直连。日常浏览器窗口及共用 Node.js 也会受影响。"
            if QMessageBox.question(self, "安装直连锁", prompt) != QMessageBox.StandardButton.Yes:
                return
        elif action == "remove":
            if QMessageBox.question(self, "卸载神盾防护规则", "卸载会中止受保护连接、还原神盾保存的网络快照，并删除神盾创建的客户端防护和单应用封禁规则。") != QMessageBox.StandardButton.Yes:
                return
        elif action == "split-install":
            value = self.split_node.currentText()
            if not value:
                return
            prompt = (f"将 {value} 写入 Clash Verge 的神盾分流规则。重新应用当前订阅后，"
                      "国内应用走直连，神盾的受保护会话使用专用入口。")
            if QMessageBox.question(self, "写入分流规则", prompt) != QMessageBox.StandardButton.Yes:
                return
        elif action in {"arm", *ALL_CLIENT_ACTIONS} and self._dirty:
            self._feedback("请先保存修改过的设置")
            return
        self.command.emit(action, value)

    def _feedback(self, message: str) -> None:
        self.feedback.setText(message)
        self.feedback.setVisible(bool(message))

    def _sync_isolation(self) -> None:
        if hasattr(self, "isolation_panel"):
            self.isolation_panel.sync_status(self._status, busy=self._busy, code_red=self._red)

    def set_busy(self, busy: bool) -> None:
        self._busy = busy
        if busy:
            self._feedback("正在检查代理、Windows 防护和远端回显…")
        self._enable_buttons()
        self._sync_isolation()

    def set_code_red(self, red: bool) -> None:
        self._red = red
        self._enable_buttons()
        self._sync_isolation()

    def _enable_buttons(self) -> None:
        for button in self._buttons:
            button.setEnabled(not self._busy and not self._red)
        ready = not self._busy and not self._red and self._status.ready
        # 仅因直连锁缺失未 ready 时，布防按钮可用并触发 worker 自愈装锁；
        # 受保护入口仍只看 ready，锁缺失不放行。
        lock_heal = not self._busy and not self._red and lock_only_blocked(self._status)
        split_heal = not self._busy and not self._red and split_only_blocked(self._status)
        self.rearm.setEnabled(ready or lock_heal or split_heal)
        self.rearm.setText("安装直连锁并布防" if lock_heal else "修复专用入口并布防" if split_heal else "复检并布防")
        native_map = {item.key: item for item in self._status.native_clients}
        for kind, button in self.launch_buttons.items():
            if kind in native_map and not native_map[kind].isolatable:
                button.setEnabled(False)
            else:
                button.setEnabled(ready and kind in self._status.launchable)
        self.split_install.setEnabled(not self._busy and not self._red and self.split_node.currentIndex() >= 0)
        self.split_remove.setEnabled(not self._busy and not self._red and self._status.split_installed)

    def _refresh_deploy_summary(self) -> None:
        status = self._deployment
        visible = bool(status.get("topology"))
        completed, summary = progress_summary(status)
        summary = corrected_deploy_summary(summary, status, self._status)
        self.deploy_bar.setValue(completed)
        self.deploy_bar.setVisible(visible)
        self.deploy_summary.setText(" · ".join(filter(None, (f"{completed}/{len(STAGES)}", summary, current_estimate(status)))))
        self.deploy_summary.setVisible(visible)

    def update_deployment(self, status: dict) -> None:
        self._deployment = status
        self.deploy_button.setText("查看部署进度" if status.get("topology") else "一键部署")
        self._refresh_deploy_summary()
        pins = status.get("pins", [])
        show_candidate = status.get("next") == "pin" and bool(pins) and not status.get("rolling_back")
        self.deploy_exit.setText(f"127.0.0.1:{SPLIT_PORT} 本轮实测出口 · " + " / ".join(pins) if show_candidate else "")
        self.deploy_exit.setVisible(show_candidate)
        self._update_headline()

    def _update_headline(self) -> None:
        headline, color = guard_headline(self._status, self._deployment, code_red=self._red)
        self.state.setText(headline)
        self.state.setStyleSheet(f"color: {color}; font-size: 18px; font-weight: 700;")

    def update_status(self, status: GuardStatus) -> None:
        self._status = status
        if self._deployment:
            self._refresh_deploy_summary()
        nodes = tuple(self.split_node.itemText(i) for i in range(self.split_node.count()))
        if nodes != status.split_nodes:
            selected = self.split_node.currentText() or status.split_verification.script_node
            self.split_node.clear()
            self.split_node.addItems(status.split_nodes)
            self.split_node.setCurrentText(selected)
            if selected not in status.split_nodes:
                self.split_node.setCurrentIndex(-1)

        sv = status.split_verification
        if status.split_live and sv.all_live:
            self.split_status.setText(f"✓ 四段核验全部通过 · 专用入口 127.0.0.1:{SPLIT_PORT} → {sv.active_node}，国内应用直连已生效")
            self.split_status.setStyleSheet("color: #34D399; font-size: 13px; font-weight: 700;")
        elif sv.script_saved:
            self.split_status.setText(f"● 分流尚未完全生效 · {sv.blocking_reason()}")
            self.split_status.setStyleSheet("color: #FBBF24; font-size: 13px; font-weight: 700;")
        else:
            self.split_status.setText(f"● 专用入口未启用 · {sv.blocking_reason()}")
            self.split_status.setStyleSheet("color: #F87171; font-size: 13px; font-weight: 700;")

        stages = (
            (sv.script_saved, sv.script_detail),
            (sv.listener_loaded, sv.listener_detail),
            (sv.node_verified, sv.node_detail),
            (sv.domestic_live, sv.domestic_detail),
        )
        for idx, ((cap, det), (passed, detail_txt)) in enumerate(zip(self.split_stage_widgets, stages)):
            st_col = "#34D399" if passed else "#F87171"
            cap.setText(("✓  " if passed else "●  ") + SPLIT_STAGE_NAMES[idx])
            cap.setStyleSheet(f"color: {st_col}; font-size: 13px; font-weight: 700;")
            det.setText(detail_txt)

        if status.message in {"绑定与代理设置已保存", "已绑定当前观测到的 IPv4 / IPv6 出口"}:
            self._dirty = False
        if not self._dirty:
            self.pins.setText(" ".join(status.pins))
            self.port.setText(str(status.port) if status.port else "")
            self.browser.setCurrentIndex(1 if status.browser == "chrome" else 0)
        self._update_headline()
        self.links.setText("  /  ".join(filter(None, (status.link, status.route))) or "等待检测本地代理")
        for version, (ip, detail, chain) in zip((4, 6), self.exit_labels):
            sample = next((x for x in status.exits if (":" in x.ip) == (version == 6)), None)
            ip.setText(sample.ip if sample else "未验证")
            if sample:
                summary = " · ".join(filter(None, (sample.country, sample.city, sample.asn, sample.source)))
                route = "节点标签链路（非实测出口依据） · " + " → ".join(sample.route) if sample.route else "探针链路未核验"
                detail.setText(summary)
                chain.setText(route)
            else:
                detail.setText("该协议栈暂未测得公网 IP")
            chain.setVisible(bool(sample))
        for index, (caption, detail) in enumerate(self.checks):
            if index >= len(status.checks):
                continue
            check = status.checks[index]
            is_jitter = (
                not status.trip and not status.risk
                and "探针抖动" in check.detail
                and (check.passed or status.armed)
            )
            if is_jitter:
                color, prefix = "#FBBF24", "⚠  "
            elif check.passed:
                color, prefix = "#34D399", "✓  "
            else:
                color, prefix = "#F87171", "●  "
            caption.setText(prefix + CHECK_NAMES[index])
            caption.setStyleSheet(f"color: {color}; font-size: 13px; font-weight: 700;")
            detail.setText(check.detail)

        if status.native_clients:
            lines = []
            for item in status.native_clients:
                btn = self.launch_buttons.get(item.key)
                if btn is not None:
                    btn.setToolTip(f"{item.name} [{item.badge}]\n{item.reason}")
                marker = "✓" if item.launch_enabled else ("✕" if (item.installed and not item.isolatable) else "○")
                lines.append(f"{marker} {item.name} [{item.badge}]：{item.reason}")
            self.native_summary.setText("\n".join(lines))

        self.windows.setText(status.windows)
        self.firewall_summary.setText(status.windows)
        self.resolvers.setText(status.dns_observations)
        self.resolvers.setVisible(bool(status.dns_observations))
        if status.checks:
            self.transport_detail.setText("  /  ".join(check.detail for check in status.checks[2:4]))
        self.fingerprint.setText(status.fingerprint or "等待出口时区信息")
        history = "\n".join(status.history)
        if self.events.toPlainText() != history:
            self.events.setPlainText(history)
        self._feedback(status.message)
        self._enable_buttons()
        self._sync_isolation()
