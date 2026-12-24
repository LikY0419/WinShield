"""轻量环境隔离界面面板：隔离终端/编辑器启动、显式共享目录管理、布防门禁与熔断冻结。"""
from __future__ import annotations

import os
from pathlib import Path
import sys

from PySide6.QtCore import QProcess, Qt, QTimer
from PySide6.QtWidgets import (
    QApplication, QFileDialog, QFrame, QHBoxLayout, QLabel, QListWidget,
    QMessageBox, QPushButton, QVBoxLayout, QWidget,
)

from winshield.guards.app_split import SPLIT_PORT
from winshield.guards.claude_guard import GuardStatus
from winshield.guards.claude_probe import probe_port
from winshield.fingerprint import FingerprintStore
from winshield.isolation import (
    DEFAULT_TIMEZONE,
    IsolationSessionManager,
    check_isolation,
    discover_editor,
    format_isolation_report,
    prepare_workspace,
    resolve_container_asset,
)


_NEUTRAL_CLASSES = {
    "#F8FAFC": "HeadingText",
    "#CBD5E1": "BodyText",
    "#94A3B8": "MutedText",
}


def _label(text: str, color: str = "#CBD5E1", size: int = 13, bold: bool = False) -> QLabel:
    lbl = QLabel(text)
    lbl.setTextFormat(Qt.TextFormat.PlainText)
    lbl.setWordWrap(True)
    cls = _NEUTRAL_CLASSES.get(color)
    if cls:
        lbl.setProperty("class", cls)
        lbl.setStyleSheet(f"font-size: {size}px;" + ("font-weight: 700;" if bold else ""))
    else:
        lbl.setStyleSheet(f"color: {color}; font-size: {size}px;" + ("font-weight: 700;" if bold else ""))
    return lbl


def _card() -> tuple[QFrame, QVBoxLayout]:
    frame = QFrame()
    frame.setProperty("class", "Card")
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(13, 10, 13, 10)
    layout.setSpacing(6)
    return frame, layout


class IsolationPanel(QWidget):
    """嵌入 AI 固定出口护盾的轻量隔离面板。"""

    def __init__(self, data_dir: Path, manager: IsolationSessionManager | None = None,
                 parent=None, *, relay_probe=None):
        super().__init__(parent)
        self.data_dir = Path(data_dir)
        self.manager = manager or IsolationSessionManager(self.data_dir)
        self._relay_port = 0
        self._relay_bound = False
        self._relay_probe = relay_probe or probe_port
        self._busy = False
        self._code_red = False
        self._last_status = GuardStatus()
        self.fingerprint_store = FingerprintStore(self.data_dir)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 6, 4, 2)
        outer.setSpacing(8)

        # 卡片 1：状态横幅 + 诚实非 VM 级标注
        head_card, head_box = _card()
        head_box.addWidget(_label("轻量环境隔离工作区（本地原生 · 非虚拟机级隔离）", "#F8FAFC", 16, True))
        self.status_badge = _label(
            "● 待布防 · 请先完成六项安检并点击右上角「复检并布防」，布防后才可启动隔离会话",
            "#FBBF24", 13, True,
        )
        head_box.addWidget(self.status_badge)
        head_box.addWidget(_label(
            "诚实边界：提供独立 workspace / home / APPDATA、默认不共享宿主目录、敏感环境变量（密钥/令牌/SSH/云凭据）"
            "默认不透传，并强制 HTTP(S)_PROXY 走神盾受保护入口。本模式不是虚拟机级隔离，同一 Windows 用户下"
            "不具备内核级文件系统强制边界，不承诺防恶意软件、不承诺防封号；强隔离需求请在虚拟机内直装。",
            "#94A3B8", 12,
        ))
        outer.addWidget(head_card)

        # 卡片 2：隔离终端 / 隔离编辑器启动与熔断冻结管理
        launch_card, launch_box = _card()
        launch_box.addWidget(_label("隔离会话启动（布防门禁 · 熔断自动断流并冻结进程树）", "#F8FAFC", 14, True))
        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self.btn_terminal = QPushButton("启动隔离终端 (PowerShell)")
        self.btn_terminal.setProperty("class", "PrimaryBtn")
        self.btn_terminal.clicked.connect(self._on_launch_terminal)

        self.btn_browser = QPushButton("启动隔离浏览器")
        self.btn_browser.setProperty("class", "PrimaryBtn")
        self.btn_browser.clicked.connect(self._on_launch_browser)

        self.btn_claude_code = QPushButton("隔离 Claude Code")
        self.btn_claude_code.setProperty("class", "PrimaryBtn")
        self.btn_claude_code.clicked.connect(self._on_launch_claude_code)

        self.btn_editor = QPushButton("启动隔离编辑器")
        self.btn_editor.setProperty("class", "SecondaryBtn")
        self.btn_editor.clicked.connect(self._on_launch_editor)

        self.btn_choose_editor = QPushButton("指定编辑器…")
        self.btn_choose_editor.setProperty("class", "SecondaryBtn")
        self.btn_choose_editor.clicked.connect(self._on_choose_editor)

        self.btn_open_workspace = QPushButton("打开工作区目录")
        self.btn_open_workspace.setProperty("class", "SecondaryBtn")
        self.btn_open_workspace.clicked.connect(self._on_open_workspace)

        self.btn_terminate = QPushButton("结束全部隔离会话")
        self.btn_terminate.setProperty("class", "SecondaryBtn")
        self.btn_terminate.clicked.connect(self._on_terminate_all)

        for btn in (
            self.btn_terminal, self.btn_browser, self.btn_claude_code,
            self.btn_editor, self.btn_choose_editor,
            self.btn_open_workspace, self.btn_terminate,
        ):
            btn_row.addWidget(btn)
        btn_row.addStretch()
        launch_box.addLayout(btn_row)

        self.session_label = _label("当前无运行中的隔离会话。", "#94A3B8", 12)
        self.session_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        launch_box.addWidget(self.session_label)
        outer.addWidget(launch_card)

        # 卡片 2b：容器档 Claude（随安装包分发至容器不可写目录 {app}\container）
        container_card, container_box = _card()
        container_box.addWidget(_label("容器档 Claude（强隔离 · 当前仅支持已有容器的用户）", "#F8FAFC", 14, True))
        container_box.addWidget(_label(
            "Claude Desktop 运行在 Docker 容器内，文件/环境/指纹（除容器显式挂载共享目录外）与宿主分离，"
            "网络只通神盾受保护入口；神盾退出或解除布防时心跳守护会自动停容器（守护本身被结束时约 14 秒后容器断网）。"
            "启动前需神盾已布防且 Docker Desktop 已运行。",
            "#94A3B8", 12,
        ))
        container_btns = QHBoxLayout()
        container_btns.setSpacing(8)
        self.btn_container_start = QPushButton("启动容器档 Claude")
        self.btn_container_start.setProperty("class", "PrimaryBtn")
        self.btn_container_start.clicked.connect(self._on_container_start)
        self.btn_container_stop = QPushButton("停止容器档")
        self.btn_container_stop.setProperty("class", "SecondaryBtn")
        self.btn_container_stop.clicked.connect(self._on_container_stop)
        container_btns.addWidget(self.btn_container_start)
        container_btns.addWidget(self.btn_container_stop)
        container_btns.addStretch()
        container_box.addLayout(container_btns)
        self.container_label = _label("容器档未启动。", "#94A3B8", 12)
        self.container_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        container_box.addWidget(self.container_label)
        outer.addWidget(container_card)
        self._container_proc: QProcess | None = None

        # 卡片 3：显式共享目录管理
        share_card, share_box = _card()
        share_box.addWidget(_label("显式共享目录管理（默认不共享任何宿主目录）", "#F8FAFC", 14, True))
        share_box.addWidget(_label(
            "仅你在此处主动添加的文件夹会登记到隔离会话共享列表（VS Code / Cursor 等独立实例自动挂载为工作区目录）。"
            "请勿将含订阅链接、私钥或凭据的目录加入共享。",
            "#94A3B8", 12,
        ))
        self.shared_list = QListWidget()
        self.shared_list.setMaximumHeight(92)
        self.shared_list.itemSelectionChanged.connect(self._refresh_controls)
        share_box.addWidget(self.shared_list)

        share_btns = QHBoxLayout()
        share_btns.setSpacing(8)
        self.btn_add_share = QPushButton("添加共享目录")
        self.btn_add_share.setProperty("class", "SecondaryBtn")
        self.btn_add_share.clicked.connect(self._on_add_shared)

        self.btn_remove_share = QPushButton("移除选中共享")
        self.btn_remove_share.setProperty("class", "SecondaryBtn")
        self.btn_remove_share.clicked.connect(self._on_remove_shared)

        self.btn_copy_report = QPushButton("复制脱敏隔离自检报告")
        self.btn_copy_report.setProperty("class", "SecondaryBtn")
        self.btn_copy_report.clicked.connect(self._on_copy_report)

        for btn in (self.btn_add_share, self.btn_remove_share, self.btn_copy_report):
            share_btns.addWidget(btn)
        share_btns.addStretch()
        share_box.addLayout(share_btns)
        outer.addWidget(share_card)


        # 卡片 4：内置指纹档案
        fp_card, fp_box = _card()
        fp_box.addWidget(_label("指纹档案（每档案独立指纹 · 强制走神盾入口）", "#F8FAFC", 14, True))
        fp_box.addWidget(_label(
            "每档案独立浏览器目录、UA、语言、时区、分辨率、Canvas/WebGL 指纹，档案内稳定、档案间不同。"
            "本地原生轻量档，非专业指纹浏览器内核级伪装。", "#94A3B8", 12))
        self.fp_list = QListWidget(); self.fp_list.setMaximumHeight(92)
        self.fp_list.itemSelectionChanged.connect(self._refresh_controls)
        fp_box.addWidget(self.fp_list)
        fp_btns = QHBoxLayout(); fp_btns.setSpacing(8)
        self.btn_fp_create = QPushButton("新建指纹档案")
        self.btn_fp_create.setProperty("class", "PrimaryBtn")
        self.btn_fp_create.clicked.connect(self._on_fp_create)
        self.btn_fp_launch = QPushButton("启动选中档案")
        self.btn_fp_launch.setProperty("class", "PrimaryBtn")
        self.btn_fp_launch.clicked.connect(self._on_fp_launch)
        self.btn_fp_launch_blank = QPushButton("空白页启动档案")
        self.btn_fp_launch_blank.setProperty("class", "SecondaryBtn")
        self.btn_fp_launch_blank.clicked.connect(self._on_fp_launch_blank)
        self.btn_fp_delete = QPushButton("删除选中档案")
        self.btn_fp_delete.setProperty("class", "SecondaryBtn")
        self.btn_fp_delete.clicked.connect(self._on_fp_delete)
        for btn in (self.btn_fp_create, self.btn_fp_launch, self.btn_fp_launch_blank, self.btn_fp_delete):
            fp_btns.addWidget(btn)
        fp_btns.addStretch(); fp_box.addLayout(fp_btns)
        outer.addWidget(fp_card)

        self.notice = _label("", "#FBBF24", 12)
        self.notice.hide()
        outer.addWidget(self.notice)
        outer.addStretch()

        self._poll_timer = QTimer(self)
        self._poll_timer.setInterval(4000)
        self._poll_timer.timeout.connect(self._refresh_controls)
        self._poll_timer.start()

        self._reload_shared_list()
        self._reload_fp_list()
        self._refresh_editor_caption()
        self._refresh_controls()


    def _reload_fp_list(self) -> None:
        prev_row = self.fp_list.currentRow()
        self.fp_list.clear()
        for profile in self.fingerprint_store.profiles:
            self.fp_list.addItem(f"{profile.name} · {profile.language} · {profile.timezone} · {profile.width}x{profile.height}")
        if self.fp_list.count() > 0:
            self.fp_list.setCurrentRow(min(max(0, prev_row), self.fp_list.count() - 1))

    def _selected_fp(self):
        row = self.fp_list.currentRow()
        if 0 <= row < len(self.fingerprint_store.profiles):
            return self.fingerprint_store.profiles[row]
        return None

    def _on_fp_create(self) -> None:
        exits = [x for x in self._last_status.exits if x.timezone]
        timezone = exits[0].timezone if exits else DEFAULT_TIMEZONE
        profile = self.fingerprint_store.create("", timezone=timezone)
        self._reload_fp_list()
        self.fp_list.setCurrentRow(self.fp_list.count() - 1)
        self._set_notice(f"已新建指纹档案 {profile.name}（{profile.timezone}）。", "#34D399")
        self._refresh_controls()

    def _launch_selected_fp(self, url: str) -> None:
        profile = self._selected_fp()
        if profile is None:
            self._set_notice("先选中一个指纹档案。")
            return
        try:
            session = self.manager.launch_fingerprint_profile(
                self.fingerprint_store,
                profile,
                url=url,
            )
        except Exception as exc:
            self._set_notice(f"启动已阻止：{exc}", "#F87171")
            self._refresh_controls()
            return
        self._set_notice(f"已启动 {session.label}（PID {session.pid}，受保护中继 + 熔断自动冻结）。", "#34D399")
        self._refresh_controls()

    def _on_fp_launch(self) -> None:
        self._launch_selected_fp("https://claude.ai/")

    def _on_fp_launch_blank(self) -> None:
        self._launch_selected_fp("about:blank")

    def _on_fp_delete(self) -> None:
        profile = self._selected_fp()
        if profile is not None and self.fingerprint_store.delete(profile.id):
            self._reload_fp_list()
            self._set_notice(f"已删除档案 {profile.name}（浏览器数据目录保留）。", "#34D399")
            self._refresh_controls()

    def set_relay_port(self, port: int) -> None:
        self._relay_bound = True
        self._relay_port = int(port or 0)
        self.sync_status(self._last_status, busy=self._busy, code_red=self._code_red)

    def release_on_exit(self) -> None:
        self._poll_timer.stop()
        self.manager.release_on_exit()

    def sync_status(self, status: GuardStatus, *, busy: bool = False, code_red: bool = False) -> dict:
        self._last_status = status
        self._busy = busy
        self._code_red = code_red
        tripped = bool(code_red or status.trip or status.risk)
        reason = "红色警戒网络隔离中" if code_red else (status.trip or status.risk or "")
        zones = {x.timezone for x in status.exits if x.timezone}
        tz = zones.pop() if len(zones) == 1 else DEFAULT_TIMEZONE
        if self._relay_bound:
            relay_ok = bool(0 < self._relay_port <= 65535 and self._relay_probe(self._relay_port))
            relay_error = "" if relay_ok else "神盾本地受保护中继未就绪或监听已失效"
            effective_port = self._relay_port
        else:
            relay_ok = True
            relay_error = ""
            effective_port = status.port or SPLIT_PORT
        summary = self.manager.sync_guard_state(
            armed=bool(status.armed and not tripped),
            tripped=tripped,
            reason=reason,
            proxy_port=effective_port,
            timezone=tz,
            code_red=code_red,
            relay_ok=relay_ok,
            relay_error=relay_error,
        )
        self._refresh_controls()
        return summary

    def _set_notice(self, text: str, color: str = "#FBBF24") -> None:
        self.notice.setText(text)
        self.notice.setStyleSheet(f"color: {color}; font-size: 12px;")
        self.notice.setVisible(bool(text))

    def _reload_shared_list(self) -> None:
        self.shared_list.clear()
        for path in self.manager.shared_dirs:
            self.shared_list.addItem(str(path))

    def _refresh_editor_caption(self) -> None:
        _exe, name, _vscode = discover_editor(self.manager.editor_path)
        self.btn_editor.setText(f"启动隔离编辑器 ({name})")

    def _refresh_controls(self) -> None:
        info = self.manager.summary()
        can_launch = bool(info["can_launch"] and not self._busy and not self._code_red)
        frozen = bool(info["frozen"] or self._code_red)
        relay_broken = not info.get("relay_ok", True)

        if frozen:
            reason = info["freeze_reason"] or "红色警戒隔离中"
            self.status_badge.setText(
                f"❄ 已熔断冻结 · {reason}（受保护中继已断开，已挂起 {info['frozen_count']} 个隔离会话；"
                "排除故障并重新布防后自动解冻）"
            )
            self.status_badge.setStyleSheet("color: #F87171; font-size: 13px; font-weight: 700;")
        elif relay_broken:
            self.status_badge.setText(
                f"● 本地中继不可用 · {info.get('relay_error') or '受保护中继未就绪'}，已阻止启动隔离与指纹档案会话"
            )
            self.status_badge.setStyleSheet("color: #F87171; font-size: 13px; font-weight: 700;")
        elif info["armed"]:
            self.status_badge.setText(
                f"✓ 护盾已布防 · 可启动隔离工作区与指纹档案（入口 {info['proxy_url']} · 时区 {info.get('timezone','')} · 语言 {info.get('lang','')} · "
                f"显式共享 {len(info['shared_dirs'])} 个目录）"
            )
            self.status_badge.setStyleSheet("color: #34D399; font-size: 13px; font-weight: 700;")
        else:
            self.status_badge.setText(
                "● 待布防 · 需先通过六项安检并点击「复检并布防」，布防后才可启动隔离工作区与指纹档案"
            )
            self.status_badge.setStyleSheet("color: #FBBF24; font-size: 13px; font-weight: 700;")

        self.btn_terminal.setEnabled(can_launch)
        self.btn_browser.setEnabled(can_launch)
        self.btn_claude_code.setEnabled(can_launch)
        self.btn_editor.setEnabled(can_launch)
        self.btn_fp_launch.setEnabled(can_launch)
        self.btn_fp_launch_blank.setEnabled(can_launch)
        self.btn_fp_create.setEnabled(not frozen and not self._busy)
        self.btn_fp_delete.setEnabled(
            not frozen and not self._busy and self._selected_fp() is not None
        )
        self.btn_choose_editor.setEnabled(not frozen and not self._busy)
        self.btn_add_share.setEnabled(not frozen and not self._busy)
        self.btn_remove_share.setEnabled(
            not frozen and not self._busy and self.shared_list.currentRow() >= 0
        )
        self.btn_terminate.setEnabled(info["active_count"] > 0)
        proc_busy = (
            self._container_proc is not None
            and self._container_proc.state() != QProcess.ProcessState.NotRunning
        )
        self.btn_container_start.setEnabled(can_launch and not proc_busy)
        self.btn_container_stop.setEnabled(not proc_busy)

        lines = []
        if info["sessions"]:
            items = [
                f"{s['label']} [PID {s['pid']} · {'❄ 已熔断冻结' if s['suspended'] else '运行中'}]"
                for s in info["sessions"]
            ]
            lines.append("受管隔离会话：" + "  |  ".join(items))
        else:
            lines.append("当前无运行中的受管隔离会话。")
        if info.get("diagnostics"):
            lines.append("进程管理诊断：" + "；".join(info["diagnostics"][-3:]))
        self.session_label.setText("\n".join(lines))

    def _run_container_script(self, script_name: str, busy_text: str, *, pass_data_dir: bool = False) -> None:
        script = resolve_container_asset(script_name)
        if script is None:
            self._set_notice(f"找不到随包容器档脚本：{script_name}", "#F87171")
            return
        if self._container_proc is not None and self._container_proc.state() != QProcess.ProcessState.NotRunning:
            return
        self.container_label.setText(busy_text)
        self.btn_container_start.setEnabled(False)
        self.btn_container_stop.setEnabled(False)
        args = ["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
                "-ExecutionPolicy", "Bypass", "-File", str(script)]
        if pass_data_dir:
            args += ["-DataDir", str(self.data_dir)]
            if getattr(sys, "frozen", False):
                args += ["-GuardExe", str(Path(sys.executable).resolve())]
            else:
                args += ["-GuardMode", "Python"]
        proc = QProcess(self)
        proc.setProgram("powershell.exe")
        proc.setArguments(args)
        proc.finished.connect(lambda code, _st: self._on_container_script_done(code))
        self._container_proc = proc
        proc.start()

    def _on_container_script_done(self, code: int) -> None:
        if code == 0:
            self.container_label.setText("容器档脚本执行完成。")
            self._set_notice("")
        elif code == 2:
            self.container_label.setText(
                "本机未发现已初始化的容器档（egress/app 容器）。容器档目前仅面向已有容器环境的老用户，"
                "新用户暂不支持容器档，请使用主机档或虚拟机档。"
            )
            self._set_notice("未发现已有容器环境：新用户容器档暂不支持，请使用主机档或虚拟机档。", "#FBBF24")
        elif code == 3:
            self.container_label.setText(
                "Docker Desktop 未运行或 Linux 引擎未就绪。请先启动 Docker Desktop，等待引擎就绪后重试。"
            )
            self._set_notice("Docker Desktop 未运行：请先启动 Docker Desktop 后重试。", "#F87171")
        elif code == 4:
            self.container_label.setText(
                "神盾尚未布防。请先回到护盾主页完成六项安检并点击「复检并布防」，再启动容器档。"
            )
            self._set_notice("神盾未布防，已拒绝启动容器档。", "#FBBF24")
        elif code == 5:
            self.container_label.setText(
                "Docker Desktop 未运行，且本机未发现已初始化的容器档。容器档目前仅面向已有容器环境的老用户"
                "（请先启动 Docker Desktop 后重试）；新用户暂不支持容器档，请使用主机档或虚拟机档。"
            )
            self._set_notice(
                "Docker 未运行且未发现已有容器环境：新用户容器档暂不支持，请使用主机档或虚拟机档。",
                "#FBBF24",
            )
        elif code == 6:
            self.container_label.setText(
                "容器档心跳守护程序缺失、启动超时或提前退出，已停止容器并拒绝无守护运行。"
                "若刚开机磁盘繁忙可稍后重试；若反复出现请修复或重新安装神盾 WinShield。"
            )
            self._set_notice("心跳守护程序缺失、超时或提前退出，已阻止无守护容器运行。", "#F87171")
        elif code == 7:
            target_key = self.data_dir / "container" / "keyring.dpapi"
            self.container_label.setText(
                f"检测到容器档容器已存在，但缺少口令文件 {target_key}。"
                "请勿运行初始化脚本生成新口令（会解不开现有登录态），请将旧版 keyring.dpapi 复制到上述路径后重试启动。"
            )
            self._set_notice("容器已存在但缺少 keyring.dpapi，请迁移旧口令文件（勿重新初始化）。", "#F87171")
        elif code == 8:
            target_key = self.data_dir / "container" / "keyring.dpapi"
            self.container_label.setText(
                f"检测到容器登录卷（winshield-p0-login-home）已存在，但缺少口令文件 {target_key}。"
                "为保护已有登录态已拒绝生成新口令，请将旧版 keyring.dpapi 复制到上述路径后重试。"
            )
            self._set_notice("登录卷已存在但缺少 keyring.dpapi，已拒绝生成新口令。", "#F87171")
        elif code == 9:
            self.container_label.setText(
                "未找到本地容器应用镜像（且指定了跳过自动构建）。请在神盾布防状态下允许自动构建，或手动指定已有镜像。"
            )
            self._set_notice("缺少本地容器应用镜像，已阻止从公共仓库拉取同名镜像。", "#FBBF24")
        elif code == 10:
            rebuild = resolve_container_asset("rebuild-container.ps1")
            rebuild_hint = str(rebuild) if rebuild else "{app}\\container\\rebuild-container.ps1"
            self.container_label.setText(
                "这个容器的安全配置过旧，需要重建一次才能启动，登录数据和共享文件夹都会保留。\n"
                "请打开 PowerShell，复制并运行下面这条命令，完成后再点「启动容器档 Claude」：\n"
                f'powershell -ExecutionPolicy Bypass -File "{rebuild_hint}"'
            )
            self._set_notice("容器 seccomp 配置需重建升级（登录卷保留），已阻止带病启动。", "#FBBF24")
        elif code == 11:
            self.container_label.setText(
                "容器已拉起，但健康检查未通过（keyring 未就绪或 Claude 主进程未能稳定存活）。"
                "已有登录数据未被改动，建议先点停止容器档，再重新启动。"
            )
            self._set_notice("容器档健康检查失败：Claude 主进程未能稳定存活（登录数据未改动）。", "#F87171")
        elif code == 12:
            self.container_label.setText(
                "检测到同名 Docker 网络不是 --internal 隔离网络，存在绕过固定出口风险，已拒绝继续。请清理异常网络后重试。"
            )
            self._set_notice("同名容器网络非隔离网络，已拒绝继续。", "#F87171")
        elif code == 13:
            target_key = self.data_dir / "container" / "keyring.dpapi"
            self.container_label.setText(
                f"口令文件 {target_key} 为空、已损坏或不属于当前 Windows 用户（无法 DPAPI 解密）。"
                "为防止破坏已有登录态已拒绝覆盖，请从备份恢复有效的 keyring.dpapi。"
            )
            self._set_notice("keyring.dpapi 为空、损坏或不属于当前 Windows 用户，已拒绝覆盖。", "#F87171")
        else:
            self.container_label.setText(
                f"容器档脚本执行失败（退出码 {code}），请确认神盾已布防、Docker Desktop 已运行。"
            )
            self._set_notice("")
        self._refresh_controls()

    def _on_container_start(self) -> None:
        self._run_container_script(
            "start-container.ps1",
            "正在启动容器档 Claude 并验证主进程稳定存活（正常约 15 秒，请稍候）…",
            pass_data_dir=True,
        )

    def _on_container_stop(self) -> None:
        self._run_container_script("stop-container.ps1", "正在停止容器档（请先在 Claude 窗口 Ctrl+Q）…")

    def _on_launch_terminal(self) -> None:
        try:
            session = self.manager.launch_terminal()
        except Exception as exc:
            self._set_notice(str(exc), "#F87171")
            return
        self._set_notice(f"已启动 {session.label}（PID {session.pid}），熔断时将自动冻结。", "#34D399")
        self._refresh_controls()

    def _on_launch_browser(self) -> None:
        try:
            session = self.manager.launch_browser()
        except Exception as exc:
            self._set_notice(str(exc), "#F87171")
            return
        self._set_notice(f"已启动 {session.label}（PID {session.pid}，独立 profile）。", "#34D399")
        self._refresh_controls()

    def _on_launch_claude_code(self) -> None:
        try:
            session = self.manager.launch_claude_code()
        except Exception as exc:
            self._set_notice(str(exc), "#F87171")
            return
        self._set_notice(f"已启动 {session.label}（PID {session.pid}），熔断时将自动冻结。", "#34D399")
        self._refresh_controls()

    def _on_launch_editor(self) -> None:
        try:
            session = self.manager.launch_editor()
        except Exception as exc:
            self._set_notice(str(exc), "#F87171")
            return
        self._set_notice(f"已启动 {session.label}（PID {session.pid}，独立配置目录）。", "#34D399")
        self._refresh_controls()

    def _on_choose_editor(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "选择隔离编辑器可执行文件", "", "可执行文件 (*.exe)")
        if not path:
            return
        try:
            self.manager.set_editor_path(path)
        except ValueError as exc:
            self._set_notice(str(exc), "#F87171")
            return
        self._refresh_editor_caption()
        self._set_notice(f"已更新隔离编辑器：{Path(path).name}", "#34D399")

    def _on_open_workspace(self) -> None:
        profile = prepare_workspace(self.data_dir, self.manager.build_profile())
        try:
            os.startfile(str(profile.workspace_dir))  # type: ignore[attr-defined]
        except OSError as exc:
            self._set_notice(f"无法打开目录：{exc}", "#F87171")

    def _on_terminate_all(self) -> None:
        if QMessageBox.question(
            self, "结束隔离会话", "确定结束当前全部受管隔离终端与隔离编辑器进程吗？请先确认重要文件已保存。"
        ) != QMessageBox.StandardButton.Yes:
            return
        closed = self.manager.terminate_all()
        self._set_notice(f"已结束 {closed} 个受管隔离会话。", "#FBBF24")
        self._refresh_controls()

    def _on_add_shared(self) -> None:
        chosen = QFileDialog.getExistingDirectory(self, "选择要显式共享给隔离工作区的文件夹")
        if not chosen:
            return
        try:
            added = self.manager.add_shared_dir(chosen)
        except ValueError as exc:
            self._set_notice(str(exc), "#F87171")
            return
        self._reload_shared_list()
        self._set_notice(f"已添加显式共享目录：{added}（新启动的隔离会话生效）", "#34D399")
        self._refresh_controls()

    def _on_remove_shared(self) -> None:
        item = self.shared_list.currentItem()
        if item is None:
            return
        target = item.text()
        self.manager.remove_shared_dir(target)
        self._reload_shared_list()
        self._set_notice(f"已移除共享登记：{target}（未改动宿主机原文件）", "#FBBF24")
        self._refresh_controls()

    def _on_copy_report(self) -> None:
        profile = prepare_workspace(self.data_dir, self.manager.build_profile())
        report = check_isolation(profile)
        QApplication.clipboard().setText(format_isolation_report(report))
        self._set_notice("轻量隔离自检报告已复制（已脱敏，不含任何密钥或完整 IP）。", "#34D399")
