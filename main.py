"""
神盾 WinShield (Windows 版 Mac Shield) 程序主入口
运行方式：
  python main.py
支持可选诊断参数：
  python main.py --smoke-test <截图输出目录>
  python main.py --verify-update-manifest update.json update.json.sig
"""

from __future__ import annotations
import sys

if __name__ == "__main__" and sys.argv[1:2] == ["--verify-update-manifest"]:
    from winshield.update_manifest_cli import main as _verify_update_manifest_main
    raise SystemExit(_verify_update_manifest_main(sys.argv[2:]))

if __name__ == "__main__" and "--container-guard" in sys.argv[1:]:
    from winshield.container_guard import main as _container_guard_main
    raise SystemExit(_container_guard_main(sys.argv[1:]))

import ctypes
from pathlib import Path

from PySide6.QtCore import QMimeData, Qt, QThread, QTimer
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWidgets import QApplication, QScrollArea

from winshield import __app_name__, __version__
from winshield.guards.app_split import SplitVerification
from winshield.guards.claude_clients import NativeClientAudit
from winshield.guards.claude_guard import Check, GuardStatus
from winshield.guards.claude_policy import Exit
from winshield.guards.code_red import CodeRedMode
from winshield.instance_guard import (
    GlobalSingleInstanceMutex,
    current_instance_info,
    find_winshield_pids,
    instances_match,
    parse_restart_from_pid,
    terminate_existing_pid,
    wait_and_close_restart_parent,
    wait_pid_exit,
)
from winshield.startup import ensure_clash_running
from winshield.ui.main_window import CLAUDE_WORKSPACE, SETTINGS_WORKSPACE, MainWindow
from winshield.ui.theme import (
    CAPTION_COLORS,
    apply_titlebar_theme,
    build_palette,
    create_shield_icon,
    default_app_font,
    load_ui_settings,
    resolve_theme_mode,
    stylesheet_for,
)


SINGLE_INSTANCE_KEY = "WinShield_Desktop_SingleInstance_v1"


def _set_windows_appid() -> None:
    """设置独立 Windows 任务栏 AppUserModelID，使任务栏显示自定义神盾矢量图标"""
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(f"WinShield.SecuritySuite.{__version__}")
    except Exception:
        pass


def _force_win32_show_foreground(window: MainWindow) -> None:
    """
    强制通过 Win32 API 显示并置顶激活主窗口。
    解决部分启动器（如 wscript SW_HIDE 或后台调起）传入 nCmdShow=SW_HIDE 导致首个 Qt 窗口被隐藏只剩托盘的问题。
    """
    window.setWindowState(window.windowState() & ~Qt.WindowState.WindowMinimized | Qt.WindowState.WindowActive)
    window.showNormal()
    window.raise_()
    window.activateWindow()
    try:
        hwnd = int(window.winId())
        SW_SHOWNORMAL = 1
        SW_RESTORE = 9
        ctypes.windll.user32.ShowWindow(hwnd, SW_SHOWNORMAL)
        ctypes.windll.user32.ShowWindow(hwnd, SW_RESTORE)
        ctypes.windll.user32.SetForegroundWindow(hwnd)
    except Exception:
        pass


def _center_on_screen(window: MainWindow) -> None:
    screen = QApplication.primaryScreen()
    if screen is not None:
        avail = screen.availableGeometry()
        geo = window.frameGeometry()
        geo.moveCenter(avail.center())
        window.move(geo.topLeft())


def _send_ipc_command(command: bytes, *, expect_reply: bool = False, timeout_ms: int = 350) -> tuple[bool, bytes]:
    sock = QLocalSocket()
    sock.connectToServer(SINGLE_INSTANCE_KEY)
    if not sock.waitForConnected(250):
        return False, b""
    sock.write(command)
    sock.flush()
    sock.waitForBytesWritten(250)
    reply = b""
    if expect_reply and sock.waitForReadyRead(timeout_ms):
        reply = bytes(sock.readAll())
    sock.disconnectFromServer()
    return True, reply


def _query_existing_instance() -> tuple[bool, dict]:
    import json

    connected, raw = _send_ipc_command(b"INFO", expect_reply=True, timeout_ms=400)
    if not connected:
        return False, {}
    try:
        info = json.loads(raw.decode("utf-8"))
        return True, info if isinstance(info, dict) else {}
    except Exception:
        return True, {}


def _handle_existing_instance(deploy_requested: bool, *, mutex_exists: bool = False) -> bool:
    """检测到已有实例时核对版本与路径：一致则唤窗退出，不一致则提示用户选择关闭旧实例。

    返回 True 表示应退出当前新进程；返回 False 表示旧实例已关闭，继续启动当前进程。
    """
    from PySide6.QtWidgets import QMessageBox

    connected, existing = _query_existing_instance()
    if not connected and not mutex_exists:
        return False
    current = current_instance_info()
    if connected and instances_match(current, existing):
        _send_ipc_command(b"DEPLOY" if deploy_requested else b"SHOW")
        return True

    old_ver = str(existing.get("version") or "未知（旧版实例）")
    old_pid = int(existing.get("pid") or 0)
    old_exe = str(existing.get("executable") or "未知路径")
    box = QMessageBox()
    box.setWindowTitle("检测到版本或路径不一致的旧实例 · 神盾 WinShield")
    box.setIcon(QMessageBox.Icon.Warning)
    box.setText("系统中已有另一个神盾 WinShield 实例正在运行，且版本或安装路径与当前启动程序不一致。")
    box.setInformativeText(
        f"当前启动：v{current['version']}（{current['executable']}）\n"
        f"已运行实例：v{old_ver}（PID {old_pid or '未知'} · {old_exe}）\n\n"
        "如果旧实例继续滞留后台，会导致升级后向导卡在「正在后台处理」。是否关闭旧实例并启动当前版本？"
    )
    close_btn = box.addButton("关闭旧实例并启动当前版本", QMessageBox.ButtonRole.AcceptRole)
    keep_btn = box.addButton("保留旧实例并退出", QMessageBox.ButtonRole.RejectRole)
    box.setDefaultButton(close_btn)
    box.exec()
    if box.clickedButton() is not close_btn:
        if connected:
            _send_ipc_command(b"SHOW")
        return True

    if connected:
        _send_ipc_command(b"QUIT_FOR_UPGRADE")
        if old_pid:
            wait_pid_exit(old_pid, timeout_sec=3.5)

    # N1：若为 v1.2.5 及更早旧版（无 PID 回包，old_pid == 0），用 is_winshield_process 扫描旧实例
    closed_any = False
    still_alive: list[int] = []
    if old_pid:
        if wait_pid_exit(old_pid, timeout_sec=0.3):
            closed_any = True
        elif terminate_existing_pid(old_pid, timeout_sec=4.0, expected_executable=str(existing.get("executable") or "")):
            closed_any = True
        else:
            still_alive.append(old_pid)
    else:
        scanned = find_winshield_pids()
        for pid in scanned:
            if terminate_existing_pid(pid, timeout_sec=4.0):
                closed_any = True
            else:
                still_alive.append(pid)

    if still_alive or not closed_any:
        err_box = QMessageBox()
        err_box.setWindowTitle("未能关闭旧实例 · 神盾 WinShield")
        err_box.setIcon(QMessageBox.Icon.Critical)
        err_box.setText("未能自动关闭运行中的旧版神盾实例，已停止启动新版本以避免新旧实例并存。")
        err_box.setInformativeText(
            "请先从系统托盘退出旧版神盾（或通过任务管理器结束旧版进程），然后再重新启动当前版本。"
        )
        err_box.exec()
        return True
    return False


def _run_smoke_test(win: MainWindow, out_dir: Path) -> None:
    """自动化端到端冒烟验证与界面截图导出"""
    out_dir.mkdir(parents=True, exist_ok=True)
    app = QApplication.instance()
    timeout = QTimer(win)
    timeout.setSingleShot(True)
    timeout.timeout.connect(lambda: app.exit(1))
    timeout.start(90_000)

    def grab(name: str) -> None:
        QApplication.processEvents()
        if not win.grab().save(str(out_dir / f"{name}.png")):
            raise OSError(f"截图保存失败 · {name}")

    def check_scan_done() -> None:
        if win.current_report is None:
            QTimer.singleShot(400, check_scan_done)
            return

        def grab_all() -> None:
            clipboard = app.clipboard()
            prior = clipboard.mimeData()
            backup = QMimeData()
            if prior is not None:
                for kind in prior.formats():
                    backup.setData(kind, prior.data(kind))
            try:
                win.switch_workspace(CLAUDE_WORKSPACE)
                win._on_claude_status(GuardStatus(
                    pins=("203.0.113.10",), port=7897,
                    exits=(Exit("203.0.113.20", "US", "Los Angeles", "AS64496 ExampleISP", "America/Los_Angeles",
                                source="Cloudflare", route=("IpEqual", "Example - 203.0.113.10")),),
                    link="127.0.0.1:7897 · 规则模式需要神盾专用入口 127.0.0.1:17896", route="在线 TUN · Meta",
                    windows="需要安装并验证客户端直连锁 · 未启用 SMHNR 策略",
                    risk="出口漂移：203.0.113.20 不在绑定白名单",
                    checks=(
                        Check(False, "规则模式需要神盾专用入口 127.0.0.1:17896"),
                        Check(False, "出口漂移：203.0.113.20 不在绑定白名单"),
                        Check(True, "权威解析器与出口地区及 ASN 一致"),
                        Check(True, "未观测到物理网卡公网 IPv6"),
                        Check(True, "桌面应用定位已关闭"),
                        Check(True, "HTTPS 时间偏差 +0.4 秒"),
                    ),
                    native_clients=(
                        NativeClientAudit(
                            key="muse_desktop", name="Muse 桌面版", installed=True,
                            package_family="Facebook.Muse_8xx8rvfyw5nnt", main_exe="Muse.Root.exe",
                            shared_webview2=True, other_webview2_hosts=("clash-verge.exe", "codex-plus-plus.exe"),
                            isolatable=False, launch_enabled=False,
                            badge="已受限禁用 · 请用净室网页版",
                            reason="包 Facebook.Muse_8xx8rvfyw5nnt 为 runFullTrust，共享 msedgewebview2.exe（与 clash-verge.exe、codex-plus-plus.exe 共用），从开始菜单启动会走 127.0.0.1:7897 绕过护盾。",
                        ),
                        NativeClientAudit(
                            key="chatgpt_desktop", name="ChatGPT 桌面版", installed=True,
                            package_family="OpenAI.Codex_2p2nqsd0c76g0", main_exe="app\\ChatGPT.exe",
                            isolatable=False, launch_enabled=False,
                            badge="已受限禁用 · 请用净室网页版",
                            reason="包 OpenAI.Codex_2p2nqsd0c76g0 含无包身份 codex.exe 等多网络进程且与 codex-plus-plus.exe 共用主进程，从开始菜单启动会走 127.0.0.1:7897 绕过护盾。",
                        ),
                        NativeClientAudit(
                            key="desktop", name="Claude Desktop", installed=False,
                            badge="未安装", reason="本机未检测到 Claude Desktop 安装。",
                        ),
                        NativeClientAudit(
                            key="cli", name="Claude Code", installed=False,
                            badge="未安装", reason="本机未检测到 Claude Code CLI 安装。",
                        ),
                    ),
                    split_nodes=("Example - 203.0.113.10",),
                    split_verification=SplitVerification(
                        script_saved=False, script_detail="尚未写入 Clash Verge 全局扩展脚本",
                        listener_loaded=False, listener_detail="Mihomo 尚未加载 127.0.0.1:17896（请在 Clash Verge 重新应用当前订阅）",
                        node_verified=False, node_detail="神盾专用入口的首条规则必须将整个端口指向一个固定节点",
                        domestic_live=False, domestic_detail="Mihomo 未加载国内应用直连规则：WeChat.exe、Weixin.exe、QQ.exe、DingTalk.exe、Feishu.exe",
                    ),
                    fingerprint="系统时区 Asia/Shanghai  /  出口时区 America/Los_Angeles · 净室语言 en-US",
                    history=("2026-12-16 17:30:00 +0800  拦截  拒绝启动 chatgpt · 规则模式需要神盾专用入口 127.0.0.1:17896；出口漂移：203.0.113.20 不在绑定白名单",),
                ))
                for tab, name in enumerate(("00_claude_guard", "06_claude_transport", "07_claude_events", "11_app_split", "16_isolation")):
                    win.claude_page.tabs.setCurrentIndex(tab)
                    grab(name)
                for index, name in (
                    (0, "01_smart_check"), (1, "02_ai_safety"), (2, "03_open_doors"),
                    (3, "08_connections"), (5, "09_startup"), (6, "10_lan_devices"),
                    (SETTINGS_WORKSPACE, "12_settings"),
                ):
                    win.switch_workspace(index)
                    grab(name)
                win.switch_workspace(4)
                for payload in ("clickfix", "wallet", "secret"):
                    win.clipboard_guard.simulate_drill_payload(payload)
                grab("04_clipboard_guard")
                win.switch_workspace(7)
                win.code_red.activate_code_red(CodeRedMode.SAFE_DRILL)
                win._sync_code_red_visuals()
                grab("05_code_red_drill")
                win.code_red.deactivate_code_red()
                win._sync_code_red_visuals()
                from winshield.ui.deploy_dialog import DeployDialog
                deployment = {"topology": "E", "next": "pin", "pins": ["198.51.100.8"],
                              "steps": {stage: "done" for stage in ("preflight", "components", "profile", "node", "route")},
                              "message": "核对上方三源实测出口，然后确认绑定"}
                win.switch_workspace(CLAUDE_WORKSPACE)
                win._on_claude_status(GuardStatus(pins=("198.51.100.8",),
                                                  link="127.0.0.1:17896 · 应用分流",
                                                  trip="部署正在进行，受保护会话已断开"))
                win.claude_page.update_deployment(deployment)
                grab("15_deployment_progress")
                wizard = DeployDialog(win, scan_environment=False)
                wizard.preflight_mode.setText("示例环境 · Windows 11 虚拟机 · 桥接联网")
                wizard.preflight_detail.setText("已核对部署前出口。以下使用脱敏测试数据。")
                wizard.render(deployment)
                wizard.show()
                QApplication.processEvents()
                if not wizard.grab().save(str(out_dir / "13_deployment.png")):
                    raise OSError("部署向导截图保存失败")
                wizard.setStyleSheet(stylesheet_for("dark"))
                QApplication.processEvents()
                if not wizard.grab().save(str(out_dir / "14_deployment_dark.png")):
                    raise OSError("部署向导深色截图保存失败")
                wizard.render({"steps": {}})
                for topology in ("B", "D"):
                    wizard.topology.setCurrentIndex(wizard.topology.findData(topology))
                    wizard.resize(860, 850)
                    QApplication.processEvents()
                    if not wizard.grab().save(str(out_dir / f"16_deployment_vps_{topology.lower()}.png")):
                        raise OSError(f"VPS {topology} 拓扑截图保存失败")
                wizard.topology.setCurrentIndex(wizard.topology.findData("E"))
                wizard.findChild(QScrollArea).ensureWidgetVisible(wizard.install_desktop)
                QApplication.processEvents()
                if not wizard.grab().save(str(out_dir / "17_deployment_claude_desktop.png")):
                    raise OSError("可选 Claude Desktop 安装入口截图保存失败")

                from tempfile import TemporaryDirectory
                from time import monotonic, sleep
                from PySide6.QtCore import QPoint

                def check_controls(*controls):
                    QApplication.processEvents()
                    for control in controls:
                        position = control.mapTo(wizard, QPoint())
                        if not control.isVisible() or not wizard.rect().contains(control.rect().translated(position)):
                            raise OSError(f"部署向导关键控件不可见 · {type(control).__name__}")

                upload_error = {"topology": "A", "next": "profile",
                                "steps": {"preflight": "done", "components": "done", "profile": "failed"},
                                "message": "订阅 subscription.example.test · DNS 解析失败。可改用本地 YAML"}
                if not wizard.windowFlags() & Qt.WindowType.WindowMaximizeButtonHint:
                    raise OSError("部署向导没有最大化按钮")
                for width, height in ((1050, 790), (1010, 520)):
                    wizard.resize(width, height)
                    wizard.render({**deployment, "next": "node", "nodes": {"example": True}})
                    check_controls(wizard.node, wizard.progress_bar, wizard.advance)
                    wizard.render(deployment)
                    check_controls(wizard.pins, wizard.progress_bar, wizard.advance)
                    wizard.render(upload_error)
                    check_controls(wizard.source, wizard.browse, wizard.progress_bar,
                                   wizard.yaml_fallback, wizard.rollback, wizard.advance)
                wizard.findChild(QScrollArea).verticalScrollBar().setValue(0)
                QApplication.processEvents()
                if not wizard.grab().save(str(out_dir / "18_deployment_subscription_error.png")):
                    raise OSError("订阅错误截图保存失败")

                with TemporaryDirectory() as fixture:
                    source = Path(fixture) / "example-clash.yaml"
                    source.write_text("proxies:\n- {name: example, type: vless}\n", encoding="utf-8")
                    wizard.select_local_source(source)
                    deadline = monotonic() + 3
                    while "dialer-proxy" not in wizard.source_feedback.text() and monotonic() < deadline:
                        QApplication.processEvents()
                        sleep(0.02)
                    if ("dialer-proxy" not in wizard.source_feedback.text() or wizard.advance.isEnabled()
                            or not wizard.local_name.isVisible() or wizard.source.isVisible()
                            or source.name not in wizard.local_name.text() or str(source) in wizard.local_name.text()):
                        raise OSError("本地 YAML 名称或预检失败提示验证失败")
                    if not wizard.grab().save(str(out_dir / "19_deployment_local_yaml.png")):
                        raise OSError("本地 YAML 预检截图保存失败")
                    wizard.clear_file.click()
                    if not wizard.source.isVisible() or wizard.local_name.isVisible():
                        raise OSError("清除本地 YAML 未返回订阅输入")

                first_e = {**upload_error, "topology": "E", "e_bootstrap": True,
                           "message": "随包组件已校验并安装。请提供 HTTPS 订阅或本地 YAML。"}
                wizard.render(first_e)
                check_controls(wizard.source, wizard.browse, wizard.yaml_fallback, wizard.progress_bar, wizard.advance)
                if not wizard.grab().save(str(out_dir / "20_deployment_e_first_install.png")):
                    raise OSError("E 首次部署截图保存失败")
                wizard.render({"topology": "E", "next": "preflight", "e_bootstrap": False,
                               "steps": {"preflight": "failed"},
                               "message": "已发现 Clash Verge。请先启动 Clash Verge 并切换到规则模式，再继续 E。"})
                check_controls(wizard.rollback, wizard.advance)
                if wizard.source.isVisible() or wizard.rollback.text() != "回滚并改选拓扑":
                    raise OSError("E 接管现有链路的输入或改选操作显示错误")
                if not wizard.grab().save(str(out_dir / "21_deployment_e_existing.png")):
                    raise OSError("E 接管现有链路截图保存失败")
                wizard.render({"topology": "E", "next": "route", "e_bootstrap": True,
                               "steps": {"preflight": "done", "components": "done", "profile": "done",
                                         "node": "done", "route": "failed"},
                               "message": "未验证代理公网出口\nIPv4 icanhazip · 读取 HTTPS 响应超时\n"
                                          "IPv4 IP.SB · 代理 CONNECT HTTP 502\nIPv6 icanhazip · 连接代理或建立 TLS 超时\n"
                                          "IPv6 IP.SB · 响应中没有有效公网 IP"})
                check_controls(wizard.message, wizard.progress_bar, wizard.secondary, wizard.advance)
                if not wizard.grab().save(str(out_dir / "22_deployment_primary_exit_diagnostics.png")):
                    raise OSError("主出口分源诊断截图保存失败")
                wizard.close()
            except Exception as exc:
                print(f"[SMOKE_TEST_FAILED] {exc}", file=sys.stderr)
                app.exit(1)
                return
            finally:
                win.clipboard_guard.enabled = False
                clipboard.setMimeData(backup)
                if win.code_red.active:
                    win.code_red.deactivate_code_red()
                    win._sync_code_red_visuals()

            timeout.stop()
            print(
                f"[SMOKE_TEST_OK] Score={win.current_report.score} "
                f"Findings={len(win.current_report.findings)} "
                f"AI={len(win.current_report.ai_items)} "
                f"Ports={len(win.current_report.open_ports)} "
                f"Conns={len(win.current_report.connections)} "
                f"Startups={len(win.current_report.startup_items)} "
                f"LAN={len(win.current_report.lan_devices)}"
            )
            win.quit_completely()

        QTimer.singleShot(800, grab_all)

    QTimer.singleShot(600, check_scan_done)


def _run_deployment_cleanup(data: Path, *, uninstall: bool) -> None:
    from winshield.deploy import Deployment
    from winshield.guards.claude_guard import GuardGate, GuardWorker, change_windows
    from winshield.guards.claude_probe import inspect_windows

    if (data / "deploy_snapshot.json").exists():
        gate = GuardGate(data)
        try:
            Deployment(GuardWorker(data, gate)).perform("rollback", {})
        finally:
            gate.relay.close()
    if uninstall:
        info = inspect_windows()
        if ((data / "claude_guard_windows.json").exists() or (data / "code_red_state.json").exists()
                or not info or info.get("guardRules", info.get("ownedRules"))):
            ok, detail = change_windows("uninstall-guard")
            if not ok:
                raise RuntimeError(detail)
        from winshield.locale_sync import LocaleSyncCoordinator

        locale_res = LocaleSyncCoordinator(data).shutdown_restore()
        if not locale_res.get("ok", True):
            raise RuntimeError(str(locale_res.get("message") or "系统时区或当前用户地区恢复未完成"))


def _rollback_for_uninstall(app: QApplication, *, uninstall: bool = False) -> int:
    from winshield.deploy import RouteRefreshRequired
    from winshield.utils import get_data_dir

    socket = QLocalSocket()
    socket.connectToServer(SINGLE_INSTANCE_KEY)
    if socket.waitForConnected(250):
        return 3
    data = get_data_dir()
    error_file = data / "uninstall_cleanup_error.txt"
    if not uninstall and not (data / "deploy_snapshot.json").exists():
        error_file.unlink(missing_ok=True)
        return 0
    server = QLocalServer()
    if not server.listen(SINGLE_INSTANCE_KEY):
        return 3

    class RollbackWorker(QThread):
        exit_code = 0
        error_message = ""

        def run(self):
            try:
                _run_deployment_cleanup(data, uninstall=uninstall)
            except RouteRefreshRequired as exc:
                self.exit_code = 4
                self.error_message = str(exc)
            except Exception as exc:
                self.exit_code = 1
                self.error_message = str(exc)

    worker = RollbackWorker()
    worker.finished.connect(app.quit)
    worker.start()
    app.exec()
    if worker.exit_code == 0:
        error_file.unlink(missing_ok=True)
    elif worker.error_message:
        try:
            error_file.parent.mkdir(parents=True, exist_ok=True)
            error_file.write_text(worker.error_message, encoding="utf-8-sig")
        except OSError:
            pass
    return worker.exit_code


def main() -> int:
    if "--container-guard" in sys.argv[1:]:
        from winshield.container_guard import main as _container_guard_main
        return _container_guard_main(sys.argv[1:])
    _set_windows_appid()
    app = QApplication(sys.argv)
    app.setApplicationName(__app_name__)
    app.setApplicationVersion(__version__)
    app.setQuitOnLastWindowClosed(False)
    if "--rollback-deployment" in sys.argv or "--uninstall-cleanup" in sys.argv:
        return _rollback_for_uninstall(app, uninstall="--uninstall-cleanup" in sys.argv)

    is_smoke = "--smoke-test" in sys.argv
    deploy_requested = "--deploy" in sys.argv and not is_smoke
    restart_from_pid = 0 if is_smoke else parse_restart_from_pid(sys.argv)
    if restart_from_pid:
        wait_and_close_restart_parent(restart_from_pid, timeout_sec=4.0)
    instance_mutex: GlobalSingleInstanceMutex | None = None
    if not is_smoke:
        instance_mutex = GlobalSingleInstanceMutex()
        if instance_mutex.already_exists:
            # L-1: Immediately release mutex handle before prompting so a second instance's
            # dialog never keeps SINGLE_INSTANCE_MUTEX alive after the primary instance exits.
            instance_mutex.release()
            if _handle_existing_instance(deploy_requested, mutex_exists=True):
                return 0
            instance_mutex = GlobalSingleInstanceMutex()
            if instance_mutex.already_exists:
                instance_mutex.release()
                return 0
        else:
            connected, _ = _query_existing_instance()
            if connected:
                instance_mutex.release()
                if _handle_existing_instance(deploy_requested, mutex_exists=False):
                    return 0
                instance_mutex = GlobalSingleInstanceMutex()
                if instance_mutex.already_exists:
                    instance_mutex.release()
                    return 0

    server: QLocalServer | None = None
    if not is_smoke:
        QLocalServer.removeServer(SINGLE_INSTANCE_KEY)
        server = QLocalServer()
        server.listen(SINGLE_INSTANCE_KEY)

    ui_settings = load_ui_settings()
    if not is_smoke and not deploy_requested:
        # 开机整套拉起：神盾起来时把 Clash Verge 一并带出（已运行则跳过），
        # 护盾复检会在内核就绪后自动布防。失败不阻塞神盾启动。
        try:
            ensure_clash_running(enabled=bool(ui_settings.get("launch_clash_on_start", True)))
        except Exception:
            pass
    resolved_theme = resolve_theme_mode(ui_settings["theme_mode"])
    app.setFont(default_app_font())
    app.setPalette(build_palette(resolved_theme == "dark", ui_settings.get("accent", "#10B981")))
    app.setStyleSheet(stylesheet_for(
        ui_settings["theme_mode"],
        accent=ui_settings.get("accent", "#10B981"),
        radius=int(ui_settings.get("corner_radius", 12)),
        font_size=int(ui_settings.get("font_size", 13)),
    ))
    app.setWindowIcon(create_shield_icon(False))

    window = MainWindow(smoke=is_smoke, opening_deployment=deploy_requested)
    window.setWindowOpacity(int(ui_settings.get("window_opacity", 100)) / 100)
    _center_on_screen(window)
    start_minimized = bool(ui_settings.get("start_minimized")) and not is_smoke and not deploy_requested
    if start_minimized:
        window.hide()  # 只显示托盘，不弹窗口
    else:
        window.show()
    apply_titlebar_theme(window, resolved_theme == "dark", CAPTION_COLORS[resolved_theme])
    if not start_minimized:
        _force_win32_show_foreground(window)
        QTimer.singleShot(80, lambda: _force_win32_show_foreground(window))
    if deploy_requested:
        QTimer.singleShot(0, lambda: window.open_deployment(preserve_startup_arm=True))

    if server is not None:
        import json

        def _on_new_ipc_conn() -> None:
            conn = server.nextPendingConnection()
            command = b""
            if conn is not None:
                if conn.bytesAvailable() or conn.waitForReadyRead(200):
                    command = bytes(conn.readAll())
                if command == b"INFO":
                    payload = json.dumps(current_instance_info(), ensure_ascii=False).encode("utf-8")
                    conn.write(payload)
                    conn.flush()
                    conn.waitForBytesWritten(250)
                    conn.close()
                    return
                conn.close()
            if command == b"QUIT_FOR_UPGRADE":
                window._begin_quit()
                return
            _force_win32_show_foreground(window)
            if command == b"DEPLOY":
                window.open_deployment()

        server.newConnection.connect(_on_new_ipc_conn)

    if is_smoke:
        idx = sys.argv.index("--smoke-test")
        shot_dir = Path(sys.argv[idx + 1]) if idx + 1 < len(sys.argv) else Path("data/screenshots")
        _run_smoke_test(window, shot_dir)

    try:
        return app.exec()
    finally:
        if instance_mutex is not None:
            instance_mutex.release()


if __name__ == "__main__":
    raise SystemExit(main())
