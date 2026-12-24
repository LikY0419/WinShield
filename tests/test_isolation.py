"""轻量环境隔离（isolation.py + IsolationPanel）单测：环境清洗、共享目录、布防门禁与熔断冻结。"""
from __future__ import annotations

from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from winshield.guards.claude_guard import GuardStatus
from winshield.guards.claude_policy import Exit
from winshield.isolation import (
    IsolationProfile,
    IsolationSessionManager,
    build_launch_env,
    check_isolation,
    format_isolation_report,
    load_isolation_config,
    prepare_workspace,
)
from winshield.ui.isolation_panel import IsolationPanel


class _FakeNode:
    def __init__(self, pid: int, started: float = 100.0, children=None):
        self.pid = pid
        self._started = started
        self._children = list(children or [])
        self.alive = True
        self.suspended_calls = 0
        self.resumed_calls = 0
        self.terminated = False

    def is_running(self) -> bool:
        return self.alive and not self.terminated

    def create_time(self) -> float:
        return self._started

    def children(self, recursive: bool = True):
        return list(self._children)

    def suspend(self):
        self.suspended_calls += 1

    def resume(self):
        self.resumed_calls += 1

    def terminate(self):
        self.terminated = True
        self.alive = False


class IsolationCoreTest(unittest.TestCase):
    def test_workspace_env_strips_secrets_and_isolates_home_and_proxy(self):
        with TemporaryDirectory() as tmp:
            profile = prepare_workspace(tmp, IsolationProfile(base_dir=Path(tmp), proxy_port=17896))
            host_env = {
                "PATH": r"C:\Windows\System32",
                "SystemRoot": r"C:\Windows",
                "USERPROFILE": r"C:\Users\RealUser",
                "APPDATA": r"C:\Users\RealUser\AppData\Roaming",
                "ANTHROPIC_API_KEY": "sk-ant-secret",
                "OPENAI_API_KEY": "sk-openai-secret",
                "GITHUB_TOKEN": "ghp_secret",
                "SSH_AUTH_SOCK": r"\\.\pipe\openssh-ssh-agent",
                "AWS_SECRET_ACCESS_KEY": "aws-secret",
            }
            env = build_launch_env(profile, base_env=host_env)
            for secret_key in (
                "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GITHUB_TOKEN",
                "SSH_AUTH_SOCK", "AWS_SECRET_ACCESS_KEY",
            ):
                self.assertNotIn(secret_key, env)
            self.assertEqual(env["HOME"], str(profile.home_dir))
            self.assertEqual(env["USERPROFILE"], str(profile.home_dir))
            self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:17896")
            check = check_isolation(profile, env=env)
            self.assertTrue(check["ok"])
            self.assertFalse(check["vm_grade"])
            report_txt = format_isolation_report(check)
            self.assertIn("非 VM 级隔离", report_txt)
            self.assertIn("0 个", report_txt)

    def test_shared_dir_persistence_and_forbids_data_dir_or_drive_root(self):
        with TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            data_dir.mkdir()
            project = Path(tmp) / "my_project"
            project.mkdir()
            mgr = IsolationSessionManager(data_dir)
            self.assertEqual(mgr.shared_dirs, [])

            with self.assertRaisesRegex(ValueError, "data 目录"):
                mgr.add_shared_dir(data_dir)
            drive_root = Path(project.anchor)
            with self.assertRaisesRegex(ValueError, "磁盘根目录"):
                mgr.add_shared_dir(drive_root)

            added = mgr.add_shared_dir(project)
            self.assertEqual(len(mgr.shared_dirs), 1)
            reloaded = load_isolation_config(data_dir)
            self.assertEqual(reloaded["shared_dirs"], [str(added)])

            self.assertTrue(mgr.remove_shared_dir(project))
            self.assertEqual(load_isolation_config(data_dir)["shared_dirs"], [])
            self.assertTrue(project.is_dir())  # 宿主原文件夹绝不被删除

    def test_arm_gate_and_trip_freeze_suspend_and_resume_process_tree(self):
        with TemporaryDirectory() as tmp:
            child = _FakeNode(2002, 50.0)
            parent = _FakeNode(2001, 50.0, children=[child])
            procs = {2001: parent, 2002: child}
            spawned_calls = []

            def fake_popen(cmd, **kwargs):
                spawned_calls.append((cmd, kwargs))
                return SimpleNamespace(pid=2001)

            mgr = IsolationSessionManager(
                Path(tmp) / "data",
                popen=fake_popen,
                process_lookup=lambda pid: procs[pid],
            )
            # 未布防：禁止启动
            self.assertFalse(mgr.can_launch())
            with self.assertRaisesRegex(RuntimeError, "尚未布防"):
                mgr.launch_terminal()

            # 布防后：允许启动隔离终端
            mgr.sync_guard_state(armed=True, tripped=False, proxy_port=51234, timezone="America/Los_Angeles")
            self.assertTrue(mgr.can_launch())
            session = mgr.launch_terminal(base_env={"SystemRoot": r"C:\Windows", "SECRET_TOKEN": "nope"})
            self.assertEqual(session.pid, 2001)
            launched_env = spawned_calls[0][1]["env"]
            self.assertEqual(launched_env["HTTPS_PROXY"], "http://127.0.0.1:51234")
            self.assertEqual(launched_env["TZ"], "America/Los_Angeles")
            self.assertNotIn("SECRET_TOKEN", launched_env)

            # 熔断触发：立即冻结进程树且禁止新启动
            summary = mgr.sync_guard_state(armed=False, tripped=True, reason="出口漂移：203.0.113.20 不在绑定白名单")
            self.assertTrue(summary["frozen"])
            self.assertFalse(summary["can_launch"])
            self.assertEqual(summary["frozen_count"], 1)
            self.assertEqual(parent.suspended_calls, 1)
            self.assertEqual(child.suspended_calls, 1)
            with self.assertRaisesRegex(RuntimeError, "熔断冻结"):
                mgr.launch_editor()

            # 重新布防：自动解冻恢复
            recovered = mgr.sync_guard_state(armed=True, tripped=False)
            self.assertFalse(recovered["frozen"])
            self.assertTrue(recovered["can_launch"])
            self.assertEqual(recovered["frozen_count"], 0)
            self.assertEqual(parent.resumed_calls, 1)
            self.assertEqual(child.resumed_calls, 1)

    def test_pid_identity_mismatch_and_psutil_permission_diagnostics(self):
        class AccessDenied(Exception):
            pass

        with TemporaryDirectory() as tmp:
            denied_child = _FakeNode(6002, 50.0)
            denied_child.suspend = lambda: (_ for _ in ()).throw(AccessDenied("child denied"))
            root_proc = _FakeNode(6001, 50.0)
            root_proc.children = lambda recursive=True: [denied_child]
            procs = {6001: root_proc}

            mgr = IsolationSessionManager(
                Path(tmp) / "data",
                popen=lambda cmd, **kw: SimpleNamespace(pid=6001),
                process_lookup=lambda pid: procs[pid],
                process_iter=lambda: [],
            )
            mgr.sync_guard_state(armed=True, tripped=False, proxy_port=51234)
            mgr.launch_terminal(base_env={"SystemRoot": r"C:\Windows"})

            # 部分挂起仍需冻结门禁，但不得把整个会话计为已成功挂起。
            summary = mgr.sync_guard_state(armed=False, tripped=True, reason="代理掉线")
            self.assertEqual(root_proc.suspended_calls, 1)
            self.assertTrue(summary["frozen"])
            self.assertEqual(summary["frozen_count"], 0)
            self.assertTrue(any("6002" in d and "权限不足" in d for d in summary["diagnostics"]),
                            summary["diagnostics"])

            # 后续状态只补挂起上次失败的子进程。解冻时各撤销一次。
            denied_child.suspend = _FakeNode.suspend.__get__(denied_child)
            retry = mgr.sync_guard_state(armed=False, tripped=True, reason="代理掉线")
            self.assertEqual(retry["frozen_count"], 1)
            self.assertEqual(root_proc.suspended_calls, 1)
            self.assertEqual(denied_child.suspended_calls, 1)
            mgr.sync_guard_state(armed=True, tripped=False)
            self.assertEqual(root_proc.resumed_calls, 1)
            self.assertEqual(denied_child.resumed_calls, 1)

            # 若全部节点均因 AccessDenied 未能挂起：不得谎报 frozen_count=1
            all_denied = _FakeNode(7001, 75.0)
            all_denied.suspend = lambda: (_ for _ in ()).throw(AccessDenied("root denied"))
            procs[7001] = all_denied
            mgr2 = IsolationSessionManager(
                Path(tmp) / "data2",
                popen=lambda cmd, **kw: SimpleNamespace(pid=7001),
                process_lookup=lambda pid: procs[pid],
                process_iter=lambda: [],
            )
            mgr2.sync_guard_state(armed=True, tripped=False, proxy_port=51234)
            mgr2.launch_terminal(base_env={"SystemRoot": r"C:\Windows"})
            summary2 = mgr2.sync_guard_state(armed=False, tripped=True, reason="代理掉线")
            self.assertEqual(summary2["frozen_count"], 0)
            self.assertTrue(any("7001" in d and "权限不足" in d for d in summary2["diagnostics"]))

            # PID 回收防误伤：create_time 变化后绝不挂起新进程
            recycled = _FakeNode(6001, 999.0)
            procs[6001] = recycled
            mgr.freeze_all("二次熔断")
            self.assertEqual(recycled.suspended_calls, 0)

    def test_net_connections_runtime_error_fails_closed_without_crash(self):
        from unittest.mock import patch
        from winshield.acceptance_probes import _control_handle
        from winshield.guards.claude_probe import Proxy, discover_proxy, reload_mihomo

        armed = Proxy(17896, pid=4321, started=1.0, mihomo=True, controller=9090)
        with patch("winshield.guards.claude_probe.psutil.net_connections",
                   side_effect=RuntimeError("GetExtendedTcpTable failed")):
            self.assertEqual(_control_handle(armed), armed)
            with patch("winshield.guards.claude_probe.Proxy.healthy", return_value=True):
                self.assertFalse(reload_mihomo(armed, "mode: rule\n"))
            with (
                patch("winshield.guards.claude_probe.probe_port", return_value=True),
                patch("winshield.guards.claude_probe.psutil.process_iter", return_value=[]),
            ):
                p = discover_proxy(17896)
                self.assertEqual(p.port, 17896)


def _assert_panel_widget_states(tc: unittest.TestCase) -> None:
    with TemporaryDirectory() as tmp:
        panel = IsolationPanel(Path(tmp) / "data")
        try:
            # 初始未布防：两个启动按钮与容器档启动按钮均禁用
            tc.assertFalse(panel.btn_terminal.isEnabled())
            tc.assertFalse(panel.btn_editor.isEnabled())
            tc.assertFalse(panel.btn_container_start.isEnabled())
            tc.assertTrue(panel.btn_container_stop.isEnabled())

            # 布防：启动按钮与容器档启动按钮启用
            panel.sync_status(GuardStatus(
                armed=True, ready=True,
                exits=(Exit("203.0.113.10", "US", "Seattle", "AS7922", "America/Los_Angeles"),),
            ))
            tc.assertTrue(panel.btn_terminal.isEnabled())
            tc.assertTrue(panel.btn_editor.isEnabled())
            tc.assertTrue(panel.btn_container_start.isEnabled())
            tc.assertIn("护盾已布防", panel.status_badge.text())

            # 熔断：进入冻结状态，启动按钮、容器启动按钮与添加共享均禁用
            panel.sync_status(GuardStatus(armed=False, trip="本地代理进程或监听端口已掉线"))
            tc.assertFalse(panel.btn_terminal.isEnabled())
            tc.assertFalse(panel.btn_editor.isEnabled())
            tc.assertFalse(panel.btn_container_start.isEnabled())
            tc.assertFalse(panel.btn_add_share.isEnabled())
            tc.assertIn("已熔断冻结", panel.status_badge.text())

            # 容器脚本退出码引导区分：2=未发现容器（新用户暂不支持）、3=Docker未运行、4=未布防、5=Docker未运行且未发现容器
            panel._on_container_script_done(2)
            tc.assertIn("暂不支持", panel.container_label.text())
            tc.assertIn("主机档", panel.container_label.text())
            tc.assertIn("虚拟机档", panel.container_label.text())
            tc.assertNotIn("provision-container.ps1", panel.container_label.text())
            tc.assertNotIn("运行随包初始化脚本", panel.container_label.text())
            tc.assertNotIn("provision-container.ps1", panel.notice.text())
            tc.assertIn("暂不支持", panel.notice.text())

            panel._on_container_script_done(3)
            tc.assertIn("Docker Desktop 未运行", panel.container_label.text())
            tc.assertNotIn("provision-container.ps1", panel.container_label.text())

            panel._on_container_script_done(4)
            tc.assertIn("尚未布防", panel.container_label.text())

            panel._on_container_script_done(5)
            tc.assertIn("Docker Desktop 未运行", panel.container_label.text())
            tc.assertIn("暂不支持", panel.container_label.text())
            tc.assertIn("主机档", panel.container_label.text())
            tc.assertIn("虚拟机档", panel.container_label.text())
            tc.assertNotIn("provision-container.ps1", panel.container_label.text())
            tc.assertNotIn("运行随包初始化脚本", panel.container_label.text())
            tc.assertNotIn("provision-container.ps1", panel.notice.text())
            tc.assertIn("暂不支持", panel.notice.text())

            panel._on_container_script_done(6)
            tc.assertIn("心跳守护", panel.container_label.text())
            tc.assertIn("无守护", panel.container_label.text())
            tc.assertNotIn("Python", panel.container_label.text())

            panel._on_container_script_done(7)
            tc.assertIn("keyring.dpapi", panel.container_label.text())
            tc.assertIn("请勿运行初始化", panel.container_label.text())
            tc.assertNotIn("provision-container.ps1", panel.container_label.text())

            panel._on_container_script_done(8)
            tc.assertIn("登录卷", panel.container_label.text())
            tc.assertIn("keyring.dpapi", panel.container_label.text())

            panel._on_container_script_done(9)
            tc.assertIn("本地容器应用镜像", panel.container_label.text())

            tc.assertTrue(
                bool(panel.container_label.textInteractionFlags() & Qt.TextInteractionFlag.TextSelectableByMouse)
            )

            panel._on_container_script_done(10)
            tc.assertIn("安全配置过旧", panel.container_label.text())
            tc.assertIn("登录数据和共享文件夹都会保留", panel.container_label.text())
            tc.assertIn('powershell -ExecutionPolicy Bypass -File "', panel.container_label.text())
            tc.assertIn("rebuild-container.ps1", panel.container_label.text())

            panel._on_container_script_done(11)
            tc.assertIn("健康检查", panel.container_label.text())
            tc.assertIn("登录数据未被改动", panel.container_label.text())
            tc.assertIn("先点停止容器档，再重新启动", panel.container_label.text())

            panel._on_container_script_done(12)
            tc.assertIn("--internal", panel.container_label.text())

            panel._on_container_script_done(13)
            tc.assertIn("keyring.dpapi", panel.container_label.text())
            tc.assertIn("拒绝覆盖", panel.container_label.text())
            tc.assertIn("当前 Windows 用户", panel.container_label.text())

            panel._on_container_script_done(99)
            tc.assertIn("退出码 99", panel.container_label.text())
            tc.assertEqual(panel.notice.text(), "")
        finally:
            panel.release_on_exit()


class IsolationPanelUiTest(unittest.TestCase):
    def test_panel_buttons_follow_unarmed_armed_and_tripped_states(self):
        existing = QApplication.instance()
        if existing is not None and not isinstance(existing, QApplication):
            # test_claude_guard 先创建了无 GUI 的 QCoreApplication 单例；起独立子进程用 QApplication 实测 QWidget。
            code = (
                "import unittest; from PySide6.QtWidgets import QApplication; "
                "app = QApplication([]); "
                "from tests.test_isolation import _assert_panel_widget_states; "
                "_assert_panel_widget_states(unittest.TestCase())"
            )
            proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=20)
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            return
        if existing is None:
            self._app = QApplication([])
        _assert_panel_widget_states(self)

    def test_bundled_container_assets_exist_and_have_no_personal_paths(self):
        import json
        import re
        from winshield.isolation import resolve_container_asset

        drive_path_re = re.compile(r"[A-Za-z]:\\")
        expected_assets = (
            "start-container.ps1",
            "stop-container.ps1",
            "recreate-with-share.ps1",
            "rebuild-container.ps1",
            "provision-container.ps1",
            "guard_watch.py",
            "socks5_sidecar.py",
            "connect_adapter.py",
            "launch.sh",
            "Dockerfile.egress",
            "Dockerfile.app",
            "pin-key.sh",
            "image-contract.sh",
            "container-common.ps1",
            "seccomp.json",
            "SECCOMP-RATIONALE.md",
            "smoke-test.ps1",
        )
        for name in expected_assets:
            asset = resolve_container_asset(name)
            self.assertIsNotNone(asset, f"Missing bundled container asset: {name}")
            text = asset.read_text(encoding="utf-8")
            self.assertIsNone(drive_path_re.search(text), f"Hardcoded drive path found in {name}")
        self.assertIsNone(resolve_container_asset("../seccomp.json"))

        # 验证 H-5：fcitx5 系统级配置放于 assets/container/fcitx5/（安装进 /etc/xdg/fcitx5/）
        cdir_root = resolve_container_asset("Dockerfile.app").parent
        fcitx_prof = (cdir_root / "fcitx5" / "profile").read_text(encoding="utf-8")
        fcitx_cfg = (cdir_root / "fcitx5" / "config").read_text(encoding="utf-8")
        self.assertIn("Name=keyboard-us", fcitx_prof)
        self.assertIn("Name=pinyin", fcitx_prof)
        self.assertIn("Control+Shift+space", fcitx_cfg)

        # 验证 P1-v3 应用与出口镜像配方：amd64 digest、去 docker-clean + 关 bin 索引缓存 + cache mount、代理门禁、GPG pin-key.sh、fcitx5 /etc/xdg、HTTPS 源、UTF-8、GTK4 契约
        app_df = resolve_container_asset("Dockerfile.app").read_text(encoding="utf-8")
        self.assertRegex(app_df, r"(?m)^FROM\s+debian:bookworm-slim@sha256:[0-9a-f]{64}$", msg="Dockerfile.app must pin amd64 digest without const --platform flag")
        self.assertIn('test -n "${http_proxy:-}"', app_df)
        self.assertIn("rm -f /etc/apt/apt.conf.d/docker-clean", app_df)
        self.assertIn('Dir::Cache::pkgcache "";', app_df)
        self.assertIn('Dir::Cache::srcpkgcache "";', app_df)
        self.assertNotIn("Keep-Downloaded-Packages", app_df)
        self.assertIn("--mount=type=cache,id=winshield-apt,target=/var/cache/apt/archives", app_df)
        self.assertIn("libglib2.0-bin", app_df)
        self.assertIn("desktop-file-utils", app_df)
        self.assertIn("procps", app_df)
        self.assertIn("git", app_df)
        self.assertIn("x11-utils", app_df)
        self.assertIn("LANG=C.UTF-8", app_df)
        self.assertIn("pin-key.sh", app_df)
        self.assertIn("EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796", app_df)
        self.assertIn("31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE", app_df)
        self.assertIn("COPY fcitx5/ /etc/xdg/fcitx5/", app_df)
        self.assertIn("https://deb.debian.org", app_df)
        self.assertIn("image-contract.sh --static", app_df)
        self.assertIn("https://dl.google.com/linux/chrome/deb/", app_df)
        self.assertIn("https://downloads.claude.ai/claude-desktop/apt/stable", app_df)
        self.assertNotIn("--no-sandbox", app_df)
        self.assertNotIn("SYS_ADMIN", app_df)

        contract_text = resolve_container_asset("image-contract.sh").read_text(encoding="utf-8")
        self.assertIn("/usr/lib/x86_64-linux-gnu/gtk-4.0/4.0.0/immodules/libim-fcitx5.so", contract_text)
        self.assertIn("/usr/lib/claude-desktop/claude-desktop", contract_text)

        egress_df = resolve_container_asset("Dockerfile.egress").read_text(encoding="utf-8")
        self.assertRegex(egress_df, r"FROM\s+python:3\.12-slim@sha256:[0-9a-f]{64}")
        self.assertIn('test -n "${http_proxy:-}"', egress_df)

        # 验证 M5 / H-1 / M-6 / H-6：无通配镜像、共用创建参数含 --pull never/--init/--shm-size=1g/seccomp 标签、--builder default
        prov_text = resolve_container_asset("provision-container.ps1").read_text(encoding="utf-8")
        common_text = resolve_container_asset("container-common.ps1").read_text(encoding="utf-8")
        self.assertNotIn("winshield-p0-login:*", prov_text)
        self.assertIn("--pull=false", prov_text)
        self.assertIn("'--pull', 'never'", common_text)
        self.assertIn("'--init'", common_text)
        self.assertIn("'--shm-size=1g'", common_text)
        self.assertIn("Get-LocalDockerDriverBuilder", common_text)
        self.assertIn("winshield.seccomp-sha256", common_text)
        self.assertIn("Invoke-DockerBuildSafe", common_text)

        # 验证热修后的 seccomp.json（327 条）：默认拒绝、必须放行 futex_waitv + 五条关键修复调用、持续阻断高危调用
        sc = json.loads(resolve_container_asset("seccomp.json").read_text(encoding="utf-8"))
        self.assertEqual(sc.get("defaultAction"), "SCMP_ACT_ERRNO")
        names_list = [entry.get("name") for entry in sc.get("syscalls", []) if entry.get("action") == "SCMP_ACT_ALLOW"]
        self.assertEqual(len(names_list), len(set(names_list)), "Duplicate syscalls in seccomp.json")
        self.assertEqual(len(names_list), 327, f"Expected 327 allowed syscalls, got {len(names_list)}")
        allowed = set(names_list)
        for required in ("futex_waitv", "restart_syscall", "unshare", "setns", "chroot", "copy_file_range"):
            self.assertIn(required, allowed, f"Required syscall missing from seccomp.json: {required}")
        for forbidden in (
            "open_by_handle_at", "name_to_handle_at", "mount", "mount_setattr",
            "ptrace", "bpf", "process_vm_readv", "process_vm_writev", "fanotify_mark",
            "lsm_set_self_attr", "setdomainname", "sethostname", "syslog", "vhangup",
        ):
            self.assertNotIn(forbidden, allowed, f"High-risk syscall must remain blocked: {forbidden}")

        # 静态检查：SECCOMP-RATIONALE.md 与 327 条及双向差异清单同步，更正“标准降级路径”误判，防回归漂移
        rationale = resolve_container_asset("SECCOMP-RATIONALE.md").read_text(encoding="utf-8")
        self.assertIn("327", rationale)
        self.assertIn("v1.2.6", rationale)
        self.assertNotIn("均具备标准降级路径", rationale)
        for key_term in ("restart_syscall", "unshare", "setns", "chroot", "copy_file_range", "futex_waitv", "ptrace", "隔离代价"):
            self.assertIn(key_term, rationale, f"SECCOMP-RATIONALE.md missing documented term: {key_term}")
        # 双向对比静态守卫：WinShield 独有的 12 条均在 seccomp.json 且已写入 rationale；刻意拦截的 50 条均不得误入
        ws_only_documented = (
            "unshare", "setns", "chroot", "clone", "clone3",
            "socket", "socketpair", "process_madvise",
            "file_getattr", "file_setattr", "lsm_get_self_attr", "lsm_list_modules",
        )
        for name in ws_only_documented:
            self.assertIn(name, allowed, f"Documented WinShield-only syscall missing: {name}")
            self.assertIn(f"`{name}`", rationale, f"WinShield-only syscall missing rationale entry: {name}")
        docker_only_blocked_key = (
            "ptrace", "process_vm_readv", "process_vm_writev", "process_mrelease",
            "name_to_handle_at", "fanotify_mark", "listmount", "statmount",
            "adjtimex", "clock_adjtime", "memfd_secret", "modify_ldt", "mlock2", "uretprobe",
        )
        for name in docker_only_blocked_key:
            self.assertNotIn(name, allowed, f"Blocked Docker-default syscall leaked into seccomp.json: {name}")
            self.assertIn(f"`{name}`", rationale, f"Blocked syscall missing rationale entry: {name}")

    def test_start_container_trusts_ostype_output_even_when_docker_info_exits_minus_one(self):
        """宿主机实测 bug 回归：docker info 输出 linux 但退出码 -1 时不得误判为 Docker 未运行（exit 5）。"""
        import os
        from winshield.isolation import resolve_container_asset

        script = resolve_container_asset("start-container.ps1")
        self.assertIsNotNone(script)
        with TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            data_dir = tmp_path / "data"
            data_dir.mkdir()
            (data_dir / "guard_stats.json").write_text('{"armed_since": 1700000000}', encoding="utf-8")

            # 构造假 docker.cmd：info 输出 linux 但返回退出码 -1；ps -a 返回空（模拟未初始化容器）
            fake_bin = tmp_path / "bin"
            fake_bin.mkdir()
            (fake_bin / "docker.cmd").write_text(
                "@echo off\r\n"
                "if \"%1\"==\"info\" (\r\n"
                "  echo linux\r\n"
                "  exit /b -1\r\n"
                ")\r\n"
                "if \"%1\"==\"ps\" (\r\n"
                "  exit /b 0\r\n"
                ")\r\n"
                "exit /b 0\r\n",
                encoding="ascii",
            )
            env = dict(os.environ)
            env["PATH"] = str(fake_bin) + os.pathsep + env.get("PATH", "")
            fake_guard = tmp_path / "WinShield.exe"
            fake_guard.write_bytes(b"stub")
            proc = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive",
                    "-ExecutionPolicy", "Bypass", "-File", str(script),
                    "-DataDir", str(data_dir),
                    "-GuardExe", str(fake_guard),
                ],
                capture_output=True, text=True, timeout=20, env=env,
            )
            # OSType=linux 被正确识别，继续走到容器未初始化检查并返回退出码 2（绝不是误判成 3 或 5）
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertIn("provision-container.ps1", proc.stdout)

    def test_start_container_returns_3_or_5_when_docker_writes_stderr_and_fails(self):
        """来宾实测回归：PowerShell 5.1 下 docker info 写 stderr 且 daemon 未运行时，必须返回 5/3 而不是 1。"""
        import os
        from winshield.isolation import resolve_container_asset

        script = resolve_container_asset("start-container.ps1")
        self.assertIsNotNone(script)
        with TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            data_dir = tmp_path / "data"
            data_dir.mkdir()
            (data_dir / "guard_stats.json").write_text('{"armed_since": 1700000000}', encoding="utf-8")

            fake_bin = tmp_path / "bin"
            fake_bin.mkdir()
            (fake_bin / "docker.cmd").write_text(
                "@echo off\r\n"
                "echo error during connect: open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified. 1>&2\r\n"
                "exit /b 1\r\n",
                encoding="ascii",
            )
            env = dict(os.environ)
            env["PATH"] = str(fake_bin) + os.pathsep + env.get("PATH", "")

            fake_guard = tmp_path / "WinShield.exe"
            fake_guard.write_bytes(b"stub")
            # 1) 无本地容器初始化记录 -> 返回退出码 5（Docker 未运行且未初始化）
            proc5 = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive",
                    "-ExecutionPolicy", "Bypass", "-File", str(script),
                    "-DataDir", str(data_dir),
                    "-GuardExe", str(fake_guard),
                ],
                capture_output=True, text=True, timeout=20, env=env,
            )
            self.assertEqual(proc5.returncode, 5, proc5.stdout + proc5.stderr)
            self.assertIn("provision-container.ps1", proc5.stdout)

            # 2) 有本地容器初始化记录 -> 返回退出码 3（仅 Docker 未运行）
            cdir = data_dir / "container"
            cdir.mkdir()
            (cdir / "sidecar-auth.dpapi").write_text("stub", encoding="ascii")
            proc3 = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive",
                    "-ExecutionPolicy", "Bypass", "-File", str(script),
                    "-DataDir", str(data_dir),
                    "-GuardExe", str(fake_guard),
                ],
                capture_output=True, text=True, timeout=20, env=env,
            )
            self.assertEqual(proc3.returncode, 3, proc3.stdout + proc3.stderr)

    def test_recreate_script_rejects_drive_root_and_user_profile_share_dirs(self):
        """N5：拒绝共享磁盘根目录与用户目录。"""
        import os
        from winshield.isolation import resolve_container_asset

        script = resolve_container_asset("recreate-with-share.ps1")
        self.assertIsNotNone(script)
        for bad_dir in ("C:\\", os.environ.get("USERPROFILE", "")):
            if not bad_dir:
                continue
            proc = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive",
                    "-ExecutionPolicy", "Bypass", "-File", str(script),
                    "-ShareDir", bad_dir,
                ],
                capture_output=True, text=True, timeout=20,
            )
            self.assertNotEqual(proc.returncode, 0, f"Should reject unsafe share dir: {bad_dir}")
            self.assertIn("Refusing to share", proc.stdout + proc.stderr)

    def test_keyring_migration_exit7_provision_refusal_and_lf_stdin_feed(self):
        """回归覆盖：旧位置迁移+哈希校验、缺失返回7、已有不覆盖、provision拒绝生成、口令原始字节+仅LF喂入。"""
        import base64
        import hashlib
        import os
        from winshield.deploy_journal import seal
        from winshield.isolation import resolve_container_asset

        start_script = resolve_container_asset("start-container.ps1")
        provision_script = resolve_container_asset("provision-container.ps1")
        self.assertIsNotNone(start_script)
        self.assertIsNotNone(provision_script)

        with TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            data_dir = tmp_path / "data"
            data_dir.mkdir()
            (data_dir / "guard_stats.json").write_text('{"armed_since": 1700000000}', encoding="utf-8")

            # 创建测试用的真实 DPAPI 密文（与 PowerShell ProtectedData::Unprotect 互通）
            pass_bytes = b"WinShieldKeyringPass_Test_01"
            dpapi_b64 = seal(pass_bytes)

            capture_file = tmp_path / "unlock_captured.bin"
            seccomp_sha = hashlib.sha256(resolve_container_asset("seccomp.json").read_bytes()).hexdigest()
            seccomp_mode_file = tmp_path / "seccomp_mode.txt"
            seccomp_mode_file.write_text("good", encoding="ascii")
            fake_bin = tmp_path / "bin"
            fake_bin.mkdir()
            fake_docker_exe = fake_bin / "docker.exe"
            fake_pyw_exe = fake_bin / "pythonw.exe"
            # 用 Windows 内置 PowerShell Add-Type 编译真实轻量 docker.exe 与 noop pythonw.exe
            cs_src = (
                "using System; using System.IO;\n"
                "public class Program {\n"
                "  public static int Main(string[] args) {\n"
                "    string joined = string.Join(\" \", args);\n"
                f"    string smode = File.ReadAllText(@\"{seccomp_mode_file}\").Trim();\n"
                "    if (args.Length > 0 && args[0] == \"info\") { Console.WriteLine(\"linux\"); return 0; }\n"
                "    if (args.Length > 0 && args[0] == \"ps\") { Console.WriteLine(\"winshield-test-egress-noop\"); return 0; }\n"
                "    if (args.Length > 0 && args[0] == \"inspect\") {\n"
                "      if (joined.Contains(\"NetworkSettings.Networks\")) {\n"
                "        Console.WriteLine(\"{\\\"winshield-p0-login-net\\\":{\\\"IPAddress\\\":\\\"172.20.0.2\\\"}}\");\n"
                "        return 0;\n"
                "      }\n"
                "      if (smode == \"bad_seccomp\") {\n"
                "        Console.WriteLine(\"{\\\"Config\\\":{\\\"Labels\\\":{}},\\\"HostConfig\\\":{\\\"Privileged\\\":false,\\\"SecurityOpt\\\":[\\\"seccomp={}\\\"]}}\");\n"
                "        return 0;\n"
                "      }\n"
                f"      Console.WriteLine(\"{{\\\"Config\\\":{{\\\"Labels\\\":{{\\\"winshield.seccomp-sha256\\\":\\\"{seccomp_sha}\\\"}}}},\\\"HostConfig\\\":{{\\\"Privileged\\\":false,\\\"SecurityOpt\\\":[]}}}}\");\n"
                "      return 0;\n"
                "    }\n"
                "    if (args.Length > 0 && args[0] == \"exec\") {\n"
                "      if (joined.Contains(\"getent ahostsv4\")) { Console.WriteLine(\"192.168.65.254\"); return 0; }\n"
                "      if (joined.Contains(\"cat > /run/winshield-p0-login/unlock.fifo\")) {\n"
                f"        using (var fs = File.Create(@\"{capture_file}\")) Console.OpenStandardInput().CopyTo(fs);\n"
                "        return 0;\n"
                "      }\n"
                "      if (joined.Contains(\"cat > /run/winshield-p0/sidecar-auth\")) {\n"
                "        using (var ms = new MemoryStream()) Console.OpenStandardInput().CopyTo(ms);\n"
                "        return 0;\n"
                "      }\n"
                "      if (joined.Contains(\"/bin/sh\") && joined.Contains(\"-i\")) {\n"
                "        using (var ms = new MemoryStream()) Console.OpenStandardInput().CopyTo(ms);\n"
                "        Console.WriteLine(\"CLAUDE_MAIN=1\\nMAIN_PID=123\\nMAIN_START=456\\nNO_SANDBOX_HITS=0\\nX11_SOCKETS=1\");\n"
                "        return 0;\n"
                "      }\n"
                "    }\n"
                "    return 0;\n"
                "  }\n"
                "}\n"
            )
            cs_file = tmp_path / "fake_docker.cs"
            cs_file.write_text(cs_src, encoding="utf-8")
            pyw_cs = tmp_path / "fake_pyw.cs"
            pyw_cs.write_text(
                "using System; using System.Threading;\n"
                "public class StubGuard {\n"
                "  public static int Main(string[] args) {\n"
                "    string sidecar = \"winshield-p0-login-egress\";\n"
                "    for (int i = 0; i < args.Length - 1; i++) {\n"
                "      if (args[i] == \"--sidecar\") sidecar = args[i + 1];\n"
                "    }\n"
                "    bool created;\n"
                "    using (var m = new Mutex(false, @\"Local\\WinShield-ContainerGuard-\" + sidecar, out created))\n"
                "    using (var ev = new EventWaitHandle(false, EventResetMode.ManualReset, @\"Local\\WinShield-ContainerGuard-Stop-\" + sidecar)) {\n"
                "      if (!created) return 3;\n"
                "      ev.WaitOne(45000);\n"
                "    }\n"
                "    return 0;\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            compile_cmd = (
                f"Add-Type -TypeDefinition (Get-Content -LiteralPath '{cs_file}' -Raw) -OutputAssembly '{fake_docker_exe}' -OutputType ConsoleApplication; "
                f"Add-Type -TypeDefinition (Get-Content -LiteralPath '{pyw_cs}' -Raw) -OutputAssembly '{fake_pyw_exe}' -OutputType ConsoleApplication"
            )
            cproc = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", compile_cmd],
                capture_output=True, text=True, timeout=25,
            )
            self.assertEqual(cproc.returncode, 0, cproc.stdout + cproc.stderr)
            env = dict(os.environ)
            env["PATH"] = str(fake_bin) + os.pathsep + env.get("PATH", "")

            empty_legacy = tmp_path / "empty_legacy"
            empty_legacy.mkdir()

            # 1) 容器存在 + keyring 缺失 + 旧位置无文件 -> 必须返回退出码 7（绝不是 2）
            p_missing = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive",
                    "-ExecutionPolicy", "Bypass", "-File", str(start_script),
                    "-DataDir", str(data_dir),
                    "-GuardExe", str(fake_pyw_exe),
                    "-LegacyKeyringDirs", str(empty_legacy),
                ],
                capture_output=True, text=True, timeout=25, env=env,
            )
            self.assertEqual(p_missing.returncode, 7, p_missing.stdout + p_missing.stderr)
            self.assertIn("keyring.dpapi", p_missing.stdout)
            self.assertFalse((data_dir / "container" / "keyring.dpapi").exists())

            # 2) provision-container.ps1 在容器已存在且 keyring 缺失时 -> 拒绝生成新口令，返回退出码 7
            p_prov = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive",
                    "-ExecutionPolicy", "Bypass", "-File", str(provision_script),
                    "-DataDir", str(data_dir),
                ],
                capture_output=True, text=True, timeout=25, env=env,
            )
            self.assertEqual(p_prov.returncode, 7, p_prov.stdout + p_prov.stderr)
            self.assertFalse((data_dir / "container" / "keyring.dpapi").exists())

            # 3) 容器存在 + keyring 缺失 + 旧位置有文件 -> 自动只复制不移动、校验哈希一致，并把口令原字节+仅LF喂给 unlock.fifo
            legacy_dir = tmp_path / "legacy_live_login"
            legacy_dir.mkdir()
            legacy_key = legacy_dir / "keyring.dpapi"
            legacy_key.write_text(dpapi_b64, encoding="ascii")
            src_hash = hashlib.sha256(legacy_key.read_bytes()).hexdigest()

            p_mig = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive",
                    "-ExecutionPolicy", "Bypass", "-File", str(start_script),
                    "-DataDir", str(data_dir),
                    "-GuardExe", str(fake_pyw_exe),
                    "-LegacyKeyringDirs", str(legacy_dir),
                    "-EgressContainer", "winshield-test-egress-noop",
                    "-AppContainer", "winshield-test-app-noop",
                ],
                capture_output=True, text=True, timeout=30, env=env,
            )
            self.assertEqual(p_mig.returncode, 0, p_mig.stdout + p_mig.stderr)
            dst_key = data_dir / "container" / "keyring.dpapi"
            self.assertTrue(legacy_key.is_file(), "Legacy keyring.dpapi must be copied, not moved")
            self.assertTrue(dst_key.is_file(), "Migrated keyring.dpapi must exist")
            self.assertEqual(hashlib.sha256(dst_key.read_bytes()).hexdigest(), src_hash)
            # 验证 BaseStream.WriteByte(10) 修复：精确为原始口令字节 + 单个 LF，绝无 CRLF
            self.assertTrue(capture_file.is_file(), "unlock.fifo stdin must be written")
            fed = capture_file.read_bytes()
            self.assertEqual(fed, pass_bytes + b"\n")
            self.assertNotIn(b"\r", fed)

            # 4) 已有 keyring.dpapi 绝不被旧位置的不同文件覆盖
            other_legacy = tmp_path / "other_legacy"
            other_legacy.mkdir()
            (other_legacy / "keyring.dpapi").write_text(seal(b"DIFFERENT_PASSWORD"), encoding="ascii")
            capture_file.unlink(missing_ok=True)
            (tmp_path / "hb_once").unlink(missing_ok=True)
            p_keep = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive",
                    "-ExecutionPolicy", "Bypass", "-File", str(start_script),
                    "-DataDir", str(data_dir),
                    "-GuardExe", str(fake_pyw_exe),
                    "-LegacyKeyringDirs", str(other_legacy),
                    "-EgressContainer", "winshield-test-egress-noop",
                    "-AppContainer", "winshield-test-app-noop",
                ],
                capture_output=True, text=True, timeout=30, env=env,
            )
            self.assertEqual(p_keep.returncode, 0, p_keep.stdout + p_keep.stderr)
            self.assertEqual(hashlib.sha256(dst_key.read_bytes()).hexdigest(), src_hash)
            self.assertEqual(capture_file.read_bytes(), pass_bytes + b"\n")

            # 5) H-1: 容器 seccomp 缺失必要系统调用且无匹配标签 -> start-container.ps1 拒绝启动并返回退出码 10
            seccomp_mode_file.write_text("bad_seccomp", encoding="ascii")
            p_badsec = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive",
                    "-ExecutionPolicy", "Bypass", "-File", str(start_script),
                    "-DataDir", str(data_dir),
                    "-GuardExe", str(fake_pyw_exe),
                    "-EgressContainer", "winshield-test-egress-noop",
                    "-AppContainer", "winshield-test-app-noop",
                ],
                capture_output=True, text=True, timeout=25, env=env,
            )
            self.assertEqual(p_badsec.returncode, 10, p_badsec.stdout + p_badsec.stderr)
            self.assertIn("rebuild-container.ps1", p_badsec.stdout)
            import time as _time
            from winshield import container_guard as _cg
            _cg.signal_stop_event("winshield-test-egress-noop")
            _deadline = _time.monotonic() + 5.0
            while _cg.is_main_winshield_running(_cg.guard_mutex_name("winshield-test-egress-noop")) and _time.monotonic() < _deadline:
                _time.sleep(0.05)
            _time.sleep(0.2)

    def test_provision_p1_h3_volume_guard_h4_resume_and_m5_seccomp_label(self):
        """P1-v3 回归：H3 exit 8；M-5 空口令 exit 13；M-7 非 internal 网络提前 exit 12；H-2 拒特权/unconfined/错卷容器；M-4 补网别名；H-1/M-6/M5 创建参数。"""
        import hashlib
        import os
        from winshield.deploy_journal import seal
        from winshield.isolation import resolve_container_asset

        provision_script = resolve_container_asset("provision-container.ps1")
        seccomp_file = resolve_container_asset("seccomp.json")
        self.assertIsNotNone(provision_script)
        self.assertIsNotNone(seccomp_file)
        expected_sec_sha = hashlib.sha256(seccomp_file.read_bytes()).hexdigest()
        valid_dpapi = seal(b"ValidKeyringPass_P1v3")

        with TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_bin = tmp_path / "bin"
            fake_bin.mkdir()
            log_file = tmp_path / "docker_calls.log"
            mode_file = tmp_path / "mock_mode.txt"
            fake_docker = fake_bin / "docker.exe"
            cs_src = (
                "using System; using System.IO;\n"
                "public class Program {\n"
                "  public static int Main(string[] args) {\n"
                "    string joined = string.Join(\" \", args);\n"
                f"    File.AppendAllText(@\"{log_file}\", joined + \"\\n\");\n"
                f"    string mode = File.ReadAllText(@\"{mode_file}\").Trim();\n"
                "    if (args.Length > 0 && args[0] == \"info\") { Console.WriteLine(\"linux\"); return 0; }\n"
                "    if (mode == \"h3_vol_only\") {\n"
                "      if (args.Length > 0 && args[0] == \"ps\") return 0;\n"
                "      if (args.Length > 1 && args[0] == \"volume\" && args[1] == \"ls\") { Console.WriteLine(\"winshield-p0-login-home\"); return 0; }\n"
                "      return 0;\n"
                "    }\n"
                "    if (mode == \"bad_non_internal_net\") {\n"
                "      if (args.Length > 0 && args[0] == \"ps\") return 0;\n"
                "      if (args.Length > 1 && args[0] == \"network\" && args[1] == \"ls\") { Console.WriteLine(\"winshield-p0-login-net\"); return 0; }\n"
                "      if (args.Length > 1 && args[0] == \"network\" && args[1] == \"inspect\") { Console.WriteLine(\"false\"); return 0; }\n"
                "      return 0;\n"
                "    }\n"
                "    if (mode == \"unsafe_existing_app\") {\n"
                "      if (args.Length > 0 && args[0] == \"ps\") { Console.WriteLine(\"winshield-p0-login-app\"); return 0; }\n"
                "      if (args.Length > 1 && args[0] == \"network\" && args[1] == \"ls\") { Console.WriteLine(\"winshield-p0-login-net\"); return 0; }\n"
                "      if (args.Length > 1 && args[0] == \"network\" && args[1] == \"inspect\") { Console.WriteLine(\"true\"); return 0; }\n"
                "      if (args.Length > 1 && args[0] == \"volume\" && args[1] == \"ls\") { Console.WriteLine(\"winshield-p0-login-home\"); return 0; }\n"
                "      if (args.Length > 0 && args[0] == \"inspect\") {\n"
                "        if (joined.Contains(\"NetworkSettings.Networks\")) {\n"
                "          Console.WriteLine(\"{\\\"winshield-p0-login-net\\\":{\\\"Aliases\\\":[\\\"ws-p0-proxy\\\"]}}\"); return 0;\n"
                "        }\n"
                "        Console.WriteLine(\"{\\\"Image\\\":\\\"sha256:bad\\\",\\\"Config\\\":{\\\"Labels\\\":{}},\\\"HostConfig\\\":{\\\"Privileged\\\":true,\\\"SecurityOpt\\\":[\\\"seccomp=unconfined\\\"],\\\"CapAdd\\\":[]},\\\"Mounts\\\":[{\\\"Type\\\":\\\"volume\\\",\\\"Name\\\":\\\"wrong-vol\\\",\\\"Destination\\\":\\\"/home/tester\\\"}],\\\"NetworkSettings\\\":{\\\"Networks\\\":{\\\"winshield-p0-login-net\\\":{}}}}\");\n"
                "        return 0;\n"
                "      }\n"
                "      return 0;\n"
                "    }\n"
                "    if (mode == \"h4_missing_alias\") {\n"
                "      if (args.Length > 0 && args[0] == \"ps\") {\n"
                "        if (joined.Contains(\"winshield-p0-login-egress\")) Console.WriteLine(\"winshield-p0-login-egress\");\n"
                "        return 0;\n"
                "      }\n"
                "      if (args.Length > 1 && args[0] == \"image\" && args[1] == \"inspect\") { Console.WriteLine(\"sha256:deadbeef\"); return 0; }\n"
                "      if (args.Length > 1 && args[0] == \"network\" && args[1] == \"ls\") { Console.WriteLine(\"winshield-p0-login-net\"); return 0; }\n"
                "      if (args.Length > 1 && args[0] == \"network\" && args[1] == \"inspect\") { Console.WriteLine(\"true\"); return 0; }\n"
                "      if (args.Length > 1 && args[0] == \"volume\" && args[1] == \"ls\") { Console.WriteLine(\"winshield-p0-login-home\"); return 0; }\n"
                "      if (args.Length > 0 && args[0] == \"inspect\") { Console.WriteLine(\"{\\\"winshield-p0-login-net\\\":{\\\"Aliases\\\":[]}}\"); return 0; }\n"
                "      return 0;\n"
                "    }\n"
                "    return 0;\n"
                "  }\n"
                "}\n"
            )
            cs_file = tmp_path / "mock_prov_docker.cs"
            cs_file.write_text(cs_src, encoding="utf-8")
            cproc = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                    f"Add-Type -TypeDefinition (Get-Content -LiteralPath '{cs_file}' -Raw) -OutputAssembly '{fake_docker}' -OutputType ConsoleApplication",
                ],
                capture_output=True, text=True, timeout=25,
            )
            self.assertEqual(cproc.returncode, 0, cproc.stdout + cproc.stderr)
            env = dict(os.environ)
            env["PATH"] = str(fake_bin) + os.pathsep + env.get("PATH", "")

            # 1) H3: 容器全不存在，但登录卷已存在且缺 keyring.dpapi -> 必须 exit 8 且不生成口令
            data1 = tmp_path / "data_h3"
            data1.mkdir()
            mode_file.write_text("h3_vol_only", encoding="ascii")
            p_h3 = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive",
                    "-ExecutionPolicy", "Bypass", "-File", str(provision_script),
                    "-DataDir", str(data1),
                ],
                capture_output=True, text=True, timeout=25, env=env,
            )
            self.assertEqual(p_h3.returncode, 8, p_h3.stdout + p_h3.stderr)
            self.assertFalse((data1 / "container" / "keyring.dpapi").exists())

            # 2) M-5: 0 字节空 keyring.dpapi -> 必须 exit 13 且不覆盖原文件
            data_empty = tmp_path / "data_emptykey"
            (data_empty / "container").mkdir(parents=True)
            (data_empty / "container" / "keyring.dpapi").write_text("", encoding="ascii")
            mode_file.write_text("h3_vol_only", encoding="ascii")
            p_ek = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive",
                    "-ExecutionPolicy", "Bypass", "-File", str(provision_script),
                    "-DataDir", str(data_empty),
                ],
                capture_output=True, text=True, timeout=25, env=env,
            )
            self.assertEqual(p_ek.returncode, 13, p_ek.stdout + p_ek.stderr)
            self.assertEqual((data_empty / "container" / "keyring.dpapi").read_text(encoding="ascii"), "")

            # 3) M-7 + H-3: 同名网络存在但 Internal=false -> 构建前即提前 exit 12 拒停，绝不建容器
            data_net = tmp_path / "data_badnet"
            (data_net / "container").mkdir(parents=True)
            (data_net / "container" / "keyring.dpapi").write_text(valid_dpapi, encoding="ascii")
            log_file.write_text("", encoding="utf-8")
            mode_file.write_text("bad_non_internal_net", encoding="ascii")
            p_net = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive",
                    "-ExecutionPolicy", "Bypass", "-File", str(provision_script),
                    "-DataDir", str(data_net),
                ],
                capture_output=True, text=True, timeout=25, env=env,
            )
            self.assertEqual(p_net.returncode, 12, p_net.stdout + p_net.stderr)
            self.assertIn("Internal='false'", p_net.stdout + p_net.stderr)
            self.assertNotIn("create --pull never", log_file.read_text(encoding="utf-8"))

            # 4) H-2: 已有同名 app 容器为 Privileged/unconfined/错卷 -> 必须报错非 0 退出（不再仅警告返回 0）
            data_unsafe = tmp_path / "data_unsafe"
            (data_unsafe / "container").mkdir(parents=True)
            (data_unsafe / "container" / "keyring.dpapi").write_text(valid_dpapi, encoding="ascii")
            mode_file.write_text("unsafe_existing_app", encoding="ascii")
            p_unsafe = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive",
                    "-ExecutionPolicy", "Bypass", "-File", str(provision_script),
                    "-DataDir", str(data_unsafe),
                ],
                capture_output=True, text=True, timeout=25, env=env,
            )
            self.assertNotEqual(p_unsafe.returncode, 0, p_unsafe.stdout + p_unsafe.stderr)
            self.assertIn("Privileged=true", p_unsafe.stdout + p_unsafe.stderr)

            # 5) M-4 + H-1 + M-6 + M5: egress 已连网但缺 ws-p0-proxy 别名 -> 自动断开重连补别名，并用 winshield-app:p1-v3 建 app 容器
            data2 = tmp_path / "data_h4"
            (data2 / "container").mkdir(parents=True)
            (data2 / "container" / "keyring.dpapi").write_text(valid_dpapi, encoding="ascii")
            log_file.write_text("", encoding="utf-8")
            mode_file.write_text("h4_missing_alias", encoding="ascii")
            p_h4 = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive",
                    "-ExecutionPolicy", "Bypass", "-File", str(provision_script),
                    "-DataDir", str(data2),
                ],
                capture_output=True, text=True, timeout=25, env=env,
            )
            self.assertEqual(p_h4.returncode, 0, p_h4.stdout + p_h4.stderr)
            calls = log_file.read_text(encoding="utf-8")
            self.assertIn("network disconnect winshield-p0-login-net winshield-p0-login-egress", calls)
            self.assertIn("network connect --alias ws-p0-proxy winshield-p0-login-net winshield-p0-login-egress", calls)
            self.assertIn("create --pull never --init --shm-size=1g", calls)
            self.assertIn(f"--label winshield.seccomp-sha256={expected_sec_sha}", calls)
            self.assertIn("winshield-app:p1-v3", calls)

    def test_start_container_r1_stability_fault_injection_and_r4_stderr_warning(self):
        """R-1 + R-4 回归：1秒/4秒崩溃及反复重启必返 11；docker stderr 无关警告+无害日志+稳定存活 10 秒必返 0。"""
        import hashlib
        import os
        from winshield.deploy_journal import seal
        from winshield.isolation import resolve_container_asset

        start_script = resolve_container_asset("start-container.ps1")
        seccomp_file = resolve_container_asset("seccomp.json")
        self.assertIsNotNone(start_script)
        self.assertIsNotNone(seccomp_file)
        seccomp_sha = hashlib.sha256(seccomp_file.read_bytes()).hexdigest()

        with TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            data_dir = tmp_path / "data"
            (data_dir / "container").mkdir(parents=True)
            (data_dir / "guard_stats.json").write_text('{"armed_since": 1700000000}', encoding="utf-8")
            (data_dir / "container" / "keyring.dpapi").write_text(seal(b"R1R4KeyringPass"), encoding="ascii")

            mode_file = tmp_path / "mode.txt"
            stamp_file = tmp_path / "unlock_ts.txt"
            fake_bin = tmp_path / "bin"
            fake_bin.mkdir()
            fake_docker = fake_bin / "docker.exe"
            fake_pyw = fake_bin / "pythonw.exe"

            cs_src = (
                "using System; using System.IO;\n"
                "public class Program {\n"
                "  public static int Main(string[] args) {\n"
                "    string joined = string.Join(\" \", args);\n"
                f"    string mode = File.ReadAllText(@\"{mode_file}\").Trim();\n"
                "    if (mode == \"stderr_warn_stable\") {\n"
                "      Console.Error.WriteLine(\"WARNING: Error loading config file: /root/.docker/config.json: permission denied\");\n"
                "    }\n"
                "    if (args.Length > 0 && args[0] == \"info\") { Console.WriteLine(\"linux\"); return 0; }\n"
                "    if (args.Length > 0 && args[0] == \"ps\") { Console.WriteLine(\"winshield-r1-egress\"); return 0; }\n"
                "    if (args.Length > 0 && args[0] == \"inspect\") {\n"
                "      if (joined.Contains(\"NetworkSettings.Networks\")) {\n"
                "        Console.WriteLine(\"{\\\"winshield-p0-login-net\\\":{\\\"IPAddress\\\":\\\"172.20.0.2\\\"}}\");\n"
                "        return 0;\n"
                "      }\n"
                f"      Console.WriteLine(\"{{\\\"Config\\\":{{\\\"Labels\\\":{{\\\"winshield.seccomp-sha256\\\":\\\"{seccomp_sha}\\\"}}}},\\\"HostConfig\\\":{{\\\"Privileged\\\":false,\\\"SecurityOpt\\\":[]}}}}\");\n"
                "      return 0;\n"
                "    }\n"
                "    if (args.Length > 0 && args[0] == \"exec\") {\n"
                "      if (joined.Contains(\"getent ahostsv4\")) { Console.WriteLine(\"192.168.65.254\"); return 0; }\n"
                "      if (joined.Contains(\"cat > /run/winshield-p0-login/unlock.fifo\")) {\n"
                "        using (var ms = new MemoryStream()) Console.OpenStandardInput().CopyTo(ms);\n"
                f"        File.WriteAllText(@\"{stamp_file}\", DateTime.UtcNow.Ticks.ToString());\n"
                "        return 0;\n"
                "      }\n"
                "      if (joined.Contains(\"cat > /run/winshield-p0/sidecar-auth\")) {\n"
                "        using (var ms = new MemoryStream()) Console.OpenStandardInput().CopyTo(ms);\n"
                "        return 0;\n"
                "      }\n"
                "      if (joined.Contains(\"tail -n\") && joined.Contains(\"launch.log\")) {\n"
                "        Console.WriteLine(\"setpriority: Operation not permitted\");\n"
                "        return 0;\n"
                "      }\n"
                "      if (joined.Contains(\"/bin/sh\") && joined.Contains(\"-i\")) {\n"
                "        using (var ms = new MemoryStream()) Console.OpenStandardInput().CopyTo(ms);\n"
                "        double elapsed = 0;\n"
                f"        if (File.Exists(@\"{stamp_file}\")) {{\n"
                f"          long t0 = long.Parse(File.ReadAllText(@\"{stamp_file}\").Trim());\n"
                "          elapsed = TimeSpan.FromTicks(DateTime.UtcNow.Ticks - t0).TotalSeconds;\n"
                "        }\n"
                "        if (mode == \"crash_1s\") {\n"
                "          if (elapsed < 1.2) Console.WriteLine(\"CLAUDE_MAIN=1\\nMAIN_PID=101\\nMAIN_START=1001\\nNO_SANDBOX_HITS=0\\nX11_SOCKETS=1\");\n"
                "          else Console.WriteLine(\"CLAUDE_MAIN=0\\nMAIN_PID=\\nMAIN_START=\\nNO_SANDBOX_HITS=0\\nX11_SOCKETS=1\");\n"
                "          return 0;\n"
                "        }\n"
                "        if (mode == \"crash_4s\") {\n"
                "          if (elapsed < 4.2) Console.WriteLine(\"CLAUDE_MAIN=1\\nMAIN_PID=202\\nMAIN_START=2002\\nNO_SANDBOX_HITS=0\\nX11_SOCKETS=1\");\n"
                "          else Console.WriteLine(\"CLAUDE_MAIN=0\\nMAIN_PID=\\nMAIN_START=\\nNO_SANDBOX_HITS=0\\nX11_SOCKETS=1\");\n"
                "          return 0;\n"
                "        }\n"
                "        if (mode == \"respawn_loop\") {\n"
                "          int gen = (int)(elapsed / 3.0) + 1;\n"
                "          Console.WriteLine(\"CLAUDE_MAIN=1\\nMAIN_PID=\" + (300 + gen) + \"\\nMAIN_START=\" + (3000 + gen) + \"\\nNO_SANDBOX_HITS=0\\nX11_SOCKETS=1\");\n"
                "          return 0;\n"
                "        }\n"
                "        Console.WriteLine(\"CLAUDE_MAIN=1\\nMAIN_PID=500\\nMAIN_START=5000\\nNO_SANDBOX_HITS=0\\nX11_SOCKETS=1\");\n"
                "        return 0;\n"
                "      }\n"
                "    }\n"
                "    return 0;\n"
                "  }\n"
                "}\n"
            )
            cs_file = tmp_path / "mock_r1r4_docker.cs"
            cs_file.write_text(cs_src, encoding="utf-8")
            pyw_cs = tmp_path / "noop_pyw.cs"
            pyw_cs.write_text(
                "using System; using System.Threading;\n"
                "public class StubGuard {\n"
                "  public static int Main(string[] args) {\n"
                "    string sidecar = \"winshield-r1-egress\";\n"
                "    for (int i = 0; i < args.Length - 1; i++) {\n"
                "      if (args[i] == \"--sidecar\") sidecar = args[i + 1];\n"
                "    }\n"
                "    bool created;\n"
                "    using (var m = new Mutex(false, @\"Local\\WinShield-ContainerGuard-\" + sidecar, out created))\n"
                "    using (var ev = new EventWaitHandle(false, EventResetMode.ManualReset, @\"Local\\WinShield-ContainerGuard-Stop-\" + sidecar)) {\n"
                "      if (!created) return 3;\n"
                "      ev.WaitOne(45000);\n"
                "    }\n"
                "    return 0;\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            cproc = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                    f"Add-Type -TypeDefinition (Get-Content -LiteralPath '{cs_file}' -Raw) -OutputAssembly '{fake_docker}' -OutputType ConsoleApplication; "
                    f"Add-Type -TypeDefinition (Get-Content -LiteralPath '{pyw_cs}' -Raw) -OutputAssembly '{fake_pyw}' -OutputType ConsoleApplication",
                ],
                capture_output=True, text=True, timeout=25,
            )
            self.assertEqual(cproc.returncode, 0, cproc.stdout + cproc.stderr)
            env = dict(os.environ)
            env["PATH"] = str(fake_bin) + os.pathsep + env.get("PATH", "")

            def run_start(mode: str, timeout_sec: int = 13):
                mode_file.write_text(mode, encoding="ascii")
                stamp_file.unlink(missing_ok=True)
                return subprocess.run(
                    [
                        "powershell.exe", "-NoProfile", "-NonInteractive",
                        "-ExecutionPolicy", "Bypass", "-File", str(start_script),
                        "-DataDir", str(data_dir),
                        "-GuardExe", str(fake_pyw),
                        "-EgressContainer", "winshield-r1-egress",
                        "-AppContainer", "winshield-r1-app",
                        "-HealthTimeoutSeconds", str(timeout_sec),
                    ],
                    capture_output=True, text=True, timeout=35, env=env,
                )

            from winshield import container_guard as _cg
            try:
                # 1) 1 秒后崩溃 -> 必须返回 11（绝不报健康）
                p1 = run_start("crash_1s", timeout_sec=13)
                self.assertEqual(p1.returncode, 11, p1.stdout + p1.stderr)
                self.assertIn("did not remain stably healthy", p1.stdout)

                # 2) 4 秒后崩溃 -> 必须返回 11
                p4 = run_start("crash_4s", timeout_sec=13)
                self.assertEqual(p4.returncode, 11, p4.stdout + p4.stderr)
                self.assertIn("did not remain stably healthy", p4.stdout)

                # 3) 每 3 秒 PID 变化（反复重启）-> 必须返回 11
                pr = run_start("respawn_loop", timeout_sec=13)
                self.assertEqual(pr.returncode, 11, pr.stdout + pr.stderr)

                # 4) R-4 + R-1 正向：每次 docker 调用都输出 stderr 警告 + 同一主进程稳定 10 秒 -> 必须返回 0
                p0 = run_start("stderr_warn_stable", timeout_sec=20)
                self.assertEqual(p0.returncode, 0, p0.stdout + p0.stderr)
                self.assertIn("verified healthy", p0.stdout)
            finally:
                import time as _time
                _cg.signal_stop_event("winshield-r1-egress")
                _deadline = _time.monotonic() + 5.0
                while _cg.is_main_winshield_running(_cg.guard_mutex_name("winshield-r1-egress")) and _time.monotonic() < _deadline:
                    _time.sleep(0.05)
                _time.sleep(0.2)

    def test_rebuild_container_r2_exit0_and_r3_share_conversion_ro_and_refusal(self):
        """R-2 + R-3 回归：备用分支返回 0；/run/desktop/mnt/host/<盘符>/ 转换；只读共享保留 :ro；坏路径先报错不动容器；-RemoveShare 显式移除。"""
        import hashlib
        import json
        import os
        from winshield.isolation import resolve_container_asset

        rebuild_script = resolve_container_asset("rebuild-container.ps1")
        seccomp_file = resolve_container_asset("seccomp.json")
        self.assertIsNotNone(rebuild_script)
        self.assertIsNotNone(seccomp_file)
        seccomp_sha = hashlib.sha256(seccomp_file.read_bytes()).hexdigest()

        with TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            share_real = tmp_path / "my_share_dir"
            share_real.mkdir()
            # 构造与宿主机一致的 Windows 路径和 Docker Desktop /run/desktop/mnt/host/<drive>/... 形式
            drive_letter = share_real.drive[0].lower()
            rel_unix = share_real.as_posix().split(":", 1)[1].lstrip("/")
            wsl_style_source = f"/run/desktop/mnt/host/{drive_letter}/{rel_unix}"

            inspect_json_file = tmp_path / "orig_inspect.json"
            calls_log = tmp_path / "rebuild_docker.log"
            fake_bin = tmp_path / "bin"
            fake_bin.mkdir()
            fake_docker = fake_bin / "docker.exe"

            cs_src = (
                "using System; using System.IO;\n"
                "public class Program {\n"
                "  public static int Main(string[] args) {\n"
                "    string joined = string.Join(\" \", args);\n"
                f"    File.AppendAllText(@\"{calls_log}\", joined + \"\\n\");\n"
                "    if (args.Length > 0 && args[0] == \"info\") { Console.WriteLine(\"linux\"); return 0; }\n"
                "    if (args.Length > 1 && args[0] == \"network\" && args[1] == \"inspect\") { Console.WriteLine(\"true\"); return 0; }\n"
                "    if (args.Length > 0 && args[0] == \"ps\") { return 0; }\n"
                "    if (args.Length > 0 && args[0] == \"inspect\") {\n"
                "      if (joined.Contains(\"winshield-r2-app\")) {\n"
                f"        Console.WriteLine(File.ReadAllText(@\"{inspect_json_file}\"));\n"
                "        return 0;\n"
                "      }\n"
                "    }\n"
                "    if (args.Length > 0 && args[0] == \"exec\") {\n"
                "      if (joined.Contains(\"USERNS_AND_CHROOT=OK\")) { Console.WriteLine(\"USERNS_AND_CHROOT=OK\"); return 0; }\n"
                "      if (joined.Contains(\"command -v python3\")) { return 1; }\n"
                "      return 0;\n"
                "    }\n"
                "    if (args.Length > 1 && args[0] == \"image\" && args[1] == \"inspect\") { return 1; }\n"
                "    return 0;\n"
                "  }\n"
                "}\n"
            )
            cs_file = tmp_path / "mock_rebuild_docker.cs"
            cs_file.write_text(cs_src, encoding="utf-8")
            cproc = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                    f"Add-Type -TypeDefinition (Get-Content -LiteralPath '{cs_file}' -Raw) -OutputAssembly '{fake_docker}' -OutputType ConsoleApplication",
                ],
                capture_output=True, text=True, timeout=25,
            )
            self.assertEqual(cproc.returncode, 0, cproc.stdout + cproc.stderr)
            env = dict(os.environ)
            env["PATH"] = str(fake_bin) + os.pathsep + env.get("PATH", "")

            def make_inspect(mounts):
                obj = {
                    "State": {"Running": False},
                    "Config": {"Labels": {"winshield.seccomp-sha256": seccomp_sha}},
                    "HostConfig": {"Privileged": False, "SecurityOpt": []},
                    "Mounts": mounts,
                }
                inspect_json_file.write_text(json.dumps(obj), encoding="utf-8")

            def run_rebuild(extra_args=()):
                calls_log.write_text("", encoding="utf-8")
                return subprocess.run(
                    [
                        "powershell.exe", "-NoProfile", "-NonInteractive",
                        "-ExecutionPolicy", "Bypass", "-File", str(rebuild_script),
                        "-AppContainer", "winshield-r2-app",
                        *extra_args,
                    ],
                    capture_output=True, text=True, timeout=25, env=env,
                )

            # 1) R-2: 无共享、无 python3、无 sidecar:p1-v1 -> 走备用分支后必须返回 0（不再误报 1）
            make_inspect([])
            p_r2 = run_rebuild()
            self.assertEqual(p_r2.returncode, 0, p_r2.stdout + p_r2.stderr)
            self.assertIn("INSPECT_VERIFIED", p_r2.stdout)

            # 2) R-3a: 原共享为 Windows 路径且只读 (RW=false) -> 重建后必须保留 :ro 且返回 0
            make_inspect([{"Type": "bind", "Source": str(share_real), "Destination": "/home/tester/shared", "Mode": "ro", "RW": False}])
            p_ro = run_rebuild()
            self.assertEqual(p_ro.returncode, 0, p_ro.stdout + p_ro.stderr)
            self.assertIn(f"-v {share_real}:/home/tester/shared:ro", calls_log.read_text(encoding="utf-8"))

            # 3) R-3b: 原共享为 /run/desktop/mnt/host/<盘符>/ 形式且可读写 -> 正确转换为 Windows 路径并保留挂载
            make_inspect([{"Type": "bind", "Source": wsl_style_source, "Destination": "/home/tester/shared", "Mode": "", "RW": True}])
            p_wsl = run_rebuild()
            self.assertEqual(p_wsl.returncode, 0, p_wsl.stdout + p_wsl.stderr)
            calls_wsl = calls_log.read_text(encoding="utf-8")
            self.assertIn(f"-v {share_real}:/home/tester/shared", calls_wsl)
            self.assertNotIn(f"-v {share_real}:/home/tester/shared:ro", calls_wsl)

            # 4) R-3c: 原共享路径不存在/无法解析 -> 必须在动容器前报错退出，绝不 commit/stop/rename/create
            make_inspect([{"Type": "bind", "Source": "/run/desktop/mnt/host/z/winshield_missing_share_xyz", "Destination": "/home/tester/shared", "Mode": "", "RW": True}])
            p_bad = run_rebuild()
            self.assertNotEqual(p_bad.returncode, 0, p_bad.stdout + p_bad.stderr)
            self.assertIn("-RemoveShare", p_bad.stdout + p_bad.stderr)
            self.assertIn("-ShareDir", p_bad.stdout + p_bad.stderr)
            bad_calls = calls_log.read_text(encoding="utf-8")
            for forbidden_op in ("commit ", "stop ", "rename ", "create "):
                self.assertNotIn(forbidden_op, bad_calls)

            # 5) R-3d: 原共享路径不可解析，但用户显式传 -RemoveShare -> 允许继续重建并返回 0，且不再挂载 shared
            p_rm = run_rebuild(["-RemoveShare"])
            self.assertEqual(p_rm.returncode, 0, p_rm.stdout + p_rm.stderr)
            self.assertNotIn("/home/tester/shared", calls_log.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
