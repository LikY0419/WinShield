"""P2-A 容器心跳守护冻结单测与 G1–G9 故障注入测试。"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import MagicMock, patch
from uuid import uuid4

import psutil

from winshield import container_guard as cg
from winshield.deploy_journal import seal
from winshield.instance_guard import GlobalSingleInstanceMutex, is_winshield_process
from winshield.isolation import resolve_container_asset

REPO_ROOT = Path(__file__).resolve().parents[1]


def _compile_cs(tmp: Path, name: str, source: str) -> Path:
    cs = tmp / f"{name}.cs"
    exe = tmp / f"{name}.exe"
    cs.write_text(source, encoding="utf-8")
    proc = subprocess.run(
        [
            "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
            f"Add-Type -TypeDefinition (Get-Content -LiteralPath '{cs}' -Raw) "
            f"-OutputAssembly '{exe}' -OutputType ConsoleApplication",
        ],
        capture_output=True, text=True, timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to compile {name}: {proc.stdout}\n{proc.stderr}")
    return exe


def _spawn_main_mutex_holder(mutex_name: str) -> subprocess.Popen:
    code = (
        "import sys, time\n"
        "from winshield.instance_guard import GlobalSingleInstanceMutex\n"
        f"m = GlobalSingleInstanceMutex({mutex_name!r})\n"
        "print('MUTEX_HELD', flush=True)\n"
        "try:\n"
        "    time.sleep(60)\n"
        "finally:\n"
        "    m.release()\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", code],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=str(REPO_ROOT),
    )
    line = proc.stdout.readline().strip() if proc.stdout else ""
    if line != "MUTEX_HELD":
        proc.kill()
        raise RuntimeError(f"Main mutex holder failed to start: {line}")
    return proc


def _wait_mutex(name: str, expected: bool, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if cg.is_main_winshield_running(name) == expected:
            return True
        time.sleep(0.05)
    return cg.is_main_winshield_running(name) == expected


class ContainerGuardUnitTests(unittest.TestCase):
    def test_a1_a3_a4_heartbeat_and_stop_order_on_failure(self):
        """A1/A3/A4: 心跳成功保持循环；单次失败不重试，先 stop sidecar (-t 2) 再 stop app (-t 4)。"""
        with TemporaryDirectory() as tmp:
            stats = Path(tmp) / "guard_stats.json"
            stats.write_text('{"armed_since": 1700000000}', encoding="utf-8")
            calls: list[tuple[str, ...]] = []
            sidecar = f"ws-u-eg-{uuid4().hex[:8]}"
            app = f"ws-u-app-{uuid4().hex[:8]}"

            def fake_docker(dbin, *args):
                calls.append(tuple(args))
                if args[:1] == ("exec",):
                    return len(calls) < 3  # 2 successes, 3rd fails
                return True

            rc = cg.run_guard(
                sidecar, app,
                stats_path=str(stats),
                interval=0.05,
                docker_timeout=2.0,
                log_dir=tmp,
                docker_bin="docker",
                docker_call_fn=fake_docker,
                main_check_fn=lambda: True,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(
                calls,
                [
                    ("exec", sidecar, "touch", "/run/winshield-p0/guard-heartbeat"),
                    ("exec", sidecar, "touch", "/run/winshield-p0/guard-heartbeat"),
                    ("exec", sidecar, "touch", "/run/winshield-p0/guard-heartbeat"),
                    ("stop", "-t", "2", sidecar),
                    ("stop", "-t", "4", app),
                ],
            )
            log_text = (Path(tmp) / "container-guard.log").read_text(encoding="utf-8")
            self.assertIn("heartbeat docker exec failed or timed out", log_text)

    def test_a6_a7_bom_corrupt_missing_and_disarmed_stats(self):
        """A6/A7: BOM JSON 正常解析；坏 JSON、缺失文件、空 armed_since 一律判未布防。"""
        with TemporaryDirectory() as tmp:
            p = Path(tmp)
            bom_file = p / "bom.json"
            bom_file.write_bytes('\ufeff{"armed_since": 1700000001}'.encode("utf-8"))
            self.assertTrue(cg.read_guard_armed_flag(str(bom_file))[0])

            corrupt = p / "corrupt.json"
            corrupt.write_text("{not-json", encoding="utf-8")
            self.assertFalse(cg.read_guard_armed_flag(str(corrupt))[0])

            disarmed = p / "disarmed.json"
            disarmed.write_text('{"armed_since": null}', encoding="utf-8")
            self.assertFalse(cg.read_guard_armed_flag(str(disarmed))[0])

            missing = p / "missing.json"
            with patch.dict(os.environ, {"LOCALAPPDATA": str(p / "empty_local")}, clear=False):
                self.assertFalse(cg.read_guard_armed_flag(str(missing))[0])

    def test_a8_a9_fail_closed_and_legacy_guard_watch_no_psutil_bypass(self):
        """A8/A9: 互斥体不存在或探测抛错一律判未运行；旧版 guard_watch.py 缺 psutil 必须返回 False 且不误认守护自身。"""
        missing_mutex = f"Local\\WinShield_Missing_{uuid4().hex}"
        self.assertFalse(cg.is_main_winshield_running(missing_mutex))

        with TemporaryDirectory() as tmp:
            stats = Path(tmp) / "guard_stats.json"
            stats.write_text('{"armed_since": 1700000000}', encoding="utf-8")
            armed, reason = cg.is_guard_armed(
                str(stats),
                main_check_fn=lambda: (_ for _ in ()).throw(OSError("probe failed")),
            )
            self.assertFalse(armed)
            self.assertIn("fail-closed", reason)

        # 加载随包 assets/container/guard_watch.py，验证已修复 A9 与 A8
        gw_path = resolve_container_asset("guard_watch.py")
        self.assertIsNotNone(gw_path)
        spec = importlib.util.spec_from_file_location("test_guard_watch_mod", str(gw_path))
        mod = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(mod)

        # 缺 psutil + 无主互斥体 -> 必须返回 False（不再放行！）
        with (
            patch.object(mod, "_is_main_mutex_alive", return_value=False),
            patch.object(mod, "psutil", None),
        ):
            self.assertFalse(mod._is_winshield_running())

        # 仅有 WinShield.exe --container-guard 进程在跑 + 无主互斥体 -> 必须返回 False（不自识别）
        fake_guard_proc = MagicMock()
        fake_guard_proc.info = {
            "pid": 98765,
            "name": "WinShield.exe",
            "cmdline": ["WinShield.exe", "--container-guard", "--sidecar", "s", "--app", "a"],
        }
        with (
            patch.object(mod, "_is_main_mutex_alive", return_value=False),
            patch.object(mod.psutil, "process_iter", return_value=[fake_guard_proc]),
        ):
            self.assertFalse(mod._is_winshield_running())

        # instance_guard.is_winshield_process 也必须排除 --container-guard 子命令
        guard_proc = MagicMock()
        guard_proc.name.return_value = "WinShield.exe"
        guard_proc.cmdline.return_value = ["WinShield.exe", "--container-guard", "--sidecar", "s", "--app", "a"]
        self.assertFalse(is_winshield_process(guard_proc))

    def test_entrypoint_dispatch_before_pyside6_and_bad_args_exit2(self):
        """2.2: main.py --container-guard 在加载 PySide6 与单实例锁之前分发，参数错误返回 2。"""
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "main.py"), "--container-guard", "--unknown-flag"],
            capture_output=True, text=True, timeout=15, cwd=str(REPO_ROOT),
        )
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)

        # 确认导入阶段不会加载 PySide6
        check_code = (
            "import sys\n"
            "sys.argv = ['main.py', '--container-guard', '--unknown-flag']\n"
            "import runpy\n"
            "try:\n"
            "    runpy.run_path('main.py', run_name='__main__')\n"
            "except SystemExit as e:\n"
            "    print('EXIT=' + str(e.code))\n"
            "print('PYSIDE6_LOADED=' + str(any(k.startswith('PySide6') for k in sys.modules)))\n"
        )
        p2 = subprocess.run(
            [sys.executable, "-c", check_code],
            capture_output=True, text=True, timeout=15, cwd=str(REPO_ROOT),
        )
        self.assertIn("EXIT=2", p2.stdout)
        self.assertIn("PYSIDE6_LOADED=False", p2.stdout)

    def test_stop_event_exits_zero_without_docker_stop(self):
        """2.2: 命名停止事件触发时直接退出返回 0，不调用 docker stop。"""
        with TemporaryDirectory() as tmp:
            stats = Path(tmp) / "guard_stats.json"
            stats.write_text('{"armed_since": 1700000000}', encoding="utf-8")
            sidecar = f"ws-ev-eg-{uuid4().hex[:8]}"
            app = f"ws-ev-app-{uuid4().hex[:8]}"
            calls: list[tuple[str, ...]] = []

            def fake_docker(dbin, *args):
                calls.append(tuple(args))
                # 首次心跳后发停止事件
                if len(calls) == 1:
                    cg.signal_stop_event(sidecar)
                return True

            rc = cg.run_guard(
                sidecar, app,
                stats_path=str(stats),
                interval=5.0,
                log_dir=tmp,
                docker_bin="docker",
                docker_call_fn=fake_docker,
                main_check_fn=lambda: True,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][0], "exec")
            self.assertFalse(any(c[0] == "stop" for c in calls))


class ContainerGuardFaultInjectionG1ToG9Tests(unittest.TestCase):
    """覆盖方案 3.2 全部 G1–G9 故障注入用例（不触碰宿主机运行实例与主号容器）。"""

    def _build_fake_docker_for_guard(self, tmp: Path, log_file: Path, mode_file: Path, pid_file: Path) -> Path:
        src = (
            "using System; using System.Diagnostics; using System.IO; using System.Threading;\n"
            "public class FakeDocker {\n"
            "  public static int Main(string[] args) {\n"
            "    string joined = string.Join(\" \", args);\n"
            f"    File.AppendAllText(@\"{log_file}\", joined + \"\\n\");\n"
            f"    string mode = File.Exists(@\"{mode_file}\") ? File.ReadAllText(@\"{mode_file}\").Trim() : \"ok\";\n"
            "    if (mode == \"hang_exec\" && args.Length > 0 && args[0] == \"exec\") {\n"
            f"      File.WriteAllText(@\"{pid_file}\", Process.GetCurrentProcess().Id.ToString());\n"
            "      Thread.Sleep(30000);\n"
            "      return 0;\n"
            "    }\n"
            "    return 0;\n"
            "  }\n"
            "}\n"
        )
        return _compile_cs(tmp, "docker", src)

    def test_g1_g3_g4_g5_guard_lifecycle_fault_injection(self):
        """G1 主程序强杀熔断；G3 双守护返 3 + 无主进程不自识别；G4 docker 挂起超时杀子进程；G5 解除布防停容器。"""
        with TemporaryDirectory() as tmp:
            p = Path(tmp)
            fake_bin = p / "bin"
            fake_bin.mkdir()
            calls_log = p / "docker.log"
            mode_file = p / "mode.txt"
            hung_pid_file = p / "hung_pid.txt"
            self._build_fake_docker_for_guard(fake_bin, calls_log, mode_file, hung_pid_file)

            stats = p / "guard_stats.json"
            stats.write_text('{"armed_since": 1700000000}', encoding="utf-8")
            env = dict(os.environ)
            env["PATH"] = str(fake_bin) + os.pathsep + env.get("PATH", "")

            # --- G1 + G3: 启动模拟主程序持互斥体 -> 守护 #1 正常运行 -> 守护 #2 返 3 -> 杀主程序后守护 #1 在一周期内停容器 ---
            main_mutex = f"Local\\WinShield_G1Main_{uuid4().hex}"
            sidecar_1 = f"ws-g1-eg-{uuid4().hex[:8]}"
            app_1 = f"ws-g1-app-{uuid4().hex[:8]}"
            mode_file.write_text("ok", encoding="ascii")
            calls_log.write_text("", encoding="utf-8")

            main_proc = _spawn_main_mutex_holder(main_mutex)
            guard1 = None
            try:
                guard1 = subprocess.Popen(
                    [
                        sys.executable, str(REPO_ROOT / "main.py"), "--container-guard",
                        "--sidecar", sidecar_1, "--app", app_1,
                        "--stats-path", str(stats), "--interval", "0.4", "--docker-timeout", "2",
                        "--mutex-name", main_mutex, "--log-dir", str(p / "g1logs"),
                    ],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    env=env, cwd=str(REPO_ROOT),
                )
                self.assertTrue(_wait_mutex(cg.guard_mutex_name(sidecar_1), True, timeout=5.0))

                # G3: 同一 sidecar 启动第二个守护 -> 必须返回 3
                guard2 = subprocess.run(
                    [
                        sys.executable, str(REPO_ROOT / "main.py"), "--container-guard",
                        "--sidecar", sidecar_1, "--app", app_1,
                        "--stats-path", str(stats), "--interval", "0.4",
                        "--mutex-name", main_mutex, "--log-dir", str(p / "g1logs"),
                    ],
                    capture_output=True, text=True, timeout=10, env=env, cwd=str(REPO_ROOT),
                )
                self.assertEqual(guard2.returncode, 3, guard2.stdout + guard2.stderr)

                # G1: 模拟任务管理器强杀主程序 -> 守护 #1 在一个周期内停容器并记录日志
                main_proc.kill()
                main_proc.wait(timeout=5)
                rc1 = guard1.wait(timeout=8)
                self.assertEqual(rc1, 0)
                logged = calls_log.read_text(encoding="utf-8").splitlines()
                self.assertIn(f"stop -t 2 {sidecar_1}", logged)
                self.assertIn(f"stop -t 4 {app_1}", logged)
                self.assertLess(logged.index(f"stop -t 2 {sidecar_1}"), logged.index(f"stop -t 4 {app_1}"))
                g1_log = (p / "g1logs" / "container-guard.log").read_text(encoding="utf-8")
                self.assertIn("main WinShield mutex not found", g1_log)
            finally:
                if main_proc.poll() is None:
                    main_proc.kill()
                if main_proc.stdout:
                    main_proc.stdout.close()
                if main_proc.stderr:
                    main_proc.stderr.close()
                if guard1 is not None and guard1.poll() is None:
                    guard1.kill()
                if guard1 is not None:
                    if guard1.stdout:
                        guard1.stdout.close()
                    if guard1.stderr:
                        guard1.stderr.close()

            # --- G4: docker exec 卡住超 1.5s -> 守护超时判定失败、结束挂起 docker.exe 子进程并停容器 ---
            main_mutex_4 = f"Local\\WinShield_G4Main_{uuid4().hex}"
            sidecar_4 = f"ws-g4-eg-{uuid4().hex[:8]}"
            app_4 = f"ws-g4-app-{uuid4().hex[:8]}"
            calls_log.write_text("", encoding="utf-8")
            hung_pid_file.unlink(missing_ok=True)
            mode_file.write_text("hang_exec", encoding="ascii")
            holder4 = GlobalSingleInstanceMutex(main_mutex_4)
            try:
                p4 = subprocess.run(
                    [
                        sys.executable, str(REPO_ROOT / "main.py"), "--container-guard",
                        "--sidecar", sidecar_4, "--app", app_4,
                        "--stats-path", str(stats), "--interval", "0.5", "--docker-timeout", "1.2",
                        "--mutex-name", main_mutex_4, "--log-dir", str(p / "g4logs"),
                    ],
                    capture_output=True, text=True, timeout=15, env=env, cwd=str(REPO_ROOT),
                )
                self.assertEqual(p4.returncode, 0, p4.stdout + p4.stderr)
                self.assertTrue(hung_pid_file.is_file(), "Fake docker exec should have started and written its PID")
                hung_pid = int(hung_pid_file.read_text(encoding="ascii").strip())
                self.assertFalse(psutil.pid_exists(hung_pid), f"Hanging docker.exe PID {hung_pid} must be killed")
                logged4 = calls_log.read_text(encoding="utf-8").splitlines()
                self.assertIn(f"stop -t 2 {sidecar_4}", logged4)
                self.assertIn(f"stop -t 4 {app_4}", logged4)
                g4_log = (p / "g4logs" / "container-guard.log").read_text(encoding="utf-8")
                self.assertIn("timed out", g4_log)
            finally:
                holder4.release()

            # --- G5: 运行中解除布防（清空 armed_since）-> 下一周期停容器 ---
            main_mutex_5 = f"Local\\WinShield_G5Main_{uuid4().hex}"
            sidecar_5 = f"ws-g5-eg-{uuid4().hex[:8]}"
            app_5 = f"ws-g5-app-{uuid4().hex[:8]}"
            calls_log.write_text("", encoding="utf-8")
            mode_file.write_text("ok", encoding="ascii")
            stats5 = p / "stats5.json"
            stats5.write_text('{"armed_since": 1700000000}', encoding="utf-8")
            holder5 = GlobalSingleInstanceMutex(main_mutex_5)
            guard5 = None
            try:
                guard5 = subprocess.Popen(
                    [
                        sys.executable, str(REPO_ROOT / "main.py"), "--container-guard",
                        "--sidecar", sidecar_5, "--app", app_5,
                        "--stats-path", str(stats5), "--interval", "0.4", "--docker-timeout", "2",
                        "--mutex-name", main_mutex_5, "--log-dir", str(p / "g5logs"),
                    ],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    env=env, cwd=str(REPO_ROOT),
                )
                self.assertTrue(_wait_mutex(cg.guard_mutex_name(sidecar_5), True, timeout=5.0))
                stats5.write_text('{"armed_since": null}', encoding="utf-8")
                self.assertEqual(guard5.wait(timeout=8), 0)
                logged5 = calls_log.read_text(encoding="utf-8").splitlines()
                self.assertIn(f"stop -t 2 {sidecar_5}", logged5)
                self.assertIn(f"stop -t 4 {app_5}", logged5)
                g5_log = (p / "g5logs" / "container-guard.log").read_text(encoding="utf-8")
                self.assertIn("disarmed", g5_log)
            finally:
                holder5.release()
                if guard5 is not None and guard5.poll() is None:
                    guard5.kill()
                if guard5 is not None:
                    if guard5.stdout:
                        guard5.stdout.close()
                    if guard5.stderr:
                        guard5.stderr.close()

    def test_g6_guard_survives_parent_exit_and_stops_containers(self):
        """G6: 主程序拉起守护后主程序退出/被杀，守护不被一起杀掉，并由守护停容器。"""
        with TemporaryDirectory() as tmp:
            p = Path(tmp)
            fake_bin = p / "bin"
            fake_bin.mkdir()
            calls_log = p / "docker.log"
            mode_file = p / "mode.txt"
            mode_file.write_text("ok", encoding="ascii")
            self._build_fake_docker_for_guard(fake_bin, calls_log, mode_file, p / "pid.txt")
            stats = p / "guard_stats.json"
            stats.write_text('{"armed_since": 1700000000}', encoding="utf-8")
            env = dict(os.environ)
            env["PATH"] = str(fake_bin) + os.pathsep + env.get("PATH", "")

            main_mutex = f"Local\\WinShield_G6Main_{uuid4().hex}"
            sidecar = f"ws-g6-eg-{uuid4().hex[:8]}"
            app = f"ws-g6-app-{uuid4().hex[:8]}"
            log_dir = p / "g6logs"

            ps_script = p / "spawn_g6.ps1"
            ps_script.write_text(
                f"Start-Process -FilePath '{sys.executable}' -ArgumentList @(\n"
                f"  '\"{REPO_ROOT / 'main.py'}\"', '--container-guard',\n"
                f"  '--sidecar', '{sidecar}', '--app', '{app}',\n"
                f"  '--stats-path', '\"{stats}\"', '--interval', '0.4',\n"
                f"  '--mutex-name', '{main_mutex}', '--log-dir', '\"{log_dir}\"'\n"
                ") -WindowStyle Hidden\n",
                encoding="utf-8",
            )
            parent_code = (
                "import subprocess, sys, time\n"
                "from winshield.instance_guard import GlobalSingleInstanceMutex\n"
                f"m = GlobalSingleInstanceMutex({main_mutex!r})\n"
                f"subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', {str(ps_script)!r}], check=True)\n"
                "print('SPAWNED', flush=True)\n"
                "time.sleep(60)\n"
            )
            parent = subprocess.Popen(
                [sys.executable, "-c", parent_code],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                env=env, cwd=str(REPO_ROOT),
            )
            try:
                line = parent.stdout.readline().strip() if parent.stdout else ""
                if line != "SPAWNED":
                    err_txt = parent.stderr.read() if parent.stderr else ""
                    self.fail(f"G6 parent failed to spawn guard: out={line!r} err={err_txt!r}")
                self.assertTrue(_wait_mutex(cg.guard_mutex_name(sidecar), True, timeout=6.0))
                # 强杀父进程：守护不应被一同杀掉，而应在检测到主互斥体消失后自己停容器并正常退出
                parent.kill()
                parent.wait(timeout=5)
                self.assertTrue(_wait_mutex(cg.guard_mutex_name(sidecar), False, timeout=8.0))
                logged = calls_log.read_text(encoding="utf-8").splitlines()
                self.assertIn(f"stop -t 2 {sidecar}", logged)
                self.assertIn(f"stop -t 4 {app}", logged)
            finally:
                if parent.poll() is None:
                    parent.kill()
                if parent.stdout:
                    parent.stdout.close()
                if parent.stderr:
                    parent.stderr.close()
                cg.signal_stop_event(sidecar)

    def test_g2_g7_g8_g9_start_and_stop_ps1_migration_fallback_and_missing_guard(self):
        """G2 杀守护后重拉起；G7 旧 Python 守护迁移清理 + stop 事件退出；G8 Python 占位返回 6；G9 缺/坏守护返回 6 并停容器。"""
        start_src = resolve_container_asset("start-container.ps1")
        stop_src = resolve_container_asset("stop-container.ps1")
        common_src = resolve_container_asset("container-common.ps1")
        seccomp_src = resolve_container_asset("seccomp.json")
        gw_src = resolve_container_asset("guard_watch.py")
        connect_src = resolve_container_asset("connect_adapter.py")
        self.assertIsNotNone(start_src)
        self.assertIsNotNone(stop_src)
        self.assertIsNotNone(connect_src)
        # G2 契约核对：容器侧 connect_adapter.py 维持 14 秒心跳租约
        self.assertIn("guard-heartbeat", connect_src.read_text(encoding="utf-8"))
        self.assertIn("<= 14", connect_src.read_text(encoding="utf-8"))
        seccomp_sha = hashlib.sha256(seccomp_src.read_bytes()).hexdigest()

        with TemporaryDirectory() as tmp:
            p = Path(tmp)
            # 模拟 {app}\container 目录结构（{app}\WinShield.exe 就在上一级）
            app_dir = p / "app"
            cdir = app_dir / "container"
            cdir.mkdir(parents=True)
            for src_file in (start_src, stop_src, common_src, seccomp_src, gw_src):
                shutil.copy2(src_file, cdir / src_file.name)

            data_dir = p / "data"
            (data_dir / "container").mkdir(parents=True)
            (data_dir / "guard_stats.json").write_text('{"armed_since": 1700000000}', encoding="utf-8")
            (data_dir / "container" / "keyring.dpapi").write_text(seal(b"P2ATestKeyringPass"), encoding="ascii")

            fake_bin = p / "bin"
            fake_bin.mkdir()
            docker_log = p / "start_docker.log"
            fake_docker_cs = (
                "using System; using System.IO;\n"
                "public class FakeDocker {\n"
                "  public static int Main(string[] args) {\n"
                "    string joined = string.Join(\" \", args);\n"
                f"    File.AppendAllText(@\"{docker_log}\", joined + \"\\n\");\n"
                "    if (args.Length > 0 && args[0] == \"info\") { Console.WriteLine(\"linux\"); return 0; }\n"
                "    if (args.Length > 0 && args[0] == \"ps\") { Console.WriteLine(\"ok\"); return 0; }\n"
                "    if (args.Length > 0 && args[0] == \"inspect\") {\n"
                "      if (joined.Contains(\"State.Running\")) { Console.WriteLine(\"false\"); return 0; }\n"
                "      if (joined.Contains(\"NetworkSettings.Networks\")) {\n"
                "        Console.WriteLine(\"{\\\"winshield-p0-login-net\\\":{\\\"IPAddress\\\":\\\"172.20.0.2\\\"}}\");\n"
                "        return 0;\n"
                "      }\n"
                f"      Console.WriteLine(\"{{\\\"Config\\\":{{\\\"Labels\\\":{{\\\"winshield.seccomp-sha256\\\":\\\"{seccomp_sha}\\\"}}}},\\\"HostConfig\\\":{{\\\"Privileged\\\":false,\\\"SecurityOpt\\\":[]}}}}\");\n"
                "      return 0;\n"
                "    }\n"
                "    if (args.Length > 0 && args[0] == \"exec\") {\n"
                "      if (joined.Contains(\"getent ahostsv4\")) { Console.WriteLine(\"192.168.65.254\"); return 0; }\n"
                "      if (joined.Contains(\"cat >\")) { using (var ms = new MemoryStream()) Console.OpenStandardInput().CopyTo(ms); return 0; }\n"
                "    }\n"
                "    return 0;\n"
                "  }\n"
                "}\n"
            )
            _compile_cs(fake_bin, "docker", fake_docker_cs)
            env = dict(os.environ)
            env["PATH"] = str(fake_bin) + os.pathsep + env.get("PATH", "")

            sidecar = f"ws-p2a-eg-{uuid4().hex[:8]}"
            app_name = f"ws-p2a-app-{uuid4().hex[:8]}"

            # --- G9a: 删除 {app}\WinShield.exe -> start 立即返回 6 且不启动容器 ---
            docker_log.write_text("", encoding="utf-8")
            p_g9a = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                    "-File", str(cdir / "start-container.ps1"),
                    "-DataDir", str(data_dir), "-EgressContainer", sidecar, "-AppContainer", app_name,
                    "-SkipHealthCheck",
                ],
                capture_output=True, text=True, timeout=20, env=env,
            )
            self.assertEqual(p_g9a.returncode, 6, p_g9a.stdout + p_g9a.stderr)
            self.assertNotIn(f"start {sidecar}", docker_log.read_text(encoding="utf-8"))

            # --- G9b: {app}\WinShield.exe 存在但启动即崩溃（模拟删除同级 DLL）-> 等 3 秒后停容器并返回 6 ---
            broken_exe = _compile_cs(app_dir, "WinShield", "public class Broken { public static int Main() { return 1; } }\n")
            self.assertTrue(broken_exe.is_file())
            docker_log.write_text("", encoding="utf-8")
            p_g9b = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                    "-File", str(cdir / "start-container.ps1"),
                    "-DataDir", str(data_dir), "-EgressContainer", sidecar, "-AppContainer", app_name,
                    "-SkipHealthCheck",
                ],
                capture_output=True, text=True, timeout=25, env=env,
            )
            self.assertEqual(p_g9b.returncode, 6, p_g9b.stdout + p_g9b.stderr)
            g9b_calls = docker_log.read_text(encoding="utf-8")
            self.assertIn(f"stop -t 2 {sidecar}", g9b_calls)
            self.assertIn(f"stop -t 4 {app_name}", g9b_calls)

            # --- G8: -GuardMode Python 且仅有 Microsoft Store 占位 python.exe（返回 9009）-> 必须返回 6 ---
            stub_bin = p / "stub_py_bin"
            stub_bin.mkdir()
            _compile_cs(stub_bin, "python", "public class StoreStub { public static int Main() { return 9009; } }\n")
            _compile_cs(stub_bin, "pythonw", "public class StoreStubW { public static int Main() { return 9009; } }\n")
            env_g8 = dict(os.environ)
            env_g8["PATH"] = str(stub_bin) + os.pathsep + str(fake_bin) + os.pathsep + r"C:\Windows\System32"
            env_g8["LOCALAPPDATA"] = str(p / "empty_localappdata")
            p_g8 = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                    "-File", str(cdir / "start-container.ps1"),
                    "-DataDir", str(data_dir), "-EgressContainer", sidecar, "-AppContainer", app_name,
                    "-GuardMode", "Python", "-SkipHealthCheck",
                ],
                capture_output=True, text=True, timeout=20, env=env_g8,
            )
            self.assertEqual(p_g8.returncode, 6, p_g8.stdout + p_g8.stderr)

            # --- G7 + G2: 正常 {app}\WinShield.exe（持守护互斥体并响应停止事件）+ 旧版 Python guard_watch.py 在跑 ---
            guard_pid_file = p / "frozen_guard_pid.txt"
            working_guard_cs = (
                "using System; using System.Diagnostics; using System.IO; using System.Threading;\n"
                "public class WorkingGuard {\n"
                "  public static int Main(string[] args) {\n"
                "    string sidecar = \"\";\n"
                "    for (int i = 0; i < args.Length - 1; i++) {\n"
                "      if (args[i] == \"--sidecar\") sidecar = args[i + 1];\n"
                "    }\n"
                f"    File.WriteAllText(@\"{guard_pid_file}\", Process.GetCurrentProcess().Id.ToString());\n"
                "    bool created;\n"
                "    using (var m = new Mutex(false, @\"Local\\WinShield-ContainerGuard-\" + sidecar, out created))\n"
                "    using (var ev = new EventWaitHandle(false, EventResetMode.ManualReset, @\"Local\\WinShield-ContainerGuard-Stop-\" + sidecar)) {\n"
                "      if (!created) return 3;\n"
                "      ev.Reset();\n"
                "      ev.WaitOne(20000);\n"
                "    }\n"
                "    return 0;\n"
                "  }\n"
                "}\n"
            )
            broken_exe.unlink()
            _compile_cs(app_dir, "WinShield", working_guard_cs)

            # 模拟旧版 Python 守护正在运行（命令行含 guard_watch.py 和 sidecar 名）
            dummy_legacy = p / "guard_watch.py"
            dummy_legacy.write_text("import time; time.sleep(30)\n", encoding="utf-8")
            legacy_proc = subprocess.Popen([sys.executable, str(dummy_legacy), sidecar, app_name])
            try:
                p_g7 = subprocess.run(
                    [
                        "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-File", str(cdir / "start-container.ps1"),
                        "-DataDir", str(data_dir), "-EgressContainer", sidecar, "-AppContainer", app_name,
                        "-SkipHealthCheck",
                    ],
                    capture_output=True, text=True, timeout=25, env=env,
                )
                self.assertEqual(p_g7.returncode, 0, p_g7.stdout + p_g7.stderr)
                # G7: 旧 Python 守护必须已被结束，只剩冻结守护持有互斥体
                deadline = time.monotonic() + 4.0
                while legacy_proc.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.1)
                self.assertIsNotNone(legacy_proc.poll(), "Legacy Python guard_watch.py must be terminated on upgrade start")
                self.assertTrue(cg.is_main_winshield_running(cg.guard_mutex_name(sidecar)))

                # G2: 强杀冻结守护本身后，再次 start 可重新拉起守护
                pid1 = int(guard_pid_file.read_text(encoding="ascii").strip())
                psutil.Process(pid1).kill()
                self.assertTrue(_wait_mutex(cg.guard_mutex_name(sidecar), False, timeout=4.0))
                p_g2 = subprocess.run(
                    [
                        "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-File", str(cdir / "start-container.ps1"),
                        "-DataDir", str(data_dir), "-EgressContainer", sidecar, "-AppContainer", app_name,
                        "-SkipHealthCheck",
                    ],
                    capture_output=True, text=True, timeout=25, env=env,
                )
                self.assertEqual(p_g2.returncode, 0, p_g2.stdout + p_g2.stderr)
                self.assertTrue(cg.is_main_winshield_running(cg.guard_mutex_name(sidecar)))
                pid2 = int(guard_pid_file.read_text(encoding="ascii").strip())
                self.assertNotEqual(pid1, pid2)

                # stop-container.ps1 置位停止事件 -> 冻结守护干净退出，互斥体释放
                p_stop = subprocess.run(
                    [
                        "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-File", str(cdir / "stop-container.ps1"),
                        "-EgressContainer", sidecar, "-AppContainer", app_name,
                    ],
                    capture_output=True, text=True, timeout=20, env=env,
                )
                self.assertEqual(p_stop.returncode, 0, p_stop.stdout + p_stop.stderr)
                self.assertTrue(_wait_mutex(cg.guard_mutex_name(sidecar), False, timeout=5.0))
            finally:
                if legacy_proc.poll() is None:
                    legacy_proc.kill()
                cg.signal_stop_event(sidecar)


if __name__ == "__main__":
    unittest.main()
