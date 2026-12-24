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
from winshield.instance_guard import GlobalSingleInstanceMutex, SINGLE_INSTANCE_MUTEX, is_winshield_process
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
        """A6/A7/L-5: BOM JSON 正常解析；坏 JSON、缺失文件、空 armed_since 一律判未布防；显式路径缺失绝不回退旧 LOCALAPPDATA。"""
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

            # L-5: 即使 LOCALAPPDATA 存在带 armed_since 的旧文件，给了不存在的显式路径也必须返回未布防
            legacy_local = p / "legacy_local"
            (legacy_local / "WinShield" / "data").mkdir(parents=True)
            (legacy_local / "WinShield" / "data" / "guard_stats.json").write_text(
                '{"armed_since": 1700000999}', encoding="utf-8"
            )
            missing = p / "missing.json"
            with patch.dict(os.environ, {"LOCALAPPDATA": str(legacy_local)}, clear=False):
                self.assertIsNone(cg.resolve_stats_path(str(missing)))
                self.assertFalse(cg.read_guard_armed_flag(str(missing))[0])
                # 不传显式路径时仍正常回退到 LOCALAPPDATA
                self.assertIsNotNone(cg.resolve_stats_path(""))

    def test_a8_a9_fail_closed_and_legacy_guard_watch_mutex_only(self):
        """A8/A9/L-3/L-8: 互斥体不存在或函数内部探测抛错一律判未运行；guard_watch 只认主互斥体且名字与主程序严格一致。"""
        missing_mutex = f"Local\\WinShield_Missing_{uuid4().hex}"
        self.assertFalse(cg.is_main_winshield_running(missing_mutex))

        # L-8 漏测 #1: is_main_winshield_running 内部 _kernel32 抛异常 -> 必须 fail-closed 返回 False
        with patch.object(cg, "_kernel32", side_effect=OSError("kernel32 OpenMutexW boom")):
            self.assertFalse(cg.is_main_winshield_running(SINGLE_INSTANCE_MUTEX))

        with TemporaryDirectory() as tmp:
            stats = Path(tmp) / "guard_stats.json"
            stats.write_text('{"armed_since": 1700000000}', encoding="utf-8")
            armed, reason = cg.is_guard_armed(
                str(stats),
                main_check_fn=lambda: (_ for _ in ()).throw(OSError("probe failed")),
            )
            self.assertFalse(armed)
            self.assertIn("fail-closed", reason)

        # 加载随包 assets/container/guard_watch.py，验证 L-3（无进程扫描回退）+ L-5 + L-8 漏测 #5（互斥体名字一致）
        gw_path = resolve_container_asset("guard_watch.py")
        self.assertIsNotNone(gw_path)
        spec = importlib.util.spec_from_file_location("test_guard_watch_mod", str(gw_path))
        mod = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(mod)

        self.assertEqual(mod._MAIN_MUTEX, SINGLE_INSTANCE_MUTEX)
        self.assertEqual(cg.SINGLE_INSTANCE_MUTEX, SINGLE_INSTANCE_MUTEX)
        self.assertFalse(hasattr(mod, "psutil"), "L-3: guard_watch.py must not fall back to psutil process scanning")

        # 主互斥体不存在 -> 无论宿主机有什么 WinShield.exe（如 --container-guard 或 --uninstall-cleanup）均返回 False
        with patch.object(mod, "_is_main_mutex_alive", return_value=False):
            self.assertFalse(mod._is_winshield_running())
        # OpenMutexW 内部异常 -> fail-closed 返回 False
        with patch.object(mod.ctypes, "WinDLL", side_effect=OSError("dll error")):
            self.assertFalse(mod._is_main_mutex_alive())
            self.assertFalse(mod._is_winshield_running())

        # L-5 in guard_watch.py: 显式路径缺失不回退 LOCALAPPDATA
        with TemporaryDirectory() as tmp:
            legacy_local = Path(tmp) / "local"
            (legacy_local / "WinShield" / "data").mkdir(parents=True)
            (legacy_local / "WinShield" / "data" / "guard_stats.json").write_text('{"armed_since": 1}', encoding="utf-8")
            with patch.dict(os.environ, {"LOCALAPPDATA": str(legacy_local)}, clear=False):
                self.assertIsNone(mod._resolve_stats_path(str(Path(tmp) / "missing.json")))

        # instance_guard.is_winshield_process 也必须排除 --container-guard 子命令
        guard_proc = MagicMock()
        guard_proc.name.return_value = "WinShield.exe"
        guard_proc.cmdline.return_value = ["WinShield.exe", "--container-guard", "--sidecar", "s", "--app", "a"]
        self.assertFalse(is_winshield_process(guard_proc))

    def test_entrypoint_dispatch_defaults_and_bad_args_exit2(self):
        """2.2/L-8/建议#1#6: --container-guard 不加载 PySide6 与 psutil；默认周期3s/超时6s；nan/inf/超租约参数返回 2。"""
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "main.py"), "--container-guard", "--unknown-flag"],
            capture_output=True, text=True, timeout=15, cwd=str(REPO_ROOT),
        )
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)

        # L-8 漏测 #6 & #7: 断言默认心跳周期 = 3.0s、默认 docker 超时 = 6.0s
        parsed = cg._parse_args(["--container-guard", "--sidecar", "s1", "--app", "a1"])
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.interval, 3.0)
        self.assertEqual(parsed.docker_timeout, 6.0)
        import inspect
        self.assertEqual(inspect.signature(cg.docker_call).parameters["timeout"].default, 6.0)

        # 参数范围拒绝 nan / inf / 负值 / interval+timeout >= 14s / 旧位置参数
        for bad_argv in (
            ["--sidecar", "s", "--app", "a", "--interval", "nan"],
            ["--sidecar", "s", "--app", "a", "--interval", "inf"],
            ["--sidecar", "s", "--app", "a", "--docker-timeout", "nan"],
            ["--sidecar", "s", "--app", "a", "--interval", "60"],
            ["--sidecar", "s", "--app", "a", "--interval", "8", "--docker-timeout", "6"],
            ["pos_sidecar", "pos_app"],
        ):
            self.assertEqual(cg.main(bad_argv), 2, f"Expected exit 2 for {bad_argv}")

        # 确认导入阶段既不加载 PySide6 也不加载 psutil
        check_code = (
            "import sys\n"
            "sys.argv = ['main.py', '--container-guard', '--unknown-flag']\n"
            "import runpy\n"
            "try:\n"
            "    runpy.run_path('main.py', run_name='__main__')\n"
            "except SystemExit as e:\n"
            "    print('EXIT=' + str(e.code))\n"
            "print('PYSIDE6_LOADED=' + str(any(k.startswith('PySide6') for k in sys.modules)))\n"
            "print('PSUTIL_LOADED=' + str('psutil' in sys.modules))\n"
        )
        p2 = subprocess.run(
            [sys.executable, "-c", check_code],
            capture_output=True, text=True, timeout=15, cwd=str(REPO_ROOT),
        )
        self.assertIn("EXIT=2", p2.stdout)
        self.assertIn("PYSIDE6_LOADED=False", p2.stdout)
        self.assertIn("PSUTIL_LOADED=False", p2.stdout)

    def test_l6_and_mutation_guards_sync_error_wait_error_and_unexpected_exception(self):
        """L-6 & L-8 漏测 #2/#3: WaitForSingleObject 出错、同步句柄初始化失败、循环未捕获异常均必须先停容器再退出。"""
        with TemporaryDirectory() as tmp:
            stats = Path(tmp) / "guard_stats.json"
            stats.write_text('{"armed_since": 1700000000}', encoding="utf-8")

            # 1) L-8 漏测 #2: wait_interval 返回 error (WaitForSingleObject 返回 WAIT_FAILED) -> 停容器退出
            calls_wait: list[tuple[str, ...]] = []
            sc1 = f"ws-we-eg-{uuid4().hex[:8]}"
            ap1 = f"ws-we-app-{uuid4().hex[:8]}"
            with patch.object(cg._GuardSyncHandles, "wait_interval", return_value="error"):
                rc = cg.run_guard(
                    sc1, ap1, stats_path=str(stats), interval=0.1, log_dir=tmp,
                    docker_bin="docker",
                    docker_call_fn=lambda dbin, *a: calls_wait.append(tuple(a)) or True,
                    main_check_fn=lambda: True,
                )
            self.assertEqual(rc, 0)
            self.assertEqual(
                calls_wait[-2:],
                [("stop", "-t", "2", sc1), ("stop", "-t", "4", ap1)],
            )

            # 2) L-8 漏测 #3 + L-6: CreateEventW / CreateMutexW 初始化失败 -> 停容器并返回 EXIT_ERROR (1)
            for fail_mode in ("mutex", "event"):
                calls_init: list[tuple[str, ...]] = []
                sc2 = f"ws-ie-eg-{uuid4().hex[:8]}"
                ap2 = f"ws-ie-app-{uuid4().hex[:8]}"
                fake_k32 = MagicMock()
                if fail_mode == "mutex":
                    fake_k32.CreateMutexW.return_value = 0
                else:
                    fake_k32.CreateMutexW.return_value = 12345
                    fake_k32.CreateEventW.return_value = 0
                with (
                    patch.object(cg, "_kernel32", return_value=fake_k32),
                    patch.object(cg.ctypes, "get_last_error", return_value=5),
                ):
                    rc2 = cg.run_guard(
                        sc2, ap2, stats_path=str(stats), interval=0.1, log_dir=tmp,
                        docker_bin="docker",
                        docker_call_fn=lambda dbin, *a: calls_init.append(tuple(a)) or True,
                        main_check_fn=lambda: True,
                    )
                self.assertEqual(rc2, cg.EXIT_ERROR, f"fail_mode={fail_mode}")
                self.assertEqual(
                    calls_init,
                    [("stop", "-t", "2", sc2), ("stop", "-t", "4", ap2)],
                    f"fail_mode={fail_mode} must stop containers before exiting",
                )

            # 3) L-6: 循环内抛出未预期异常 -> 仍须停容器并返回 EXIT_ERROR (1)
            calls_exc: list[tuple[str, ...]] = []
            sc3 = f"ws-ex-eg-{uuid4().hex[:8]}"
            ap3 = f"ws-ex-app-{uuid4().hex[:8]}"

            def boom_on_exec(dbin, *a):
                calls_exc.append(tuple(a))
                if a[:1] == ("exec",):
                    raise RuntimeError("simulated unexpected guard crash")
                return True

            rc3 = cg.run_guard(
                sc3, ap3, stats_path=str(stats), interval=0.1, log_dir=tmp,
                docker_bin="docker",
                docker_call_fn=boom_on_exec,
                main_check_fn=lambda: True,
            )
            self.assertEqual(rc3, cg.EXIT_ERROR)
            self.assertEqual(
                calls_exc[-2:],
                [("stop", "-t", "2", sc3), ("stop", "-t", "4", ap3)],
            )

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

    def _setup_start_stop_fixture(self, p: Path):
        start_src = resolve_container_asset("start-container.ps1")
        stop_src = resolve_container_asset("stop-container.ps1")
        common_src = resolve_container_asset("container-common.ps1")
        seccomp_src = resolve_container_asset("seccomp.json")
        gw_src = resolve_container_asset("guard_watch.py")
        assert start_src and stop_src and common_src and seccomp_src and gw_src
        seccomp_sha = hashlib.sha256(seccomp_src.read_bytes()).hexdigest()

        app_dir = p / "app"
        cdir = app_dir / "container"
        cdir.mkdir(parents=True)
        for src_file in (start_src, stop_src, common_src, seccomp_src, gw_src):
            shutil.copy2(src_file, cdir / src_file.name)

        data_dir = p / "data"
        (data_dir / "container").mkdir(parents=True)
        (data_dir / "guard_stats.json").write_text('{"armed_since": 1700000000}', encoding="utf-8")
        (data_dir / "container" / "keyring.dpapi").write_text(seal(b"B1TestKeyringPass"), encoding="ascii")

        fake_bin = p / "bin"
        fake_bin.mkdir()
        docker_log = p / "docker.log"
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
            "      if (joined.Contains(\"/bin/sh\") && joined.Contains(\"-i\")) {\n"
            "        using (var ms = new MemoryStream()) Console.OpenStandardInput().CopyTo(ms);\n"
            "        Console.WriteLine(\"CLAUDE_MAIN=1\\nMAIN_PID=777\\nMAIN_START=7777\\nNO_SANDBOX_HITS=0\\nX11_SOCKETS=1\");\n"
            "        return 0;\n"
            "      }\n"
            "    }\n"
            "    return 0;\n"
            "  }\n"
            "}\n"
        )
        _compile_cs(fake_bin, "docker", fake_docker_cs)
        env = dict(os.environ)
        env["PATH"] = str(fake_bin) + os.pathsep + env.get("PATH", "")
        return app_dir, cdir, data_dir, docker_log, env

    def test_b1_guard_killed_during_health_check_and_python_immediate_exit(self):
        """B-1 必修故障注入：Exe 健康检查期间守护被杀 / Python 回退守护一启动即退出 -> 均返回 6 并停掉双容器。"""
        with TemporaryDirectory() as tmp:
            p = Path(tmp)
            app_dir, cdir, data_dir, docker_log, env = self._setup_start_stop_fixture(p)

            # 1) Exe 模式：守护正常拿到互斥体，但健康检查期间被强杀 -> start 必须返回 6 并停容器
            guard_pid_file = p / "b1_guard_pid.txt"
            killable_guard_cs = (
                "using System; using System.Diagnostics; using System.IO; using System.Threading;\n"
                "public class KillableGuard {\n"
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
                "      ev.WaitOne(30000);\n"
                "    }\n"
                "    return 0;\n"
                "  }\n"
                "}\n"
            )
            _compile_cs(app_dir, "WinShield", killable_guard_cs)
            sidecar_exe = f"ws-b1-exe-eg-{uuid4().hex[:8]}"
            app_exe = f"ws-b1-exe-app-{uuid4().hex[:8]}"
            docker_log.write_text("", encoding="utf-8")

            proc_exe = subprocess.Popen(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                    "-File", str(cdir / "start-container.ps1"),
                    "-DataDir", str(data_dir), "-EgressContainer", sidecar_exe, "-AppContainer", app_exe,
                    "-StableSeconds", "4", "-HealthTimeoutSeconds", "15",
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
            )
            try:
                self.assertTrue(_wait_mutex(cg.guard_mutex_name(sidecar_exe), True, timeout=8.0))
                time.sleep(1.0)  # 进入健康检查窗口后强杀守护
                gpid = int(guard_pid_file.read_text(encoding="ascii").strip())
                psutil.Process(gpid).kill()
                self.assertTrue(_wait_mutex(cg.guard_mutex_name(sidecar_exe), False, timeout=4.0))
                out_exe, err_exe = proc_exe.communicate(timeout=25)
                self.assertEqual(proc_exe.returncode, 6, out_exe + err_exe)
                self.assertIn("not running at the end of startup", out_exe)
                calls_exe = docker_log.read_text(encoding="utf-8")
                self.assertIn(f"stop -t 2 {sidecar_exe}", calls_exe)
                self.assertIn(f"stop -t 4 {app_exe}", calls_exe)
            finally:
                if proc_exe.poll() is None:
                    proc_exe.kill()
                cg.signal_stop_event(sidecar_exe)

            # 2) Python 回退模式：psutil 检查通过，但 guard_watch.py 启动即退出 -> 返回 6 并停容器
            (cdir / "guard_watch.py").write_text("import sys\nsys.exit(1)\n", encoding="utf-8")
            sidecar_py = f"ws-b1-py-eg-{uuid4().hex[:8]}"
            app_py = f"ws-b1-py-app-{uuid4().hex[:8]}"
            docker_log.write_text("", encoding="utf-8")
            env_py = dict(env)
            env_py["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env["PATH"]
            p_py = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                    "-File", str(cdir / "start-container.ps1"),
                    "-DataDir", str(data_dir), "-EgressContainer", sidecar_py, "-AppContainer", app_py,
                    "-GuardMode", "Python", "-SkipHealthCheck",
                ],
                capture_output=True, text=True, timeout=25, env=env_py,
            )
            self.assertEqual(p_py.returncode, 6, p_py.stdout + p_py.stderr)
            self.assertIn("not running at the end of startup", p_py.stdout)
            calls_py = docker_log.read_text(encoding="utf-8")
            self.assertIn(f"stop -t 2 {sidecar_py}", calls_py)
            self.assertIn(f"stop -t 4 {app_py}", calls_py)

    def test_l2_l4_l7_real_guard_start_stop_log_and_drain_timeout(self):
        """L-2/L-4/L-7/第6节#2#3: 真实 main.py --container-guard 接真实 start/stop（日志证 stop event 且无心跳失败）；L-2 排空/卡死返6；L-7 超时杀迟到进程。"""
        with TemporaryDirectory() as tmp:
            p = Path(tmp)
            app_dir, cdir, data_dir, docker_log, env = self._setup_start_stop_fixture(p)

            # 编译透传包装器：原样透传 start-container.ps1 给出的全部参数给真实 main.py --container-guard
            main_mutex = f"Local\\WinShield_RealE2E_{uuid4().hex}"
            log_dir = p / "real_guard_logs"
            shim_cs = (
                "using System; using System.Collections.Generic; using System.Diagnostics;\n"
                "public class RealGuardShim {\n"
                "  private static string Q(string s) { return \"\\\"\" + s.Replace(\"\\\"\", \"\\\\\\\"\") + \"\\\"\"; }\n"
                "  public static int Main(string[] args) {\n"
                "    var list = new List<string>();\n"
                f"    list.Add(Q(@\"{REPO_ROOT / 'main.py'}\"));\n"
                "    foreach (var a in args) list.Add(Q(a));\n"
                f"    list.Add(\"--mutex-name\"); list.Add(Q(@\"{main_mutex}\"));\n"
                f"    list.Add(\"--log-dir\"); list.Add(Q(@\"{log_dir}\"));\n"
                f"    var psi = new ProcessStartInfo(@\"{sys.executable}\", string.Join(\" \", list));\n"
                "    psi.UseShellExecute = false;\n"
                "    psi.CreateNoWindow = true;\n"
                f"    psi.WorkingDirectory = @\"{REPO_ROOT}\";\n"
                "    var proc = Process.Start(psi);\n"
                "    proc.WaitForExit();\n"
                "    return proc.ExitCode;\n"
                "  }\n"
                "}\n"
            )
            _compile_cs(app_dir, "WinShield", shim_cs)

            sidecar = f"ws-e2e-eg-{uuid4().hex[:8]}"
            app_name = f"ws-e2e-app-{uuid4().hex[:8]}"
            main_holder = GlobalSingleInstanceMutex(main_mutex)
            try:
                # 1) 真实 start-container.ps1 启动真实 main.py --container-guard
                p_start = subprocess.run(
                    [
                        "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-File", str(cdir / "start-container.ps1"),
                        "-DataDir", str(data_dir), "-EgressContainer", sidecar, "-AppContainer", app_name,
                        "-SkipHealthCheck",
                    ],
                    capture_output=True, text=True, timeout=25, env=env,
                )
                self.assertEqual(p_start.returncode, 0, p_start.stdout + p_start.stderr)
                self.assertTrue(_wait_mutex(cg.guard_mutex_name(sidecar), True, timeout=4.0))

                # 2) L-2 正向：再次 start 先排空旧守护再拉起新守护，返回 0
                p_restart = subprocess.run(
                    [
                        "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-File", str(cdir / "start-container.ps1"),
                        "-DataDir", str(data_dir), "-EgressContainer", sidecar, "-AppContainer", app_name,
                        "-SkipHealthCheck",
                    ],
                    capture_output=True, text=True, timeout=25, env=env,
                )
                self.assertEqual(p_restart.returncode, 0, p_restart.stdout + p_restart.stderr)
                self.assertTrue(_wait_mutex(cg.guard_mutex_name(sidecar), True, timeout=4.0))

                # 3) L-4 + 第6节#3：真实 stop-container.ps1 走停止事件路径，日志含 stop event 且不含心跳失败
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
                log_text = (log_dir / "container-guard.log").read_text(encoding="utf-8")
                self.assertIn("stop event", log_text)
                self.assertNotIn("heartbeat docker exec failed", log_text)
            finally:
                cg.signal_stop_event(sidecar)
                _wait_mutex(cg.guard_mutex_name(sidecar), False, timeout=4.0)
                time.sleep(0.2)
                main_holder.release()

            # 4) L-2 负面：旧守护卡死不释放互斥体 -> start 在 docker start 之前超时返回 6
            stuck_sidecar = f"ws-l2-stuck-{uuid4().hex[:8]}"
            stuck_app = f"ws-l2-app-{uuid4().hex[:8]}"
            stuck_holder = GlobalSingleInstanceMutex(cg.guard_mutex_name(stuck_sidecar))
            try:
                docker_log.write_text("", encoding="utf-8")
                p_stuck = subprocess.run(
                    [
                        "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-File", str(cdir / "start-container.ps1"),
                        "-DataDir", str(data_dir), "-EgressContainer", stuck_sidecar, "-AppContainer", stuck_app,
                        "-GuardDrainTimeoutSeconds", "2", "-SkipHealthCheck",
                    ],
                    capture_output=True, text=True, timeout=20, env=env,
                )
                self.assertEqual(p_stuck.returncode, 6, p_stuck.stdout + p_stuck.stderr)
                self.assertNotIn(f"start {stuck_sidecar}", docker_log.read_text(encoding="utf-8"))
            finally:
                stuck_holder.release()

            # 5) L-7：迟到/挂起的守护在超时内未持互斥体 -> start 返回 6、停容器并强杀迟到进程
            slow_pid_file = p / "slow_guard_pid.txt"
            slow_guard_cs = (
                "using System; using System.Diagnostics; using System.IO; using System.Threading;\n"
                "public class SlowGuard {\n"
                "  public static int Main(string[] args) {\n"
                f"    File.WriteAllText(@\"{slow_pid_file}\", Process.GetCurrentProcess().Id.ToString());\n"
                "    Thread.Sleep(30000);\n"
                "    return 0;\n"
                "  }\n"
                "}\n"
            )
            slow_exe = _compile_cs(p, "SlowGuard", slow_guard_cs)
            slow_sidecar = f"ws-l7-eg-{uuid4().hex[:8]}"
            slow_app = f"ws-l7-app-{uuid4().hex[:8]}"
            docker_log.write_text("", encoding="utf-8")
            p_slow = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                    "-File", str(cdir / "start-container.ps1"),
                    "-DataDir", str(data_dir), "-EgressContainer", slow_sidecar, "-AppContainer", slow_app,
                    "-GuardExe", str(slow_exe), "-GuardStartupTimeoutSeconds", "2", "-SkipHealthCheck",
                ],
                capture_output=True, text=True, timeout=20, env=env,
            )
            self.assertEqual(p_slow.returncode, 6, p_slow.stdout + p_slow.stderr)
            self.assertTrue(slow_pid_file.is_file())
            slow_pid = int(slow_pid_file.read_text(encoding="ascii").strip())
            time.sleep(0.2)
            self.assertFalse(psutil.pid_exists(slow_pid), f"L-7: late guard PID {slow_pid} must be terminated on timeout")
            slow_calls = docker_log.read_text(encoding="utf-8")
            self.assertIn(f"stop -t 2 {slow_sidecar}", slow_calls)
            self.assertIn(f"stop -t 4 {slow_app}", slow_calls)

    def test_c1_frozen_panel_passes_guard_exe_and_c2_iss_and_l1_guards(self):
        """C-1 冻结态路径与显式 -GuardExe；C-2 安装/卸载前停容器守护；L-1 弹窗前释放互斥体与启动落盘清 armed_since。"""
        # C-1a: resolve_container_asset 在冻结态优先选 {app}\container，而非 {app}\assets\container
        with TemporaryDirectory() as tmp:
            fake_app = Path(tmp) / "app"
            (fake_app / "container").mkdir(parents=True)
            (fake_app / "assets" / "container").mkdir(parents=True)
            (fake_app / "container" / "start-container.ps1").write_text("# app container", encoding="utf-8")
            (fake_app / "assets" / "container" / "start-container.ps1").write_text("# assets container", encoding="utf-8")
            fake_exe = fake_app / "WinShield.exe"
            fake_exe.write_bytes(b"stub")
            with (
                patch.object(sys, "frozen", True, create=True),
                patch.object(sys, "executable", str(fake_exe)),
            ):
                resolved = resolve_container_asset("start-container.ps1")
                self.assertEqual(resolved, fake_app / "container" / "start-container.ps1")

        # C-1b: IsolationPanel._run_container_script 冻结态显式传 -GuardExe <sys.executable>
        code = (
            "import sys\n"
            "from pathlib import Path\n"
            "from tempfile import TemporaryDirectory\n"
            "from unittest.mock import patch, MagicMock\n"
            "from PySide6.QtWidgets import QApplication\n"
            "from winshield.ui.isolation_panel import IsolationPanel\n"
            "app = QApplication([])\n"
            "with TemporaryDirectory() as tmp:\n"
            "    fake_app = Path(tmp) / 'app'\n"
            "    (fake_app / 'container').mkdir(parents=True)\n"
            "    (fake_app / 'container' / 'start-container.ps1').write_text('# stub', encoding='utf-8')\n"
            "    fake_exe = fake_app / 'WinShield.exe'\n"
            "    fake_exe.write_bytes(b'stub')\n"
            "    panel = IsolationPanel(Path(tmp) / 'data')\n"
            "    captured = {}\n"
            "    class FakeQProc:\n"
            "        def __init__(self, parent=None): self.finished = MagicMock()\n"
            "        def setProgram(self, p): captured['prog'] = p\n"
            "        def setArguments(self, a): captured['args'] = list(a)\n"
            "        def start(self): captured['started'] = True\n"
            "        def state(self): return 0\n"
            "    with (\n"
            "        patch.object(sys, 'frozen', True, create=True),\n"
            "        patch.object(sys, 'executable', str(fake_exe)),\n"
            "        patch('winshield.ui.isolation_panel.QProcess', FakeQProc),\n"
            "    ):\n"
            "        panel._run_container_script('start-container.ps1', 'busy', pass_data_dir=True)\n"
            "    args = captured.get('args', [])\n"
            "    assert '-GuardExe' in args, args\n"
            "    assert args[args.index('-GuardExe') + 1] == str(fake_exe.resolve()), args\n"
            "    assert '-GuardMode' not in args, args\n"
            "    panel.release_on_exit()\n"
            "print('C1_PANEL_OK')\n"
        )
        p_c1 = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True, text=True, timeout=20,
            env=dict(os.environ, QT_QPA_PLATFORM="offscreen"),
            cwd=str(REPO_ROOT),
        )
        self.assertEqual(p_c1.returncode, 0, p_c1.stdout + p_c1.stderr)
        self.assertIn("C1_PANEL_OK", p_c1.stdout)

        # C-2: Inno Setup 脚本在升级 (PrepareToInstall) 和卸载 (CurUninstallStepChanged) 前均调用 StopRunningContainerGuards
        iss_text = (REPO_ROOT / "installer" / "WinShield.iss").read_text(encoding="utf-8")
        self.assertIn("procedure StopRunningContainerGuards();", iss_text)
        self.assertIn("function PrepareToInstall(var NeedsRestart: Boolean): String;", iss_text)
        self.assertIn("WINSHIELD_GUARD_MUTEX", iss_text)
        self.assertIn("WINSHIELD_GUARD_STOP_EVENT", iss_text)
        self.assertIn("stop-container.ps1", iss_text)
        self.assertGreaterEqual(iss_text.count("StopRunningContainerGuards();"), 2)

        # L-1: main.py 在 already_exists 时必须先 release() 再调用 _handle_existing_instance()
        main_src = (REPO_ROOT / "main.py").read_text(encoding="utf-8")
        idx_exists = main_src.index("if instance_mutex.already_exists:")
        idx_release = main_src.index("instance_mutex.release()", idx_exists)
        idx_handle = main_src.index("_handle_existing_instance(deploy_requested, mutex_exists=True)", idx_exists)
        self.assertLess(idx_release, idx_handle)

        # L-1 关联：main_window.py 启动发现遗留 armed_since 时必须落盘清空
        mw_src = (REPO_ROOT / "winshield" / "ui" / "main_window.py").read_text(encoding="utf-8")
        self.assertIn('if self._guard_stats.get("armed_since"):', mw_src)
        self.assertIn("save_guard_stats(self._guard_stats)", mw_src)

    def test_n1_unguarded_window_stops_containers_and_n2_explicit_datadir_no_fallback(self):
        """N-1: 容器运行中再点启动且中途 docker 出错必须停双容器（早于排空的错误不动容器；退出 11 遇死守护也停容器）；N-2/L-5: 显式 -DataDir 缺 stats 必返 4 不回退旧目录。"""
        with TemporaryDirectory() as tmp:
            p = Path(tmp)
            start_src = resolve_container_asset("start-container.ps1")
            common_src = resolve_container_asset("container-common.ps1")
            seccomp_src = resolve_container_asset("seccomp.json")
            assert start_src and common_src and seccomp_src
            seccomp_sha = hashlib.sha256(seccomp_src.read_bytes()).hexdigest()

            app_dir = p / "app"
            cdir = app_dir / "container"
            cdir.mkdir(parents=True)
            for src_file in (start_src, common_src, seccomp_src):
                shutil.copy2(src_file, cdir / src_file.name)

            data_dir = p / "data"
            (data_dir / "container").mkdir(parents=True)
            (data_dir / "guard_stats.json").write_text('{"armed_since": 1700000000}', encoding="utf-8")
            valid_key = seal(b"N1TestKeyringPass")
            (data_dir / "container" / "keyring.dpapi").write_text(valid_key, encoding="ascii")

            fake_bin = p / "bin"
            fake_bin.mkdir()
            docker_log = p / "docker.log"
            mode_file = p / "docker_mode.txt"
            mode_file.write_text("normal", encoding="ascii")

            fake_docker_cs = (
                "using System; using System.IO;\n"
                "public class FakeDockerN1 {\n"
                "  public static int Main(string[] args) {\n"
                "    string joined = string.Join(\" \", args);\n"
                f"    File.AppendAllText(@\"{docker_log}\", joined + \"\\n\");\n"
                f"    string mode = File.ReadAllText(@\"{mode_file}\").Trim();\n"
                "    if (args.Length > 0 && args[0] == \"info\") { Console.WriteLine(\"linux\"); return 0; }\n"
                "    if (args.Length > 0 && args[0] == \"ps\") { Console.WriteLine(\"ok\"); return 0; }\n"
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
                "      if (joined.Contains(\"iptables -F OUTPUT\")) {\n"
                "        if (mode == \"fail_iptables\") { Console.Error.WriteLine(\"iptables boom\"); return 1; }\n"
                "        return 0;\n"
                "      }\n"
                "      if (joined.Contains(\"cat >\")) { using (var ms = new MemoryStream()) Console.OpenStandardInput().CopyTo(ms); return 0; }\n"
                "      if (joined.Contains(\"test -f /run/winshield-p0-login/keyring-ready\")) {\n"
                "        return (mode == \"unhealthy_exit11\") ? 1 : 0;\n"
                "      }\n"
                "      if (joined.Contains(\"/bin/sh\") && joined.Contains(\"-i\")) {\n"
                "        using (var ms = new MemoryStream()) Console.OpenStandardInput().CopyTo(ms);\n"
                "        Console.WriteLine(\"CLAUDE_MAIN=1\\nMAIN_PID=777\\nMAIN_START=7777\\nNO_SANDBOX_HITS=0\\nX11_SOCKETS=1\");\n"
                "        return 0;\n"
                "      }\n"
                "    }\n"
                "    return 0;\n"
                "  }\n"
                "}\n"
            )
            _compile_cs(fake_bin, "docker", fake_docker_cs)

            guard_pid_file = p / "n1_guard_pid.txt"
            stub_guard_cs = (
                "using System; using System.Diagnostics; using System.IO; using System.Threading;\n"
                "public class StubGuardN1 {\n"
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
                "      ev.WaitOne(30000);\n"
                "    }\n"
                "    return 0;\n"
                "  }\n"
                "}\n"
            )
            _compile_cs(app_dir, "WinShield", stub_guard_cs)

            env = dict(os.environ)
            env["PATH"] = str(fake_bin) + os.pathsep + env.get("PATH", "")

            sidecar = f"ws-n1-eg-{uuid4().hex[:8]}"
            app_name = f"ws-n1-app-{uuid4().hex[:8]}"

            try:
                # 1) 首次正常启动，确认旧守护就绪
                p_ok = subprocess.run(
                    [
                        "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-File", str(cdir / "start-container.ps1"),
                        "-DataDir", str(data_dir), "-EgressContainer", sidecar, "-AppContainer", app_name,
                        "-SkipHealthCheck",
                    ],
                    capture_output=True, text=True, timeout=25, env=env,
                )
                self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
                self.assertTrue(_wait_mutex(cg.guard_mutex_name(sidecar), True, timeout=4.0))

                # 2) N-1 边界：更早的失败（损坏 keyring.dpapi 返 13）绝不排空旧守护，也绝不碰正在被看管的容器
                bad_data = p / "bad_data"
                (bad_data / "container").mkdir(parents=True)
                (bad_data / "guard_stats.json").write_text('{"armed_since": 1700000000}', encoding="utf-8")
                (bad_data / "container" / "keyring.dpapi").write_text("NOT-VALID-DPAPI", encoding="ascii")
                docker_log.write_text("", encoding="utf-8")
                p_early = subprocess.run(
                    [
                        "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-File", str(cdir / "start-container.ps1"),
                        "-DataDir", str(bad_data), "-EgressContainer", sidecar, "-AppContainer", app_name,
                        "-SkipHealthCheck",
                    ],
                    capture_output=True, text=True, timeout=25, env=env,
                )
                self.assertEqual(p_early.returncode, 13, p_early.stdout + p_early.stderr)
                self.assertTrue(cg.is_main_winshield_running(cg.guard_mutex_name(sidecar)))
                self.assertNotIn(f"stop -t 2 {sidecar}", docker_log.read_text(encoding="utf-8"))

                # 3) N-1 核心：容器运行中再点启动，旧守护已排空后中途 docker(iptables) 失败 -> 返回 1 且停双容器
                mode_file.write_text("fail_iptables", encoding="ascii")
                docker_log.write_text("", encoding="utf-8")
                p_fail = subprocess.run(
                    [
                        "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-File", str(cdir / "start-container.ps1"),
                        "-DataDir", str(data_dir), "-EgressContainer", sidecar, "-AppContainer", app_name,
                        "-SkipHealthCheck",
                    ],
                    capture_output=True, text=True, timeout=25, env=env,
                )
                self.assertNotEqual(p_fail.returncode, 0, p_fail.stdout + p_fail.stderr)
                self.assertFalse(cg.is_main_winshield_running(cg.guard_mutex_name(sidecar)))
                fail_calls = docker_log.read_text(encoding="utf-8")
                self.assertIn(f"stop -t 2 {sidecar}", fail_calls)
                self.assertIn(f"stop -t 4 {app_name}", fail_calls)

                # 4) N-1 同类老问题：健康检查失败返 11 时若守护已死，也必须停双容器
                mode_file.write_text("unhealthy_exit11", encoding="ascii")
                docker_log.write_text("", encoding="utf-8")
                proc_11 = subprocess.Popen(
                    [
                        "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-File", str(cdir / "start-container.ps1"),
                        "-DataDir", str(data_dir), "-EgressContainer", sidecar, "-AppContainer", app_name,
                        "-HealthTimeoutSeconds", "5", "-StableSeconds", "2",
                    ],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
                )
                try:
                    self.assertTrue(_wait_mutex(cg.guard_mutex_name(sidecar), True, timeout=8.0))
                    # 等待 start-container.ps1 真正进入健康检查循环后再强杀守护，避免竞态
                    hc_deadline = time.monotonic() + 10.0
                    while time.monotonic() < hc_deadline:
                        if "keyring-ready" in docker_log.read_text(encoding="utf-8"):
                            break
                        time.sleep(0.1)
                    self.assertIn("keyring-ready", docker_log.read_text(encoding="utf-8"))
                    gpid = int(guard_pid_file.read_text(encoding="ascii").strip())
                    psutil.Process(gpid).kill()
                    self.assertTrue(_wait_mutex(cg.guard_mutex_name(sidecar), False, timeout=4.0))
                    out11, err11 = proc_11.communicate(timeout=25)
                    self.assertEqual(proc_11.returncode, 11, out11 + err11)
                    self.assertIn("guard is not running when startup health check failed", out11)
                    calls11 = docker_log.read_text(encoding="utf-8")
                    self.assertIn(f"stop -t 2 {sidecar}", calls11)
                    self.assertIn(f"stop -t 4 {app_name}", calls11)
                finally:
                    if proc_11.poll() is None:
                        proc_11.kill()

                # 5) N-2 / L-5 另一半：显式 -DataDir 缺 guard_stats.json 时，即使 LOCALAPPDATA 存在已布防旧文件也必返 4
                fake_local = p / "fake_localappdata"
                for rel in ("WinShield\\data", "Programs\\WinShield\\data"):
                    d = fake_local / rel
                    d.mkdir(parents=True)
                    (d / "guard_stats.json").write_text('{"armed_since": 1700000000}', encoding="utf-8")
                empty_data = p / "empty_data_n2"
                empty_data.mkdir()
                env_n2 = dict(env)
                env_n2["LOCALAPPDATA"] = str(fake_local)
                p_n2 = subprocess.run(
                    [
                        "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-File", str(cdir / "start-container.ps1"),
                        "-DataDir", str(empty_data), "-EgressContainer", sidecar, "-AppContainer", app_name,
                        "-SkipHealthCheck",
                    ],
                    capture_output=True, text=True, timeout=20, env=env_n2,
                )
                self.assertEqual(p_n2.returncode, 4, p_n2.stdout + p_n2.stderr)
                self.assertIn("not found", p_n2.stdout)
            finally:
                cg.signal_stop_event(sidecar)
                _wait_mutex(cg.guard_mutex_name(sidecar), False, timeout=4.0)
                time.sleep(0.2)

    def test_frozen_guard_stats_path_matches_data_dir_and_container_start_gate(self):
        """实机回归：冻结态下 guard_stats_path() 必须与 get_data_dir()/IsolationPanel(-DataDir) 一致，原子写盘，失败重试，且迁移旧安装目录累计统计但不继承旧 armed_since。"""
        with TemporaryDirectory() as tmp:
            p = Path(tmp)
            fake_local = p / "localappdata"
            fake_local.mkdir()
            legacy_stats = p / "legacy_install" / "data" / "guard_stats.json"
            legacy_stats.parent.mkdir(parents=True)
            legacy_stats.write_text(
                json.dumps({
                    "armed_seconds": 321.0,
                    "trip_count": 2,
                    "drift_count": 1,
                    "armed_since": 1700000000.0,
                }),
                encoding="utf-8",
            )

            # 1) 冻结态路径一致 + 旧目录累计统计迁移（绝不继承旧 armed_since）+ 原子落盘 + MainWindow 布防/撤防 + 写盘失败自动重试
            qt_code = (
                "import json, os, sys\n"
                "from pathlib import Path\n"
                "from unittest.mock import patch\n"
                "from PySide6.QtWidgets import QApplication\n"
                "from winshield.guards.claude_guard import GuardStatus\n"
                "from winshield.ui import theme\n"
                "from winshield.ui.main_window import MainWindow\n"
                "from winshield.utils import get_data_dir\n"
                "app = QApplication([])\n"
                f"fake_local = Path({str(fake_local)!r})\n"
                f"legacy_stats = Path({str(legacy_stats)!r})\n"
                "with (\n"
                "    patch.object(sys, 'frozen', True, create=True),\n"
                "    patch.dict(os.environ, {'LOCALAPPDATA': str(fake_local)}, clear=False),\n"
                "    patch.object(theme, '_legacy_frozen_guard_stats_path', return_value=legacy_stats),\n"
                "):\n"
                "    expected = fake_local / 'WinShield' / 'data' / 'guard_stats.json'\n"
                "    assert get_data_dir() == expected.parent, (get_data_dir(), expected.parent)\n"
                "    assert theme.guard_stats_path() == expected, (theme.guard_stats_path(), expected)\n"
                "    migrated = theme.load_guard_stats()\n"
                "    assert migrated['armed_seconds'] == 321.0, migrated\n"
                "    assert migrated['trip_count'] == 2 and migrated['drift_count'] == 1, migrated\n"
                "    assert migrated['armed_since'] is None, migrated\n"
                "    theme.clear_legacy_frozen_armed_since()\n"
                "    legacy_after = json.loads(legacy_stats.read_text(encoding='utf-8'))\n"
                "    assert legacy_after['armed_since'] is None and legacy_after['armed_seconds'] == 321.0, legacy_after\n"
                "    win = MainWindow(smoke=True)\n"
                "    assert win.claude_page.isolation_panel.data_dir == expected.parent\n"
                "    # 模拟首次布防写盘短暂失败后，下一次状态刷新自动补写\n"
                "    with patch('winshield.ui.main_window.save_guard_stats', return_value=False):\n"
                "        win._on_claude_status(GuardStatus(armed=True, ready=True))\n"
                "    assert not expected.exists()\n"
                "    win._on_claude_status(GuardStatus(armed=True, ready=True))\n"
                "    assert expected.is_file(), 'guard_stats.json must be written to get_data_dir()'\n"
                "    written = json.loads(expected.read_text(encoding='utf-8'))\n"
                "    assert written.get('armed_since'), written\n"
                "    # 确认原子写入不遗留 .tmp 临时文件\n"
                "    assert not list(expected.parent.glob('*.tmp'))\n"
                "    # 撤防必须清空同一文件里的 armed_since\n"
                "    win._on_claude_status(GuardStatus(armed=False, ready=True))\n"
                "    disarmed = json.loads(expected.read_text(encoding='utf-8'))\n"
                "    assert disarmed.get('armed_since') is None, disarmed\n"
                "    # 重新布防，留给下游 start-container.ps1 门禁端到端核对\n"
                "    win._on_claude_status(GuardStatus(armed=True, ready=True))\n"
                "    win.close()\n"
                "print('FROZEN_STATS_SYNC_OK')\n"
            )
            p_qt = subprocess.run(
                [sys.executable, "-c", qt_code],
                capture_output=True, text=True, timeout=30,
                env=dict(os.environ, QT_QPA_PLATFORM="offscreen"),
                cwd=str(REPO_ROOT),
            )
            self.assertEqual(p_qt.returncode, 0, p_qt.stdout + p_qt.stderr)
            self.assertIn("FROZEN_STATS_SYNC_OK", p_qt.stdout)

            # 2) 端到端：用上述 MainWindow 写入的 get_data_dir() 传给真实 start-container.ps1 -DataDir，
            #    必须通过布防门禁（不返回 4）并正常拉起容器与守护
            app_dir, cdir, _, docker_log, env = self._setup_start_stop_fixture(p)
            frozen_data_dir = fake_local / "WinShield" / "data"
            (frozen_data_dir / "container").mkdir(parents=True, exist_ok=True)
            (frozen_data_dir / "container" / "keyring.dpapi").write_text(
                seal(b"FrozenGateKeyringPass"), encoding="ascii"
            )
            stub_guard_cs = (
                "using System; using System.Threading;\n"
                "public class StubGuardSync {\n"
                "  public static int Main(string[] args) {\n"
                "    string sidecar = \"\";\n"
                "    for (int i = 0; i < args.Length - 1; i++) {\n"
                "      if (args[i] == \"--sidecar\") sidecar = args[i + 1];\n"
                "    }\n"
                "    bool created;\n"
                "    using (var m = new Mutex(false, @\"Local\\WinShield-ContainerGuard-\" + sidecar, out created))\n"
                "    using (var ev = new EventWaitHandle(false, EventResetMode.ManualReset, @\"Local\\WinShield-ContainerGuard-Stop-\" + sidecar)) {\n"
                "      if (!created) return 3;\n"
                "      ev.WaitOne(20000);\n"
                "    }\n"
                "    return 0;\n"
                "  }\n"
                "}\n"
            )
            _compile_cs(app_dir, "WinShield", stub_guard_cs)
            sidecar = f"ws-sync-eg-{uuid4().hex[:8]}"
            app_name = f"ws-sync-app-{uuid4().hex[:8]}"
            env_sync = dict(env)
            env_sync["LOCALAPPDATA"] = str(fake_local)
            try:
                p_start = subprocess.run(
                    [
                        "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-File", str(cdir / "start-container.ps1"),
                        "-DataDir", str(frozen_data_dir),
                        "-EgressContainer", sidecar, "-AppContainer", app_name,
                        "-SkipHealthCheck",
                    ],
                    capture_output=True, text=True, timeout=25, env=env_sync,
                )
                self.assertEqual(p_start.returncode, 0, p_start.stdout + p_start.stderr)
                self.assertTrue(_wait_mutex(cg.guard_mutex_name(sidecar), True, timeout=4.0))
            finally:
                cg.signal_stop_event(sidecar)
                _wait_mutex(cg.guard_mutex_name(sidecar), False, timeout=4.0)
                time.sleep(0.2)


if __name__ == "__main__":
    unittest.main()
