"""单实例全局互斥锁、跨版本实例核对与已安装版本检测。"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import sys
import time
from typing import Mapping, Optional

import psutil

from winshield import __version__

SINGLE_INSTANCE_MUTEX = r"Local\WinShield_SingleInstance_Mutex_v1"
_ERROR_ALREADY_EXISTS = 183
_ALLOWED_INSTANCE_EXES = {"winshield.exe", "python.exe", "pythonw.exe"}


class GlobalSingleInstanceMutex:
    """源码版与冻结安装版共用的 Windows 命名互斥锁。"""

    def __init__(self, name: str = SINGLE_INSTANCE_MUTEX) -> None:
        self.name = name
        self._handle: Optional[int] = None
        self.already_exists: bool = False
        if sys.platform == "win32":
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
            kernel32.CreateMutexW.restype = wintypes.HANDLE
            handle = kernel32.CreateMutexW(None, False, name)
            err = ctypes.get_last_error()
            if handle:
                self._handle = int(handle)
                self.already_exists = err == _ERROR_ALREADY_EXISTS

    def release(self) -> None:
        if self._handle and sys.platform == "win32":
            try:
                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
                kernel32.CloseHandle(wintypes.HANDLE(self._handle))
            except Exception:
                pass
            self._handle = None


def current_instance_path() -> str:
    """返回用于身份核对的规范化程序路径（冻结版为 exe，源码版为 main.py）。"""
    if getattr(sys, "frozen", False):
        return str(Path(sys.executable).resolve())
    main_file = Path(__file__).resolve().parent.parent / "main.py"
    return str(main_file.resolve())


def current_instance_info() -> dict:
    return {
        "pid": os.getpid(),
        "version": __version__,
        "executable": current_instance_path(),
        "frozen": bool(getattr(sys, "frozen", False)),
    }


def _norm_path(path: object) -> str:
    text = str(path or "").strip()
    if not text:
        return ""
    try:
        return os.path.normcase(str(Path(text).resolve()))
    except OSError:
        return os.path.normcase(text)


def instances_match(current: Mapping[str, object], existing: Mapping[str, object]) -> bool:
    """仅当版本与程序路径均一致时视为同一实例；旧版无回包或任一字段不一致返回 False。"""
    cur_ver = str(current.get("version") or "").strip()
    ext_ver = str(existing.get("version") or "").strip()
    cur_exe = _norm_path(current.get("executable"))
    ext_exe = _norm_path(existing.get("executable"))
    if not cur_ver or not ext_ver or not cur_exe or not ext_exe:
        return False
    return cur_ver == ext_ver and cur_exe == ext_exe


def default_installed_exe() -> Path:
    local = os.environ.get("LOCALAPPDATA", "")
    return Path(local) / "Programs" / "WinShield" / "WinShield.exe" if local else Path("WinShield.exe")


def detect_installed_version(installed_exe: Optional[Path] = None) -> str:
    """读取已安装 WinShield.exe 的 Windows 文件版本号；未安装或读取失败返回空串。"""
    target = installed_exe or default_installed_exe()
    if sys.platform != "win32" or not target.is_file():
        return ""
    try:
        version_dll = ctypes.WinDLL("version", use_last_error=True)
        size = version_dll.GetFileVersionInfoSizeW(str(target), None)
        if not size:
            return ""
        buf = ctypes.create_string_buffer(size)
        if not version_dll.GetFileVersionInfoW(str(target), 0, size, buf):
            return ""

        class _VSFixedFileInfo(ctypes.Structure):
            _fields_ = [
                ("dwSignature", wintypes.DWORD),
                ("dwStrucVersion", wintypes.DWORD),
                ("dwFileVersionMS", wintypes.DWORD),
                ("dwFileVersionLS", wintypes.DWORD),
                ("dwProductVersionMS", wintypes.DWORD),
                ("dwProductVersionLS", wintypes.DWORD),
                ("dwFileFlagsMask", wintypes.DWORD),
                ("dwFileFlags", wintypes.DWORD),
                ("dwFileOS", wintypes.DWORD),
                ("dwFileType", wintypes.DWORD),
                ("dwFileSubtype", wintypes.DWORD),
                ("dwFileDateMS", wintypes.DWORD),
                ("dwFileDateLS", wintypes.DWORD),
            ]

        ptr = ctypes.POINTER(_VSFixedFileInfo)()
        length = wintypes.UINT(0)
        if not version_dll.VerQueryValueW(buf, "\\", ctypes.byref(ptr), ctypes.byref(length)):
            return ""
        info = ptr.contents
        major = (info.dwFileVersionMS >> 16) & 0xFFFF
        minor = info.dwFileVersionMS & 0xFFFF
        patch = (info.dwFileVersionLS >> 16) & 0xFFFF
        return f"{major}.{minor}.{patch}"
    except Exception:
        return ""


def is_winshield_process(proc: psutil.Process, *, expected_executable: str = "") -> bool:
    """严格核验目标进程确为神盾入口，防止误杀机器上无关 python/pythonw 或 PID 复用进程。"""
    try:
        name = (proc.name() or "").lower()
    except (psutil.Error, OSError):
        return False
    if name not in _ALLOWED_INSTANCE_EXES:
        return False

    expected_norm = _norm_path(expected_executable)
    if name == "winshield.exe":
        try:
            cmdline = proc.cmdline() or []
            if any(str(arg).strip('"') == "--container-guard" for arg in cmdline[1:]):
                return False
        except (psutil.Error, OSError):
            pass
        if not expected_norm:
            return True
        try:
            return _norm_path(proc.exe()) == expected_norm
        except (psutil.Error, OSError):
            return False

    # python.exe / pythonw.exe：必须核对命令行参数确为神盾入口 main.py（且排除 --container-guard 子命令）
    try:
        cmdline = proc.cmdline() or []
    except (psutil.Error, OSError):
        return False
    if not cmdline:
        return False
    if any(str(arg).strip('"') == "--container-guard" for arg in cmdline[1:]):
        return False
    if expected_norm:
        return any(_norm_path(arg.strip('"')) == expected_norm for arg in cmdline[1:])
    for arg in cmdline[1:]:
        cleaned = str(arg).strip('"')
        if cleaned.lower().endswith("main.py"):
            candidate = Path(cleaned)
            if (candidate.parent / "winshield" / "__init__.py").is_file():
                return True
    return False


def terminate_existing_pid(
    pid: int,
    timeout_sec: float = 5.0,
    *,
    expected_executable: str = "",
) -> bool:
    """安全终止经进程名与命令行双重核验确为神盾入口的旧实例 PID，防 PID 复用误杀。"""
    if not isinstance(pid, int) or pid <= 0 or pid == os.getpid():
        return False
    try:
        proc = psutil.Process(pid)
        if not is_winshield_process(proc, expected_executable=expected_executable):
            return False
        proc.terminate()
        proc.wait(timeout=max(0.5, timeout_sec))
        return True
    except psutil.NoSuchProcess:
        return True
    except psutil.TimeoutExpired:
        try:
            proc.kill()
            proc.wait(timeout=2.0)
            return True
        except Exception:
            return False
    except Exception:
        return False


def wait_pid_exit(pid: int, timeout_sec: float = 4.0) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return True
    deadline = time.monotonic() + max(0.2, timeout_sec)
    while time.monotonic() < deadline:
        if not psutil.pid_exists(pid):
            return True
        time.sleep(0.15)
    return not psutil.pid_exists(pid)


def find_winshield_pids(*, exclude_pid: Optional[int] = None) -> list[int]:
    """扫描系统进程，使用 is_winshield_process 精准找出除自身外的所有神盾旧实例 PID（覆盖 v1.2.5 及更早无回包旧版）。"""
    skip = os.getpid() if exclude_pid is None else exclude_pid
    found: list[int] = []
    try:
        for proc in psutil.process_iter():
            pid = getattr(proc, "pid", 0)
            if not pid or pid == skip:
                continue
            if is_winshield_process(proc):
                found.append(int(pid))
    except (psutil.Error, OSError):
        pass
    return found


def parse_restart_from_pid(argv: list[str]) -> int:
    """解析启动参数中的 --restart-from <PID>（N8），非法或缺失返回 0。"""
    for idx, arg in enumerate(argv):
        if arg == "--restart-from" and idx + 1 < len(argv):
            try:
                val = int(argv[idx + 1])
                return val if val > 0 and val != os.getpid() else 0
            except ValueError:
                return 0
        if arg.startswith("--restart-from="):
            try:
                val = int(arg.split("=", 1)[1])
                return val if val > 0 and val != os.getpid() else 0
            except ValueError:
                return 0
    return 0


def wait_and_close_restart_parent(pid: int, timeout_sec: float = 4.0) -> bool:
    """N8：重启新进程先等待旧进程自然退出，超时则核实身份后温和终止。"""
    if not isinstance(pid, int) or pid <= 0 or pid == os.getpid():
        return True
    if wait_pid_exit(pid, timeout_sec=timeout_sec):
        return True
    return terminate_existing_pid(pid, timeout_sec=4.0)
