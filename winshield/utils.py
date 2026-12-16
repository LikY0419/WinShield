"""
Windows 底层安全调用工具集
- 无黑框子进程执行与 UTF-8 / GBK 自适应解码
- UAC 管理员权限检测与按需提权等待执行 (ShellExecuteExW)
- 敏感凭据脱敏与持久化数据目录管理
"""

from __future__ import annotations
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, List, Optional, Tuple


CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


def get_project_root() -> Path:
    return Path(__file__).resolve().parent.parent


def get_data_dir() -> Path:
    if getattr(sys, "frozen", False):
        d = Path(os.environ["LOCALAPPDATA"]) / "WinShield" / "data"
    else:
        d = get_project_root() / "data"
    d.mkdir(parents=True, exist_ok=True)
    return d


def decode_win_bytes(raw: bytes) -> str:
    if not raw:
        return ""
    for enc in ("utf-8-sig", "utf-8", "gbk", "cp936", "utf-16"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def run_cmd_safe(cmd: List[str] | str, timeout: int = 10, shell: bool = False) -> Tuple[int, str, str]:
    """静默执行命令，不弹出黑色控制台窗口，自动处理中文 Windows 编码"""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout,
            shell=shell,
            creationflags=CREATE_NO_WINDOW,
        )
        return proc.returncode, decode_win_bytes(proc.stdout), decode_win_bytes(proc.stderr)
    except subprocess.TimeoutExpired:
        return -1, "", "命令执行超时"
    except Exception as exc:
        return -1, "", str(exc)


def run_powershell_json(ps_body: str, timeout: int = 10) -> Any:
    """使用 UTF-8 编码运行 PowerShell 并解析返回的 JSON"""
    wrapped = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$ErrorActionPreference = 'SilentlyContinue'; "
        f"{ps_body}"
    )
    code, out, _ = run_cmd_safe(
        ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", wrapped],
        timeout=timeout,
    )
    text = out.strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        return None


def is_user_admin() -> bool:
    """检测当前进程是否具有 Windows 管理员权限"""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


class SHELLEXECUTEINFOW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("fMask", ctypes.c_ulong),
        ("hwnd", wintypes.HWND),
        ("lpVerb", wintypes.LPCWSTR),
        ("lpFile", wintypes.LPCWSTR),
        ("lpParameters", wintypes.LPCWSTR),
        ("lpDirectory", wintypes.LPCWSTR),
        ("nShow", ctypes.c_int),
        ("hInstApp", wintypes.HINSTANCE),
        ("lpIDList", ctypes.c_void_p),
        ("lpClass", wintypes.LPCWSTR),
        ("hkeyClass", wintypes.HKEY),
        ("dwHotKey", wintypes.DWORD),
        ("hIconOrMonitor", wintypes.HANDLE),
        ("hProcess", wintypes.HANDLE),
    ]


def run_elevated_wait(executable: str, parameters: str, timeout_ms: int = 30000) -> Tuple[bool, str]:
    """
    若当前已是管理员则直接静默执行；否则触发原生 Windows UAC 提权弹窗并等待执行完毕。
    返回 (success, message)
    """
    if is_user_admin():
        code, out, err = run_cmd_safe(f'"{executable}" {parameters}', timeout=max(5, timeout_ms // 1000))
        if code == 0:
            return True, out.strip() or "执行成功"
        return False, (err or out or f"退出码 {code}").strip()

    SEE_MASK_NOCLOSEPROCESS = 0x00000040
    SW_HIDE = 0

    sei = SHELLEXECUTEINFOW()
    sei.cbSize = ctypes.sizeof(sei)
    sei.fMask = SEE_MASK_NOCLOSEPROCESS
    sei.hwnd = None
    sei.lpVerb = "runas"
    sei.lpFile = executable
    sei.lpParameters = parameters
    sei.lpDirectory = None
    sei.nShow = SW_HIDE

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    shell = ctypes.WinDLL("shell32", use_last_error=True)
    shell.ShellExecuteExW.argtypes = [ctypes.POINTER(SHELLEXECUTEINFOW)]
    shell.ShellExecuteExW.restype = wintypes.BOOL
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    ok = shell.ShellExecuteExW(ctypes.byref(sei))
    if not ok:
        err_code = ctypes.get_last_error()
        if err_code == 1223:
            return False, "已取消 UAC 管理员授权"
        return False, f"提权启动失败 (Win32 Error {err_code})"

    if sei.hProcess:
        try:
            if kernel.WaitForSingleObject(sei.hProcess, timeout_ms) != 0:
                return False, "管理员操作尚未结束，请检查系统状态后重试"
            exit_code = wintypes.DWORD(0)
            if not kernel.GetExitCodeProcess(sei.hProcess, ctypes.byref(exit_code)):
                return False, "无法读取管理员操作结果"
            if exit_code.value == 0:
                return True, "管理员提权执行成功"
            return False, f"命令执行完成，返回状态码: {exit_code.value}"
        finally:
            kernel.CloseHandle(sei.hProcess)

    return True, "已提交管理员执行请求"


def mask_secret(secret: str, keep_head: int = 5, keep_tail: int = 3) -> str:
    """对密钥/Token 进行安全打码展示，防止界面二次泄密"""
    s = (secret or "").strip()
    if len(s) <= keep_head + keep_tail + 2:
        return s[:2] + "****" if len(s) > 2 else "****"
    return f"{s[:keep_head]}****...{s[-keep_tail:]}"


def open_windows_setting(ms_uri: str) -> None:
    """打开 Windows 系统设置页面（如 windowsdefender: 或 firewall.cpl）"""
    try:
        os.startfile(ms_uri)
    except Exception:
        pass
