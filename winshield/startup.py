"""开机整套拉起：神盾启动时确保 Clash Verge 已运行（未运行则拉起）。

只负责把 Clash 拉起来，不改其配置/模式；出口核验与布防仍由护盾复检完成。
所有外部依赖可注入，便于单测。
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Callable, Optional

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


def _running_exe(process_iter=None) -> Optional[Path]:
    import psutil
    iterator = process_iter or (lambda attrs: psutil.process_iter(attrs))
    for process in iterator(["name", "exe"]):
        try:
            info = process.info
        except Exception:
            continue
        if (info.get("name") or "").casefold() == "clash-verge.exe" and info.get("exe"):
            return Path(info["exe"])
    return None


def find_clash_verge(environ=None, process_iter=None) -> Optional[Path]:
    running = _running_exe(process_iter)
    if running:
        return running
    env = os.environ if environ is None else environ
    try:
        import winreg
        location = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Clash Verge"
        for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
            for flags in (0, winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
                try:
                    with winreg.OpenKey(root, location, 0, winreg.KEY_READ | flags) as key:
                        try:
                            folder = winreg.QueryValueEx(key, "InstallLocation")[0]
                        except FileNotFoundError:
                            folder = winreg.QueryValueEx(key, "")[0]
                        folder = Path(os.path.expandvars(str(folder).strip('"')))
                        exe = folder / "clash-verge.exe" if folder.suffix.lower() != ".exe" else folder
                        if exe.is_file():
                            return exe
                except (OSError, TypeError):
                    continue
    except ImportError:
        pass
    for name in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA", "APPDATA"):
        if not env.get(name):
            continue
        root = Path(env[name])
        for folder in (root / "Clash Verge", root / "Programs" / "Clash Verge",
                       root / "Programs" / "clash-verge", root / "clash-verge"):
            if (exe := folder / "clash-verge.exe").is_file():
                return exe
    return None


def ensure_clash_running(*, enabled: bool = True, popen: Optional[Callable] = None,
                         finder: Optional[Callable] = None,
                         is_running: Optional[Callable] = None) -> str:
    """返回状态：disabled / already-running / launched / not-found。"""
    if not enabled:
        return "disabled"
    running = is_running() if is_running else _running_exe() is not None
    if running:
        return "already-running"
    exe = finder() if finder else find_clash_verge()
    if not exe:
        return "not-found"
    launch = popen or subprocess.Popen
    launch([str(exe)], cwd=str(Path(exe).parent), creationflags=CREATE_NO_WINDOW,
           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return "launched"
