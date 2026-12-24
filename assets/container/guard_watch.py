"""Refresh the isolated login relay lease while the local WinShield guard is armed.

Bundled inside {app}\\container\\guard_watch.py (container-unwritable).
No hardcoded drive paths; stats file path is passed via --stats-path or resolved from LOCALAPPDATA.
"""
from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

_MAIN_MUTEX = r"Local\WinShield_SingleInstance_Mutex_v1"
_SYNCHRONIZE = 0x00100000


def _resolve_docker() -> str:
    found = shutil.which("docker")
    if found:
        return found
    prog = os.environ.get("ProgramFiles", "")
    if prog:
        candidate = Path(prog) / "Docker" / "Docker" / "resources" / "bin" / "docker.exe"
        if candidate.is_file():
            return str(candidate)
    return "docker"


def _resolve_stats_path(explicit: str = "") -> Path | None:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    local = os.environ.get("LOCALAPPDATA", "")
    if local:
        candidates.append(Path(local) / "WinShield" / "data" / "guard_stats.json")
        candidates.append(Path(local) / "Programs" / "WinShield" / "data" / "guard_stats.json")
    for path in candidates:
        if path.is_file():
            return path
    return None


def _is_main_mutex_alive(mutex_name: str = _MAIN_MUTEX) -> bool:
    if sys.platform != "win32":
        return False
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenMutexW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
        k32.OpenMutexW.restype = wintypes.HANDLE
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        handle = k32.OpenMutexW(_SYNCHRONIZE, False, mutex_name)
        if handle:
            k32.CloseHandle(wintypes.HANDLE(handle))
            return True
        return False
    except Exception:
        return False


def _is_winshield_running() -> bool:
    # A8 + A9: Prefer main named mutex; never fail-open when psutil is missing; ignore --container-guard helpers.
    if _is_main_mutex_alive():
        return True
    if psutil is None:
        return False
    my_pid = os.getpid()
    try:
        for proc in psutil.process_iter(["pid", "name", "cmdline"]):
            if proc.info.get("pid") == my_pid:
                continue
            name = (proc.info.get("name") or "").lower()
            cmdline = [str(arg).strip('"') for arg in (proc.info.get("cmdline") or ())]
            if any(arg == "--container-guard" for arg in cmdline[1:]):
                continue
            if name == "winshield.exe":
                return True
            if name in ("python.exe", "pythonw.exe"):
                for cleaned in cmdline[1:]:
                    if cleaned.lower().endswith("main.py"):
                        candidate = Path(cleaned)
                        if (candidate.parent / "winshield" / "__init__.py").is_file():
                            return True
    except (OSError, ValueError, psutil.Error):
        return False
    return False


def is_guard_armed(stats_path_arg: str = "") -> bool:
    try:
        stats = _resolve_stats_path(stats_path_arg)
        if stats is None:
            return False
        state = json.loads(stats.read_text(encoding="utf-8-sig"))
        if not state.get("armed_since"):
            return False
        return _is_winshield_running()
    except (OSError, ValueError):
        return False


def _docker_call(docker_bin: str, *args: str) -> bool:
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = None
    try:
        proc = subprocess.Popen(
            [docker_bin, *args],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=flags,
        )
        return proc.wait(timeout=6) == 0
    except subprocess.TimeoutExpired:
        if proc is not None:
            try:
                proc.kill()
            except Exception:
                pass
            try:
                proc.wait(timeout=3)
            except Exception:
                pass
        return False
    except OSError:
        return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="WinShield container heartbeat watcher")
    parser.add_argument("sidecar", help="Egress sidecar container name")
    parser.add_argument("app", help="App container name")
    parser.add_argument("--stats-path", default="", help="Explicit path to guard_stats.json")
    args = parser.parse_args(argv)

    docker_bin = _resolve_docker()
    while is_guard_armed(args.stats_path) and _docker_call(
        docker_bin, "exec", args.sidecar, "touch", "/run/winshield-p0/guard-heartbeat"
    ):
        time.sleep(3)
    _docker_call(docker_bin, "stop", "-t", "2", args.sidecar)
    _docker_call(docker_bin, "stop", "-t", "4", args.app)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
