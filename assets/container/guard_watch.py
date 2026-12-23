"""Refresh the isolated login relay lease while the local WinShield guard is armed.

Bundled inside {app}\\container\\guard_watch.py (container-unwritable).
No hardcoded drive paths; stats file path is passed via --stats-path or resolved from LOCALAPPDATA.
"""
from __future__ import annotations

import argparse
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


def _is_winshield_running() -> bool:
    if psutil is None:
        return True
    try:
        for proc in psutil.process_iter(["name", "cmdline"]):
            name = (proc.info.get("name") or "").lower()
            if name == "winshield.exe":
                return True
            if name in ("python.exe", "pythonw.exe"):
                for arg in proc.info.get("cmdline") or ():
                    cleaned = str(arg).strip('"')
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
    try:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        return subprocess.run(
            [docker_bin, *args],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=flags,
            timeout=6,
        ).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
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
