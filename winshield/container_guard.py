"""WinShield frozen container heartbeat guard (P2-A).

Dispatched from ``WinShield.exe --container-guard`` before any Qt/GUI/single-instance
initialization. Eliminates host Python/psutil dependencies while strictly enforcing
fail-closed liveness detection via the main WinShield named mutex.
"""
from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import json
import logging
from logging.handlers import RotatingFileHandler
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from typing import Callable, Optional

from winshield.sync_constants import SINGLE_INSTANCE_MUTEX

GUARD_MUTEX_PREFIX = r"Local\WinShield-ContainerGuard-"
GUARD_STOP_EVENT_PREFIX = r"Local\WinShield-ContainerGuard-Stop-"

_ERROR_ALREADY_EXISTS = 183
_SYNCHRONIZE = 0x00100000
_EVENT_MODIFY_STATE = 0x0002
_WAIT_OBJECT_0 = 0x00000000
_WAIT_TIMEOUT = 0x00000102

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_BAD_ARGS = 2
EXIT_ALREADY_RUNNING = 3


def guard_mutex_name(sidecar: str) -> str:
    return f"{GUARD_MUTEX_PREFIX}{sidecar}"


def guard_stop_event_name(sidecar: str) -> str:
    return f"{GUARD_STOP_EVENT_PREFIX}{sidecar}"


def resolve_docker(which_fn: Callable[[str], Optional[str]] = shutil.which) -> str:
    """A5: PATH -> %ProgramFiles%\\Docker\\Docker\\resources\\bin\\docker.exe -> 'docker'."""
    found = which_fn("docker")
    if found:
        return found
    prog = os.environ.get("ProgramFiles", "")
    if prog:
        candidate = Path(prog) / "Docker" / "Docker" / "resources" / "bin" / "docker.exe"
        if candidate.is_file():
            return str(candidate)
    return "docker"


def resolve_stats_path(explicit: str = "") -> Optional[Path]:
    """A6 + L-5: If explicit --stats-path is provided, ONLY trust that file (no legacy fallback)."""
    if explicit:
        path = Path(explicit)
        return path if path.is_file() else None
    candidates: list[Path] = []
    local = os.environ.get("LOCALAPPDATA", "")
    if local:
        candidates.append(Path(local) / "WinShield" / "data" / "guard_stats.json")
        candidates.append(Path(local) / "Programs" / "WinShield" / "data" / "guard_stats.json")
    for path in candidates:
        if path.is_file():
            return path
    return None


def _resolve_log_path(stats_path_arg: str = "", log_dir_arg: str = "") -> Path:
    if log_dir_arg:
        return Path(log_dir_arg) / "container-guard.log"
    if stats_path_arg:
        return Path(stats_path_arg).resolve().parent / "logs" / "container-guard.log"
    local = os.environ.get("LOCALAPPDATA", "")
    if local:
        return Path(local) / "WinShield" / "data" / "logs" / "container-guard.log"
    return Path.cwd() / "logs" / "container-guard.log"


def _build_logger(log_path: Path) -> logging.Logger:
    logger = logging.getLogger(f"winshield.container_guard.{os.getpid()}.{time.monotonic_ns()}")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(
            str(log_path),
            maxBytes=1_000_000,
            backupCount=3,
            encoding="utf-8",
        )
        handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        logger.addHandler(handler)
    except Exception:
        logger.addHandler(logging.NullHandler())
    return logger


def _close_logger(logger: logging.Logger) -> None:
    for h in list(logger.handlers):
        try:
            h.flush()
            h.close()
        except Exception:
            pass
        logger.removeHandler(h)


def _kernel32():
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenMutexW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    k32.OpenMutexW.restype = wintypes.HANDLE
    k32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
    k32.CreateMutexW.restype = wintypes.HANDLE
    k32.CreateEventW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    k32.CreateEventW.restype = wintypes.HANDLE
    k32.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    k32.OpenEventW.restype = wintypes.HANDLE
    k32.SetEvent.argtypes = [wintypes.HANDLE]
    k32.SetEvent.restype = wintypes.BOOL
    k32.ResetEvent.argtypes = [wintypes.HANDLE]
    k32.ResetEvent.restype = wintypes.BOOL
    k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    k32.WaitForSingleObject.restype = wintypes.DWORD
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    return k32


def is_main_winshield_running(mutex_name: str = SINGLE_INSTANCE_MUTEX) -> bool:
    """A8 + A9: Check main WinShield process via its named mutex (fail-closed on any error).

    Because ``--container-guard`` never creates ``SINGLE_INSTANCE_MUTEX``, it can never
    misidentify itself or sibling guard processes as the main WinShield process.
    """
    if sys.platform != "win32":
        return False
    try:
        k32 = _kernel32()
        handle = k32.OpenMutexW(_SYNCHRONIZE, False, mutex_name)
        if handle:
            k32.CloseHandle(wintypes.HANDLE(handle))
            return True
        return False
    except Exception:
        return False


def signal_stop_event(sidecar: str) -> bool:
    """Signal the named stop event for a running container guard."""
    if sys.platform != "win32":
        return False
    try:
        k32 = _kernel32()
        handle = k32.OpenEventW(_EVENT_MODIFY_STATE, False, guard_stop_event_name(sidecar))
        if not handle:
            return False
        try:
            return bool(k32.SetEvent(wintypes.HANDLE(handle)))
        finally:
            k32.CloseHandle(wintypes.HANDLE(handle))
    except Exception:
        return False


def read_guard_armed_flag(stats_path_arg: str = "") -> tuple[bool, str]:
    """A6 + A7: Parse guard_stats.json with utf-8-sig and check non-empty armed_since."""
    try:
        stats = resolve_stats_path(stats_path_arg)
        if stats is None:
            return False, "guard_stats.json not found"
        state = json.loads(stats.read_text(encoding="utf-8-sig"))
        if not isinstance(state, dict):
            return False, "guard_stats.json root is not a JSON object"
        if not state.get("armed_since"):
            return False, "armed_since is empty (disarmed)"
        return True, str(stats)
    except (OSError, ValueError) as exc:
        return False, f"failed to read/parse guard_stats.json: {exc}"


def is_guard_armed(
    stats_path_arg: str = "",
    *,
    main_mutex_name: str = SINGLE_INSTANCE_MUTEX,
    main_check_fn: Optional[Callable[[], bool]] = None,
) -> tuple[bool, str]:
    """A7 + A8 + A9: Armed iff guard_stats.json has armed_since AND main WinShield mutex is alive."""
    armed_ok, reason = read_guard_armed_flag(stats_path_arg)
    if not armed_ok:
        return False, reason
    try:
        alive = main_check_fn() if main_check_fn is not None else is_main_winshield_running(main_mutex_name)
    except Exception as exc:
        return False, f"main liveness probe failed (fail-closed): {exc}"
    if not alive:
        return False, f"main WinShield mutex not found ({main_mutex_name})"
    return True, "armed"


def docker_call(
    docker_bin: str,
    *args: str,
    timeout: float = 6.0,
    logger: Optional[logging.Logger] = None,
) -> bool:
    """A2: Run docker.exe windowless, discard output, enforce timeout, and explicitly kill child on timeout."""
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc: Optional[subprocess.Popen] = None
    try:
        proc = subprocess.Popen(
            [docker_bin, *args],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=flags,
        )
        rc = proc.wait(timeout=timeout)
        return rc == 0
    except subprocess.TimeoutExpired:
        if proc is not None:
            try:
                proc.kill()
            except Exception:
                pass
            try:
                proc.wait(timeout=3.0)
            except Exception:
                pass
        if logger is not None:
            logger.warning("docker call timed out after %.1fs and child was killed: %s", timeout, " ".join(args))
        return False
    except OSError as exc:
        if logger is not None:
            logger.warning("docker call failed (%s): %s", exc, " ".join(args))
        return False


class _GuardSyncHandles:
    """Holds per-sidecar single-instance mutex and named stop event."""

    def __init__(self, sidecar: str) -> None:
        self.sidecar = sidecar
        self.mutex_name = guard_mutex_name(sidecar)
        self.stop_event_name = guard_stop_event_name(sidecar)
        self.mutex_handle: int = 0
        self.stop_event_handle: int = 0
        self.already_exists: bool = False
        self.error: str = ""

        if sys.platform != "win32":
            return
        try:
            k32 = _kernel32()
            mh = k32.CreateMutexW(None, False, self.mutex_name)
            err = ctypes.get_last_error()
            if not mh:
                self.error = f"CreateMutexW({self.mutex_name}) failed (err={err})"
                return
            self.mutex_handle = int(mh)
            if err == _ERROR_ALREADY_EXISTS:
                self.already_exists = True
                return
            eh = k32.CreateEventW(None, True, False, self.stop_event_name)
            ev_err = ctypes.get_last_error()
            if not eh:
                self.error = f"CreateEventW({self.stop_event_name}) failed (err={ev_err})"
                return
            self.stop_event_handle = int(eh)
        except Exception as exc:
            self.error = f"Win32 sync init error: {exc}"

    def is_stop_signaled(self) -> bool:
        if not self.stop_event_handle or sys.platform != "win32":
            return False
        try:
            res = _kernel32().WaitForSingleObject(wintypes.HANDLE(self.stop_event_handle), 0)
            return res == _WAIT_OBJECT_0
        except Exception:
            return False

    def wait_interval(self, interval_sec: float) -> str:
        """Sleep for interval_sec or wake immediately on stop event.

        Returns 'stop', 'timeout', or 'error'.
        """
        ms = max(1, int(round(interval_sec * 1000)))
        if not self.stop_event_handle or sys.platform != "win32":
            time.sleep(max(0.001, interval_sec))
            return "timeout"
        try:
            res = _kernel32().WaitForSingleObject(wintypes.HANDLE(self.stop_event_handle), ms)
            if res == _WAIT_OBJECT_0:
                return "stop"
            if res == _WAIT_TIMEOUT:
                return "timeout"
            return "error"
        except Exception:
            return "error"

    def close(self) -> None:
        if sys.platform != "win32":
            return
        try:
            k32 = _kernel32()
            if self.stop_event_handle:
                k32.CloseHandle(wintypes.HANDLE(self.stop_event_handle))
                self.stop_event_handle = 0
            if self.mutex_handle:
                k32.CloseHandle(wintypes.HANDLE(self.mutex_handle))
                self.mutex_handle = 0
        except Exception:
            pass


def _parse_args(argv: list[str]) -> Optional[argparse.Namespace]:
    filtered = [a for a in argv if a != "--container-guard"]
    parser = argparse.ArgumentParser(
        prog="WinShield.exe --container-guard",
        description="WinShield frozen container heartbeat guard",
        add_help=True,
    )
    parser.add_argument("--sidecar", required=True, help="Egress sidecar container name")
    parser.add_argument("--app", required=True, help="App container name")
    parser.add_argument("--stats-path", default="", help="Explicit path to guard_stats.json")
    parser.add_argument("--interval", type=float, default=3.0, help="Heartbeat interval in seconds (default: 3)")
    parser.add_argument("--docker-timeout", type=float, default=6.0, help="Docker CLI timeout in seconds (default: 6)")
    parser.add_argument("--mutex-name", default=SINGLE_INSTANCE_MUTEX, help=argparse.SUPPRESS)
    parser.add_argument("--log-dir", default="", help=argparse.SUPPRESS)
    try:
        args = parser.parse_args(filtered)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else EXIT_BAD_ARGS
        if code == 0:
            return None
        raise SystemExit(EXIT_BAD_ARGS)
    if (
        not args.sidecar.strip()
        or not args.app.strip()
        or not math.isfinite(args.interval)
        or not math.isfinite(args.docker_timeout)
        or args.interval <= 0
        or args.docker_timeout <= 0
        or (args.interval + args.docker_timeout) >= 14.0
    ):
        raise SystemExit(EXIT_BAD_ARGS)
    return args


def run_guard(
    sidecar: str,
    app: str,
    *,
    stats_path: str = "",
    interval: float = 3.0,
    docker_timeout: float = 6.0,
    main_mutex_name: str = SINGLE_INSTANCE_MUTEX,
    log_dir: str = "",
    docker_bin: Optional[str] = None,
    docker_call_fn: Optional[Callable[..., bool]] = None,
    main_check_fn: Optional[Callable[[], bool]] = None,
) -> int:
    log_path = _resolve_log_path(stats_path, log_dir)
    logger = _build_logger(log_path)
    sync = _GuardSyncHandles(sidecar)
    try:
        if sync.already_exists:
            logger.info(
                "Another guard already holds %s (sidecar=%s app=%s); exiting with code %d.",
                sync.mutex_name, sidecar, app, EXIT_ALREADY_RUNNING,
            )
            return EXIT_ALREADY_RUNNING

        resolved_docker = docker_bin or resolve_docker()
        call_docker = docker_call_fn or (
            lambda dbin, *dargs: docker_call(dbin, *dargs, timeout=docker_timeout, logger=logger)
        )

        def _stop_containers(reason_text: str, exit_code: int) -> int:
            logger.warning(
                "Triggering container cutoff (%s): stopping sidecar=%s then app=%s",
                reason_text, sidecar, app,
            )
            s_ok = call_docker(resolved_docker, "stop", "-t", "2", sidecar)
            a_ok = call_docker(resolved_docker, "stop", "-t", "4", app)
            logger.info(
                "Container cutoff complete: sidecar_stop=%s app_stop=%s exit=%d",
                s_ok, a_ok, exit_code,
            )
            return exit_code

        if sync.error:
            logger.error("Failed to initialize guard synchronization handles: %s", sync.error)
            return _stop_containers(f"sync handle init error: {sync.error}", EXIT_ERROR)

        logger.info(
            "Container guard started: pid=%d sidecar=%s app=%s stats_path=%s interval=%.2fs docker_timeout=%.2fs docker=%s",
            os.getpid(), sidecar, app, stats_path or "<auto>", interval, docker_timeout, resolved_docker,
        )

        stop_reason = ""
        stopped_by_event = False
        heartbeat_active = False

        try:
            while True:
                if sync.is_stop_signaled():
                    stopped_by_event = True
                    stop_reason = "stop event signaled before heartbeat check"
                    break

                armed, detail = is_guard_armed(
                    stats_path,
                    main_mutex_name=main_mutex_name,
                    main_check_fn=main_check_fn,
                )
                if not armed:
                    stop_reason = f"guard not armed: {detail}"
                    break

                hb_ok = call_docker(
                    resolved_docker, "exec", sidecar, "touch", "/run/winshield-p0/guard-heartbeat"
                )
                if not hb_ok:
                    if sync.is_stop_signaled():
                        stopped_by_event = True
                        stop_reason = "stop event signaled during heartbeat"
                    else:
                        stop_reason = "heartbeat docker exec failed or timed out"
                    break

                if not heartbeat_active:
                    heartbeat_active = True
                    logger.info("Heartbeat lease active for sidecar=%s", sidecar)

                wait_outcome = sync.wait_interval(interval)
                if wait_outcome == "stop":
                    stopped_by_event = True
                    stop_reason = "stop event received while waiting"
                    break
                if wait_outcome == "error":
                    stop_reason = "WaitForSingleObject returned error (fail-closed)"
                    break
        except Exception as exc:
            logger.exception("Unexpected error inside container guard loop: %s", exc)
            return _stop_containers(f"unexpected guard error: {exc}", EXIT_ERROR)

        if stopped_by_event:
            logger.info("Exiting cleanly without docker stop (%s); exit=%d", stop_reason, EXIT_OK)
            return EXIT_OK

        return _stop_containers(stop_reason, EXIT_OK)
    finally:
        sync.close()
        _close_logger(logger)


def main(argv: Optional[list[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        args = _parse_args(raw_argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else EXIT_BAD_ARGS
    if args is None:
        return EXIT_OK
    return run_guard(
        args.sidecar.strip(),
        args.app.strip(),
        stats_path=args.stats_path,
        interval=args.interval,
        docker_timeout=args.docker_timeout,
        main_mutex_name=args.mutex_name,
        log_dir=args.log_dir,
    )


if __name__ == "__main__":
    raise SystemExit(main())
