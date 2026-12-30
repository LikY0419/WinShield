"""Offline verifier for the same manifest and detached signature used by the updater."""

import argparse
import hashlib
import os
import sys
from pathlib import Path

from winshield import updater


def _print_result(message: str) -> None:
    raw = (message + "\n").encode("utf-8", errors="replace")
    if sys.stdout is not None:
        buffer = getattr(sys.stdout, "buffer", None)
        if buffer is None:
            print(message)
        else:
            buffer.write(raw)
            buffer.flush()
        return
    # WinShield.exe is a windowed executable. Use redirection when provided,
    # otherwise attach to the invoking console without creating a new window.
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetStdHandle.argtypes = [wintypes.DWORD]
    kernel.GetStdHandle.restype = wintypes.HANDLE
    handle = kernel.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
    try:
        if handle not in (None, 0, ctypes.c_void_p(-1).value):
            descriptor = msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(raw)
        elif kernel.AttachConsole(-1):  # ATTACH_PARENT_PROCESS
            with open("CONOUT$", "w", encoding="utf-8") as stream:
                print(message, file=stream)
    except OSError:
        pass  # The exit code and optional diagnostic file remain available.


def main(args: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="WinShield --verify-update-manifest")
    parser.add_argument("manifest", type=Path)
    parser.add_argument("sidecar", type=Path)
    parser.add_argument("--diagnostic-file", type=Path, help="write UTF-8 outcome to a new file")
    options = parser.parse_args(args)
    try:
        with options.manifest.open("rb") as stream:
            raw = stream.read(updater.MAX_MANIFEST_BYTES + 1)
    except OSError as exc:
        result = str(updater.ManifestRejected("manifest-read", exc))
        code = 1
    else:
        try:
            with options.sidecar.open("rb") as stream:
                sidecar = stream.read(updater.MAX_SIGNATURE_BYTES + 1)
        except OSError as exc:
            result = str(updater.ManifestRejected("sidecar-read", exc, digest=hashlib.sha256(raw).hexdigest()))
            code = 1
        else:
            try:
                info = updater.verify_update_manifest(raw, sidecar)
            except updater.UpdateError as exc:
                result, code = str(exc), 1
            else:
                result = (f"OK version={info.version} serial={info.serial} key_id={info.key_id} "
                          f"manifest_sha256={info.manifest_sha256}")
                code = 0
    if options.diagnostic_file is not None:
        try:
            with options.diagnostic_file.open("x", encoding="utf-8") as stream:
                stream.write(result + "\n")
        except OSError as exc:
            _print_result(f"{result}\nstage=diagnostic-file {exc}")
            return 2
    _print_result(result)
    return code
