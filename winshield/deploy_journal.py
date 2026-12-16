"""Durable, conflict-aware undo journal for the deployment wizard."""
from __future__ import annotations

import base64
import ctypes
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile
from typing import Callable


class DeployError(RuntimeError):
    pass


def atomic_write(path: Path, contents: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = None
    try:
        with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            temp = Path(stream.name)
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def read_file(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def fingerprint(value: bytes | None) -> str | None:
    return None if value is None else hashlib.sha256(value).hexdigest()


def _dpapi(data: bytes, protect: bool) -> bytes:
    if sys.platform != "win32":
        raise DeployError("部署快照仅能在原 Windows 用户下读写")

    class Blob(ctypes.Structure):
        _fields_ = [("size", ctypes.c_uint32), ("bytes", ctypes.c_void_p)]

    buffer = ctypes.create_string_buffer(data)
    source = Blob(len(data), ctypes.addressof(buffer))
    target = Blob()
    library = ctypes.WinDLL("crypt32", use_last_error=True)
    crypt = library.CryptProtectData if protect else library.CryptUnprotectData
    if not crypt(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(target)):
        raise ctypes.WinError(ctypes.get_last_error())
    free = ctypes.WinDLL("kernel32").LocalFree
    free.argtypes = [ctypes.c_void_p]
    free.restype = ctypes.c_void_p
    try:
        return ctypes.string_at(target.bytes, target.size)
    finally:
        free(target.bytes)


def seal(data: bytes) -> str:
    return base64.b64encode(_dpapi(data, True)).decode("ascii")


def unseal(data: str) -> bytes:
    return _dpapi(base64.b64decode(data, validate=True), False)


class Journal:
    def __init__(self, path: Path, stages: tuple[str, ...]):
        self.path, self.stages = path, stages
        raw = read_file(path)
        self.data = json.loads(raw) if raw is not None else {}
        if self.data and (self.data.get("version") != 1 or tuple(self.data.get("steps", {})) != stages):
            raise DeployError("部署快照版本不兼容，请保留快照以便人工恢复")

    def save(self) -> None:
        atomic_write(self.path, json.dumps(self.data, ensure_ascii=False, indent=2).encode("utf-8"))

    def begin(self, topology: str, options: dict | None = None) -> None:
        if self.data and any(step["state"] != "pending" for step in self.data["steps"].values()):
            raise DeployError("请先继续或回滚上一次部署")
        self.data = {
            "version": 1, "topology": topology, "options": options or {},
            "created": datetime.now().strftime("%Y%m%d_%H%M%S_%f"),
            "steps": {name: {"state": "pending", "undo": {}} for name in self.stages},
        }
        self.save()

    def log(self, stage: str, event: str) -> None:
        stamp = self.data["created"]
        if not stamp.replace("_", "").isdigit():
            return
        try:
            with self.path.with_name(f"deploy_{stamp}.log").open("a", encoding="utf-8") as stream:
                stream.write(f"{datetime.now().isoformat(timespec='seconds')} {self.data['topology']} {stage} {event}\n")
        except OSError:
            pass

    @property
    def next(self) -> str | None:
        return next((name for name in self.stages if self.data["steps"][name]["state"] != "done"), None)

    def run(self, name: str, fn: Callable[[dict], None]) -> None:
        if self.next != name or self.data.get("rolling_back"):
            raise DeployError("当前阶段不可执行")
        step = self.data["steps"][name]
        step["state"] = "running"
        self.save()
        self.log(name, "running")
        try:
            fn(step["undo"])
        except Exception:
            step["state"] = "failed"
            self.save()
            self.log(name, "failed")
            raise
        step["state"] = "done"
        self.save()
        self.log(name, "done")

    def change_file(self, undo: dict, path: Path, desired: bytes) -> None:
        files = undo.setdefault("files", {})
        key = str(path.resolve())
        actual = read_file(path)
        item = files.get(key)
        if item is None and actual == desired:
            return
        target = fingerprint(desired)
        if item is None:
            item = {"before": None if actual is None else seal(actual),
                    "before_hash": fingerprint(actual), "after_hash": target}
            files[key] = item
            self.save()
        elif item["after_hash"] != target or fingerprint(actual) not in (item["before_hash"], target):
            raise DeployError(f"{path.name} 在部署期间发生变化，请先回滚或恢复现场")
        if actual != desired:
            atomic_write(path, desired)

    def restore_files(self, undo: dict, *, allowed: set[Path]) -> None:
        allowed = {candidate.resolve() for candidate in allowed}
        for name, item in reversed(tuple(undo.get("files", {}).items())):
            path = Path(name)
            if path not in allowed:
                raise DeployError("部署快照包含无法验证的文件路径")
            actual = fingerprint(read_file(path))
            if actual == item["before_hash"]:
                continue
            if actual != item["after_hash"]:
                raise DeployError(f"{path.name} 已被其他程序修改，保留现场以便重试回滚")
            old = item["before"]
            if old is None:
                path.unlink()
            else:
                atomic_write(path, unseal(old))

    def rollback(self, handler: Callable[[str, dict], None]) -> None:
        self.data["rolling_back"] = True
        self.save()
        for name in reversed(self.stages):
            step = self.data["steps"][name]
            if step["state"] == "pending":
                continue
            handler(name, step["undo"])
            step.update(state="pending", undo={})
            self.save()
            self.log(name, "rolled_back")
        self.path.unlink(missing_ok=True)
        self.data = {}
