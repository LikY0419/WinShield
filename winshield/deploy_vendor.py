"""Pinned official installer used only when Clash Verge is absent."""
from __future__ import annotations

import hashlib
from pathlib import Path

from winshield.deploy_journal import DeployError

VERSION = "2.6.0"
FILENAME = f"Clash.Verge_{VERSION}_x64-setup.exe"
DOWNLOAD = f"https://github.com/clash-verge-rev/clash-verge-rev/releases/download/v{VERSION}/{FILENAME}"
SHA256 = "11c0acb973993910d49c85a6f8d3039372f4c88ddb64417005afc056656e93c0"


def installer_path(root: Path) -> Path | None:
    return next((path for directory in ("vendor", "build/vendor") if (path := root / directory / FILENAME).is_file()), None)


def verify_installer(path: Path) -> None:
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != SHA256:
        raise DeployError("Clash Verge 安装包完整性校验失败，请重新获取全量安装包")
