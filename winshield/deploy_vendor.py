"""Pinned official installer and manifest metadata used when Clash Verge is absent."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from winshield.deploy_journal import DeployError

COMPONENT_NAME = "clash-verge-rev"
DISPLAY_NAME = "Clash Verge Rev"
VERSION = "2.6.0"
ARCH = "x64"
FILENAME = f"Clash.Verge_{VERSION}_{ARCH}-setup.exe"
DOWNLOAD = f"https://github.com/clash-verge-rev/clash-verge-rev/releases/download/v{VERSION}/{FILENAME}"
SHA256 = "11c0acb973993910d49c85a6f8d3039372f4c88ddb64417005afc056656e93c0"
SIGNATURE_PUBLISHER = ""
MANIFEST_RELPATH = Path("assets") / "packages_manifest.json"


def manifest_payload() -> dict:
    return {
        "schema_version": 1,
        "packages": [
            {
                "name": COMPONENT_NAME,
                "display": DISPLAY_NAME,
                "version": VERSION,
                "arch": ARCH,
                "filename": FILENAME,
                "url": DOWNLOAD,
                "sha256": SHA256,
                "signature_publisher": SIGNATURE_PUBLISHER,
            }
        ],
    }


def manifest_path(root: Path) -> Path:
    return Path(root) / MANIFEST_RELPATH


def write_manifest(root: Path) -> Path:
    target = manifest_path(root)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(manifest_payload(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    return target


def installer_path(root: Path, filename: str = FILENAME) -> Path | None:
    return next(
        (path for directory in ("vendor", "build/vendor") if (path := Path(root) / directory / filename).is_file()),
        None,
    )


def verify_installer(path: Path, expected_sha256: str = SHA256) -> None:
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest.lower() != expected_sha256.lower():
        raise DeployError("Clash Verge 安装包完整性校验失败，请重新获取全量安装包")
