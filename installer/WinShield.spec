# -*- mode: python ; coding: utf-8 -*-
from pathlib import Path

root = Path(SPECPATH).parent
a = Analysis(
    [str(root / "main.py")],
    pathex=[str(root)],
    datas=[
        (str(root / "assets"), "assets"),
        (str(root / "winshield/guards/windows_network.ps1"), "winshield/guards"),
    ],
    hiddenimports=["yaml"],
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, [], exclude_binaries=True, name="WinShield",
    console=False, upx=False, icon=str(root / "assets/winshield.ico"), contents_directory=".",
)
app = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name="WinShield")
