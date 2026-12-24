# -*- mode: python ; coding: utf-8 -*-
from pathlib import Path
from runpy import run_path

from PyInstaller.utils.win32.versioninfo import (
    FixedFileInfo, StringFileInfo, StringStruct, StringTable, VarFileInfo, VarStruct, VSVersionInfo,
)

root = Path(SPECPATH).parent
metadata = run_path(str(root / "winshield" / "__init__.py"))
app_version = metadata["__version__"]
version_parts = tuple(int(part) for part in app_version.split("."))
if len(version_parts) != 3 or any(not 0 <= part <= 65535 for part in version_parts):
    raise ValueError("WinShield version must have three Windows-compatible numeric components")
windows_version = (*version_parts, 0)
version_resource = VSVersionInfo(
    ffi=FixedFileInfo(filevers=windows_version, prodvers=windows_version, mask=0x3F, flags=0,
                      OS=0x40004, fileType=1, subtype=0, date=(0, 0)),
    kids=[
        StringFileInfo([StringTable("040904B0", [
            StringStruct("CompanyName", metadata["__author__"]),
            StringStruct("FileDescription", metadata["__app_name__"]),
            StringStruct("FileVersion", app_version),
            StringStruct("OriginalFilename", "WinShield.exe"),
            StringStruct("ProductName", metadata["__app_name__"]),
            StringStruct("ProductVersion", app_version),
        ])]),
        VarFileInfo([VarStruct("Translation", [0x409, 1200])]),
    ],
)
# 应用只用 QtWidgets/QtGui/QtCore/QtNetwork；排除 Quick/Qml/Pdf/Test 等
# 未使用模块，减小安装包。opengl32sw 保留，虚拟机软件渲染需要。
EXCLUDE_MODULES = [
    "PySide6.QtQuick", "PySide6.QtQml", "PySide6.QtPdf",
    "PySide6.QtTest", "PySide6.QtVirtualKeyboard",
    "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets",
    "PySide6.QtMultimedia", "PySide6.QtCharts", "PySide6.QtDataVisualization",
    "tkinter", "unittest", "pydoc", "doctest",
]
EXCLUDE_BINARIES = {
    "Qt6Quick.dll", "Qt6Qml.dll", "Qt6QmlModels.dll", "Qt6QmlMeta.dll",
    "Qt6QmlWorkerScript.dll", "Qt6Pdf.dll", "Qt6VirtualKeyboard.dll",
    "Qt6Test.dll", "qtvirtualkeyboardplugin.dll", "qpdf.dll",
}
KEEP_TRANSLATIONS = ("qt_zh_CN.qm", "qtbase_zh_CN.qm", "qt_en.qm", "qtbase_en.qm")

a = Analysis(
    [str(root / "main.py")],
    pathex=[str(root)],
    datas=[
        (str(root / "assets"), "assets"),
        (str(root / "winshield/guards/windows_network.ps1"), "winshield/guards"),
    ],
    hiddenimports=["yaml", "winshield.container_guard"],
    excludes=EXCLUDE_MODULES,
)
a.binaries = [item for item in a.binaries if Path(item[0]).name not in EXCLUDE_BINARIES]
a.datas = [
    item for item in a.datas
    if "translations" not in item[0].replace("\\", "/")
    or Path(item[0]).name in KEEP_TRANSLATIONS
]
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, [], exclude_binaries=True, name="WinShield",
    console=False, upx=False, icon=str(root / "assets/winshield.ico"), version=version_resource,
    contents_directory=".",
)
app = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name="WinShield")
