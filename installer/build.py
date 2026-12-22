"""Build the unsigned x64 one-directory application and full Inno Setup package."""
from pathlib import Path
import argparse
import os
import shutil
import sys
from tempfile import NamedTemporaryFile
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import winshield
from winshield import __version__
from winshield.deploy_vendor import DOWNLOAD, FILENAME, VERSION, verify_installer, write_manifest
from winshield.utils import run_cmd_safe

if not Path(winshield.__file__).resolve().is_relative_to(ROOT):
    raise RuntimeError(f"winshield imported outside worktree ROOT ({ROOT}): {winshield.__file__}")


def fetch(url, target, verify=None):
    if target.exists():
        if verify:
            verify(target)
        return
    with urlopen(url, timeout=45) as response, NamedTemporaryFile(dir=target.parent, delete=False) as stream:
        temp = Path(stream.name)
        try:
            shutil.copyfileobj(response, stream)
            stream.close()
            if verify:
                verify(temp)
            os.replace(temp, target)
        finally:
            stream.close()
            temp.unlink(missing_ok=True)


def run(args, name, timeout):
    code, out, error = run_cmd_safe(args, timeout=timeout)
    log = ROOT / "build" / f"{name}.log"
    log.write_text(out + "\n" + error, encoding="utf-8")
    if code:
        raise SystemExit(f"{name} failed with exit {code}. See {log}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--iscc", default=shutil.which("ISCC.exe"), help="Full path to Inno Setup ISCC.exe")
    parser.add_argument("--output-dir", default=str(ROOT / "dist"), help="Directory for the compiled Setup .exe")
    parser.add_argument("--output-base", default="", help="Optional custom OutputBaseFilename (without .exe)")
    args = parser.parse_args()
    if not args.iscc or not Path(args.iscc).is_file():
        parser.error("Specify the Inno Setup compiler with --iscc")
    out_dir = Path(args.output_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    out_base = args.output_base.strip() or f"WinShield-Setup-{__version__}-x64"
    os.environ["PYTHONPATH"] = str(ROOT)
    os.chdir(ROOT)
    write_manifest(ROOT)
    vendor = ROOT / "build" / "vendor"
    vendor.mkdir(parents=True, exist_ok=True)
    fetch(DOWNLOAD, vendor / FILENAME, verify_installer)
    fetch(f"https://raw.githubusercontent.com/clash-verge-rev/clash-verge-rev/v{VERSION}/LICENSE",
          vendor / "Clash-Verge-LICENSE.txt")
    run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
         "--distpath", str(ROOT / "dist"),
         "--workpath", str(ROOT / "build" / "pyinstaller"), str(ROOT / "installer" / "WinShield.spec")],
        "pyinstaller", 420)
    iscc_cmd = [args.iscc, f"/O{out_dir}", f"/F{out_base}", str(ROOT / "installer" / "WinShield.iss")]
    run(iscc_cmd, "inno", 420)
    print(f"SOURCE_ROOT={ROOT}")
    print(out_dir / f"{out_base}.exe")


if __name__ == "__main__":
    main()
