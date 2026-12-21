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

from winshield import __version__
from winshield.deploy_vendor import DOWNLOAD, FILENAME, VERSION, verify_installer, write_manifest
from winshield.utils import run_cmd_safe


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
    args = parser.parse_args()
    if not args.iscc or not Path(args.iscc).is_file():
        parser.error("Specify the Inno Setup compiler with --iscc")
    os.chdir(ROOT)
    write_manifest(ROOT)
    vendor = ROOT / "build" / "vendor"
    vendor.mkdir(parents=True, exist_ok=True)
    fetch(DOWNLOAD, vendor / FILENAME, verify_installer)
    fetch(f"https://raw.githubusercontent.com/clash-verge-rev/clash-verge-rev/v{VERSION}/LICENSE",
          vendor / "Clash-Verge-LICENSE.txt")
    run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
         "--workpath", str(ROOT / "build" / "pyinstaller"), str(ROOT / "installer" / "WinShield.spec")],
        "pyinstaller", 420)
    run([args.iscc, str(ROOT / "installer" / "WinShield.iss")], "inno", 420)
    print(ROOT / "dist" / f"WinShield-Setup-{__version__}-x64.exe")


if __name__ == "__main__":
    main()
