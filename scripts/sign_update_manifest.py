"""WinShield update.json 离线 Ed25519 签名工具。

用法（建议在离线环境执行 keygen 与 sign，私钥严禁提交进任何 git 仓库）：
  python scripts/sign_update_manifest.py keygen --private-out <私钥路径> --public-out <公钥路径>
  python scripts/sign_update_manifest.py sign --manifest update.json --private-key <私钥路径> --key-id winshield-release-v1
  python scripts/sign_update_manifest.py verify --manifest update.json --public-key <Base64公钥>
"""
from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from winshield import ed25519
from winshield.updater import sign_manifest_dict, verify_manifest_signature


def cmd_keygen(args: argparse.Namespace) -> int:
    priv_path = Path(args.private_out)
    pub_path = Path(args.public_out)
    if priv_path.exists() and not args.force:
        print(f"Refusing to overwrite existing private key: {priv_path}", file=sys.stderr)
        return 2
    seed, pub = ed25519.generate_keypair()
    priv_b64 = base64.b64encode(seed).decode("ascii")
    pub_b64 = base64.b64encode(pub).decode("ascii")
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    pub_path.parent.mkdir(parents=True, exist_ok=True)
    priv_path.write_text(priv_b64 + "\n", encoding="ascii")
    pub_path.write_text(pub_b64 + "\n", encoding="ascii")
    print(f"Public key written to: {pub_path}")
    print(f"Public key (base64): {pub_b64}")
    print(f"Private key written to: {priv_path} (KEEP OFFLINE, NEVER COMMIT)")
    return 0


def cmd_sign(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest)
    priv_b64 = Path(args.private_key).read_text(encoding="ascii").strip()
    data = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    signed = sign_manifest_dict(data, priv_b64, key_id=args.key_id)
    out_path = Path(args.output) if args.output else manifest_path
    out_path.write_text(json.dumps(signed, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Signed manifest written to: {out_path} (key_id={args.key_id})")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest)
    data = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    key_id = str(data.get("key_id") or args.key_id or "default")
    verify_manifest_signature(data, trusted_keys={key_id: args.public_key.strip()}, require_signature=True)
    print(f"Signature OK (key_id={key_id}, version={data.get('version')})")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="WinShield update.json offline Ed25519 signer")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_kg = sub.add_parser("keygen", help="Generate offline Ed25519 keypair")
    p_kg.add_argument("--private-out", required=True)
    p_kg.add_argument("--public-out", required=True)
    p_kg.add_argument("--force", action="store_true")
    p_kg.set_defaults(func=cmd_keygen)

    p_sign = sub.add_parser("sign", help="Sign update.json with offline private key")
    p_sign.add_argument("--manifest", required=True)
    p_sign.add_argument("--private-key", required=True)
    p_sign.add_argument("--key-id", default="winshield-release-v1")
    p_sign.add_argument("--output", default="")
    p_sign.set_defaults(func=cmd_sign)

    p_ver = sub.add_parser("verify", help="Verify signed update.json")
    p_ver.add_argument("--manifest", required=True)
    p_ver.add_argument("--public-key", required=True)
    p_ver.add_argument("--key-id", default="")
    p_ver.set_defaults(func=cmd_verify)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
