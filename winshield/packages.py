"""神盾 WinShield 官方包下载与校验（纯逻辑，网络可注入，可单测）。

与现有代码的衔接（不改 deploy.py / preflight.py / acceptance.py）：
- 本模块是部署流水线「组件」阶段的下载层：deploy.Deployment.stage_components
  负责编排（装什么、装到哪、失败回滚），本模块只负责把官方安装包
  可靠地下载到本地并验明正身，绝不执行下载到的文件。
- 组件清单（manifest）是 JSON 文件，随神盾版本发布锁定版本与哈希；
  清单缺失、字段不全或哈希格式错误时直接报错、不下载、不执行，
  避免拿不可信来源凑数。清单条目结构：
    {"name": "clash-verge-rev", "version": "2.5.8", "arch": "x64",
     "url": "https://.../Clash.Verge_2.5.8_x64-setup.exe",
     "sha256": "<64 位十六进制>", "signature_publisher": "...",
     "filename": "可选，缺省取 URL 末段"}
- 下载支持 HTTP Range 断点续传（.part 文件）；下完先验 SHA-256，
  校验不过立即删除并报错；目标文件已存在且哈希正确则跳过下载。
- verify_signature() 是 Windows Authenticode 校验接口：真实实现走
  PowerShell Get-AuthenticodeSignature（适配层签名见函数 docstring），
  runner 可注入假结果以便单测；非 Windows 默认返回 skip 不判失败。
- format_package_report() 生成脱敏人话报告（不含完整 URL 查询串），
  供说明书与「AI 配合安装」复制定位问题。
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Callable, Mapping, Optional
from urllib.parse import unquote, urlparse

ARCHES = ("x64", "arm64")
REQUIRED_FIELDS = ("name", "version", "arch", "url", "sha256")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_CHUNK = 1024 * 256

# 内置条目占位：仅声明组件身份，版本/URL/哈希一律以清单文件为准，
# 清单未提供时 select_package 会明确报错，不会用占位值下载。
BUILTIN_COMPONENTS = (
    {"name": "clash-verge-rev", "display": "Clash Verge Rev",
     "signature_publisher": ""},
)


class PackageError(Exception):
    """清单/选包/下载/校验失败；调用方应中止该组件部署并回滚。"""


def _validate_entry(entry, index: int) -> dict:
    if not isinstance(entry, Mapping):
        raise PackageError(f"清单第 {index + 1} 条不是对象")
    pkg = {str(k): (str(v).strip() if isinstance(v, str) else v)
           for k, v in entry.items()}
    for field in REQUIRED_FIELDS:
        if not pkg.get(field):
            raise PackageError(
                f"清单条目 {pkg.get('name') or index + 1} 缺少字段 {field}，拒绝使用")
    if pkg["arch"] not in ARCHES:
        raise PackageError(
            f"清单条目 {pkg['name']} 架构 {pkg['arch']!r} 不支持（仅 {ARCHES}）")
    if not _SHA256_RE.match(str(pkg["sha256"])):
        raise PackageError(
            f"清单条目 {pkg['name']} 的 sha256 格式错误，拒绝下载")
    pkg["sha256"] = str(pkg["sha256"]).lower()
    if not str(pkg["url"]).lower().startswith("https://"):
        raise PackageError(f"清单条目 {pkg['name']} 的下载地址不是 HTTPS，拒绝下载")
    pkg.setdefault("signature_publisher", "")
    if not pkg.get("filename"):
        pkg["filename"] = unquote(urlparse(str(pkg["url"])).path.rsplit("/", 1)[-1])
    if not pkg["filename"] or "/" in pkg["filename"] or "\\" in pkg["filename"]:
        raise PackageError(f"清单条目 {pkg['name']} 文件名不合法")
    return pkg


def load_manifest(path) -> list:
    """读 JSON 组件清单并逐条校验；清单缺失/损坏/字段错直接抛 PackageError。

    清单格式：{"packages": [条目, ...]} 或直接是条目数组。
    """
    p = Path(path)
    if not p.is_file():
        raise PackageError(f"组件清单不存在：{p}，拒绝下载任何组件")
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise PackageError(f"组件清单读取失败：{exc}") from exc
    entries = raw.get("packages") if isinstance(raw, Mapping) else raw
    if not isinstance(entries, list) or not entries:
        raise PackageError("组件清单为空或格式错误，拒绝下载任何组件")
    return [_validate_entry(e, i) for i, e in enumerate(entries)]


def select_package(manifest, name: str, arch: str) -> dict:
    """按名称+架构选包；无匹配明确报错（不降级用其他架构凑数）。"""
    if arch not in ARCHES:
        raise PackageError(f"不支持的架构 {arch!r}（仅 {ARCHES}）")
    for pkg in manifest or []:
        if pkg.get("name") == name and pkg.get("arch") == arch:
            return pkg
    available = sorted({f"{p.get('name')}/{p.get('arch')}" for p in manifest or []})
    raise PackageError(
        f"清单中没有 {name} 的 {arch} 版本（现有：{', '.join(available) or '无'}）")


def sha256_file(path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _default_opener(url: str, headers: dict):
    """真实网络适配层：urllib 请求，返回带 read/status/headers 的响应。"""
    import urllib.request
    request = urllib.request.Request(url, headers=headers)
    return urllib.request.urlopen(request, timeout=60)  # noqa: S310 - 清单已限 HTTPS


def download_package(pkg: dict, dest_dir, opener: Optional[Callable] = None,
                     progress: Optional[Callable] = None,
                     resume: bool = True) -> dict:
    """下载并校验一个组件包，返回结果 dict（status: downloaded/skipped）。

    opener(url, headers) 可注入假响应（需 read(n)/status/headers）；
    progress(downloaded_bytes, total_bytes_or_None) 可选回调。
    校验失败删除文件并抛 PackageError，绝不返回未校验通过的文件。
    """
    pkg = _validate_entry(pkg, 0)
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    target = dest / pkg["filename"]
    if target.is_file() and sha256_file(target) == pkg["sha256"]:
        return {"status": "skipped", "path": str(target), "name": pkg["name"],
                "version": pkg["version"], "arch": pkg["arch"],
                "sha256": pkg["sha256"], "reason": "本地已有且哈希一致，跳过下载"}
    part = target.with_suffix(target.suffix + ".part")
    offset = part.stat().st_size if resume and part.is_file() else 0
    headers = {"User-Agent": "WinShield-Deploy"}
    if offset:
        headers["Range"] = f"bytes={offset}-"
    open_fn = opener or _default_opener
    try:
        response = open_fn(pkg["url"], headers)
    except Exception as exc:  # 网络层错误统一成 PackageError，保留 .part 供续传
        raise PackageError(f"下载 {pkg['name']} 失败：{exc}") from exc
    status = getattr(response, "status", 200)
    resp_headers = {str(k).lower(): str(v)
                    for k, v in dict(getattr(response, "headers", {}) or {}).items()}
    if offset and status != 206:
        offset = 0  # 服务器不支持 Range，从头下
    total = None
    if resp_headers.get("content-range", "").rsplit("/", 1)[-1].isdigit():
        total = int(resp_headers["content-range"].rsplit("/", 1)[-1])
    elif resp_headers.get("content-length", "").isdigit():
        total = offset + int(resp_headers["content-length"])
    done = offset
    try:
        with open(part, "ab" if offset else "wb") as fh:
            while True:
                chunk = response.read(_CHUNK)
                if not chunk:
                    break
                fh.write(chunk)
                done += len(chunk)
                if progress:
                    progress(done, total)
    except Exception as exc:
        raise PackageError(f"下载 {pkg['name']} 中断（已保留断点）：{exc}") from exc
    actual = sha256_file(part)
    if actual != pkg["sha256"]:
        part.unlink(missing_ok=True)
        raise PackageError(
            f"{pkg['name']} 哈希校验失败（期望 {pkg['sha256'][:12]}…，"
            f"实际 {actual[:12]}…），已删除，拒绝执行")
    part.replace(target)
    return {"status": "downloaded", "path": str(target), "name": pkg["name"],
            "version": pkg["version"], "arch": pkg["arch"],
            "sha256": pkg["sha256"], "bytes": done,
            "reason": "下载完成且 SHA-256 校验通过"}


def verify_signature(path, expected_publisher: str = "",
                     runner: Optional[Callable] = None) -> dict:
    """Windows Authenticode 签名校验接口，返回 pass/fail/skip 结果 dict。

    真实适配层（runner=None 且 Windows）：PowerShell 执行
      Get-AuthenticodeSignature -FilePath <path> |
        Select-Object Status, @{n='Publisher';e={$_.SignerCertificate.Subject}}
    解析 Status=Valid 且 Publisher 含 expected_publisher 才 pass。
    runner(path) 可注入，返回 {"status": "Valid"/..., "publisher": "..."}。
    非 Windows 且未注入 runner 时返回 skip（不判失败，哈希校验仍是硬门槛）。
    """
    if runner is None and sys.platform != "win32":
        return {"status": "skip", "reason": "非 Windows 环境，未做 Authenticode 校验",
                "publisher": ""}
    try:
        info = runner(path) if runner else _powershell_signature(path)
    except Exception as exc:
        return {"status": "fail", "reason": f"签名校验执行失败：{exc}",
                "publisher": ""}
    status = str((info or {}).get("status", ""))
    publisher = str((info or {}).get("publisher", ""))
    if status.lower() != "valid":
        return {"status": "fail", "reason": f"签名状态 {status or '未知'}，拒绝执行",
                "publisher": publisher}
    if expected_publisher and expected_publisher.lower() not in publisher.lower():
        return {"status": "fail",
                "reason": f"签名发布者不匹配（期望含 {expected_publisher}，实际 {publisher}）",
                "publisher": publisher}
    return {"status": "pass", "reason": "Authenticode 签名有效", "publisher": publisher}


def _powershell_signature(path) -> dict:
    import json as _json
    import base64

    from winshield.utils import run_cmd_safe

    literal = "'" + str(path).replace("'", "''") + "'"
    script = (
        "$ErrorActionPreference='Stop';"
        "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
        f"$s = Get-AuthenticodeSignature -LiteralPath {literal};"
        "@{status=[string]$s.Status;"
        "publisher=[string]$s.SignerCertificate.Subject} | ConvertTo-Json -Compress"
    )
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    code, out, err = run_cmd_safe(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded], timeout=60)
    if code:
        raise PackageError(err.strip() or "PowerShell 签名校验失败")
    return _json.loads(out)


def format_package_report(results) -> str:
    """人话脱敏报告：只报组件/版本/架构/结果，不含完整下载 URL。"""
    lines = ["神盾 WinShield 官方包下载与校验报告"]
    for r in results or []:
        mark = {"downloaded": "✓ 已下载", "skipped": "✓ 已跳过",
                "pass": "✓ 签名通过", "fail": "✗ 失败",
                "skip": "- 已跳过"}.get(r.get("status"), r.get("status", "?"))
        head = r.get("name") or "组件"
        if r.get("version"):
            head += f" v{r['version']}"
        if r.get("arch"):
            head += f"（{r['arch']}）"
        lines.append(f"{mark} {head}：{r.get('reason', '')}")
    if not results:
        lines.append("（无下载记录）")
    return "\n".join(lines)
