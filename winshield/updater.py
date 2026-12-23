"""神盾 WinShield 自动检查更新（纯逻辑层，不依赖 Qt，可单测）。

更新清单 ``update.json`` 格式（发布时放在 GitHub 仓库 main 分支根目录，
阿里云镜像放同一份文件即可）：

.. code-block:: json

    {
      "version": "1.2.0",
      "notes": "更新说明，可多行",
      "published_at": "2026-12-20",
      "min_version": "1.0.0",
      "downloads": [
        {
          "url": "https://github.com/LikY0419/WinShield/releases/download/v1.2.0/WinShield-Setup-1.2.0-x64.exe",
          "sha256": "<64 位小写十六进制>",
          "size": 87794044
        },
        {
          "url": "https://mirror.example.com/winshield/WinShield-Setup-1.2.0-x64.exe",
          "sha256": "<同上，同一文件>",
          "size": 87794044
        }
      ]
    }

字段说明：
- ``version``（必填）：新版本号，语义版本 ``x.y.z``，必须比当前版本新。
- ``notes``（可选）：更新说明，界面弹框展示。
- ``published_at``（可选）：发布日期字符串，仅展示/记录。
- ``min_version``（可选）：低于此版本的客户端标记为强制更新提示
  （仍需用户点确认，绝不静默安装）。
- ``downloads``（必填，非空）：下载源列表，按顺序尝试；每个源必须有
  https ``url`` 与 ``sha256``，``size`` 可选（字节数，填了会校验）。

安全红线：
- 清单地址与下载地址只接受 https，重定向降级到 http 一律拒绝；
- SHA256 不匹配的文件绝不保留、绝不运行；
- 本模块只负责检查/下载/校验/启动安装包，是否安装由 UI 层经用户确认。
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, List, Mapping, Optional, Sequence

from winshield import ed25519

DEFAULT_MANIFEST_URLS = [
    "https://raw.githubusercontent.com/LikY0419/WinShield/main/update.json",
]

# N2 签名过渡专用地址：启用离线签名后，带签名的清单发布到新地址 update-signed.json；
# 旧地址 update.json 长期保留指向“内置公钥过渡版”的无签名清单，确保 v1.2.6 用户不断更。
SIGNED_MANIFEST_URLS = [
    "https://raw.githubusercontent.com/LikY0419/WinShield/main/update-signed.json",
]

# 内置离线签名公钥（key_id -> Base64 32 字节 Ed25519 公钥）。
# 一旦填入公钥，客户端自动强制验签：缺失签名、未知 key_id 或验签失败一律拒绝更新。
TRUSTED_UPDATE_PUBLIC_KEYS: dict[str, str] = {}
MANIFEST_SIGNATURE_FIELDS = ("signature", "signature_alg", "key_id")

CHECK_INTERVAL_SECONDS = 24 * 60 * 60
MANIFEST_TIMEOUT = 15
DOWNLOAD_TIMEOUT = 60
MAX_MANIFEST_BYTES = 256 * 1024
MAX_DOWNLOAD_BYTES = 600 * 1024 * 1024
_CHUNK = 256 * 1024
_USER_AGENT = "WinShield-Updater/1.0"
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$")


class UpdateError(Exception):
    """更新检查/下载失败（网络、清单非法、校验不通过等）。"""


class NoUpdateAvailable(UpdateError):
    """清单合法，但没有比当前更新的版本（或该版本已被用户忽略）。"""


class DowngradeRejected(NoUpdateAvailable):
    """清单版本低于当前运行版本，客户端显式拒绝降级。"""


@dataclass(frozen=True)
class DownloadSource:
    url: str
    sha256: str
    size: Optional[int] = None


@dataclass(frozen=True)
class UpdateInfo:
    version: str
    notes: str = ""
    published_at: str = ""
    min_version: str = ""
    mandatory: bool = False
    downloads: tuple = field(default_factory=tuple)


# ---------------------------------------------------------------------------
# 版本比较
# ---------------------------------------------------------------------------

def parse_version(text: object) -> Optional[tuple]:
    """解析 ``x.y.z``（可带 v 前缀/预发布后缀）为三元组；非法返回 None。"""
    if not isinstance(text, str):
        return None
    match = _VERSION_RE.match(text.strip())
    if not match:
        return None
    return tuple(int(part) for part in match.groups())


def is_newer(candidate: object, current: object) -> bool:
    """candidate 是否严格新于 current；任一非法返回 False。"""
    cand, cur = parse_version(candidate), parse_version(current)
    if cand is None or cur is None:
        return False
    return cand > cur


def should_check(last_check_ts: object, now_ts: float,
                 interval: int = CHECK_INTERVAL_SECONDS) -> bool:
    """距上次检查是否已超过间隔（默认 24 小时）；无记录/记录非法时应检查。"""
    try:
        last = float(last_check_ts)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return True
    if last <= 0 or last > now_ts:  # 从未检查，或时钟回拨导致记录在未来
        return True
    return (now_ts - last) >= interval


# ---------------------------------------------------------------------------
# 清单解析与校验
# ---------------------------------------------------------------------------

def _require_https(url: object, what: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise UpdateError(f"{what}缺失")
    url = url.strip()
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise UpdateError(f"{what}只接受 https 地址：{url}")
    return url


def canonical_manifest_bytes(data: Mapping[str, object]) -> bytes:
    """剔除签名元数据字段后，按规范 JSON 序列化用于 Ed25519 签名/验签。"""
    payload = {k: v for k, v in data.items() if k not in MANIFEST_SIGNATURE_FIELDS}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_manifest_dict(data: Mapping[str, object], private_key_b64: str,
                       *, key_id: str = "winshield-release-v1") -> dict:
    """使用 32 字节 Base64 Ed25519 私钥 seed 对清单字典签名并返回带签名的新字典。"""
    try:
        seed = base64.b64decode(private_key_b64.strip(), validate=True)
    except Exception as exc:
        raise UpdateError(f"签名私钥格式非法：{exc}") from None
    sig = ed25519.sign(seed, canonical_manifest_bytes(data))
    out = {k: v for k, v in data.items() if k not in MANIFEST_SIGNATURE_FIELDS}
    out["signature_alg"] = "ed25519"
    out["key_id"] = key_id
    out["signature"] = base64.b64encode(sig).decode("ascii")
    return out


def verify_manifest_signature(
    data: Mapping[str, object],
    *,
    trusted_keys: Optional[Mapping[str, str]] = None,
    require_signature: Optional[bool] = None,
) -> None:
    """校验 update.json 的离线 Ed25519 签名；失败一律抛 UpdateError 拒绝更新。"""
    keys = TRUSTED_UPDATE_PUBLIC_KEYS if trusted_keys is None else trusted_keys
    must_verify = bool(keys) if require_signature is None else bool(require_signature)
    has_sig = any(field in data for field in MANIFEST_SIGNATURE_FIELDS)
    if not must_verify and not has_sig:
        return
    if not keys:
        raise UpdateError("更新清单签名验证未配置内置公钥，已拒绝更新")
    alg = str(data.get("signature_alg") or "").strip().lower()
    if alg != "ed25519":
        raise UpdateError(f"更新清单签名算法不受支持：{alg or '缺失'}")
    key_id = str(data.get("key_id") or "").strip()
    if not key_id or key_id not in keys:
        raise UpdateError(f"更新清单签名密钥不受信任：{key_id or '缺失'}")
    sig_b64 = data.get("signature")
    if not isinstance(sig_b64, str) or not sig_b64.strip():
        raise UpdateError("更新清单缺少 signature 签名，已拒绝更新")
    try:
        pub_bytes = base64.b64decode(str(keys[key_id]).strip(), validate=True)
        sig_bytes = base64.b64decode(sig_b64.strip(), validate=True)
    except Exception:
        raise UpdateError("更新清单签名或公钥编码非法，已拒绝更新") from None
    if not ed25519.verify(pub_bytes, canonical_manifest_bytes(data), sig_bytes):
        raise UpdateError("更新清单签名校验失败（清单可能已被篡改），已拒绝更新")


def parse_manifest(
    data: object,
    current_version: str,
    *,
    trusted_keys: Optional[Mapping[str, str]] = None,
    require_signature: Optional[bool] = None,
) -> UpdateInfo:
    """校验清单（含签名与防降级）并返回 UpdateInfo。

    清单非法或验签失败抛 UpdateError；版本等于当前抛 NoUpdateAvailable，
    低于当前抛 DowngradeRejected（NoUpdateAvailable 子类）。
    """
    if not isinstance(data, dict):
        raise UpdateError("更新清单格式错误（不是 JSON 对象）")
    verify_manifest_signature(data, trusted_keys=trusted_keys, require_signature=require_signature)
    version = data.get("version")
    cand_tuple = parse_version(version)
    cur_tuple = parse_version(current_version)
    if cand_tuple is None:
        raise UpdateError(f"更新清单版本号非法：{version!r}")
    version = str(version).strip().lstrip("v")
    if cur_tuple is None:
        raise UpdateError(f"当前运行版本号非法：{current_version!r}")
    if cand_tuple < cur_tuple:
        raise DowngradeRejected(f"拒绝降级：更新清单版本 v{version} 低于当前版本 v{current_version}")
    if cand_tuple == cur_tuple:
        raise NoUpdateAvailable(f"当前已是最新版本 v{current_version}")

    raw_downloads = data.get("downloads")
    if not isinstance(raw_downloads, list) or not raw_downloads:
        raise UpdateError("更新清单缺少 downloads 下载源")
    downloads: List[DownloadSource] = []
    for item in raw_downloads:
        if not isinstance(item, dict):
            raise UpdateError("更新清单 downloads 条目格式错误")
        url = _require_https(item.get("url"), "下载地址")
        sha256 = item.get("sha256")
        if not isinstance(sha256, str) or not _SHA256_RE.match(sha256.strip()):
            raise UpdateError("更新清单缺少有效的 sha256 校验值，拒绝更新")
        size = item.get("size")
        if size is not None:
            try:
                size = int(size)
            except (TypeError, ValueError):
                raise UpdateError("更新清单 size 字段非法")
            if size <= 0 or size > MAX_DOWNLOAD_BYTES:
                raise UpdateError("更新清单 size 超出合理范围，拒绝更新")
        downloads.append(DownloadSource(url=url, sha256=sha256.strip().lower(), size=size))

    min_version = data.get("min_version") or ""
    if min_version and parse_version(min_version) is None:
        raise UpdateError(f"更新清单 min_version 非法：{min_version!r}")
    mandatory = bool(min_version) and is_newer(str(min_version), current_version)
    notes = data.get("notes") if isinstance(data.get("notes"), str) else ""
    published = data.get("published_at") if isinstance(data.get("published_at"), str) else ""
    return UpdateInfo(
        version=version,
        notes=notes.strip()[:4000],
        published_at=published.strip()[:64],
        min_version=str(min_version).strip().lstrip("v"),
        mandatory=mandatory,
        downloads=tuple(downloads),
    )


# ---------------------------------------------------------------------------
# 网络（urllib；opener 可注入便于单测 mock）
# ---------------------------------------------------------------------------

class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """拒绝重定向到非 https 地址，防止下载被降级劫持。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlparse(newurl).scheme != "https":
            raise UpdateError(f"重定向到非 https 地址，已拒绝：{newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _default_opener(request, timeout):
    opener = urllib.request.build_opener(_HttpsOnlyRedirectHandler())
    return opener.open(request, timeout=timeout)


def _open_https(url: str, timeout: int, opener: Optional[Callable]):
    _require_https(url, "地址")
    request = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    return (opener or _default_opener)(request, timeout=timeout)


def fetch_manifest(urls: Sequence[str], *, timeout: int = MANIFEST_TIMEOUT,
                   opener: Optional[Callable] = None) -> dict:
    """按顺序尝试各清单源，返回第一个成功解析的 JSON 对象。全部失败抛 UpdateError。"""
    errors: List[str] = []
    for url in urls or []:
        try:
            with _open_https(str(url), timeout, opener) as response:
                raw = response.read(MAX_MANIFEST_BYTES + 1)
            if len(raw) > MAX_MANIFEST_BYTES:
                raise UpdateError("更新清单过大，拒绝解析")
            data = json.loads(raw.decode("utf-8-sig"))
            if not isinstance(data, dict):
                raise UpdateError("更新清单格式错误（不是 JSON 对象）")
            return data
        except Exception as exc:  # 单源失败换下一个源
            errors.append(f"{url}: {exc}")
    raise UpdateError("无法获取更新清单（" + "；".join(errors) + "）" if errors
                      else "未配置更新清单地址")


def check_for_update(current_version: str, urls: Sequence[str], *,
                     ignored_version: str = "", manual: bool = False,
                     timeout: int = MANIFEST_TIMEOUT,
                     opener: Optional[Callable] = None,
                     trusted_keys: Optional[Mapping[str, str]] = None,
                     require_signature: Optional[bool] = None,
                     signed_urls: Optional[Sequence[str]] = None) -> UpdateInfo:
    """检查更新：有新版返回 UpdateInfo。

    签名过渡策略（N2）：当内置/传入的 trusted_keys 非空且提供了 signed_urls 时，
    自动从 signed_urls 拉取并强制验签，与旧地址无签名清单隔离，避免破坏 v1.2.6 升级链。
    无新版抛 NoUpdateAvailable（降级抛 DowngradeRejected）；自动检查时用户忽略过的版本也抛
    NoUpdateAvailable（手动检查不受忽略影响）；验签失败及格式错误抛 UpdateError。
    """
    keys = TRUSTED_UPDATE_PUBLIC_KEYS if trusted_keys is None else trusted_keys
    effective_urls = signed_urls if (keys and signed_urls) else urls
    data = fetch_manifest(effective_urls, timeout=timeout, opener=opener)
    info = parse_manifest(
        data, current_version,
        trusted_keys=keys,
        require_signature=require_signature,
    )
    if not manual and ignored_version and parse_version(ignored_version) == parse_version(info.version):
        raise NoUpdateAvailable(f"v{info.version} 已被忽略")
    return info


# ---------------------------------------------------------------------------
# 下载与校验
# ---------------------------------------------------------------------------

def sha256_of_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _installer_filename(info: UpdateInfo, url: str) -> str:
    name = Path(urllib.parse.urlparse(url).path).name
    # 只接受形如 *.exe 的安全文件名，否则用标准名，避免路径穿越/怪名
    if not re.fullmatch(r"[A-Za-z0-9._-]+\.exe", name or ""):
        name = f"WinShield-Setup-{info.version}-x64.exe"
    return name


def download_update(info: UpdateInfo, dest_dir: Path, *,
                    progress: Optional[Callable[[int, Optional[int]], None]] = None,
                    timeout: int = DOWNLOAD_TIMEOUT,
                    opener: Optional[Callable] = None) -> Path:
    """多源下载安装包到 dest_dir，SHA256 校验通过才落正式文件。

    任一源失败（网络/大小/SHA256 不符）清理临时文件并换下一个源；
    全部失败抛 UpdateError，不留下任何可运行文件。
    progress(downloaded_bytes, total_bytes_or_None) 在下载过程中回调。
    """
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    errors: List[str] = []
    for source in info.downloads:
        final = dest_dir / _installer_filename(info, source.url)
        part = final.with_suffix(final.suffix + ".part")
        try:
            downloaded = 0
            digest = hashlib.sha256()
            with _open_https(source.url, timeout, opener) as response, \
                    open(part, "wb") as stream:
                total = source.size
                if total is None:
                    try:
                        total = int(response.headers.get("Content-Length"))  # type: ignore[union-attr]
                    except (TypeError, ValueError, AttributeError):
                        total = None
                while True:
                    chunk = response.read(_CHUNK)
                    if not chunk:
                        break
                    downloaded += len(chunk)
                    if downloaded > MAX_DOWNLOAD_BYTES:
                        raise UpdateError("下载文件超过大小上限，已中止")
                    digest.update(chunk)
                    stream.write(chunk)
                    if progress:
                        progress(downloaded, total)
            if source.size is not None and downloaded != source.size:
                raise UpdateError(
                    f"下载大小不符（期望 {source.size}，实际 {downloaded}）")
            if digest.hexdigest() != source.sha256:
                raise UpdateError("SHA256 校验不通过，文件可能损坏或被篡改，已删除")
            os.replace(part, final)
            return final
        except Exception as exc:
            errors.append(f"{source.url}: {exc}")
            try:
                part.unlink(missing_ok=True)
            except OSError:
                pass
    raise UpdateError("更新下载失败（" + "；".join(errors) + "）")


def default_update_dir() -> Path:
    """安装包下载目录：数据目录下 updates/ 子目录。"""
    from winshield.utils import get_data_dir
    path = get_data_dir() / "updates"
    path.mkdir(parents=True, exist_ok=True)
    return path


def launch_installer(installer: Path) -> None:
    """以静默参数启动 Inno Setup 安装包；启动失败抛 UpdateError。

    调用方须在用户确认后调用，并随后走保留锁定的退出清理；
    安装包 [Run] 段会以 --deploy 打开新版神盾。
    """
    installer = Path(installer)
    if not installer.is_file():
        raise UpdateError(f"安装包不存在：{installer}")
    args = [str(installer), "/SILENT", "/SUPPRESSMSGBOXES", "/NORESTART"]
    try:
        subprocess.Popen(
            args,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            close_fds=True,
        )
    except OSError as exc:
        raise UpdateError(f"启动安装包失败：{exc}") from exc
