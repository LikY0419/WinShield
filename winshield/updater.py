"""神盾 WinShield 自动检查更新（纯逻辑层，不依赖 Qt，可单测）。

更新清单 ``update.json`` 格式（发布时放在 GitHub 仓库 main 分支根目录，
阿里云镜像放同一份文件即可）：

.. code-block:: json

    {
      "version": "1.2.0",
      "serial": 24,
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
- ``serial``（必填）：发布通道内递增的正整数，两个签名密钥共用。
- ``notes``（可选）：更新说明，界面弹框展示。
- ``published_at``（可选）：发布日期字符串，仅展示/记录。
- ``min_version``（可选）：低于此版本的客户端标记为强制更新提示
  （仍需用户点确认，绝不静默安装）。
- ``downloads``（必填，非空）：下载源列表，按顺序尝试；每个源必须有
  HTTPS ``url``、``sha256`` 和正整数 ``size``（字节数）。

安全红线：
- 清单地址与下载地址只接受 https，重定向降级到 http 一律拒绝；
- 按 ``update.json.sig`` 验证 ``update.json`` 的原始字节，再解析内容；
- 安装包大小与 SHA-256 均须匹配清单；
- 本模块只负责检查/下载/校验/启动安装包，是否安装由 UI 层经用户确认。
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import tempfile
import urllib.parse
import urllib.request
from contextlib import ExitStack, contextmanager
from http.client import HTTPException
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable, List, Mapping, Optional, Sequence

from winshield import ed25519

DEFAULT_MANIFEST_URLS = [
    "https://raw.githubusercontent.com/LikY0419/WinShield/main/update.json",
]

# key_id 是原始 32 字节公钥 SHA-256 的前 16 个小写十六进制字符。
MAIN_UPDATE_KEY_ID = "25683393de1f2666"
BACKUP_UPDATE_KEY_ID = "9f43ec52417e5fcb"
TRUSTED_UPDATE_PUBLIC_KEYS: dict[str, str] = {
    MAIN_UPDATE_KEY_ID: "BoSuOrlNWtmZkbgnJRC62miIHkmuHIPqf40P7AfsLuU=",
    BACKUP_UPDATE_KEY_ID: "nOVaef0ziT9rRyh/IuNmvSiBK+YyiD17wTsP6hQeKrc=",
}
_SIGNATURE_FIELDS = {"signature", "signature_alg", "key_id"}

CHECK_INTERVAL_SECONDS = 24 * 60 * 60
MANIFEST_TIMEOUT = 15
DOWNLOAD_TIMEOUT = 60
MAX_MANIFEST_BYTES = 256 * 1024
MAX_SIGNATURE_BYTES = 4 * 1024
MAX_DOWNLOAD_BYTES = 600 * 1024 * 1024
_CHUNK = 256 * 1024
_USER_AGENT = "WinShield-Updater/1.0"
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_KEY_ID_RE = re.compile(r"[0-9a-f]{16}")
_VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$")


class UpdateError(Exception):
    """更新检查/下载失败（网络、清单非法、校验不通过等）。"""


class ManifestRejected(UpdateError):
    def __init__(self, stage: str, reason: object, *, key_id: str = "", digest: str = ""):
        super().__init__(
            f"更新清单验证失败，已跳过本次更新。\n"
            f"stage={stage} key_id={key_id or '-'} manifest_sha256={digest or '-'}\n{reason}"
        )


class NoUpdateAvailable(UpdateError):
    """清单合法，但没有比当前更新的版本（或该版本已被用户忽略）。"""


class DowngradeRejected(NoUpdateAvailable):
    """清单版本低于当前运行版本，客户端显式拒绝降级。"""


@dataclass(frozen=True)
class DownloadSource:
    url: str
    sha256: str
    size: int


@dataclass(frozen=True)
class UpdateInfo:
    version: str
    serial: int
    manifest_sha256: str
    key_id: str
    downloads: tuple[DownloadSource, ...]
    notes: str = ""
    published_at: str = ""
    min_version: str = ""
    mandatory: bool = False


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
    if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None:
        raise UpdateError(f"{what}须为无凭据的 HTTPS 地址")
    return url


def _bytes_from_base64(text: object, length: int) -> bytes:
    if not isinstance(text, str):
        raise ValueError("Base64 字段必须是字符串")
    raw = base64.b64decode(text, validate=True)
    if len(raw) != length or base64.b64encode(raw).decode("ascii") != text:
        raise ValueError(f"需要标准 Base64 编码的 {length} 字节")
    return raw


def update_key_fingerprints() -> dict[str, str]:
    return {
        key_id: hashlib.sha256(_bytes_from_base64(public_key, 32)).hexdigest()
        for key_id, public_key in TRUSTED_UPDATE_PUBLIC_KEYS.items()
    }


def _unique_json_fields(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("JSON 包含重复字段")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"JSON 不支持 {value}")


def _read_json(raw: bytes, encoding: str) -> dict:
    data = json.loads(raw.decode(encoding), object_pairs_hook=_unique_json_fields,
                      parse_constant=_reject_json_constant)
    if not isinstance(data, dict):
        raise ValueError("需要 JSON 对象")
    return data


def verify_update_manifest(
    raw: bytes,
    sidecar: bytes,
    *,
    trusted_keys: Optional[Mapping[str, str]] = None,
) -> UpdateInfo:
    """先验证下载到的原始字节，再解析签名覆盖的清单字段。"""
    digest = hashlib.sha256(raw).hexdigest()
    keys = TRUSTED_UPDATE_PUBLIC_KEYS if trusted_keys is None else trusted_keys
    key_id = ""
    stage = "sidecar"
    try:
        if not 0 < len(raw) <= MAX_MANIFEST_BYTES:
            stage = "manifest-size"
            raise ValueError("清单为空或超过大小上限")
        if not 0 < len(sidecar) <= MAX_SIGNATURE_BYTES:
            raise ValueError("签名文件为空或超过大小上限")
        metadata = _read_json(sidecar, "utf-8")
        if isinstance(metadata.get("key_id"), str) and _KEY_ID_RE.fullmatch(metadata["key_id"]):
            key_id = metadata["key_id"]
        if metadata.keys() != _SIGNATURE_FIELDS or metadata["signature_alg"] != "ed25519":
            raise ValueError("签名文件须包含三项规定字段，算法须为 ed25519")
        signature = _bytes_from_base64(metadata["signature"], 64)

        stage = "public-key"
        if not keys:
            raise ValueError("更新清单签名验证未配置内置公钥")
        if not key_id or key_id not in keys:
            raise ValueError("更新清单签名密钥不受信任")
        public_key = _bytes_from_base64(keys[key_id], 32)
        if not hashlib.sha256(public_key).hexdigest().startswith(key_id):
            raise ValueError("内置公钥与 key_id 不匹配")

        stage = "signature"
        if not ed25519.verify(public_key, raw, signature):
            raise ValueError("Ed25519 签名与清单原始字节不匹配")

        stage = "schema"
        data = _read_json(raw, "utf-8-sig")
        return _parse_manifest(data, digest, key_id)
    except (ValueError, RecursionError, UpdateError) as exc:
        raise ManifestRejected(stage, exc, key_id=key_id, digest=digest) from None


def _parse_manifest(data: dict, digest: str, key_id: str) -> UpdateInfo:
    if _SIGNATURE_FIELDS.intersection(data):
        raise UpdateError("主清单包含内联签名字段")
    version = data.get("version")
    if parse_version(version) is None:
        raise UpdateError("更新清单版本号非法")
    serial = data.get("serial")
    if type(serial) is not int or serial <= 0:
        raise UpdateError("更新清单 serial 必须是正整数")

    raw_downloads = data.get("downloads")
    if not isinstance(raw_downloads, list) or not raw_downloads:
        raise UpdateError("更新清单缺少 downloads 下载源")
    downloads: List[DownloadSource] = []
    for item in raw_downloads:
        if not isinstance(item, dict):
            raise UpdateError("更新清单 downloads 条目格式错误")
        url = _require_https(item.get("url"), "下载地址")
        sha256 = item.get("sha256")
        if not isinstance(sha256, str) or not _SHA256_RE.fullmatch(sha256):
            raise UpdateError("下载源缺少有效的 sha256")
        size = item.get("size")
        if type(size) is not int or not 0 < size <= MAX_DOWNLOAD_BYTES:
            raise UpdateError("下载源 size 必须是有效范围内的正整数")
        downloads.append(DownloadSource(url=url, sha256=sha256.lower(), size=size))

    min_version = data.get("min_version") or ""
    if min_version and parse_version(min_version) is None:
        raise UpdateError("更新清单 min_version 非法")
    notes = data.get("notes") if isinstance(data.get("notes"), str) else ""
    published = data.get("published_at") if isinstance(data.get("published_at"), str) else ""
    return UpdateInfo(
        version=version.strip().lstrip("v"),
        serial=serial,
        manifest_sha256=digest,
        key_id=key_id,
        downloads=tuple(downloads),
        notes=notes.strip()[:4000],
        published_at=published.strip()[:64],
        min_version=min_version.strip().lstrip("v"),
    )


# ---------------------------------------------------------------------------
# 已接受清单的持久化状态（主源、镜像及主备签名共用正式通道）
# ---------------------------------------------------------------------------

def _default_state_path() -> Path:
    from winshield.utils import get_data_dir
    return get_data_dir() / "update-release-state.json"


def _atomic_write(path: Path, raw: bytes) -> None:
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temp = Path(stream.name)
        try:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            os.replace(temp, path)
        finally:
            stream.close()
            temp.unlink(missing_ok=True)


def _read_release_state(path: Path) -> dict | None:
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_MANIFEST_BYTES + 1)
    except FileNotFoundError:
        return None
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ValueError("更新状态文件超过大小上限")
    state = _read_json(raw, "utf-8")
    serial = state.get("serial")
    digest = state.get("manifest_sha256")
    if (type(serial) is not int or serial <= 0 or not isinstance(digest, str)
            or not _SHA256_RE.fullmatch(digest) or parse_version(state.get("version")) is None):
        raise ValueError("更新状态文件格式非法")
    return state


@contextmanager
def _release_state_lock(path: Path):
    import msvcrt

    with path.with_suffix(".lock").open("a+b") as lock:
        lock.seek(0)
        msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
        try:
            yield
        finally:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


@contextmanager
def _release_state(info: UpdateInfo, state_path: Path | None, *, accept: bool = False):
    """跨进程锁住高水位的读、比较和写，或锁住当前任务的落盘与安装启动。"""
    expected = {
        "serial": info.serial, "manifest_sha256": info.manifest_sha256, "version": info.version,
    }
    with ExitStack() as stack:
        try:
            path = (state_path if state_path is not None else _default_state_path()).absolute()
            path.parent.mkdir(parents=True, exist_ok=True)
            stack.enter_context(_release_state_lock(path))
            try:
                current = _read_release_state(path)
            except (RecursionError, ValueError) as exc:
                raise ValueError(
                    f"更新状态文件损坏：{path}\n"
                    f"确认损坏后，请退出 WinShield 并手动删除该文件。重新检查更新时，"
                    f"下一份通过签名校验且版本更高的有效清单将重建更新序列号高水位。\n{exc}"
                ) from None
            if current is None or any(current[field] != value for field, value in expected.items()):
                if current is not None and info.serial <= current["serial"]:
                    raise ValueError(
                        f"serial 回放或冲突（收到 {info.serial}，已接受 {current['serial']}）"
                    )
                if not accept:
                    raise ValueError("无法匹配已接受的更新任务，请重新检查更新")
                _atomic_write(path, json.dumps(expected).encode("utf-8"))
        except (OSError, ValueError) as exc:
            raise ManifestRejected("serial-state", exc, key_id=info.key_id,
                                   digest=info.manifest_sha256) from None
        yield


def log_update_diagnostic(message: str) -> None:
    """保留最近一次失败，便于无控制台的桌面客户端排查。"""
    try:
        path = _default_state_path().with_name("update-last-error.txt")
        _atomic_write(path, (message + "\n").encode("utf-8", errors="replace"))
    except OSError:
        pass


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


def _sidecar_url(manifest_url: str) -> str:
    parts = urllib.parse.urlsplit(manifest_url)
    if not parts.path.endswith("/update.json"):
        raise UpdateError("清单地址须指向 update.json")
    return parts._replace(path=parts.path + ".sig", fragment="").geturl()


def _fetch_verified_manifest(urls: Sequence[str], timeout: int, opener: Optional[Callable],
                             trusted_keys: Optional[Mapping[str, str]]) -> UpdateInfo:
    errors: List[str] = []
    for url in urls:
        try:
            manifest_url = _require_https(url, "清单地址")
            sig_url = _sidecar_url(manifest_url)
            with _open_https(manifest_url, timeout, opener) as response:
                raw = response.read(MAX_MANIFEST_BYTES + 1)
        except (OSError, HTTPException, ValueError, UpdateError) as exc:
            errors.append(str(exc))
            continue
        if not 0 < len(raw) <= MAX_MANIFEST_BYTES:
            raise ManifestRejected("manifest-size", "清单为空或超过大小上限")
        try:
            with _open_https(sig_url, timeout, opener) as response:
                sidecar = response.read(MAX_SIGNATURE_BYTES + 1)
        except (OSError, HTTPException, ValueError, UpdateError) as exc:
            raise ManifestRejected("sidecar-fetch", exc, digest=hashlib.sha256(raw).hexdigest()) from None
        return verify_update_manifest(raw, sidecar, trusted_keys=trusted_keys)
    raise ManifestRejected("manifest-fetch", "；".join(errors) or "未配置更新清单地址")


def check_for_update(current_version: str, urls: Sequence[str], *,
                     ignored_version: str = "", manual: bool = False,
                     timeout: int = MANIFEST_TIMEOUT,
                     opener: Optional[Callable] = None,
                     trusted_keys: Optional[Mapping[str, str]] = None,
                     state_path: Path | None = None) -> UpdateInfo:
    """获取同源清单和签名。验签、版本及持久化检查通过后才返回升级任务。"""
    info = _fetch_verified_manifest(urls, timeout, opener, trusted_keys)
    candidate = parse_version(info.version)
    current = parse_version(current_version)
    if current is None:
        raise ManifestRejected("version", "当前运行版本号非法", key_id=info.key_id,
                               digest=info.manifest_sha256)
    if candidate < current:
        raise DowngradeRejected(f"拒绝降级：更新清单版本 v{info.version} 低于当前版本 v{current_version}")
    if candidate == current:
        raise NoUpdateAvailable(f"当前已是最新版本 v{current_version}")
    with _release_state(info, state_path, accept=True):
        pass
    if not manual and ignored_version and parse_version(ignored_version) == candidate:
        raise NoUpdateAvailable(f"v{info.version} 已被忽略")
    return replace(info, mandatory=is_newer(info.min_version, current_version))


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
    if not re.fullmatch(r"[A-Za-z0-9._-]+\.exe", name or "", re.IGNORECASE):
        version = ".".join(map(str, parse_version(info.version)))
        name = f"WinShield-Setup-{version}-x64.exe"
    return name


def _package_diagnostic(info: UpdateInfo, stage: str, reason: object) -> UpdateError:
    return UpdateError(
        f"stage={stage} key_id={info.key_id} manifest_sha256={info.manifest_sha256}\n{reason}"
    )


def download_update(info: UpdateInfo, dest_dir: Path, *,
                    progress: Optional[Callable[[int, int], None]] = None,
                    timeout: int = DOWNLOAD_TIMEOUT,
                    opener: Optional[Callable] = None,
                    state_path: Path | None = None) -> Path:
    """下载同一已接受清单中的安装包源，并校验实际大小与 SHA-256。"""
    with _release_state(info, state_path):
        pass
    dest_dir = Path(dest_dir) / info.manifest_sha256
    try:
        dest_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise _package_diagnostic(info, "download-directory", exc) from None
    errors: List[str] = []
    for index, source in enumerate(info.downloads, 1):
        final = dest_dir / _installer_filename(info, source.url)
        part = None
        try:
            downloaded = 0
            digest = hashlib.sha256()
            with _open_https(source.url, timeout, opener) as response, \
                    tempfile.NamedTemporaryFile(dir=dest_dir, suffix=".part", delete=False) as stream:
                part = Path(stream.name)
                while chunk := response.read(_CHUNK):
                    downloaded += len(chunk)
                    if downloaded > source.size:
                        raise UpdateError(f"下载大小超过清单的 {source.size} 字节")
                    digest.update(chunk)
                    stream.write(chunk)
                    if progress:
                        progress(downloaded, source.size)
            if downloaded != source.size:
                raise UpdateError(f"下载大小不符（期望 {source.size}，实际 {downloaded}）")
            if digest.hexdigest() != source.sha256:
                raise UpdateError("安装包 SHA-256 校验不通过")
            with _release_state(info, state_path):
                os.replace(part, final)
            return final
        except ManifestRejected:
            raise
        except (OSError, HTTPException, ValueError, UpdateError) as exc:
            errors.append(f"下载源 {index}：{exc}")
        finally:
            if part is not None:
                try:
                    part.unlink(missing_ok=True)
                except OSError as exc:
                    raise _package_diagnostic(info, "download-cleanup", exc) from None
    raise _package_diagnostic(info, "download", "；".join(errors))


def default_update_dir() -> Path:
    """安装包下载目录：数据目录下 updates/ 子目录。"""
    from winshield.utils import get_data_dir
    path = get_data_dir() / "updates"
    path.mkdir(parents=True, exist_ok=True)
    return path


def launch_installer(installer: Path, info: UpdateInfo, *, state_path: Path | None = None) -> None:
    """用户确认后，在后台复核安装包和更新状态，并启动 Inno Setup。"""
    installer = Path(installer).resolve()
    try:
        size = installer.stat().st_size
        hashes = {source.sha256 for source in info.downloads if source.size == size}
        if not hashes or sha256_of_file(installer) not in hashes:
            raise UpdateError("启动前安装包的大小或 SHA-256 校验失败")
        with _release_state(info, state_path):
            args = [str(installer), "/SILENT", "/SUPPRESSMSGBOXES", "/NORESTART"]
            try:
                subprocess.Popen(
                    args,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    close_fds=True,
                )
            except OSError as exc:
                raise UpdateError(f"启动安装包失败：{exc}") from exc
    except ManifestRejected:
        raise
    except (OSError, UpdateError) as exc:
        raise _package_diagnostic(info, "installer-launch", exc) from None
