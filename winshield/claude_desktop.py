"""Optional official Claude Desktop installer; no guard integration."""
from pathlib import Path
import re
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, Request

from winshield.deploy_vendor import CLAUDE_COMPONENT, manifest_path
from winshield.packages import PackageError, download_package, load_manifest, select_package, sha256_file, verify_signature
from winshield.utils import get_data_dir, get_project_root, run_cmd_safe


def _official_url(url: str) -> bool:
    endpoint = urlsplit(url)
    return endpoint.scheme == "https" and endpoint.netloc == "downloads.claude.ai"


class _OfficialRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, url):
        if not _official_url(url):
            raise PackageError("Claude Desktop 下载重定向到未授权的站点")
        return super().redirect_request(request, fp, code, message, headers, url)


def _download(url: str, headers: dict):
    if not _official_url(url):
        raise PackageError("Claude Desktop 安装包须来自 downloads.claude.ai")
    return build_opener(_OfficialRedirect()).open(Request(url, headers=headers), timeout=60)


def _publisher_matches(subject: str, expected: str) -> bool:
    identities = re.findall(r'(?:^|,)\s*(?:CN|O)\s*=\s*(?:"([^"]+)"|((?:\\.|[^,])+))', subject, re.I)
    normalize = lambda value: " ".join(value.replace("\\,", ",").replace(",", " ").split()).casefold()
    return all(normalize(quoted or plain) == normalize(expected) for quoted, plain in identities) and bool(identities)


def install_claude_desktop(arch: str, *, manifest: Path | None = None, cache: Path | None = None) -> str:
    package = select_package(load_manifest(manifest or manifest_path(get_project_root())), CLAUDE_COMPONENT, arch)
    publisher = package.get("signature_publisher")
    if publisher != "Anthropic PBC" or not _official_url(package["url"]) or not package["filename"].lower().endswith(".exe"):
        raise PackageError("Claude Desktop 清单缺少受信任的发布者或官方安装包")
    result = download_package(package, cache or get_data_dir() / "packages", opener=_download, resume=True)
    installer = Path(result["path"])
    signature = verify_signature(installer)
    if signature.get("status") != "pass" or not _publisher_matches(signature.get("publisher", ""), publisher):
        raise PackageError("Claude Desktop 安装包须通过 Windows 签名校验，且发布者须为 Anthropic PBC")
    if sha256_file(installer) != package["sha256"]:
        raise PackageError("Claude Desktop 安装包 SHA-256 校验未通过")
    code, _, _ = run_cmd_safe([str(installer)], timeout=180)
    if code:
        raise PackageError("Claude Desktop 安装未完成，请查看官方安装窗口")
    return "Claude Desktop 官方安装程序已完成。受保护会话请使用神盾网页版入口。"
