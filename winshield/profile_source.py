"""Read and validate a deployment profile without disclosing its contents."""
from __future__ import annotations

from http.client import HTTPException
from pathlib import Path
import socket
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, Request

import yaml

from winshield.deploy_journal import DeployError
from winshield.guards.app_split import fixed_node

LIMIT = 3 * 1024 * 1024
YAML_PROXY_TYPES = {"ss": "shadowsocks", "ssr": "shadowsocksr"}


def _normalize(raw: bytes, location: str) -> bytes:
    if not raw or len(raw) > LIMIT:
        raise DeployError(f"{location} · YAML 内容为空或超过 3 MB")
    try:
        parsed = yaml.safe_load(raw)
    except (yaml.YAMLError, UnicodeError, ValueError, RecursionError) as error:
        mark = getattr(error, "problem_mark", None)
        line = f"（第 {mark.line + 1} 行）" if mark else ""
        raise DeployError(f"{location} · 内容不是有效的 Clash YAML{line}，请导出完整配置") from None
    if not isinstance(parsed, dict):
        raise DeployError(f"{location} · 内容不是 Clash YAML 配置对象，请确认使用 Clash／Mihomo 格式")
    if "proxies" not in parsed and "proxy-providers" not in parsed:
        raise DeployError(f"{location} · Clash YAML 缺少 proxies 节点，请导出完整配置")
    try:
        return yaml.safe_dump(parsed, sort_keys=False, allow_unicode=True).encode("utf-8")
    except (yaml.YAMLError, RecursionError):
        raise DeployError(f"{location} · YAML 嵌套过深或包含不支持的内容") from None


class _HttpsOnly(HTTPRedirectHandler):
    def redirect_request(self, request, file, code, msg, headers, newurl):
        target = urlsplit(newurl)
        if target.scheme != "https" or not target.hostname or target.username or target.password:
            raise URLError("unsafe redirect")
        return super().redirect_request(request, file, code, msg, headers, newurl)


def download_profile(source: str) -> bytes:
    if not source.lower().startswith(("https://", "http://")):
        path = Path(source.strip('"'))
        if not path.is_absolute() or path.suffix.lower() not in {".yaml", ".yml"}:
            raise DeployError("请选择本地 .yaml／.yml 文件，或在订阅栏填写 HTTPS 链接")
        try:
            with path.open("rb") as stream:
                raw = stream.read(LIMIT + 1)
        except FileNotFoundError:
            raise DeployError("本地 YAML · 文件不存在，请重新选取已拷入本机的文件") from None
        except OSError:
            raise DeployError("本地 YAML · 无法读取文件，请核对读取权限后重选") from None
        return _normalize(raw, "本地 YAML")

    try:
        url = urlsplit(source)
        if url.scheme != "https" or not url.hostname or url.username or url.password:
            raise ValueError
        host = url.hostname.encode("idna").decode("ascii")
        if not all(char.isalnum() or char in ".-:" for char in host):
            raise ValueError
    except (ValueError, UnicodeError):
        raise DeployError("订阅链接格式无效，请使用 HTTPS 链接或本地 Clash YAML") from None
    location = f"订阅 {host}"
    try:
        request = Request(source, headers={"User-Agent": "clash-verge/v2 WinShield"})
        with build_opener(_HttpsOnly()).open(request, timeout=15) as response:
            raw = response.read(LIMIT + 1)
    except HTTPError as error:
        code = error.code
        error.close()
        raise DeployError(f"{location} · HTTP {code}，请核对订阅有效性，或改用本地 YAML") from None
    except (OSError, ValueError, HTTPException) as error:
        reason = error.reason if isinstance(error, URLError) else error
        if isinstance(reason, socket.gaierror):
            detail = "DNS 解析失败"
        elif isinstance(reason, TimeoutError):
            detail = "连接或读取超时"
        elif isinstance(reason, ssl.SSLError):
            detail = "TLS 校验或握手失败"
        elif reason == "unsafe redirect":
            detail = "订阅重定向地址不符合 HTTPS 要求"
        elif isinstance(reason, HTTPException):
            detail = "订阅服务器响应无效或未传输完整"
        else:
            detail = "无法建立连接，请检查当前网络"
        raise DeployError(f"{location} · {detail}。可改用本地 YAML") from None
    return _normalize(raw, location)


def yaml_fixed_node(nodes: dict, name: str) -> bool:
    """Mihomo API type names differ from the SS/SSR spellings in YAML."""
    entry = nodes[name]
    kind = str(entry.get("type")).casefold()
    if kind in YAML_PROXY_TYPES:
        return fixed_node({name: {**entry, "type": YAML_PROXY_TYPES[kind]}}, name)
    return fixed_node(nodes, name)


def _classify(profile: dict, topology: str) -> tuple[dict[str, bool], str]:
    values = profile.get("proxies")
    if not isinstance(values, list) or not values:
        if "proxies" not in profile and profile.get("proxy-providers"):
            detail = "仅含 proxy-providers，缺少展开的 proxies 节点"
        elif "proxies" in profile and not isinstance(values, list):
            detail = "proxies 必须是节点列表"
        else:
            detail = "缺少非空的 proxies 节点列表"
        return {}, f"{detail}。请导出完整 Clash 配置"
    nodes = {}
    for index, entry in enumerate(values, 1):
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str) or not entry["name"].strip():
            return {}, f"proxies 第 {index} 项缺少有效 name。请重新导出完整配置"
        if entry["name"] in nodes:
            return {}, f"proxies 第 {index} 项的 name 重复。请先在 Clash 中解决重名"
        nodes[entry["name"]] = entry
    group_entries = profile.get("proxy-groups")
    groups = set()
    if isinstance(group_entries, list):
        groups = {item["name"] for item in group_entries
                  if isinstance(item, dict) and isinstance(item.get("name"), str)}
    candidates = {}
    problems = []
    for index, (name, node) in enumerate(nodes.items(), 1):
        if not yaml_fixed_node(nodes, name):
            problems.append(f"proxies 第 {index} 项的 type 不受支持或 name 不可用于固定规则")
            continue
        chain = node.get("dialer-proxy")
        if chain is None or chain == "":
            if topology == "A":
                problems.append(f"proxies 第 {index} 项缺少 dialer-proxy")
            else:
                candidates[name] = False
            continue
        if not isinstance(chain, str) or chain in {"DIRECT", "REJECT", "PASS"}:
            problems.append(f"proxies 第 {index} 项的 dialer-proxy 须引用实际前置节点或策略组")
            continue
        seen = {name}
        while isinstance(chain, str) and chain in nodes and chain not in seen:
            seen.add(chain)
            chain = nodes[chain].get("dialer-proxy")
        ends_at_group = isinstance(chain, str) and chain in groups and chain not in seen
        if chain is None or chain == "" or ends_at_group:
            candidates[name] = True
        elif isinstance(chain, str) and chain in seen:
            problems.append(f"proxies 第 {index} 项的 dialer-proxy 引用形成循环")
        else:
            problems.append(f"proxies 第 {index} 项的 dialer-proxy 前置引用在本文件中找不到")
    return candidates, "；".join(problems[:2])


def local_nodes(profile: dict, topology: str) -> dict[str, bool]:
    return _classify(profile, topology)[0]


def require_local_nodes(profile: dict, topology: str) -> dict[str, bool]:
    candidates, detail = _classify(profile, topology)
    if candidates:
        return candidates
    if topology == "A":
        raise DeployError(
            f"拓扑 A · {detail}。请导出包含 dialer-proxy 和前置定义的完整配置；"
            "本机已有可用链路可选 E，单固定节点可选 C")
    raise DeployError(f"拓扑 {topology} · {detail or '没有可供固定出口使用的节点'}。请核对导出配置")
