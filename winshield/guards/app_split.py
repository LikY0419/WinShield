"""神盾专用 Mihomo 入口与国内应用直连规则及四段式生效核验。"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
from tempfile import NamedTemporaryFile

import psutil


SPLIT_PORT = 17896
SPLIT_LISTENER = "winshield-ai"
START_MARKER = "// BEGIN WinShield app split"
END_MARKER = "// END WinShield app split"
DOMESTIC_APPS = ("WeChat.exe", "Weixin.exe", "QQ.exe", "DingTalk.exe", "Feishu.exe")
WEB_ENTRIES = {
    "browser": ("Claude", "https://claude.ai/", "claude_clean_profile"),
    "chatgpt": ("ChatGPT", "https://chatgpt.com/", "chatgpt_clean_profile"),
    "gemini": ("Gemini", "https://gemini.google.com/", "gemini_clean_profile"),
    "muse": ("Muse", "https://muse.ai/", "muse_clean_profile"),
}


@dataclass(frozen=True)
class SplitVerification:
    script_saved: bool = False
    script_node: str = ""
    script_detail: str = "尚未写入 Clash Verge 全局扩展脚本"

    listener_loaded: bool = False
    listener_detail: str = f"Mihomo 尚未加载专用入口 127.0.0.1:{SPLIT_PORT}"

    node_verified: bool = False
    active_node: str = ""
    node_detail: str = "专用入口尚未命中固定节点"

    domestic_live: bool = False
    domestic_detail: str = "国内应用与 CN 直连规则尚未生效"

    @property
    def all_live(self) -> bool:
        return self.script_saved and self.listener_loaded and self.node_verified and self.domestic_live

    def blocking_reason(self) -> str:
        for passed, detail in (
            (self.script_saved, self.script_detail),
            (self.listener_loaded, self.listener_detail),
            (self.node_verified, self.node_detail),
            (self.domestic_live, self.domestic_detail),
        ):
            if not passed:
                return detail
        return ""


def fixed_node(proxies: dict, name: str) -> bool:
    proxy = proxies.get(name)
    return isinstance(proxy, dict) and not proxy.get("all") and str(proxy.get("type", "")).casefold() in {
        "vless", "vmess", "shadowsocks", "shadowsocksr", "trojan", "hysteria", "hysteria2",
        "tuic", "wireguard", "snell", "ssh", "anytls", "http", "socks5",
    } and not re.search(r"[,\r\n]", name)


def _rule_disabled(rule: dict) -> bool:
    extra = rule.get("extra") if isinstance(rule.get("extra"), dict) else {}
    return bool(rule.get("disabled") or extra.get("disabled"))


def audit_split_chain(proxy_port: int, rules: list, proxies: dict) -> tuple[str, str]:
    if proxy_port != SPLIT_PORT:
        return "", f"规则模式需要神盾专用入口 127.0.0.1:{SPLIT_PORT}"
    if not rules or not isinstance(rules[0], dict):
        return "", "无法核验神盾专用入口的首条规则"
    first = rules[0]
    kind = str(first.get("type", "")).casefold().replace("-", "")
    target = first.get("proxy")
    if (kind != "inport" or str(first.get("payload")) != str(proxy_port) or _rule_disabled(first)
            or not isinstance(target, str) or not fixed_node(proxies, target)):
        return "", "神盾专用入口的首条规则必须将整个端口指向一个固定节点"
    return target, f"应用分流 · 专用入口 → {target}"


def inspect_saved_split_script(script: Path) -> tuple[bool, str, str]:
    """第 1 段核验：检查 Clash Verge 扩展脚本文件是否完整保存了神盾专用入口与国内直连块。"""
    if not script.is_file():
        return False, "", "未找到 Clash Verge 全局扩展脚本 Script.js"
    try:
        source = script.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError) as exc:
        return False, "", f"无法读取扩展脚本 · {exc}"

    start_cnt, end_cnt = source.count(START_MARKER), source.count(END_MARKER)
    if start_cnt == 0 and end_cnt == 0:
        return False, "", "尚未写入 Clash Verge 全局扩展脚本"
    if start_cnt != 1 or end_cnt != 1 or source.index(START_MARKER) > source.index(END_MARKER):
        return False, "", "Clash 扩展脚本中的神盾标记损坏，请重新写入"

    _, _, tail = source.partition(START_MARKER)
    block, _, _ = tail.partition(END_MARKER)

    m_rules = re.search(r"const\s+rules\s*=\s*(\[[^\r\n]+\])\s*;", block)
    m_listener = re.search(r'filter\(item\s*=>\s*item\.name\s*!==\s*"' + re.escape(SPLIT_LISTENER) + r'"\),\s*(\{[^\r\n]+\})\]', block)
    if not m_rules or not m_listener:
        return False, "", "扩展脚本中的神盾规则或监听器结构不完整"

    try:
        saved_rules = json.loads(m_rules.group(1))
        saved_listener = json.loads(m_listener.group(1))
    except ValueError:
        return False, "", "扩展脚本中的神盾 JSON 配置解析失败"

    if not isinstance(saved_rules, list) or not saved_rules or not isinstance(saved_listener, dict):
        return False, "", "扩展脚本中的神盾规则内容无效"

    first_rule = str(saved_rules[0])
    prefix = f"IN-PORT,{SPLIT_PORT},"
    if not first_rule.startswith(prefix):
        return False, "", f"扩展脚本首条规则未绑定端口 {SPLIT_PORT}"
    node = first_rule[len(prefix):]
    if (not node or saved_listener.get("name") != SPLIT_LISTENER
            or saved_listener.get("listen") != "127.0.0.1"
            or saved_listener.get("port") != SPLIT_PORT
            or saved_listener.get("proxy") != node):
        return False, "", "扩展脚本中的专用入口监听器与首条规则节点不一致"

    required_domestic = {f"PROCESS-NAME,{app},DIRECT" for app in DOMESTIC_APPS} | {
        "GEOSITE,cn,DIRECT", "GEOIP,CN,DIRECT,no-resolve",
    }
    if not required_domestic.issubset(set(map(str, saved_rules))):
        return False, "", "扩展脚本缺少国内应用或 CN 直连规则条目"

    return True, node, f"已保存 · 目标固定节点 {node}"


def verify_split_listener_loaded(mihomo_pid: int, tcp_listeners: list[tuple[str, int, int]] | None = None) -> tuple[bool, str]:
    """第 2 段核验：检查运行中的 Mihomo 进程是否已在仅回环 127.0.0.1:17896 上监听专用入口。"""
    if not mihomo_pid:
        return False, "未检测到运行中的 Mihomo 核心进程"
    if tcp_listeners is None:
        try:
            tcp_listeners = [
                (entry.laddr.ip, entry.laddr.port, entry.pid or 0)
                for entry in psutil.net_connections(kind="tcp")
                if entry.status == psutil.CONN_LISTEN and entry.laddr
            ]
        except psutil.Error as exc:
            return False, f"无法读取本机 TCP 监听表 · {exc}"

    matching = [(ip, pid) for ip, port, pid in tcp_listeners if port == SPLIT_PORT]
    if not matching:
        return False, f"Mihomo 尚未加载 127.0.0.1:{SPLIT_PORT}（请在 Clash Verge 重新应用当前订阅）"
    if any(ip not in {"127.0.0.1"} for ip, _ in matching):
        return False, f"专用入口端口 {SPLIT_PORT} 绑定在非回环地址，存在局域网暴露风险"
    if any(pid != mihomo_pid for _, pid in matching):
        return False, f"端口 127.0.0.1:{SPLIT_PORT} 被非 Mihomo 进程占用"
    return True, f"Mihomo (PID {mihomo_pid}) 已在 127.0.0.1:{SPLIT_PORT} 加载专用入口"


def verify_domestic_direct_rules(config: dict, rules: list) -> tuple[bool, str]:
    """第 4 段核验：检查 Mihomo 规则模式、进程识别模式及国内应用与 CN 直连规则是否均已实际生效。"""
    if not config:
        return False, "无法读取 Mihomo 运行配置"
    if str(config.get("mode", "")).casefold() != "rule":
        return False, f"Mihomo 当前为 {config.get('mode') or '未知'} 模式（应用分流需为 Rule 规则模式）"
    find_mode = str(config.get("find-process-mode", "")).casefold()
    if find_mode not in {"always", "strict"}:
        return False, f"Mihomo 进程匹配未启用 (find-process-mode={find_mode or 'off'}，需为 strict 或 always)"
    if not isinstance(rules, list) or not rules:
        return False, "无法读取 Mihomo 已加载规则表"

    expected_apps = {name.casefold(): name for name in DOMESTIC_APPS}
    verified_apps: set[str] = set()
    hijacked_apps: list[str] = []
    has_geosite_cn = False
    has_geoip_cn = False

    for rule in rules:
        if not isinstance(rule, dict) or _rule_disabled(rule):
            continue
        kind = str(rule.get("type", "")).casefold().replace("-", "")
        payload = str(rule.get("payload") or "").strip()
        target = str(rule.get("proxy") or "").strip()
        is_direct = target.upper() == "DIRECT"

        if kind == "match":
            # MATCH 兜底之后的规则永远不会被命中。
            break
        if kind == "processname":
            app_key = payload.casefold()
            if app_key in expected_apps and app_key not in verified_apps:
                if is_direct:
                    verified_apps.add(app_key)
                else:
                    hijacked_apps.append(f"{expected_apps[app_key]}→{target}")
        elif kind == "geosite" and payload.casefold() == "cn" and is_direct:
            has_geosite_cn = True
        elif kind == "geoip" and payload.split(",", 1)[0].strip().casefold() == "cn" and is_direct:
            has_geoip_cn = True

    if hijacked_apps:
        return False, f"国内应用被前置规则劫持至非直连：{'、'.join(hijacked_apps)}"
    missing_apps = [orig for low, orig in expected_apps.items() if low not in verified_apps]
    if missing_apps:
        return False, f"Mihomo 未加载国内应用直连规则：{'、'.join(missing_apps)}"
    missing_cn = []
    if not has_geosite_cn:
        missing_cn.append("GEOSITE,cn,DIRECT")
    if not has_geoip_cn:
        missing_cn.append("GEOIP,CN,DIRECT")
    if missing_cn:
        return False, f"Mihomo 未加载国内站点/IP 直连规则：{'、'.join(missing_cn)}"
    return True, f"已生效 · {'、'.join(DOMESTIC_APPS)} 及 CN 站点/IP 均按规则直连"


def verify_split_effective(
    script: Path,
    mihomo_pid: int,
    config: dict,
    rules: list,
    proxies: dict,
    *,
    tcp_listeners: list[tuple[str, int, int]] | None = None,
    probed_exits: tuple = (),
    require_probe_route: bool = False,
) -> SplitVerification:
    """汇总应用分流的四段式实际生效检查。"""
    script_ok, script_node, script_msg = inspect_saved_split_script(script)
    listener_ok, listener_msg = verify_split_listener_loaded(mihomo_pid, tcp_listeners)
    domestic_ok, domestic_msg = verify_domestic_direct_rules(config, rules)

    rule_node, rule_msg = audit_split_chain(SPLIT_PORT, rules, proxies if isinstance(proxies, dict) else {})
    node_ok = False
    active_node = ""
    if not rule_node:
        node_msg = rule_msg
    elif not script_ok:
        node_msg = "扩展脚本已撤销或未保存神盾分流块，等待 Clash Verge 重载同步"
    elif script_node != rule_node:
        node_msg = f"扩展脚本节点已变更为 {script_node}（Mihomo 当前仍为 {rule_node}），请重新应用订阅"
    elif not listener_ok:
        node_msg = f"规则指向 {rule_node}，但专用入口 127.0.0.1:{SPLIT_PORT} 尚未在线"
    elif require_probe_route and (not probed_exits or any(not getattr(s, "route", ()) or s.route[-1] != rule_node for s in probed_exits)):
        node_msg = f"专用入口实测探针链路未命中固定节点 {rule_node}"
    else:
        node_ok = True
        active_node = rule_node
        node_msg = (f"专用入口已命中固定节点 {rule_node}（实测链路已核验）"
                    if require_probe_route else f"专用入口规则已指向固定节点 {rule_node}")

    return SplitVerification(
        script_saved=script_ok,
        script_node=script_node,
        script_detail=script_msg,
        listener_loaded=listener_ok,
        listener_detail=listener_msg,
        node_verified=node_ok,
        active_node=active_node,
        node_detail=node_msg,
        domestic_live=domestic_ok,
        domestic_detail=domestic_msg,
    )


def split_policy(node: str) -> tuple[list[str], dict]:
    rules = [f"IN-PORT,{SPLIT_PORT},{node}"]
    rules.extend(f"PROCESS-NAME,{name},DIRECT" for name in DOMESTIC_APPS)
    rules.extend(("GEOSITE,cn,DIRECT", "GEOIP,CN,DIRECT,no-resolve"))
    listener = {"name": SPLIT_LISTENER, "type": "mixed", "listen": "127.0.0.1", "port": SPLIT_PORT, "proxy": node}
    return rules, listener


def merge_split_script(source: str, node: str | None) -> str:
    """更新神盾自己的块，保留订阅原来的扩展脚本。"""
    if source.count(START_MARKER) != source.count(END_MARKER) or source.count(START_MARKER) > 1:
        raise ValueError("Clash 扩展脚本中的神盾标记不完整")
    if START_MARKER in source:
        before, _, tail = source.partition("\n" + START_MARKER)
        if END_MARKER not in tail:
            raise ValueError("Clash 扩展脚本中的神盾标记不完整")
        _, _, after = tail.partition(END_MARKER)
        source = before + after.removeprefix("\n")
    if node is None:
        return source

    # 使用专用端口命中第一条规则，任何域名都走同一节点。
    rules, options = split_policy(node)
    rendered_rules, rendered_listener = json.dumps(rules, ensure_ascii=True), json.dumps(options)
    return source + f"""
{START_MARKER}
const winShieldOriginalMain = typeof main === "function" ? main : config => config;
main = function (config, profileName) {{
  config = winShieldOriginalMain(config, profileName) || config;
  const listeners = config.listeners || [];
  if (listeners.some(item => item.port === {SPLIT_PORT} && item.name !== "{SPLIT_LISTENER}")) {{
    throw new Error("WinShield port {SPLIT_PORT} is occupied by an existing listener");
  }}
  config.listeners = [...listeners.filter(item => item.name !== "{SPLIT_LISTENER}"), {rendered_listener}];
  config["find-process-mode"] = config["find-process-mode"] === "always" ? "always" : "strict";
  const rules = {rendered_rules};
  config.rules = [...rules, ...(config.rules || []).filter(rule => !rules.includes(rule))];
  return config;
}};
{END_MARKER}
"""


def update_verge_script(script: Path, node: str | None) -> None:
    original = script.read_bytes()
    encoding = "utf-8-sig" if original.startswith(b"\xef\xbb\xbf") else "utf-8"
    updated = merge_split_script(original.decode(encoding), node).encode(encoding)
    if original != updated:
        with NamedTemporaryFile(dir=script.parent, prefix=".winshield-", suffix=".tmp", delete=False) as file:
            temporary = Path(file.name)
            file.write(updated)
        try:
            if script.read_bytes() != original:
                raise ValueError("Clash 扩展脚本正在被修改，请重试")
            temporary.replace(script)
        finally:
            temporary.unlink(missing_ok=True)
