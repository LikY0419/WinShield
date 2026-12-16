"""神盾 WinShield 说明书双版本与状态报告生成（纯逻辑）。

只生成文本/结构化数据，不联网、不读系统状态、不执行部署动作。
save_guides 是唯一写文件入口，调用方明确传入目标目录（通常为桌面）。

安全口径：
- context 只读取白名单字段（版本、拓扑、pin），其余字段不会拼进说明书；
- pin 即使误传完整 IP，也会在输出前再次打码；
- 状态报告递归脱敏订阅链接、URL、UUID、令牌、密码、密钥、完整出口 IP
  与 Windows 用户目录名，可复制给 AI 配合安装/排障；
- 优先复用 preflight / acceptance / packages 的人话报告函数。
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Mapping, Optional

try:
    from .acceptance import format_acceptance_report
    from .packages import format_package_report
    from .preflight import format_preflight_report
except Exception:
    try:
        from acceptance import format_acceptance_report  # type: ignore
        from packages import format_package_report  # type: ignore
        from preflight import format_preflight_report  # type: ignore
    except Exception:
        format_acceptance_report = None  # type: ignore
        format_package_report = None  # type: ignore
        format_preflight_report = None  # type: ignore

USER_GUIDE_FILENAME = "神盾WinShield_一分钟上手说明书.txt"
AI_GUIDE_FILENAME = "神盾WinShield_AI配合安装说明.txt"
TOPOLOGIES = {
    "A": "优化线路中转 + 家宽落地出口",
    "B": "机场节点前置加速 + 自购 VPS 落地出口",
    "C": "单机场直连节点",
    "D": "纯自建 VPS 直连",
    "E": "已有链式配置，神盾只接管专用入口",
}
_SENSITIVE_KEY_PARTS = (
    "subscription", "subscribe", "token", "password", "passwd", "secret",
    "uuid", "credential", "authorization", "cookie", "private_key",
    "access_key", "api_key", "auth_key", "session_key",
)
_URL_RE = re.compile(r"https?://[^\s<>\]\)）】\"']+", re.IGNORECASE)
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
_IPV6_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}"
    r"(?:/\d{1,3})?(?![0-9A-Fa-f:])"
)
_SECRET_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(subscription(?:_url)?|token|password|passwd|secret|uuid|"
    r"api[_-]?key|access[_-]?key|private[_-]?key|authorization|cookie)"
    r"(\s*[:=]\s*)([^\s,;，；]+)"
)
_WINDOWS_USER_PATH_RE = re.compile(r"(?i)([A-Z]:\\Users\\)[^\\/\s]+")
_LONG_TOKEN_RE = re.compile(r"\b[A-Za-z0-9_\-]{40,}\b")
_SAFE_IPS = {"127.0.0.1", "0.0.0.0", "::1"}


def _mask_ipv4(value: str) -> str:
    ip, sep, prefix = value.partition("/")
    if ip in _SAFE_IPS:
        return value
    parts = ip.split(".")
    if len(parts) != 4 or any(not p.isdigit() or int(p) > 255 for p in parts):
        return value
    return f"{parts[0]}.{parts[1]}.*.*" + (f"/{prefix}" if sep else "")


def _mask_ipv6(value: str) -> str:
    ip, sep, prefix = value.partition("/")
    if ip in _SAFE_IPS:
        return value
    first = ip.split(":", 1)[0] or "0"
    return f"{first}::*" + (f"/{prefix}" if sep else "")


def _scrub_text(value: Any) -> str:
    text = "" if value is None else str(value)
    text = _URL_RE.sub("[链接已脱敏]", text)
    text = _UUID_RE.sub("[UUID已脱敏]", text)
    text = _SECRET_ASSIGNMENT_RE.sub(r"\1\2[已脱敏]", text)
    text = _WINDOWS_USER_PATH_RE.sub(r"\1<用户>", text)
    text = _IPV4_RE.sub(lambda m: _mask_ipv4(m.group(0)), text)
    text = _IPV6_RE.sub(lambda m: _mask_ipv6(m.group(0)), text)
    text = _LONG_TOKEN_RE.sub("[长令牌已脱敏]", text)
    return text


def _mask_pin(value: Any) -> str:
    if value is None or value == "":
        return "未提供"
    if isinstance(value, (list, tuple, set)):
        values = [_mask_pin(item) for item in value]
        return "、".join(v for v in values if v != "未提供") or "未提供"
    return _scrub_text(value)


def _context_values(context: Optional[Mapping[str, Any]]) -> dict:
    ctx = context or {}
    version = (
        ctx.get("version") or ctx.get("app_version")
        or ctx.get("winshield_version") or "未标注"
    )
    topology_raw = (
        ctx.get("topology") or ctx.get("topology_type")
        or ctx.get("network_topology") or ""
    )
    topology_text = _scrub_text(topology_raw).strip()
    code = topology_text[:1].upper() if topology_text else ""
    if code in TOPOLOGIES and (
        len(topology_text) == 1 or topology_text[1:2] in {" ", "-", ":", "：", "、"}
    ):
        topology = f"{code}（{TOPOLOGIES[code]}）"
    elif topology_text:
        topology = topology_text
    else:
        topology = "未标注（部署向导中确认）"
        code = ""
    pin = None
    for key in ("pin_masked", "pin", "pin_ip", "bound_ip", "exit_ip"):
        if ctx.get(key):
            pin = ctx.get(key)
            break
    return {
        "version": _scrub_text(version),
        "topology": topology,
        "topology_code": code if code in TOPOLOGIES else "",
        "pin_masked": _mask_pin(pin),
    }


def build_user_guide(context: Optional[Mapping[str, Any]] = None) -> str:
    """生成给人看的一分钟上手说明书；context 只用版本/拓扑/pin。"""
    ctx = _context_values(context)
    return f"""神盾 WinShield 一分钟上手说明书
版本：{ctx['version']}
网络拓扑：{ctx['topology']}
绑定出口（pin，打码）：{ctx['pin_masked']}

【一分钟上手】
1. 打开神盾，先看总览与 AI 护盾状态，不要在安检未通过时强行使用受保护入口。
2. 确认代理/Clash Verge 正在运行、固定节点已选中，再点「立即复检」。
3. 六项安检全绿后点「复检并布防」；看到「固定出口已验证 · 护盾监控中」再打开受保护网页版。
4. Claude、ChatGPT、Gemini、Muse 优先从神盾的受保护入口打开；原生客户端如显示受限，不要绕过限制改走直连。
5. 用完可关闭受保护浏览器窗口；神盾可最小化到托盘继续监控，彻底退出前先确认不再需要防护。

【布防】
- 布防表示神盾已核验专用入口、固定出口、远程 DNS、IPv6 与直连锁，并持续监控漂移。
- 更换订阅、节点、pin、浏览器或代理端口后，旧布防会自动失效；改完必须重新复检并布防。
- 日常 Edge 可能受直连锁影响，这是为了阻止受保护程序绕过中继直连；不要为了图方便关闭防火墙规则。

【熔断】
- 熔断是保护动作：出口漂移、DNS 高危、代理掉线、规则被改或状态过期时，神盾会阻止受保护启动并关闭中继。
- 熔断后先停用受保护入口，不要改用普通浏览器直连登录；记下界面给出的具体原因再处理。
- 常见处理顺序：确认 Clash Verge/内核在运行 → 确认固定节点未被切换 → 点「立即复检」→ 全绿后重新布防。

【恢复】
- 代理或订阅刚恢复时不要连续猛点启动；等专用入口恢复后复检一次，确认出口仍与 pin 一致。
- 若提示净室浏览器仍在运行，先关闭上次的受保护浏览器窗口，再重新启动入口。
- 若订阅更新后规则丢失，重新应用当前订阅或在神盾中修复部署，再做完整安检；不要把其他出口临时加入 pin 白名单。

【应急】
- 网络异常且无法判断时，先退出受保护会话，运行项目目录中的「恢复网络_应急脚本.bat」，它会撤销神盾防火墙/DNS 规则并恢复快照。
- 应急恢复后防护处于关闭状态；恢复上网不等于恢复防护，之后仍需重新安装直连锁、复检并布防。
- 不要手动删除 WinShield_ 前缀规则后继续使用受保护入口；要卸载请用神盾的卸载/恢复功能完整回滚。

【常见问题】
问：为什么裸 IP 网站显示的出口和绑定出口不同？
答：部分落地节点会对裸 IP 目的地分流。神盾以域名回显与 Cloudflare 域名 trace 为准；域名出口与 pin 一致、其余安检全绿时，不必把裸 IP 出口加入白名单。

问：为什么 DNS 报警？
答：出现国内 ISP 解析器或无法核验的解析器都按高危处理。先确认流量走专用入口、远程 DNS 正常，再复检；不要关闭 DNS 检查绕过。

问：为什么端口提示占用或专用入口不可用？
答：先确认 Clash Verge 已启动且没有其他程序占用专用端口；不要随意改端口后直接布防，改动后要重新部署/复检。

问：订阅链接会被上传吗？
答：不会。订阅由你自己粘贴、只存本机；说明书和状态报告也不会包含订阅链接、节点密钥或完整出口 IP。

问：神盾能保证账号不被封吗？
答：不能承诺。神盾只负责固定出口、防直连/DNS/IPv6 等泄露并在异常时熔断；账号与平台规则风险仍需自行判断。

【安全边界】
- 不卖账号、不卖节点、不内置订阅、不承诺防封。
- 订阅只存本机；不要把订阅链接、UUID、令牌或完整 pin 发给任何人或 AI。
- 需要 AI 帮忙排障时，只发送神盾生成的脱敏状态报告和界面原因。
"""


def build_ai_guide(context: Optional[Mapping[str, Any]] = None) -> str:
    """生成 AI 配合安装说明；不包含订阅、密钥或完整 pin。"""
    ctx = _context_values(context)
    topology_lines = "\n".join(
        f"- {code}：{name}" for code, name in TOPOLOGIES.items()
    )
    return f"""神盾 WinShield AI 配合安装说明
版本：{ctx['version']}
当前拓扑：{ctx['topology']}
绑定出口（pin，打码）：{ctx['pin_masked']}

【给 AI 的工作方式】
1. 你是安装指挥，不是执行者：一次只给用户一个明确动作，等用户回报结果或截图后再下一步。
2. 涉及管理员授权、粘贴订阅、选择节点、停内核断核测试、卸载/应急恢复时，必须先说明影响并取得用户确认。
3. 只依据神盾界面、脱敏状态报告和用户截图判断；信息不足就明确说未知，不要猜测出口、DNS 或规则状态。
4. 绝不要求用户发送订阅链接、UUID、令牌、密码、节点密钥或完整 pin；排障只用打码报告。
5. 熔断时先停用受保护入口并定位原因，禁止建议关闭防火墙、直连登录、临时放宽 pin 白名单来绕过。

【拓扑 A-E 分类】
{topology_lines}
- 总原则：pin 永远绑最终出口 IP，不绑中转/前置节点。
- A：订阅内通常已有链式节点，神盾只注入专用入口，不重写机场链式；裸 IP 目的地可能被落地端分流，域名出口为准。
- B：需要用户在本机填写 VPS 落地信息或识别订阅已有链式；密钥只存本机，AI 不索取、不复述。
- C：注意机场节点出口轮换与漂移，采样不一致时应判不稳定并熔断/警告。
- D：复用 VPS 表单；机房 IP 信誉与线路质量需明示，不能包装成家宽。
- E：绝不重写用户已有链式，只接管专用入口并做冲突检测。
- 不确定拓扑时，先问出口如何搭建，再用预检与出口证据辅助判断；不要凭节点名称下结论。

【部署阶段】
S0 环境预检：识别虚拟机/物理机、系统架构、内存磁盘、WebView2、已有 Clash Verge/Python、端口占用；虚拟机建议先快照。
S1 组件准备：官方包按架构匹配，下载后先验 SHA-256/签名，校验不过不执行；已有组件先检测再决定复用或修复。
S2 订阅导入：用户自己粘贴订阅，订阅只存本机；AI 只确认界面是否导入成功，不接触链接内容。
S3 节点与 pin：选择固定节点，多次采样最终出口后绑定 pin；拓扑 B/D 的 VPS 密钥由用户在本机表单填写。
S4 规则写入：写入专用入口与国内直连分流，保留用户原配置快照；拓扑 E 不重写已有链式。
S5 直连锁：单独管理员授权安装防火墙直连锁，规则使用 WinShield_ 前缀且可完整回滚；确认日常浏览器影响范围。
S6 快捷方式与自启：按用户选择创建快捷方式/开机自启，不默认替用户开启自启。
S7 安检与布防：六项安检全绿后布防，再做四维验收；任一阶段失败先回滚该阶段并报告具体原因，不跳步。

【安检口径】
- 六项安检：代理链、固定出口、远程 DNS、IPv6 绕行、系统定位、系统时钟；任一失败不得布防。
- 四维验收：防火墙直连锁、IP 一致性、加密 DNS、断核阻断。基础三维不含断核；标准四维的断核会真停内核，必须用户确认。
- IP 一致性：双源回显 + Cloudflare 域名 trace 必须落在 pin 内；裸 IP 出口仅记录，已知节点分流不判失败，也不得因此放宽白名单。
- DNS：国内 ISP 解析器为高危失败；其余解析器须落在可信公共 DNS 官方网段或有等价核验。
- 防火墙：WinShield_ 阻断规则已启用、配置文件正常、状态代次校验通过。
- 断核：停内核后无直连泄漏、熔断触发、启动被阻止、内核自动恢复并复检布防，缺一不可。

【熔断原因对照】
- 代理或绑定配置已修改：pin/端口/浏览器等配置变化使旧验证失效；确认新配置后重新复检布防。
- 本地代理进程或监听端口已掉线：查 Clash Verge/Mihomo 是否运行、专用入口是否恢复；恢复后复检。
- 出口漂移/出口回显不一致：最终出口不在 pin 内或多源不一致；查节点切换、订阅更新、链式断环，不要临时加白名单。
- Cloudflare trace 不匹配：域名出口已漂移，按出口漂移处理；裸 IP 不同但域名一致时仅记录。
- DNS 高危/解析器未核验：查专用入口与远程 DNS，确认无国内 ISP 解析器后再复检。
- 防火墙规则/代次异常：规则被外部改动或状态不一致；用神盾修复或卸载回滚后重装直连锁。
- 租约过期/状态文件缺失：健康验证超时或状态被删；重新复检，仍失败则走修复部署。
- 固定节点变化/拓扑或网卡变化：订阅或网络环境改变；确认拓扑与节点后重新采样 pin 并布防。
- 净室浏览器仍在运行：关闭上次受保护浏览器窗口后再启动，不要强杀无关浏览器进程。

【红线】
- 不卖账号、不卖节点、不内置订阅、不承诺防封。
- 订阅只存本机；AI 不索取、不保存、不复述订阅链接、UUID、令牌、密码与节点密钥。
- 不绕过熔断、不关闭直连锁凑合使用、不把未知出口加入 pin 白名单。
- 原生客户端受限时使用受保护网页版，不用共享进程/系统代理绕行冒充隔离。
- 应急恢复会关闭防护；恢复网络后必须重新安检布防，才能继续受保护会话。

【回报格式】
每一步请用户回报：当前阶段、界面原文原因、安检/验收结论、脱敏状态报告。AI 回复应包含：判断依据、下一步唯一动作、预期结果、失败时回滚路径。
"""


def _sanitize(value: Any, key: str = "") -> Any:
    lowered = key.casefold()
    if any(part in lowered for part in _SENSITIVE_KEY_PARTS):
        return "[已脱敏]"
    if lowered == "url" or lowered.endswith("_url"):
        return "[链接已脱敏]"
    if isinstance(value, Mapping):
        return {_scrub_text(k): _sanitize(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_sanitize(item, key) for item in value]
    if isinstance(value, Path):
        return _scrub_text(str(value))
    if isinstance(value, bytes):
        return "[二进制数据已省略]"
    if isinstance(value, str):
        if lowered == "sha256" and len(value) > 12:
            return f"{value[:12]}…"
        return _scrub_text(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return _scrub_text(value)


def _section_summary(title: str, data: Any, formatter) -> str:
    if data is None or data == [] or data == {}:
        return f"【{title}】\n未提供"
    if formatter is not None:
        try:
            return f"【{title}】\n{_scrub_text(formatter(data))}"
        except Exception:
            pass
    return f"【{title}】\n已提供结构化数据，详见 JSON（已脱敏）"


def _overall_status(acceptance: Any, packages: Any) -> str:
    if isinstance(packages, Mapping):
        package_items = [packages]
    elif isinstance(packages, (list, tuple)):
        package_items = [p for p in packages if isinstance(p, Mapping)]
    else:
        package_items = []
    if any(
        str(p.get("status", "")).casefold() in {"fail", "failed", "error"}
        for p in package_items
    ):
        return "fail"
    if isinstance(acceptance, Mapping):
        overall = str(acceptance.get("overall", "")).casefold()
        if overall in {"pass", "fail"}:
            return overall
        if acceptance.get("failed"):
            return "fail"
    if package_items and all(
        str(p.get("status", "")).casefold()
        in {"downloaded", "skipped", "pass", "skip"}
        for p in package_items
    ):
        return "pass"
    return "unknown"


def build_status_report(preflight: Any = None, acceptance: Any = None,
                        packages: Any = None) -> dict:
    """生成机器可读 JSON + 人话摘要的脱敏状态报告。

    返回 schema/overall/preflight/acceptance/packages（已脱敏）、
    summary 人话摘要，以及 json/json_text 两份相同的 JSON 文本。
    """
    data = {
        "schema": "winshield.status-report/v1",
        "overall": _overall_status(acceptance, packages),
        "preflight": _sanitize(preflight),
        "acceptance": _sanitize(acceptance),
        "packages": _sanitize(packages),
    }
    overall_cn = {"pass": "通过", "fail": "未通过", "unknown": "未知"}[data["overall"]]
    summary = "\n\n".join((
        f"神盾 WinShield 状态报告\n总状态：{overall_cn}（{data['overall']}）",
        _section_summary("环境预检", preflight, format_preflight_report),
        _section_summary("四维验收", acceptance, format_acceptance_report),
        _section_summary("官方包下载与校验", packages, format_package_report),
        "说明：本报告已脱敏，不含订阅链接、节点密钥、令牌或完整出口 IP。",
    ))
    json_text = json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True)
    return {**data, "summary": summary, "json": json_text, "json_text": json_text}


def save_guides(dir, context: Optional[Mapping[str, Any]] = None) -> dict:
    """把双版本说明书写为 .txt 到目标目录，返回两份文件路径。"""
    target = Path(dir)
    target.mkdir(parents=True, exist_ok=True)
    user_path = target / USER_GUIDE_FILENAME
    ai_path = target / AI_GUIDE_FILENAME
    user_path.write_text(build_user_guide(context), encoding="utf-8")
    ai_path.write_text(build_ai_guide(context), encoding="utf-8")
    return {"user_guide": str(user_path), "ai_guide": str(ai_path)}


__all__ = [
    "AI_GUIDE_FILENAME",
    "TOPOLOGIES",
    "USER_GUIDE_FILENAME",
    "build_ai_guide",
    "build_status_report",
    "build_user_guide",
    "save_guides",
]
