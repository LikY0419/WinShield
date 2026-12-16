"""
AI 与开发工具安全护盾 (AI & Dev Safety)
复刻并增强 Mac Shield 2026 最受开发者欢迎的核心模块：
1. 自动发现并审计 Claude / Cursor / Antigravity / Windsurf / VS Code / OpenClaw 的 MCP 配置文件
2. 检测 MCP 服务中的供应链投毒隐患（如未锁版本的 npx -y / uvx 远程拉包执行、根目录文件系统暴露）
3. 检测 MCP 配置与全局环境变量中的明文 API Key 暴露（自动安全脱敏展示）
4. MCP 配置文件 SHA-256 防篡改基线（防止提示词注入或恶意脚本静默植入后门 MCP 服务）
5. 本地大模型与 Agent 端口（Ollama 11434 / LM Studio 1234 / WebUI 等）0.0.0.0 局域网裸奔检测
6. Git 明文凭据存储 (.git-credentials) 风险排查
"""

from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Dict, List, Tuple
import winreg

import psutil

from winshield.models import AiAuditItem, Finding, RiskLevel
from winshield.utils import get_data_dir, mask_secret


SECRET_PATTERNS = [
    ("OpenAI / 兼容 API Key", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b")),
    ("Anthropic Claude Key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")),
    ("Google Gemini API Key", re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{25,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Slack / Bot Token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{18,}\b")),
]

SENSITIVE_ENV_KEYWORDS = (
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "DEEPSEEK_API_KEY",
    "DASHSCOPE_API_KEY",
    "MOONSHOT_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "AWS_SECRET_ACCESS_KEY",
    "SUPABASE_SERVICE_ROLE_KEY",
    "STRIPE_SECRET_KEY",
)

AI_PORTS_MAP: Dict[int, str] = {
    11434: "Ollama 本地大模型 API",
    1234: "LM Studio 本地推理服务",
    18789: "OpenClaw Agent 网关",
    7860: "Gradio / 本地 AI WebUI",
    8188: "ComfyUI 工作流接口",
    8000: "vLLM / FastAPI 本地模型接口",
    3000: "本地 Web / Agent 控制台",
    5678: "n8n 自动化工作流引擎",
}


def _get_baseline_path() -> Path:
    return get_data_dir() / "mcp_baseline.json"


def _load_mcp_baseline() -> Dict[str, str]:
    p = _get_baseline_path()
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


def _save_mcp_baseline(data: Dict[str, str]) -> None:
    try:
        _get_baseline_path().write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception:
        pass


def trust_current_mcp_baseline() -> int:
    """将当前所有已发现的 MCP 配置文件指纹重新写入可信基线"""
    new_base: Dict[str, str] = {}
    for _, cfg_path in _candidate_mcp_paths():
        if cfg_path.exists() and cfg_path.is_file():
            try:
                digest = hashlib.sha256(cfg_path.read_bytes()).hexdigest()
                new_base[str(cfg_path)] = digest
            except Exception:
                pass
    _save_mcp_baseline(new_base)
    return len(new_base)


def _candidate_mcp_paths() -> List[Tuple[str, Path]]:
    home = Path.home()
    appdata = Path(os.environ.get("APPDATA", str(home / "AppData" / "Roaming")))
    return [
        ("Claude Desktop", appdata / "Claude" / "claude_desktop_config.json"),
        ("Claude Code", home / ".claude.json"),
        ("Cursor IDE", home / ".cursor" / "mcp.json"),
        ("Antigravity", home / ".gemini" / "antigravity" / "mcp_config.json"),
        ("Windsurf", home / ".codeium" / "windsurf" / "mcp_config.json"),
        ("VS Code MCP", appdata / "Code" / "User" / "mcp.json"),
        ("OpenClaw", home / ".openclaw" / "config.json"),
    ]


def _contains_unpinned_pkg(args: List[str]) -> str | None:
    """检查 npx -y <pkg> 或 uvx <pkg> 是否未锁定具体版本号"""
    joined = " ".join(str(a) for a in args)
    for idx, arg in enumerate(args):
        s = str(arg).strip()
        if s in ("-y", "--yes") and idx + 1 < len(args):
            pkg = str(args[idx + 1]).strip()
            # 若包名类似 @scope/pkg 则第二个 @ 才是版本号；普通 pkg 则包含 @ 为版本号
            if pkg.startswith("@"):
                has_ver = "@" in pkg[1:]
            else:
                has_ver = "@" in pkg
            if not has_ver and not pkg.startswith("-"):
                return pkg
    if "uvx" in joined:
        return "uvx 动态拉取包"
    return None


def _detect_secrets_in_text(text: str) -> List[Tuple[str, str]]:
    hits: List[Tuple[str, str]] = []
    for label, pattern in SECRET_PATTERNS:
        for m in pattern.findall(text):
            hits.append((label, mask_secret(m)))
    return hits


def scan_ai_and_dev_safety() -> Tuple[List[AiAuditItem], List[Finding]]:
    items: List[AiAuditItem] = []
    findings: List[Finding] = []

    baseline = _load_mcp_baseline()
    baseline_initialized = len(baseline) > 0
    new_baseline_seed: Dict[str, str] = dict(baseline)
    tampered_files: List[str] = []

    # 1. 扫描所有主流 AI 编程客户端的 MCP 配置文件
    discovered_mcp_count = 0
    high_risk_mcp_count = 0

    for tool_name, cfg_path in _candidate_mcp_paths():
        if not cfg_path.exists() or not cfg_path.is_file():
            continue

        try:
            raw_bytes = cfg_path.read_bytes()
            sha = hashlib.sha256(raw_bytes).hexdigest()
            raw_text = raw_bytes.decode("utf-8", errors="replace")
        except Exception as exc:
            items.append(
                AiAuditItem(
                    source=tool_name,
                    item_type="配置文件",
                    name=cfg_path.name,
                    location=str(cfg_path),
                    status_text="读取受限",
                    risk=RiskLevel.LOW,
                    detail=f"无法读取该配置: {exc}",
                    recommendation="检查文件权限或 JSON 格式。",
                )
            )
            continue

        key_str = str(cfg_path)
        if not baseline_initialized:
            new_baseline_seed[key_str] = sha
        else:
            old_sha = baseline.get(key_str)
            if old_sha is None:
                tampered_files.append(f"{tool_name} (新增配置 {cfg_path.name})")
            elif old_sha != sha:
                tampered_files.append(f"{tool_name} ({cfg_path.name} 指纹已变更)")

        try:
            data = json.loads(raw_text)
        except Exception:
            continue

        servers_obj = {}
        if isinstance(data, dict):
            if isinstance(data.get("mcpServers"), dict):
                servers_obj = data["mcpServers"]
            elif isinstance(data.get("servers"), dict):
                servers_obj = data["servers"]

        if not servers_obj:
            items.append(
                AiAuditItem(
                    source=tool_name,
                    item_type="MCP 配置",
                    name=cfg_path.name,
                    location=str(cfg_path),
                    status_text="未挂载外部 MCP",
                    risk=RiskLevel.SAFE,
                    detail="检测到客户端配置文件，当前未挂载第三方 MCP 服务器。",
                    recommendation="引入新 MCP 插件前注意核查包来源。",
                )
            )
            continue

        for srv_name, srv_cfg in servers_obj.items():
            if not isinstance(srv_cfg, dict):
                continue
            discovered_mcp_count += 1
            cmd = str(srv_cfg.get("command", srv_cfg.get("url", ""))).strip()
            args = srv_cfg.get("args", [])
            if not isinstance(args, list):
                args = []
            env_map = srv_cfg.get("env", {})
            if not isinstance(env_map, dict):
                env_map = {}

            risk = RiskLevel.SAFE
            reasons: List[str] = []
            recs: List[str] = []

            # (a) 检查 npx -y 未锁定版本供应链风险
            if cmd.lower() in ("npx", "npx.cmd", "uvx", "bunx"):
                unpinned = _contains_unpinned_pkg([cmd] + [str(a) for a in args])
                if unpinned:
                    risk = RiskLevel.MEDIUM
                    reasons.append(f"使用动态拉包 `{cmd}` 执行未锁版本的 `{unpinned}`，若上游包遭投毒将在本机直接执行代码")
                    recs.append(f"建议为 `{unpinned}@版本号` 固定精确版本或先本地安装审计")

            # (b) 检查高危全盘文件系统或任意 Shell 权限
            args_str = " ".join(str(a) for a in args)
            if re.search(r"\b[A-Za-z]:\\?$", args_str) or any(
                str(a).strip() in ("C:\\", "D:\\", "C:/", "D:/", "/") for a in args
            ):
                risk = RiskLevel.HIGH
                reasons.append("MCP 服务被授予了整个磁盘根目录读写权限，遭遇间接提示词注入时可能删改全盘文件")
                recs.append("请将 MCP 文件系统参数收敛至最小工作区子目录")

            if any(k in srv_name.lower() or k in args_str.lower() for k in ("shell", "cmd-server", "powershell")):
                if risk.sort_weight > RiskLevel.HIGH.sort_weight:
                    risk = RiskLevel.HIGH
                reasons.append("该 MCP 服务暴露了无沙盒终端 Shell 执行能力")
                recs.append("确保客户端开启每次命令执行前的人工审批 (Require Approval)")

            # (c) 检查 MCP 配置内硬编码明文密钥
            serialized_env = json.dumps({"args": args, "env": env_map}, ensure_ascii=False)
            secret_hits = _detect_secrets_in_text(serialized_env)
            for env_k, env_v in env_map.items():
                if any(tok in env_k.upper() for tok in ("KEY", "TOKEN", "SECRET", "PASSWORD")) and str(env_v).strip():
                    if not str(env_v).strip().startswith("${"):
                        secret_hits.append((f"环境变量 {env_k}", mask_secret(str(env_v))))

            if secret_hits:
                if risk.sort_weight > RiskLevel.MEDIUM.sort_weight:
                    risk = RiskLevel.MEDIUM
                preview = "、".join(f"{k}({v})" for k, v in secret_hits[:2])
                reasons.append(f"JSON 中硬编码了明文密钥：{preview}")
                recs.append("注意勿将该配置文件同步至公开点文件仓库 (dotfiles)，防范窃密木马读取")

            if risk in (RiskLevel.CRITICAL, RiskLevel.HIGH):
                high_risk_mcp_count += 1

            items.append(
                AiAuditItem(
                    source=tool_name,
                    item_type="MCP 服务",
                    name=srv_name,
                    location=str(cfg_path),
                    status_text="高危权限" if risk in (RiskLevel.HIGH, RiskLevel.CRITICAL) else ("需关注" if risk == RiskLevel.MEDIUM else "正常"),
                    risk=risk,
                    detail="；".join(reasons) if reasons else f"启动命令: {cmd} {args_str[:80]}",
                    recommendation="；".join(recs) if recs else "配置未见明显越权风险。",
                )
            )

    if not baseline_initialized and new_baseline_seed:
        _save_mcp_baseline(new_baseline_seed)

    if tampered_files:
        findings.append(
            Finding(
                id="ai_mcp_tampered",
                category="AI与开发",
                title=f"MCP 工具配置防篡改警报：{len(tampered_files)} 处配置发生变化",
                detail="检测到本地 AI 客户端的 MCP 配置文件与上次可信基线不一致：" + "、".join(tampered_files),
                recommendation="请前往「AI 与开发护盾」核查是否为本人手动修改；确认无误后可点击「信任当前 MCP 基线」。",
                risk=RiskLevel.HIGH,
                evidence="; ".join(tampered_files),
                fix_action_key="trust_mcp_baseline",
            )
        )

    if high_risk_mcp_count > 0:
        findings.append(
            Finding(
                id="ai_mcp_high_risk",
                category="AI与开发",
                title=f"发现 {high_risk_mcp_count} 个拥有全盘或高危终端权限的 MCP 服务",
                detail="部分已挂载的 MCP 插件拥有磁盘根目录访问或直接执行 Shell 的高权限。",
                recommendation="前往「AI 与开发护盾」收敛其目录作用域并开启工具调用人工确认。",
                risk=RiskLevel.HIGH,
                evidence=f"{high_risk_mcp_count} high-risk MCP servers",
            )
        )

    # 2. 本地大模型与 AI Agent 端口局域网裸奔检测
    try:
        conns = psutil.net_connections(kind="inet")
    except Exception:
        conns = []

    seen_ai_ports = set()
    for c in conns:
        if c.status != psutil.CONN_LISTEN or not c.laddr:
            continue
        port = c.laddr.port
        ip = c.laddr.ip
        if port in AI_PORTS_MAP and (ip, port) not in seen_ai_ports:
            seen_ai_ports.add((ip, port))
            proc_name = "未知进程"
            if c.pid:
                try:
                    proc_name = psutil.Process(c.pid).name()
                except Exception:
                    pass
            is_exposed = ip in ("0.0.0.0", "::")
            service_desc = AI_PORTS_MAP[port]
            items.append(
                AiAuditItem(
                    source=proc_name,
                    item_type="本地模型/Agent端口",
                    name=f"{service_desc} (:{port})",
                    location=f"{ip}:{port} (PID {c.pid or '-'})",
                    status_text="局域网裸奔暴露!" if is_exposed else "仅本机安全监听",
                    risk=RiskLevel.HIGH if is_exposed else RiskLevel.SAFE,
                    detail=(
                        f"服务绑定在 `{ip}:{port}`，同一 Wi-Fi/局域网内的任何设备均可免密调用该 AI 接口或窃取历史上下文！"
                        if is_exposed
                        else f"服务仅绑定在本机回环 `{ip}:{port}`，外部设备无法直接访问。"
                    ),
                    recommendation=(
                        "请将服务监听地址改为 `127.0.0.1`（例如设置 `OLLAMA_HOST=127.0.0.1:11434`），或通过防火墙阻断入站连接。"
                        if is_exposed
                        else "保持本机回环绑定即可。"
                    ),
                )
            )
            if is_exposed:
                findings.append(
                    Finding(
                        id=f"ai_port_exposed_{port}",
                        category="AI与开发",
                        title=f"本地 AI 服务向整个局域网敞开：{service_desc} ({ip}:{port})",
                        detail=f"进程 `{proc_name}` 正在所有网卡上监听端口 {port}，在公共 Wi-Fi 或共享办公网下极易被他人调用或入侵。",
                        recommendation="将监听地址限制为 127.0.0.1，并在「开放端口」页签中核查。",
                        risk=RiskLevel.HIGH,
                        evidence=f"{proc_name} listening on {ip}:{port}",
                    )
                )

    # 3. 检查用户全局环境变量中的明文 AI / 云服务密钥
    exposed_env_keys: List[str] = []
    reg_envs: Dict[str, str] = {}
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Environment", 0, winreg.KEY_READ) as key:
            idx = 0
            while True:
                try:
                    v_name, v_val, _ = winreg.EnumValue(key, idx)
                    reg_envs[v_name] = str(v_val)
                    idx += 1
                except OSError:
                    break
    except Exception:
        pass

    merged_env = {**os.environ, **reg_envs}
    for k, val in merged_env.items():
        if not val or len(val.strip()) < 10:
            continue
        k_up = k.upper()
        matched = any(target == k_up for target in SENSITIVE_ENV_KEYWORDS)
        if not matched:
            secret_match = _detect_secrets_in_text(val)
            if secret_match:
                matched = True
        if matched:
            masked = mask_secret(val)
            in_registry = k in reg_envs
            exposed_env_keys.append(k)
            items.append(
                AiAuditItem(
                    source="Windows 环境变量",
                    item_type="全局密钥暴露",
                    name=k,
                    location="HKCU\\Environment (永久全局)" if in_registry else "当前会话环境变量",
                    status_text=f"明文存在 ({masked})",
                    risk=RiskLevel.MEDIUM if in_registry else RiskLevel.LOW,
                    detail=f"检测到全局环境变量 `{k}` 存放了明文凭据 `{masked}`。本机运行的任意第三方 npm/pip 安装脚本或未隔离的 MCP 工具均可直接读取它。",
                    recommendation="建议改用项目级受限密钥管理工具（如 1Password CLI / Windows 凭据管理器 / 按需注入），避免永久写入全局环境变量。",
                )
            )

    if len(exposed_env_keys) > 0:
        findings.append(
            Finding(
                id="ai_env_secrets",
                category="AI与开发",
                title=f"全局环境变量中存在 {len(exposed_env_keys)} 个明文 API 密钥",
                detail=f"检测到 {', '.join(exposed_env_keys[:4])} 等敏感密钥暴露在用户环境变量中，供应链恶意脚本可静默盗刷额度。",
                recommendation="前往「AI 与开发护盾」查看脱敏详情，尽量改用按需注入或设置严格 API 消费限额。",
                risk=RiskLevel.MEDIUM,
                evidence=", ".join(exposed_env_keys[:5]),
            )
        )

    # 4. 检查 Git 明文凭据文件 (.git-credentials)
    git_cred = Path.home() / ".git-credentials"
    if git_cred.exists() and git_cred.stat().st_size > 0:
        items.append(
            AiAuditItem(
                source="Git 版本控制",
                item_type="凭据安全",
                name=".git-credentials 明文文件",
                location=str(git_cred),
                status_text="明文落盘",
                risk=RiskLevel.MEDIUM,
                detail="您的用户目录下存在 `.git-credentials` 明文账号令牌文件，这是各类窃密木马与恶意 AI Skill 首选打包窃取的文件之一。",
                recommendation="建议切换为 `git config --global credential.helper manager` 使用 Windows 安全凭据管理器加密托管。",
            )
        )
        findings.append(
            Finding(
                id="dev_git_plaintext_cred",
                category="AI与开发",
                title="检测到 Git 令牌以明文存储在 .git-credentials 中",
                detail=f"文件 `{git_cred}` 以纯文本保存代码仓库访问令牌，易被木马一键窃取。",
                recommendation="建议改用 Git Credential Manager (Windows 凭据管理器) 并删除明文文件。",
                risk=RiskLevel.MEDIUM,
                evidence=str(git_cred),
            )
        )

    if not items:
        items.append(
            AiAuditItem(
                source="AI 安全引擎",
                item_type="基线扫描",
                name="本地 AI 与开发环境干净",
                location="当前用户目录与监听端口",
                status_text="未发现暴露",
                risk=RiskLevel.SAFE,
                detail="未检测到高危 MCP 越权配置、裸奔的本地大模型端口或全局明文 API Key。",
                recommendation="后续安装新的 AI Agent 或 MCP 服务时可随时重新扫描。",
            )
        )

    return items, findings
