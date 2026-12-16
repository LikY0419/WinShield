"""
统一数据模型定义
供各扫描引擎、实时守护模块与 PySide6 界面层共享使用。
"""

from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import List, Optional


class RiskLevel(str, Enum):
    CRITICAL = "严重"
    HIGH = "高危"
    MEDIUM = "中危"
    LOW = "提示"
    SAFE = "安全"

    @property
    def score_penalty(self) -> int:
        return {
            RiskLevel.CRITICAL: 22,
            RiskLevel.HIGH: 12,
            RiskLevel.MEDIUM: 6,
            RiskLevel.LOW: 2,
            RiskLevel.SAFE: 0,
        }[self]

    @property
    def sort_weight(self) -> int:
        return {
            RiskLevel.CRITICAL: 0,
            RiskLevel.HIGH: 1,
            RiskLevel.MEDIUM: 2,
            RiskLevel.LOW: 3,
            RiskLevel.SAFE: 4,
        }[self]


@dataclass
class Finding:
    """通用安全体检发现项（用于智能体检与暴露面简报）"""
    id: str
    category: str          # 例如: "系统防护", "AI与开发", "网络暴露", "启动与反窃密"
    title: str
    detail: str
    recommendation: str
    risk: RiskLevel
    evidence: str = ""
    fix_action_key: Optional[str] = None  # 可选的一键修复/跳转动作标识


@dataclass
class AiAuditItem:
    """AI 编码工具 / MCP 服务 / 本地大模型端口 / API 密钥审计条目"""
    source: str            # 工具名，如 Claude / Cursor / Antigravity / Ollama / 环境变量
    item_type: str         # "MCP 服务" | "本地模型端口" | "全局密钥暴露" | "配置防篡改基线"
    name: str
    location: str
    status_text: str
    risk: RiskLevel
    detail: str
    recommendation: str


@dataclass
class PortEntry:
    """Open Doors 开放监听端口条目"""
    protocol: str          # TCP / UDP
    local_ip: str
    port: int
    exposure_scope: str    # "外部/局域网可达" vs "仅本机回环"
    pid: int
    process_name: str
    exe_path: str
    service_hint: str
    risk: RiskLevel
    risk_reason: str


@dataclass
class ConnectionEntry:
    """Connections 实时外部网络连接条目"""
    protocol: str
    local_addr: str
    remote_ip: str
    remote_port: int
    remote_host: str
    status: str
    pid: int
    process_name: str
    exe_path: str
    risk: RiskLevel
    risk_reason: str


@dataclass
class StartupEntry:
    """启动项与持久化反窃密审计条目"""
    source_type: str       # "注册表启动" | "启动文件夹" | "计划任务" | "可疑运行进程"
    name: str
    command_or_path: str
    location: str
    risk: RiskLevel
    reason: str


@dataclass
class LanDevice:
    """局域网同网设备条目"""
    ip: str
    mac: str
    vendor_hint: str
    interface_ip: str
    device_type: str       # "网关/路由器" | "局域网终端" | "疑似ARP冲突"
    risk: RiskLevel
    note: str = ""


@dataclass
class ClipboardEvent:
    """剪贴板护盾 (Paste Guard / Clipper Watch) 拦截或提醒记录"""
    timestamp: str
    event_type: str        # "恶意命令诈骗 (ClickFix)" | "钱包地址劫持警告" | "敏感凭据滞留" | "钱包地址守护中"
    risk: RiskLevel
    preview_masked: str
    detail: str
    action_taken: str


@dataclass
class SmartScanReport:
    """全量智能体检汇总报告"""
    scanned_at: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    score: int = 100
    grade_label: str = "固若金汤"
    findings: List[Finding] = field(default_factory=list)
    ai_items: List[AiAuditItem] = field(default_factory=list)
    open_ports: List[PortEntry] = field(default_factory=list)
    connections: List[ConnectionEntry] = field(default_factory=list)
    startup_items: List[StartupEntry] = field(default_factory=list)
    lan_devices: List[LanDevice] = field(default_factory=list)
    system_facts: dict = field(default_factory=dict)
