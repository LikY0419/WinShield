"""
全量智能体检编排引擎 (Smart Check Orchestrator)
统一调度五大安全扫描器，计算综合健康评分 (0~100) 与评级，支持进度回调供 UI 线程实时渲染。
"""

from __future__ import annotations
from datetime import datetime
from typing import Callable, Optional

from winshield.models import Finding, RiskLevel, SmartScanReport
from winshield.scanners.ai_dev_safety import scan_ai_and_dev_safety
from winshield.scanners.network_doors import scan_lan_devices, scan_open_doors_and_connections
from winshield.scanners.stealer_startup import scan_stealer_and_startup
from winshield.scanners.system_exposure import scan_system_exposures


ProgressCallback = Optional[Callable[[int, str], None]]


def compute_score_and_grade(findings: list[Finding]) -> tuple[int, str]:
    penalty = sum(f.risk.score_penalty for f in findings)
    score = max(18, min(100, 100 - penalty))
    if score >= 90:
        grade = "固若金汤 · 防护极佳"
    elif score >= 76:
        grade = "状态良好 · 轻度暴露"
    elif score >= 60:
        grade = "存在隐患 · 建议加固"
    else:
        grade = "高危暴露 · 亟需处置"
    return score, grade


def run_full_smart_check(on_progress: ProgressCallback = None) -> SmartScanReport:
    def emit(pct: int, msg: str) -> None:
        if on_progress:
            on_progress(pct, msg)

    all_findings: list[Finding] = []

    emit(12, "正在核查 Windows 系统防护、Defender 与防火墙暴露面...")
    sys_findings, sys_facts = scan_system_exposures()
    all_findings.extend(sys_findings)

    emit(36, "正在审计本地 AI 编程工具、MCP 服务器与全局 API 密钥安全...")
    ai_items, ai_findings = scan_ai_and_dev_safety()
    all_findings.extend(ai_findings)

    emit(62, "正在扫描本机开放监听端口 (Open Doors) 与实时外部连接...")
    open_ports, connections, net_findings = scan_open_doors_and_connections()
    all_findings.extend(net_findings)

    emit(80, "正在排查自启动持久化注册表、计划任务与内存窃密进程...")
    startup_items, stealer_findings = scan_stealer_and_startup()
    all_findings.extend(stealer_findings)

    emit(92, "正在探测当前局域网同网设备与 ARP 邻居安全...")
    lan_devices, lan_findings = scan_lan_devices()
    all_findings.extend(lan_findings)

    all_findings.sort(key=lambda f: f.risk.sort_weight)
    score, grade = compute_score_and_grade(all_findings)

    emit(100, "全量智能安全体检已完成")

    return SmartScanReport(
        scanned_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        score=score,
        grade_label=grade,
        findings=all_findings,
        ai_items=ai_items,
        open_ports=open_ports,
        connections=connections,
        startup_items=startup_items,
        lan_devices=lan_devices,
        system_facts=sys_facts,
    )
