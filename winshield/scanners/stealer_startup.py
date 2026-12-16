"""
窃密木马防御与启动项持久化审计 (Stealer Defense & Persistence Watch)
复刻 Mac Shield 的 Stealer Watch 与启动审计模块：
1. 审计 HKCU / HKLM 的 Run 与 RunOnce 自启动注册表键
2. 审计当前用户与公共「启动 (Startup)」目录中的快捷方式/脚本
3. 审计第三方高危计划任务（排除微软系统官方任务）
4. 实时排查内存中是否存在典型的 Infostealer（信息窃取木马）特征进程（如从 Temp/Downloads 运行的脚本、混淆命令等）
"""

from __future__ import annotations
import os
from pathlib import Path
from typing import List, Tuple
import winreg

import psutil

from winshield.models import Finding, RiskLevel, StartupEntry
from winshield.utils import run_powershell_json


HIGH_RISK_CMD_TOKENS = (
    "powershell",
    "pwsh",
    "mshta",
    "wscript",
    "cscript",
    "regsvr32",
    "rundll32",
    "certutil",
    "bitsadmin",
    "-enc",
    "encodedcommand",
    "frombase64string",
    "invoke-expression",
)

TEMP_RISK_DIRS = (
    "\\appdata\\local\\temp\\",
    "\\downloads\\",
    "\\users\\public\\",
    "\\perflogs\\",
)


def _evaluate_persistence_risk(cmd_or_path: str) -> Tuple[RiskLevel, str]:
    low = cmd_or_path.lower()
    has_temp = any(d in low for d in TEMP_RISK_DIRS)
    has_lolbin = any(t in low for t in HIGH_RISK_CMD_TOKENS)

    if has_temp and has_lolbin:
        return RiskLevel.CRITICAL, "高度可疑：从临时/公共目录自启动执行系统脚本宿主命令（典型窃密木马驻留特征）"
    if has_temp:
        return RiskLevel.HIGH, "自启动程序位于临时或下载文件夹中，正规安装软件极少驻留于此"
    if "-enc" in low or "frombase64string" in low or "mshta" in low:
        return RiskLevel.CRITICAL, "自启动项包含 Base64 混淆载荷或高危 mshta 调用"
    if has_lolbin:
        return RiskLevel.MEDIUM, "调用了命令行/脚本解释器自启动，建议确认是否为本人创建的自动化脚本"
    return RiskLevel.SAFE, "常规应用自启动路径"


def scan_stealer_and_startup() -> Tuple[List[StartupEntry], List[Finding]]:
    entries: List[StartupEntry] = []
    findings: List[Finding] = []

    # 1. 注册表 Run / RunOnce 扫描
    reg_targets = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU\\...\\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU\\...\\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM\\...\\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM\\...\\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM\\WOW64\\Run"),
    ]

    for root, subkey, label in reg_targets:
        try:
            with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as key:
                idx = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(key, idx)
                        idx += 1
                        cmd_str = str(val).strip()
                        if not cmd_str:
                            continue
                        risk, reason = _evaluate_persistence_risk(cmd_str)
                        entries.append(
                            StartupEntry(
                                source_type="注册表启动",
                                name=name,
                                command_or_path=cmd_str,
                                location=label,
                                risk=risk,
                                reason=reason,
                            )
                        )
                    except OSError:
                        break
        except Exception:
            continue

    # 2. Windows 启动文件夹扫描
    appdata = os.environ.get("APPDATA", "")
    progdata = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
    startup_dirs = [
        ("用户启动目录", Path(appdata) / r"Microsoft\Windows\Start Menu\Programs\Startup"),
        ("全局启动目录", Path(progdata) / r"Microsoft\Windows\Start Menu\Programs\Startup"),
    ]
    for dir_label, sdir in startup_dirs:
        if not sdir.exists():
            continue
        for f in sdir.iterdir():
            if f.name.lower() == "desktop.ini":
                continue
            ext = f.suffix.lower()
            risk = RiskLevel.SAFE
            reason = "启动目录快捷方式/程序"
            if ext in (".vbs", ".bat", ".cmd", ".ps1", ".js", ".hta", ".wsf"):
                risk = RiskLevel.MEDIUM
                reason = f"启动目录中存在脚本文件 ({ext})，请确认是否为本人放置（例如悬浮窗启动器）"
            entries.append(
                StartupEntry(
                    source_type="启动文件夹",
                    name=f.name,
                    command_or_path=str(f),
                    location=dir_label,
                    risk=risk,
                    reason=reason,
                )
            )

    # 3. 第三方计划任务快速抽检（过滤掉庞大的 \Microsoft\ 系统内置任务）
    tasks_json = run_powershell_json(
        "Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' -and $_.State -ne 'Disabled' } | "
        "Select-Object -First 35 TaskName, TaskPath, "
        "@{Name='Execute';Expression={($_.Actions | Select-Object -First 1).Execute}}, "
        "@{Name='Arguments';Expression={($_.Actions | Select-Object -First 1).Arguments}} | "
        "ConvertTo-Json -Compress",
        timeout=8,
    )
    if isinstance(tasks_json, dict):
        tasks_json = [tasks_json]
    if isinstance(tasks_json, list):
        for t in tasks_json:
            if not isinstance(t, dict):
                continue
            exe = str(t.get("Execute") or "").strip()
            args = str(t.get("Arguments") or "").strip()
            full_cmd = f"{exe} {args}".strip()
            if not full_cmd:
                continue
            risk, reason = _evaluate_persistence_risk(full_cmd)
            entries.append(
                StartupEntry(
                    source_type="计划任务",
                    name=str(t.get("TaskName") or "未命名任务"),
                    command_or_path=full_cmd,
                    location=f"计划任务 {t.get('TaskPath', '\\')}",
                    risk=risk,
                    reason=reason,
                )
            )

    # 4. 内存中可疑窃密进程行为扫描 (Stealer Watch)
    for proc in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
        try:
            info = proc.info
            pname = (info.get("name") or "").lower()
            exe = info.get("exe") or ""
            cmdline_list = info.get("cmdline") or []
            cmdline = " ".join(str(x) for x in cmdline_list)
            cmd_low = cmdline.lower()
            exe_low = exe.lower()

            if ("-enc" in cmd_low or "-encodedcommand" in cmd_low) and pname in ("powershell.exe", "pwsh.exe"):
                entries.append(
                    StartupEntry(
                        source_type="可疑内存进程",
                        name=f"{info.get('name')} (PID {info.get('pid')})",
                        command_or_path=cmdline[:220],
                        location="实时内存进程",
                        risk=RiskLevel.HIGH,
                        reason="检测到正在执行 Base64 编码混淆的 PowerShell 进程！",
                    )
                )
            elif pname in ("mshta.exe", "wscript.exe") and any(d in cmd_low for d in TEMP_RISK_DIRS):
                entries.append(
                    StartupEntry(
                        source_type="可疑内存进程",
                        name=f"{info.get('name')} (PID {info.get('pid')})",
                        command_or_path=cmdline[:220],
                        location="实时内存进程",
                        risk=RiskLevel.CRITICAL,
                        reason="检测到脚本宿主正在执行临时目录载荷（极高窃密木马嫌疑）！",
                    )
                )
            elif exe_low and any(d in exe_low for d in ("\\appdata\\local\\temp\\",)) and not any(
                legit in pname for legit in ("setup", "install", "update", "winget", "python", "dismhost")
            ):
                entries.append(
                    StartupEntry(
                        source_type="可疑内存进程",
                        name=f"{info.get('name')} (PID {info.get('pid')})",
                        command_or_path=exe,
                        location="Temp 临时目录运行中",
                        risk=RiskLevel.MEDIUM,
                        reason="非安装类可执行程序正直接从系统 Temp 临时文件夹运行。",
                    )
                )
        except Exception:
            continue

    entries.sort(key=lambda e: (e.risk.sort_weight, e.source_type, e.name.lower()))

    high_persistence = [e for e in entries if e.risk in (RiskLevel.CRITICAL, RiskLevel.HIGH)]
    if high_persistence:
        sample = "、".join(e.name for e in high_persistence[:3])
        findings.append(
            Finding(
                id="stealer_high_persistence",
                category="启动与反窃密",
                title=f"反窃密雷达发现 {len(high_persistence)} 个高风险自启动或内存驻留项",
                detail=f"涉及项目：{sample}。请核实是否为未知程序驻留。",
                recommendation="前往「启动项与反窃密」工作区查看完整命令行路径并清理异常项。",
                risk=RiskLevel.CRITICAL if any(e.risk == RiskLevel.CRITICAL for e in high_persistence) else RiskLevel.HIGH,
                evidence=sample,
            )
        )
    else:
        findings.append(
            Finding(
                id="stealer_clean",
                category="启动与反窃密",
                title=f"已完成 {len(entries)} 项系统持久化与反窃密内存核查，未见木马驻留特征",
                detail="注册表启动键、启动目录、第三方计划任务与活跃进程中均未发现混淆脚本或临时目录驻留木马。",
                recommendation="保持良好的下载习惯，勿在终端粘贴来历不明的验证命令。",
                risk=RiskLevel.SAFE,
                evidence=f"Audited {len(entries)} persistence/process items",
            )
        )

    return entries, findings
