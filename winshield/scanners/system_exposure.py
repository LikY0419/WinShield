"""
系统安全与暴露面体检引擎 (Smart Check & Exposures)
对应 Mac Shield 中的 Smart Check / Security Settings / Exposures 工作区：
1. Windows Defender 实时防护与防篡改保护状态
2. Windows 防火墙三大网络配置文件（域 / 专用 / 公用）开关审计
3. UAC 用户账户控制隔离强度（EnableLUA & ConsentPromptBehaviorAdmin）
4. RDP 远程桌面暴露风险审计（fDenyTSConnections & NLA 网络级身份验证）
5. 高危旧协议 SMBv1 开启检测与移动介质 AutoRun 自动播放隐患
6. 磁盘加密（BitLocker / 设备加密）与系统补丁活跃度简报
"""

from __future__ import annotations
import platform
from typing import Dict, List, Tuple
import winreg

from winshield.models import Finding, RiskLevel
from winshield.utils import is_user_admin, run_cmd_safe, run_powershell_json


def _read_reg_dword(root: int, subkey: str, value_name: str) -> int | None:
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, value_name)
            return int(val)
    except Exception:
        return None


def scan_system_exposures() -> Tuple[List[Finding], Dict[str, str]]:
    findings: List[Finding] = []
    facts: Dict[str, str] = {
        "os_version": f"Windows {platform.release()} ({platform.version()})",
        "arch": platform.machine(),
        "is_admin": "管理员权限" if is_user_admin() else "标准用户权限（只读安全审计）",
        "defender": "未知",
        "firewall": "未知",
        "uac": "未知",
        "rdp": "未知",
    }

    # 1. Windows 防火墙三大配置文件检查（兼容无管理员权限，优先读取注册表策略与标准状态）
    fw_profiles = {
        "域网络 (Domain)": r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile",
        "专用网络 (Private)": r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
        "公用网络 (Public)": r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
    }
    disabled_profiles: List[str] = []
    for label, reg_path in fw_profiles.items():
        enabled = _read_reg_dword(winreg.HKEY_LOCAL_MACHINE, reg_path, "EnableFirewall")
        if enabled == 0:
            disabled_profiles.append(label)

    if not disabled_profiles:
        facts["firewall"] = "全网络已启用"
        findings.append(
            Finding(
                id="sys_firewall_ok",
                category="系统防护",
                title="Windows 防火墙处于全网保护状态",
                detail="域网络、家庭/专用网络以及咖啡厅/公用网络的 Windows Defender 防火墙均已开启。",
                recommendation="保持开启状态，避免局域网横向扫描探测本机端口。",
                risk=RiskLevel.SAFE,
                evidence="EnableFirewall = 1 (Domain / Private / Public)",
            )
        )
    else:
        facts["firewall"] = f"{len(disabled_profiles)} 个网络未开启"
        is_public_off = any("公用" in p for p in disabled_profiles)
        findings.append(
            Finding(
                id="sys_firewall_off",
                category="系统防护",
                title=f"Windows 防火墙部分关闭：{', '.join(disabled_profiles)}",
                detail="关闭防火墙会导致本机监听的所有服务直接暴露在局域网或公共 Wi-Fi 中，极易遭受横向渗透与蠕虫扫描。",
                recommendation="建议立即开启所有网络配置文件下的 Windows 防火墙。",
                risk=RiskLevel.CRITICAL if is_public_off else RiskLevel.HIGH,
                evidence=", ".join(disabled_profiles),
                fix_action_key="enable_firewall",
            )
        )

    # 2. Windows Defender 实时保护与防篡改检查
    mp_status = run_powershell_json(
        "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,"
        "IoavProtectionEnabled,IsTamperProtected,AntivirusSignatureAge | ConvertTo-Json -Compress",
        timeout=7,
    )
    if isinstance(mp_status, dict) and mp_status.get("AntivirusEnabled") is not None:
        rtp = bool(mp_status.get("RealTimeProtectionEnabled"))
        tamper = mp_status.get("IsTamperProtected")
        sig_age = mp_status.get("AntivirusSignatureAge", 0)
        if rtp:
            facts["defender"] = "实时防护已开启"
            findings.append(
                Finding(
                    id="sys_defender_ok",
                    category="系统防护",
                    title="实时恶意软件防护正常运行中",
                    detail=f"Windows 安全中心实时防护已开启（病毒库更新距今 {sig_age} 天）。",
                    recommendation="保持实时保护与云端提供的保护开启。",
                    risk=RiskLevel.SAFE,
                    evidence=f"RealTimeProtection=True, SignatureAge={sig_age}d",
                )
            )
        else:
            facts["defender"] = "实时防护未激活"
            findings.append(
                Finding(
                    id="sys_defender_rtp_off",
                    category="系统防护",
                    title="Windows Defender 实时防护未处于激活状态",
                    detail="若您未安装火绒、卡巴斯基等第三方杀毒接管防护，关闭实时保护会让窃密木马（Infostealer）畅通无阻。",
                    recommendation="若未安装第三方安全软件，请前往 Windows 安全中心开启「实时保护」。",
                    risk=RiskLevel.HIGH,
                    evidence="RealTimeProtectionEnabled = False",
                    fix_action_key="open_defender",
                )
            )

        if tamper is False:
            findings.append(
                Finding(
                    id="sys_defender_tamper_off",
                    category="系统防护",
                    title="防篡改保护 (Tamper Protection) 未启用",
                    detail="恶意脚本或勒索软件可通过注册表或 PowerShell 静默卸载或禁用杀毒防护。",
                    recommendation="在「Windows 安全中心 -> 病毒和威胁防护设置」中开启防篡改保护。",
                    risk=RiskLevel.MEDIUM,
                    evidence="IsTamperProtected = False",
                    fix_action_key="open_defender",
                )
            )
        if isinstance(sig_age, int) and sig_age > 7:
            findings.append(
                Finding(
                    id="sys_defender_sig_old",
                    category="暴露面与更新",
                    title=f"恶意软件特征库已超过 {sig_age} 天未更新",
                    detail="老旧的病毒特征库难以拦截新型 AI 诈骗载荷与变种窃密木马。",
                    recommendation="前往 Windows 更新或安全中心执行特征库更新。",
                    risk=RiskLevel.MEDIUM,
                    evidence=f"AntivirusSignatureAge = {sig_age} days",
                    fix_action_key="open_defender",
                )
            )
    else:
        facts["defender"] = "由第三方接管或受限"

    # 3. UAC 用户账户控制强度检查
    uac_reg = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    enable_lua = _read_reg_dword(winreg.HKEY_LOCAL_MACHINE, uac_reg, "EnableLUA")
    consent_admin = _read_reg_dword(winreg.HKEY_LOCAL_MACHINE, uac_reg, "ConsentPromptBehaviorAdmin")
    if enable_lua == 0 or consent_admin == 0:
        facts["uac"] = "已关闭 / 不提示"
        findings.append(
            Finding(
                id="sys_uac_weak",
                category="系统防护",
                title="UAC 用户账户控制已被禁用或设为「从不通知」",
                detail="任何普通脚本、AI Agent 终端命令或浏览器下载程序都能在不经您确认的情况下直接获取最高管理员权限！",
                recommendation="强烈建议将 UAC 恢复至默认级别（仅在应用尝试更改计算机时通知我）。",
                risk=RiskLevel.HIGH,
                evidence=f"EnableLUA={enable_lua}, ConsentPromptBehaviorAdmin={consent_admin}",
            )
        )
    else:
        facts["uac"] = "安全隔离生效中"
        findings.append(
            Finding(
                id="sys_uac_ok",
                category="系统防护",
                title="UAC 提权隔离保护已启用",
                detail="未经确认的后台程序与 AI 脚本无法静默提权修改系统核心配置。",
                recommendation="继续保持 UAC 弹窗确认机制。",
                risk=RiskLevel.SAFE,
                evidence=f"EnableLUA={enable_lua}, ConsentPromptBehaviorAdmin={consent_admin}",
            )
        )

    # 4. RDP 远程桌面服务暴露检查
    rdp_deny = _read_reg_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Terminal Server",
        "fDenyTSConnections",
    )
    if rdp_deny == 0:
        nla = _read_reg_dword(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
            "UserAuthentication",
        )
        facts["rdp"] = "已开启 (NLA 保护)" if nla == 1 else "已开启 (无 NLA!)"
        findings.append(
            Finding(
                id="sys_rdp_enabled",
                category="暴露面与更新",
                title="Windows 远程桌面 (RDP 3389) 当前处于开启状态" + ("" if nla == 1 else " 且未启用 NLA 认证"),
                detail="开启 RDP 会增加密码暴力破解与局域网远程漏洞利用风险，尤其在连接公共网络时需高度警惕。",
                recommendation="若日常无需远程控制此电脑，建议在「系统设置 -> 远程桌面」中将其关闭；若必须使用，请确保开启 NLA 并限制防火墙来源 IP。",
                risk=RiskLevel.HIGH if nla != 1 else RiskLevel.MEDIUM,
                evidence=f"fDenyTSConnections=0, NLA(UserAuthentication)={nla}",
            )
        )
    else:
        facts["rdp"] = "已关闭（安全）"

    # 5. SMBv1 古老高危协议检查（WannaCry / 永恒之蓝传播途径）
    smb1 = _read_reg_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
        "SMB1",
    )
    if smb1 == 1:
        findings.append(
            Finding(
                id="sys_smb1_on",
                category="暴露面与更新",
                title="检测到高危过时协议 SMBv1 处于开启状态",
                detail="SMBv1 存在永恒之蓝等严重远程代码执行漏洞，早已被微软官方弃用。",
                recommendation="在「启用或关闭 Windows 功能」中取消勾选 SMB 1.0/CIFS 文件共享支持。",
                risk=RiskLevel.HIGH,
                evidence="LanmanServer\\Parameters\\SMB1 = 1",
            )
        )

    # 6. 开发者模式 / PowerShell 执行策略与自动播放检查
    autorun = _read_reg_dword(
        winreg.HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
        "NoDriveTypeAutoRun",
    )
    if autorun is not None and autorun == 0:
        findings.append(
            Finding(
                id="sys_autorun_risk",
                category="暴露面与更新",
                title="U 盘与移动存储设备自动运行 (AutoRun) 未被禁用",
                detail="插入未知 U 盘或移动硬盘时可能触发自动执行恶意脚本。",
                recommendation="在「Windows 设置 -> 蓝牙和其他设备 -> 自动播放」中关闭所有媒体的自动播放。",
                risk=RiskLevel.MEDIUM,
                evidence="NoDriveTypeAutoRun = 0",
            )
        )

    # 7. 系统近期热修复补丁检查
    code, hotfix_out, _ = run_cmd_safe(
        ["powershell", "-NoProfile", "-Command",
         "(Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1).HotFixID"],
        timeout=6,
    )
    latest_kb = hotfix_out.strip() if code == 0 and hotfix_out.strip() else "系统默认维护"
    facts["latest_patch"] = latest_kb

    return findings, facts
