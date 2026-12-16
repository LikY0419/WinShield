# AGENTS.md — 神盾 WinShield 项目上下文与 Claude 零泄露护盾规范

本文件供 Codex / AI 编码助手自动读取，确保接力开发时无缝衔接现有架构、运行环境与核心产品目标。

## 1. 核心产品定位（最高优先级）
- **名称**：神盾 WinShield (`d:\antigravity\win-shield`)
- **核心战略目标**：在保留现代 Windows 安全体检与一键「红色警戒」能力的基础上，**全面聚焦「安全使用 Claude（Claude Web / Claude Desktop / Claude Code CLI）」——固定出口 IP、彻底杜绝 DNS / IPv6 / WebRTC / 直连回退 / 时区与环境指纹等一切可能导致真实网络环境暴露或触发风控封号（Ban）的泄露因素**。
- **技术栈**：Python 3.12 + `PySide6` (Qt 6.12) + `psutil` + Windows 原生 Win32 / `winreg` / `netsh` / Windows 高级防火墙 / PowerShell。

## 2. 本机运行环境与代理生态现状
- **Python 解释器路径**：
  - 带控制台：`%LOCALAPPDATA%\Programs\Python\Python312\python.exe`
  - 无黑框 GUI：`%LOCALAPPDATA%\Programs\Python\Python312\pythonw.exe`
- **本机常见代理环境**：本机运行有 `verge-mihomo.exe`（Clash Verge / Mihomo 内核，含本地 DNS 端口如 `1053`、混合代理端口及 TUN/系统代理模式）。
- **桌面快捷方式**：`C:\Users\22700\Desktop\神盾 WinShield.lnk`（指向 `pythonw.exe "d:\antigravity\win-shield\main.py"`，图标为 `assets\winshield.ico`）
- **自动化冒烟测试与截图回归命令**（每次修改代码后必须运行自检）：
  ```powershell
  & "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe" d:\antigravity\win-shield\main.py --smoke-test "d:\antigravity\win-shield\data\smoke_shots"
  ```

## 3. 现有目录与模块职责 (v1.0 基座)
- `main.py`：应用入口、任务栏 `AppUserModelID`、`QLocalServer` 单实例防多开唤醒 (`WinShield_Desktop_SingleInstance_v1`)、Win32 `ShowWindow`/`SetForegroundWindow` 强制前置显示、`--smoke-test` 自动化测试钩子。
- `winshield/models.py`：统一数据模型。
- `winshield/utils.py`：`run_cmd_safe`（带 `CREATE_NO_WINDOW` 防闪黑框 + UTF-8/GBK 自适应解码）、`run_powershell_json`、`run_elevated_wait`（按需 UAC 提权）、`mask_secret`（敏感信息打码）。
- `winshield/scanners/`：`orchestrator.py`、`system_exposure.py`、`ai_dev_safety.py`、`network_doors.py`、`stealer_startup.py`。
- `winshield/guards/`：`clipboard_guard.py`（剪贴板防劫持）、`code_red.py`（「红色警戒」一键紧急断网 + `data/code_red_state.json` 快照 + 根目录《`恢复网络_应急脚本.bat`》）。
- `winshield/ui/`：`theme.py`、`widgets.py`、`main_window.py`（主界面 + `QSystemTrayIcon` 托盘常驻）。

## 4. 关键工程红线（严禁破坏）
1. **严禁闪黑框**：所有子进程调用必须通过 `utils.run_cmd_safe` 或携带 `CREATE_NO_WINDOW`。
2. **严禁阻塞 UI 线程**：所有公网出口 IP 探测、多源 DNS 泄露探测、防火墙规则下发、PowerShell 调用必须放入 `QThread` / 后台线程池，通过 `Signal` 回传 UI。
3. **探测克制与自身防风控**：检测出口 IP、ASN、时区和 DNS 泄露时，**严禁高频轮询请求 `claude.ai` 或 `api.anthropic.com` 本身**（避免探测行为本身触发 Cloudflare/Arkose 风控！），应使用中立的公网 IP/DNS Echo 接口（如 Cloudflare `1.1.1.1/cdn-cgi/trace`、`ipinfo.io`、`api.ip.sb`、`edns.ip-api.com` 等）结合本地路由表/代理端口状态进行判定。
4. **任何防火墙/网络锁死规则必须 100% 可逆**：所有创建的 Windows 防火墙规则必须统一使用命名前缀（如 `WinShield_ClaudeGuard_*` / `WinShield_Block_*`），写入持久化状态快照，并同步更新《`恢复网络_应急脚本.bat`》，确保任何异常情况下双击应急脚本都能一键恢复正常上网。
5. **保持单实例唤醒与窗口置顶**：不要破坏 `main.py` 中双击桌面图标唤出托盘主界面的逻辑。
