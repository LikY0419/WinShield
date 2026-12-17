# 🛡️ 神盾 WinShield (Windows 版 Mac Shield)

灵感源自 2026 年在 macOS 社区爆火的现代安全工具 **Mac Shield (`macshield.app`)**，基于 **Python 3.12 + PySide6 + psutil** 原生适配 Windows 10 / 11，纯源码开放结构，方便随时阅读、修改与二次调试。

---

## 一键部署 MVP

在「AI 固定出口护盾 → 一键部署」中可以选择 A 链式订阅、B 机场前置和自有 VPS、C 单订阅、D 自有 VPS 直连或 E 接管现有 Clash Verge 链路。向导按阶段保存快照，并复用现有出口核验、Edge 直连锁和六项安检。安装包、构建和恢复流程见[部署手册](installer/README.md)，AdsPower 与签名更新建议见[二期评估](docs/phase-2-assessments.md)。

## ✨ 核心工作区与功能矩阵

1. **🛡️ 智能体检总览 (Smart Check & Briefing)**
   - 一键只读扫描 Windows Defender 实时保护/防篡改、三大网络防火墙配置、UAC 提权隔离、RDP 远程桌面暴露、SMBv1 老旧协议漏洞及自动播放隐患，生成 0~100 动态健康评分。
2. **🤖 AI 与开发护盾 (AI & Dev Safety)**
   - 自动发现并审计 **Claude Desktop / Claude Code / Cursor / Antigravity / Windsurf / VS Code / OpenClaw** 的本地 MCP 配置文件。
   - 识别未锁定版本的动态拉包 (`npx -y` / `uvx`) 供应链风险、全盘根目录挂载风险及硬编码明文 API Key（界面全程安全脱敏展示）。
   - **MCP 防篡改指纹基线**：通过 SHA-256 追踪配置变动，防止提示词注入或恶意脚本静默植入后门 MCP 服务。
   - **本地大模型局域网裸奔检测**：检测 Ollama (`11434`)、LM Studio (`1234`)、ComfyUI (`8188`)、Gradio (`7860`) 等是否绑定在 `0.0.0.0` 向整个 Wi-Fi 免密敞开。
3. **🚪 开放端口审计 (Open Doors)**
   - 区分 `0.0.0.0 / ::`（局域网/外网可达）与 `127.0.0.1`（仅本机回环），关联进程路径与高危端口研判，支持一键终止可疑监听进程。
4. **🌐 实时外部连接监控 (Live Connections)**
   - 实时查看所有对外活跃连接，多线程缓存解析反向 DNS 真实域名，标记临时目录或系统脚本 (`powershell` / `mshta` / `wscript`) 异常外联，支持**一键添加 Windows 防火墙出站封禁规则**。
5. **📋 剪贴板防劫持护盾 (Paste Guard & Crypto Clipper Watch)**
   - 基于 Qt 原生 `QClipboard.dataChanged` 事件信号（零 CPU 轮询开销）。
   - **ClickFix 诈骗拦截**：识别并自动净化网页诱导用户按 `Win+R` 粘贴执行的隐藏/混淆 PowerShell、IEX/IRM、MSHTA 等木马命令。
   - **盗币木马 (Clipper) 监测**：守护 ETH / BTC / TRON 钱包地址，若复制后瞬间遭后台进程偷换地址将立即报警并冻结剪贴板。
   - **敏感密钥自动焚毁**：复制 API Key 或私钥 60 秒后自动无痕清空剪贴板，内置一键无害化安全演练按钮。
6. **🕵️ 启动项与反窃密审计 (Stealer & Persistence Watch)**
   - 扫描注册表 `Run` / `RunOnce`、用户与全局启动目录、第三方计划任务及内存中带混淆特征的可疑驻留进程。
7. **📡 局域网同网设备雷达 (LAN Devices)**
   - 探测同网段网关与邻居终端、识别设备厂商 (OUI) 并检测同一 MAC 映射多 IP 的 ARP 欺骗隐患。
8. **🚨 一键「红色警戒」紧急断网隔离 (Code Red)**
   - 支持 **Windows 防火墙全向封锁模式**、**物理网卡紧急熔断模式** 与 **安全演练模式 (Safe Drill)**。
   - 状态持久化保存在 `data/code_red_state.json`，并附带独立《`恢复网络_应急脚本.bat`》双重兜底，确保任何时候都能一键无损恢复联网。

---

## 🚀 运行与调试方式

- **无黑框纯净启动**：直接双击 [`启动神盾_静默模式.vbs`](./启动神盾_静默模式.vbs)
- **带控制台日志启动（适合修改代码调试）**：双击 [`启动神盾_WinShield.bat`](./启动神盾_WinShield.bat) 或在终端执行：
  ```powershell
  python main.py
  ```
- **应急恢复网络（红色警戒物理兜底）**：右键以管理员身份运行 [`恢复网络_应急脚本.bat`](./恢复网络_应急脚本.bat)

---

## 📂 源码目录结构（便于二次开发）

```text
win-shield/
├── main.py                         # 程序入口与高分屏/任务栏图标初始化
├── requirements.txt                # 仅依赖 PySide6 与 psutil
├── winshield/
│   ├── models.py                   # 统一数据模型与风险权重定义
│   ├── utils.py                    # 无黑框命令执行、编码自适应、UAC 按需提权
│   ├── scanners/
│   │   ├── orchestrator.py         # 全量智能体检编排与健康分算法
│   │   ├── system_exposure.py      # Defender / 防火墙 / UAC / RDP / SMBv1 检查
│   │   ├── ai_dev_safety.py        # AI 客户端 MCP 审计、防篡改基线与密钥检测
│   │   ├── network_doors.py        # 开放端口、实时连接反向 DNS 与局域网 ARP 雷达
│   │   └── stealer_startup.py      # 自启动持久化与反窃密内存进程排查
│   ├── guards/
│   │   ├── clipboard_guard.py      # 剪贴板 Paste Guard 与钱包防篡改服务
│   │   └── code_red.py             # 红色警戒断网隔离与无损快照恢复控制器
│   └── ui/
│       ├── theme.py                # 暗夜主题 QSS 与矢量神盾图标绘制
│       ├── widgets.py              # 动态发光分数圆环与指标卡片组件
│       └── main_window.py          # 8 大工作区主界面与 Windows 系统托盘交互
```
