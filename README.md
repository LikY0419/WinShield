# 神盾 WinShield

AI 固定出口护盾 · Windows 安全中心

为 Claude / ChatGPT / Gemini 等 AI 网页入口提供固定出口保护：专用入口、双源出口验证、客户端直连锁、异常熔断与红色警戒断网，出口不对就拦，绝不裸奔。

![护盾主页](docs/screenshot-main.png)

## 功能

- **固定出口验证**：专用 Mihomo 入口 + 双源出口 IP 验证，六项安检全绿才布防放行
- **直连锁**：防火墙锁定浏览器直连，绕过代理也出不去
- **熔断与红色警戒**：出口 IP 不对或网络异常时自动断网隔离，规则在退出后依然有效
- **安全退出**：退出时可选择恢复正常网络（解除警戒与直连锁）或保留锁定
- **布防自愈**：直连锁缺失时自动提示安装并布防
- **自动检查更新**：启动后后台检查，下载校验 SHA256 后确认才静默升级
- **容器隔离层**：Docker 容器内运行 AI 客户端，网络只通固定出口
- **开机整套带出**：自动拉起 Clash、Docker 并布防

![轻量隔离](docs/screenshot-isolation.png)

![设置页](docs/screenshot-settings.png)

![软件更新](docs/screenshot-update.png)

## 下载

在 [Releases](https://github.com/LikY0419/WinShield/releases) 下载最新版 `WinShield-Setup-x.y.z-x64.exe`，双击覆盖安装即可，配置不丢失。操作指南与 AI 配合指令也在 Release 附件里。

## 说明

- 仅支持 Windows 10/11 x64
- 需要自备代理节点与 Clash/Mihomo，神盾负责验证与锁定，不提供节点
- 轻量隔离不等同于虚拟机级隔离
