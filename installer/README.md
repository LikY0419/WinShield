# WinShield 一键部署 MVP

全量包支持 Windows 10 22H2 和 Windows 11 x64，包含 WinShield 和官方 Clash Verge Rev 安装程序。神盾安装在当前用户目录。首次安装 Clash Verge 使用上游的全机安装模式，需要管理员授权。Edge 直连锁也需要授权。

## 请 AI 一步一步协助

在部署向导里点「一键复制 AI 版说明书」，把指令粘贴给 Muse、反重力或其他 AI。也可以直接发送二期测试目录的 `神盾WinShield_AI配合安装说明.txt`。附一句你正在做什么，以及目前在哪个页面。AI 每次给出一个动作，你完成后回报实际结果。

开始时可以这样发：

> 我想复检并布防。当前在「AI 固定出口护盾」，请先告诉我下一步只做什么。我会回报按钮或提示。涉及授权、绑定完整出口或断网测试时，请让我本人操作。

分享截图前遮住订阅、密码、UUID、验证码、账号及完整公网 IP。核对固定出口在本机进行，只回报「一致」或「不一致」。有报错时补充阶段和脱敏提示。使用原二期测试包时，可以直接打开二期测试目录的新文本。

## 使用

- **A** 选择含明确 `dialer-proxy` 引用的 Clash YAML 链式节点，向导保留订阅原本的中转结构。
- **B** 填写自有 VPS 和机场订阅，再选一个独立的 TCP 前置节点。临时 Mihomo 核验机场前置外联和 VPS 公网出口后，才保存 `dialer-proxy` 配置。
- **C** 选择 Clash YAML 中的固定节点，至少连续三轮比对出口。
- **D** 复用 VPS 表单，直接核验 VPS。向导会提示缺少前置加速以及数据中心 IP 可能遇到的网站验证。
- **E** 保持 Clash Verge 在规则模式并运行，选取控制器已加载的固定节点。向导复用已生效的神盾入口，或更新扩展脚本中的神盾标记块。

A、B、C 接受 HTTPS 订阅或本地 Clash YAML。A 到 D 导入前从托盘退出 Clash Verge。A、C 的同一订阅地址复用已有本地条目。B、D 首期支持 VLESS + TCP/TLS 和 Trojan + TCP/TLS，执行 TLS 证书校验。VPS 地址为域名时还须填写预期公网出口 IP。密钥仅保存于本机加密部署记录和 Mihomo 需要读取的本机 YAML。E 直接保留现有订阅的更新机制。各拓扑均在 17896 上通过双源回显、Cloudflare 域名 trace 和节点命中确认最终出口。

向导的 Claude Desktop 安装入口为可选项，按 Windows 架构选取锁定版本，从 Anthropic 下载域名取包，先核验 SHA-256，再核验 Windows 签名与 Anthropic 发布者。受保护会话继续默认使用网页版。〔[Anthropic 官方安装说明](https://support.claude.com/en/articles/10065433-install-claude-desktop)〕〔[锁定版本的 WinGet 校验清单](https://github.com/microsoft/winget-pkgs/blob/master/manifests/a/Anthropic/Claude/19.9903.1/Anthropic.Claude.installer.yaml)〕

打开「AI 固定出口护盾 → 一键部署」。选择拓扑并确认实测出口后，向导会配置 Edge 直连锁，创建桌面与开始菜单快捷方式，最后运行现有六项安检。自启默认关闭。拒绝 UAC 后可重试，或跳过锁并结束部署。跳过时向导保持未布防状态。直连锁作用于 Edge 可执行文件，也会影响日常 Edge 窗口。

## 快照与恢复

安装版数据在 `%LOCALAPPDATA%\WinShield\data`，源码版数据在项目的 `data`。旧版迁移可以从旧 `data` 导入出口绑定和界面设置。安装版使用新窗口重启后应用迁移的界面设置。

向导将阶段状态写入 `deploy_snapshot.json`，配置备份由当前 Windows 用户的 DPAPI 加密。阶段日志仅记录阶段和结果，可在 `deploy_*.log` 查看。关闭或遇到错误后，可从同一向导继续或按逆序回滚。现有配置被外部修改时，向导会保留现场并给出冲突提示。卸载器也会复用回滚流程，运行卸载前请从托盘退出 WinShield。

桌面和数据目录均提供 `恢复网络_应急脚本.bat`，用于恢复防火墙和红色警戒状态。若要同时恢复订阅、固定出口和快捷方式，请在部署向导中选择回滚。

## 构建

在仓库根目录运行以下命令并指向本机 Inno Setup 6 编译器。构建脚本会校验随包 Clash Verge 安装程序的 SHA-256。

```powershell
py -3.12 -m pip install -r requirements.txt PyInstaller
py -3.12 installer\build.py --iscc "C:\Program Files (x86)\Inno Setup 6\ISCC.exe"
```

产物为 `dist\WinShield-Setup-1.0.0-mvp-x64.exe`，用于内测。上游版本、许可和源码链接见随包的 [third-party.txt](third-party.txt)。

## 待实机验收

- 在干净的 Windows 11 和 Windows 10 22H2 上分别验证安装、A/C 导入、首次布防及卸载。首次安装的上游 Clash Verge 和 WebView2 也纳入验收。
- 在可还原的现有 Clash Verge 环境中验证 E 的订阅刷新和内核重启，以及端口冲突、取消 UAC、出口变化后的重试和逆序恢复。逐项对照原订阅、运行规则、防火墙配置文件、快捷方式和注册表自启项。
