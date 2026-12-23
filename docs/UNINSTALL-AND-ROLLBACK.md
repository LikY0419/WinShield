# 神盾 WinShield 完整卸载与失败更新回退说明

---

## 一、标准卸载（会删除什么 / 会保留什么）

卸载前请先从系统托盘退出神盾（选「安全退出并恢复正常网络」或「仅退出，保留锁定」），然后在 **Windows 设置 → 应用** 中卸载「神盾 WinShield」。卸载程序会自动调用 `WinShield.exe --uninstall-cleanup` 执行可逆回滚。

### 1. 标准卸载会清理/恢复的项目
- **程序本体与随包组件**：`%LOCALAPPDATA%\Programs\WinShield\`（含主程序、`vendor\`、`container\` 脚本与 `seccomp.json`）。
- **Windows 防火墙规则与网络快照**：清除全部 `WinShield_ClaudeGuard_*` / `WinShield_Block_*` 规则，恢复部署前保存的防火墙配置与 DNS（SMHNR）策略。
- **Clash Verge 扩展脚本与专用入口**：恢复 `Script.js` 到部署前原状，热重载 Mihomo 清理 `127.0.0.1:17896` 专用入口（或离线清理磁盘配置），保留用户原有订阅。
- **系统时区与当前用户地区**：若曾手动开启同步，按所有权恢复原始系统时区与 `HKCU\Control Panel\International\Geo\Nation`（期间用户手动改过的值会保留）。
- **开机自启与快捷方式**：移除部署时创建的注册表 `Run` 自启项与桌面/开始菜单快捷方式。

### 2. 标准卸载默认会保留的项目（防止误删用户数据与应急工具）
- **应急恢复脚本与恢复支持脚本**：桌面 `恢复网络_应急脚本.bat` 及 `%LOCALAPPDATA%\WinShield\recovery\`（标记 `uninsneveruninstall`，确保极端断网时仍可应急恢复）。
- **用户数据与隔离档案目录**：`%LOCALAPPDATA%\WinShield\data\`（含绑定记录、界面设置、事件日志、指纹档案与隔离工作区，如需彻底抹除请手动删除该目录）。
- **Docker 容器、镜像与登录态卷**：标准卸载**不会**自动删除 Docker 内的容器和登录卷 `winshield-p0-login-home`，以防误删主号登录态或容器内文件。

---

## 二、彻底清除容器档与登录态卷（完整流程）

如果需要彻底废弃容器档、转交设备或清除登录态，**请严格按以下顺序操作**：

1. **先在账号服务端退出所有设备**
   - 打开 Claude 网页版/账号安全设置，执行「退出所有设备 / Revoke all sessions」，使旧会话凭据在服务端立即失效。
2. **停止并删除容器（含历史备份容器）**
   ```powershell
   docker ps -a --filter "name=winshield-p0" --format "{{.Names}}"
   docker rm -f winshield-p0-login-app winshield-p0-login-egress
   # 如有历史回滚备份容器（如 winshield-p0-login-app-backup-*），确认无需保留后一并删除：
   # docker rm -f <备份容器名>
   ```
3. **删除登录态持久化卷**
   ```powershell
   docker volume rm winshield-p0-login-home
   ```
4. **删除本地容器镜像与隔离网络**
   ```powershell
   docker network rm winshield-p0-login-net
   docker images --format "{{.Repository}}:{{.Tag}}" | Select-String "winshield"
   # 确认后删除相关镜像：
   # docker rmi <镜像名:标签>
   ```
5. **删除本机容器 DPAPI 凭据与用户数据目录（可选）**
   - 删除 `%LOCALAPPDATA%\WinShield\data\container\`（含 `sidecar-auth.dpapi`、`keyring.dpapi`），或删除整个 `%LOCALAPPDATA%\WinShield\`。
   - 如不再使用应急脚本，最后删除桌面 `恢复网络_应急脚本.bat`。

---

## 三、失败更新的回退与恢复说明

神盾客户端内置防降级策略（云端自动更新不会主动降级到更低版本）。当升级失败、覆盖安装中断或新版本出现严重不兼容需要回退时，请按以下步骤安全回退：

### 场景 A：覆盖安装中途报错（如 `libcrypto-3.dll` 被占用）
1. 在安装报错弹窗中点击 **取消（Abort）**，**切勿点击 Skip（跳过）**，避免新旧 DLL 混用。
2. 在系统托盘右键神盾 → **「彻底退出程序 → 仅退出，保留锁定」**（确认任务管理器中无残留 `WinShield.exe` 或源码 `pythonw.exe`）。
3. 重新双击新版安装包覆盖安装即可；原有配置、固定节点与档案全部保留。

### 场景 B：升级后向导卡在「正在后台处理」或标题栏标红版本不一致
1. 若标题栏显示红色「版本不一致」告警条，直接点击 **「重启到已安装版本」**。
2. 若向导超过 30 秒无响应，点击顶部红色提示栏中的 **「重启神盾」** 关闭旧残留实例并重新拉起。

### 场景 C：需要人工回退到上一个已验证的正式版本
1. 若正在使用容器档，先在 Claude 内 `Ctrl+Q` 并点击「停止容器档」。
2. 在神盾内选择 **「彻底退出程序 → 仅退出，保留锁定」**（保持直连锁不裸奔）。
3. 从本地留存的旧版安装包或 GitHub Releases 下载目标旧版 `WinShield-Setup-<旧版本>-x64.exe`，先核对 SHA-256 一致：
   ```powershell
   Get-FileHash ".\WinShield-Setup-<旧版本>-x64.exe" -Algorithm SHA256
   ```
4. 双击旧版安装包覆盖安装（Inno Setup 允许本地显式覆盖回退，保留 `%LOCALAPPDATA%\WinShield\data\` 配置）。
5. 如回退后网络或直连锁异常，先双击桌面 `恢复网络_应急脚本.bat` 恢复网络，再启动神盾点击「复检并布防」重建直连锁。
