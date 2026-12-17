# 神盾二期评估

## AdsPower 网络审计

**结论**　Local API 可以提供浏览器调试入口，适合做辅助诊断。现阶段不接入受保护启动入口，也不给 AdsPower 配置展示布防通过。

- AdsPower 的启动接口返回浏览器调试地址。CDP 的 Network 事件可用于判断观察到的页面请求何时失败、是否发生重定向。配置中的代理和页面网络事件只能说明配置或已捕获请求的状态。〔[AdsPower Local API](https://localapi-doc-en.adspower.com/docs/FFMFMf)〕〔[Chrome DevTools Protocol Network](https://chromedevtools.github.io/devtools-protocol/tot/Network/)〕
- 闭环验收还需要按实际网络进程确认流量进入神盾的回环入口，在断核或熔断后验证外联被系统拦截。浏览器调试端口断开也可能表示会话结束或观察丢失，因此单独记为「观测中断」。Windows Filtering Platform 的 ALE 层可按应用身份观测和控制连接，Windows 审计日志可辅助交叉验证。〔[Microsoft ALE](https://learn.microsoft.com/windows/win32/fwp/application-layer-enforcement--ale-)〕〔[WFP 审计](https://learn.microsoft.com/windows/win32/fwp/auditing-and-logging)〕
- 如果进入下一轮评估，仅在一次性测试配置上使用回环调试端口，对同一请求时间窗口关联 CDP、神盾中继与系统连接证据。只保留时间、匿名目标标识和通过／失败状态。验收需覆盖浏览器辅助进程、页面请求和后台流量，以及代理中断后的负例。调试凭据、请求参数和内容不得写入报告。

待决策项为是否建立只读诊断试验。接入护盾需另行证明系统侧隔离有效。

## 签名与自动更新方案

### 发行签名

建议继续产出 Inno Setup 全量包，在可验证的发布体系下先签名 WinShield.exe，再编译并签名外层安装包和卸载程序。使用 SHA-256、RFC 3161 时间戳，构建末尾以 Authenticode 策略复核实际发布产物。微软文档推荐对可执行产物分别签名，并提供 Artifact Signing 的 Public Trust 发布证书。〔[SignTool](https://learn.microsoft.com/windows/win32/seccrypto/using-signtool-to-sign-a-file)〕〔[Windows 签名选项](https://learn.microsoft.com/windows/apps/package-and-deploy/code-signing-options)〕

先核对发布者的主体和地域是否满足 Artifact Signing 身份核验要求。满足时优先托管签名，限制签名身份到发布任务与获准产物。若资格或部署限制不符，比较受信任 CA 的组织代码签名证书与硬件／托管私钥。测试证书用于内部验证。签名服务、证书费用和发布身份由用户确认后再采购或配置。〔[Artifact Signing 入门](https://learn.microsoft.com/azure/artifact-signing/quickstart)〕〔[Public Trust 模型](https://learn.microsoft.com/azure/artifact-signing/concept-trust-models)〕

### 更新通道与回滚

| 环节 | 建议方案 |
| --- | --- |
| 通道 | `stable` 默认，仅用户主动切换才使用 `beta`。清单声明版本、架构、最小 Windows 版本、产物长度、SHA-256、正式下载地址和签名发布者。 |
| 校验 | 受信任的发布密钥为清单签名，客户端内置清单验证公钥。HTTPS 下载到暂存目录后依次校验清单、文件长度、SHA-256 和 Windows 代码签名。验证失败时保持正在运行的版本。 |
| 安装 | 用户确认后退出主程序，受保护会话先断开。将新版本安装到版本目录，独立测试程序启动、资源加载和数据目录兼容，再切换启动指针。保留上一版本及迁移前快照。 |
| 回滚 | 启动失败、迁移失败或验证超时，使用已验证的上一版本与对应配置快照。用户启动布防前重新复检网络与规则。急救脚本留在独立路径。 |
| 验收 | 在 Win10/11 测试断网、包损坏、错误签名、安装进程中断、进程占用、降级与不兼容迁移。正式通道拒绝未经授权的版本回退，允许本次安装失败时回到本机上一个可信版本。 |

待用户确认签名主体、预算、产物托管位置和更新通道后实施。
