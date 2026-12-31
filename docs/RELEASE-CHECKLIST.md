# WinShield 发布检查清单（分离签名与 N6 标签规范）

## 1. 发布标签与源码可追溯规范（N6）
- 发布 GitHub Release 时，`--target` 必须指向**实际构建该安装包的源码提交**（而非仅含文档的 `main` 提交），使 tag 与 Release 自动生成的源码包直接对应构建源码。
- Release 正文必须明确写明：
  - 构建源码分支与完整/短提交号；
  - 安装包精确字节数与 SHA-256；
  - 已知限制与未实机验证项（不得夸大）。

## 2. 更新清单分离签名流程

1. **离线签名。** 准备 UTF-8 的 `update.json`，确认 `serial` 高于上一份已发布清单，并填入最终安装包的精确字节数和 SHA-256。主清单永远不得写入 `signature_alg`、`key_id` 或 `signature` 内联字段。在离线 Windows 控制台由密钥持有人运行 `scripts/sign-update-manifest.ps1`，用 `-Manifest` 指定主清单，`-EncryptedKey` 指定加密的 PKCS#8 PEM，`-PublicDer` 指定配对的 DER 公钥。由 OpenSSL 交互读取口令。脚本默认生成相邻的 `update.json.sig`。签名后保留主清单的原始字节，包括编码、BOM 与换行。
2. **离线复核。** 用待发布版本的冻结客户端验签。退出码为 `0` 时，核对输出的版本、`serial`、`key_id` 和清单 SHA-256。诊断文件须使用尚未存在的路径。

   ```powershell
   $verify = Start-Process -FilePath .\WinShield.exe -ArgumentList '--verify-update-manifest','update.json','update.json.sig','--diagnostic-file','verify-offline.txt' -Wait -PassThru
   if ($verify.ExitCode -ne 0) { throw "Offline verification failed ($($verify.ExitCode))" }
   Get-Content -LiteralPath verify-offline.txt -Encoding UTF8
   ```

3. **成对发布。** 确认安装包已可下载且其大小和 SHA-256 与清单一致。在同一提交中发布仓库根目录的 `update.json` 和 `update.json.sig`，保证暂存的主清单字节与签名时一致。客户端从同一源获取这两个相邻文件。镜像也应提供经过复核的配对文件。
4. **公开回验。** 在新目录从客户端使用的公开 raw 地址下载 [update.json](https://raw.githubusercontent.com/LikY0419/WinShield/main/update.json) 与 [update.json.sig](https://raw.githubusercontent.com/LikY0419/WinShield/main/update.json.sig)，保留原始字节。对下载文件重跑第 2 步，使用新的诊断文件，并将输出与发布前的复核结果逐项对照。若回取或验签失败，更新链仍待验收。

**旧版断更风险。** v1.2.6–v1.3.0 的空公钥表会拒绝含内联签名的主清单，导致无法从自动更新入口升到 v1.3.1。保留兼容旧版的主清单字段，使用单独的 `.sig` 供 v1.3.1 及后续客户端验签。`update-signed.json` 已停用。
