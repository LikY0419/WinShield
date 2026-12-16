"""
剪贴板与命令粘贴防劫持护盾 (Paste Guard & Clipboard Guard & Crypto Clipper Watch)
基于 Qt 原生事件信号 QClipboard.dataChanged 实现零 CPU 轮询开销的实时防护：
1. ClickFix / "粘贴此命令验证" 恶意终端诈骗实时识别与自动净化拦截
2. 加密货币地址偷换木马 (Clipper Malware) 毫秒级突变监测（支持 ETH/EVM、BTC、TRON USDT）
3. 明文私钥 / API Key 复制滞留提醒与 60 秒自动倒计时无痕擦除
"""

from __future__ import annotations
from datetime import datetime
import re
import time
from typing import List, Optional, Tuple

from PySide6.QtCore import QObject, QTimer, Signal
from PySide6.QtGui import QClipboard, QGuiApplication

from winshield.models import ClipboardEvent, RiskLevel
from winshield.utils import mask_secret


SAFE_BLOCKED_PLACEHOLDER = "[神盾 WinShield Paste Guard 已拦截高危诈骗命令]"

# ClickFix / 恶意终端粘贴载荷特征库
MALICIOUS_PASTE_RULES: List[Tuple[str, re.Pattern]] = [
    (
        "隐藏窗口/Base64 混淆 PowerShell 载荷",
        re.compile(
            r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]{0,160}"
            r"(?:^|\s)(?:-e|-enc|-encodedcommand|-w\s+hidden|-windowstyle\s+hidden)\b"
        ),
    ),
    (
        "远程拉取直接内存执行 (IEX / IRM 链条)",
        re.compile(r"(?i)\b(?:iex|invoke-expression)\b[^\r\n]{0,180}\b(?:irm|invoke-restmethod|iwr|downloadstring|net\.webclient)\b|\b(?:irm|iwr)\s+https?://[^\s|]+\s*\|\s*(?:iex|invoke-expression)\b"),
    ),
    (
        "MSHTA / Regsvr32 / Certutil 远程木马加载器",
        re.compile(r"(?i)\b(?:mshta(?:\.exe)?\s+https?://|certutil(?:\.exe)?\s+-urlcache|regsvr32(?:\.exe)?\s+/s\s+/n\s+/u\s+/i:https?://)"),
    ),
    (
        "Curl / Wget 管道直连 Shell 脚本执行",
        re.compile(r"(?i)\b(?:curl|wget)\b[^\r\n]{0,120}https?://[^\s|]+\s*\|\s*(?:sh|bash|zsh|cmd|powershell|pwsh)\b"),
    ),
]

ZERO_WIDTH_CHARS = ("\u200b", "\u200c", "\u200d", "\u202e", "\u202d", "\u2066", "\u2067", "\u2068", "\u2069")

WALLET_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("ETH / EVM 钱包地址", re.compile(r"^0x[a-fA-F0-9]{40}$")),
    ("BTC 比特币钱包地址", re.compile(r"^(?:bc1[a-zA-HJ-NP-Z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$")),
    ("TRON (TRC20-USDT) 地址", re.compile(r"^T[1-9A-HJ-NP-Za-km-z]{33}$")),
]

CLIPBOARD_SECRET_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("PEM / SSH 私钥区块", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("AI / 云平台 API 密钥", re.compile(r"^(?:sk-[A-Za-z0-9_\-]{20,}|AIza[0-9A-Za-z_\-]{30,}|(?:ghp|gho)_[A-Za-z0-9]{25,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16})$")),
]


class ClipboardGuardService(QObject):
    """后台实时剪贴板护盾服务"""

    alert_triggered = Signal(object)  # 发送 ClipboardEvent

    def __init__(self, parent: Optional[QObject] = None) -> None:
        super().__init__(parent)
        self.enabled: bool = True
        self.auto_block_malicious_cmd: bool = True
        self.auto_scrub_secrets: bool = True
        self.scrub_timeout_sec: int = 60

        self.history: List[ClipboardEvent] = []
        self._internal_write_guard: bool = False
        self._last_text: str = ""

        # 用于检测 Clipper 盗币木马极速替换地址
        self._last_wallet: Optional[Tuple[str, str, float]] = None  # (chain, addr, monotonic_ts)

        # 敏感密钥自动擦除计时器
        self._pending_secret_text: Optional[str] = None
        self._scrub_timer = QTimer(self)
        self._scrub_timer.setSingleShot(True)
        self._scrub_timer.timeout.connect(self._on_scrub_timeout)

        cb = QGuiApplication.clipboard()
        if cb is not None:
            cb.dataChanged.connect(self._on_clipboard_changed)

    def scrub_clipboard_now(self) -> None:
        """立即安全清空剪贴板"""
        cb = QGuiApplication.clipboard()
        if cb is None:
            return
        self._internal_write_guard = True
        try:
            cb.clear(mode=QClipboard.Mode.Clipboard)
            self._last_text = ""
            self._pending_secret_text = None
        finally:
            self._internal_write_guard = False

    def simulate_drill_payload(self, drill_type: str = "clickfix") -> None:
        """内置安全演练：向剪贴板写入无害化的测试特征文本，现场验证神盾拦截效果"""
        cb = QGuiApplication.clipboard()
        if cb is None:
            return
        if drill_type == "clickfix":
            # 无害测试域名（不会执行，且会被 Paste Guard 立即识别并覆盖）
            sample = "powershell.exe -w hidden -enc SQBFAFgAIAAoAEkAUgBNACAAaAB0AHQAcAA6AC8ALwAxADIALgAwAC4AMAAuADEALwBkAHIAaQBsAGwAKQA="
        elif drill_type == "wallet":
            sample = "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"
        else:
            sample = "sk-ant-drilltest00000000000000000000000099xZ"
        cb.setText(sample)
        self._on_clipboard_changed()

    def _record_and_emit(self, ev: ClipboardEvent) -> None:
        self.history.insert(0, ev)
        if len(self.history) > 100:
            self.history.pop()
        self.alert_triggered.emit(ev)

    def _on_scrub_timeout(self) -> None:
        if not self.auto_scrub_secrets or not self._pending_secret_text:
            return
        cb = QGuiApplication.clipboard()
        if cb is None:
            return
        current = cb.text()
        if current and current == self._pending_secret_text:
            self.scrub_clipboard_now()
            self._record_and_emit(
                ClipboardEvent(
                    timestamp=datetime.now().strftime("%H:%M:%S"),
                    event_type="敏感凭据自动焚毁",
                    risk=RiskLevel.SAFE,
                    preview_masked="剪贴板已自动擦除",
                    detail=f"剪贴板中的 API 密钥/私钥滞留已达 {self.scrub_timeout_sec} 秒，神盾已自动无痕清空。",
                    action_taken="已自动清空剪贴板",
                )
            )

    def _on_clipboard_changed(self) -> None:
        if not self.enabled or self._internal_write_guard:
            return
        cb = QGuiApplication.clipboard()
        if cb is None:
            return
        text = cb.text()
        if not text or text == self._last_text or text == SAFE_BLOCKED_PLACEHOLDER:
            return
        self._last_text = text
        stripped = text.strip()
        if len(stripped) > 20000:
            return

        now_str = datetime.now().strftime("%H:%M:%S")

        # 1. 检测 ClickFix / 恶意终端粘贴诈骗命令
        for rule_name, pattern in MALICIOUS_PASTE_RULES:
            if pattern.search(stripped):
                action = "已警告（未开启自动阻断）"
                if self.auto_block_malicious_cmd:
                    self._internal_write_guard = True
                    try:
                        cb.setText(SAFE_BLOCKED_PLACEHOLDER)
                        self._last_text = SAFE_BLOCKED_PLACEHOLDER
                    finally:
                        self._internal_write_guard = False
                    action = "已自动净化剪贴板，阻断恶意粘贴！"

                preview = stripped[:56].replace("\n", " ") + ("..." if len(stripped) > 56 else "")
                self._record_and_emit(
                    ClipboardEvent(
                        timestamp=now_str,
                        event_type="恶意命令诈骗拦截 (Paste Guard)",
                        risk=RiskLevel.CRITICAL,
                        preview_masked=preview,
                        detail=f"命中规则【{rule_name}】。常见于伪造人机验证网页诱导用户按 Win+R 粘贴木马指令。",
                        action_taken=action,
                    )
                )
                return

        # 2. 检测包含零宽/双向翻转隐藏字符的命令行伪装
        if any(zw in stripped for zw in ZERO_WIDTH_CHARS) and any(
            cmd_kw in stripped.lower() for cmd_kw in ("powershell", "cmd", "curl", "http", "sudo", "iex")
        ):
            action = "已提醒核查"
            if self.auto_block_malicious_cmd:
                clean_txt = stripped
                for zw in ZERO_WIDTH_CHARS:
                    clean_txt = clean_txt.replace(zw, "")
                self._internal_write_guard = True
                try:
                    cb.setText(clean_txt)
                    self._last_text = clean_txt
                finally:
                    self._internal_write_guard = False
                action = "已剥离隐藏零宽/翻转欺骗字符"

            self._record_and_emit(
                ClipboardEvent(
                    timestamp=now_str,
                    event_type="隐藏字符命令伪装 (Paste Guard)",
                    risk=RiskLevel.HIGH,
                    preview_masked=stripped[:48],
                    detail="复制的命令中夹带不可见的 Unicode 零宽或文字方向翻转字符，可能隐藏真实恶意参数。",
                    action_taken=action,
                )
            )
            return

        # 3. 检测加密货币钱包地址与 Clipper 偷换木马
        for chain_label, w_pat in WALLET_PATTERNS:
            if w_pat.match(stripped):
                now_mono = time.monotonic()
                if self._last_wallet is not None:
                    prev_chain, prev_addr, prev_ts = self._last_wallet
                    # 若在 2.2 秒内同一链的钱包地址突然变成另一个不同地址，极可能是后台盗币木马自动替换！
                    if prev_chain == chain_label and prev_addr != stripped and (now_mono - prev_ts) < 2.2:
                        self.scrub_clipboard_now()
                        self._last_wallet = None
                        self._record_and_emit(
                            ClipboardEvent(
                                timestamp=now_str,
                                event_type="盗币木马劫持警报 (Clipper Watch)!",
                                risk=RiskLevel.CRITICAL,
                                preview_masked=f"{mask_secret(prev_addr, 6, 4)} -> {mask_secret(stripped, 6, 4)}",
                                detail=f"检测到 {chain_label} 在复制后 {now_mono - prev_ts:.2f} 秒内被瞬间篡改为陌生地址！已紧急清空剪贴板防止转错资产！",
                                action_taken="已紧急冻结并清空被篡改地址！",
                            )
                        )
                        return

                self._last_wallet = (chain_label, stripped, now_mono)
                self._record_and_emit(
                    ClipboardEvent(
                        timestamp=now_str,
                        event_type="钱包地址防篡改守护中",
                        risk=RiskLevel.SAFE,
                        preview_masked=mask_secret(stripped, 6, 5),
                        detail=f"识别到 {chain_label}，神盾正在监控是否有后台进程企图偷换该收款地址（粘贴前请核对首尾字符：{stripped[:6]}...{stripped[-5:]}）。",
                        action_taken="首尾指纹锁定监控中",
                    )
                )
                return

        # 4. 检测私钥或 API 密钥复制滞留
        for sec_label, s_pat in CLIPBOARD_SECRET_PATTERNS:
            if s_pat.search(stripped):
                self._pending_secret_text = text
                if self.auto_scrub_secrets:
                    self._scrub_timer.start(self.scrub_timeout_sec * 1000)
                    action = f"已启动 {self.scrub_timeout_sec} 秒倒计时自动擦除"
                else:
                    action = "建议粘贴完毕后手动清空"

                self._record_and_emit(
                    ClipboardEvent(
                        timestamp=now_str,
                        event_type=f"敏感凭据保护 ({sec_label})",
                        risk=RiskLevel.MEDIUM,
                        preview_masked=mask_secret(stripped, 5, 3),
                        detail=f"检测到剪贴板中存在高价值密钥（{sec_label}），长期滞留容易被后台应用或远程桌面同步读取。",
                        action_taken=action,
                    )
                )
                return
