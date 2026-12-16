"""红色警戒与可逆的 Windows 防火墙和网卡恢复。"""

from __future__ import annotations

from datetime import datetime

from winshield.guards.claude_guard import change_windows
from winshield.guards.claude_probe import json_dict
from winshield.utils import get_data_dir


class CodeRedMode:
    FIREWALL_LOCKDOWN = "firewall"
    ADAPTER_CUTOFF = "adapter"
    SAFE_DRILL = "drill"


class CodeRedController:
    def __init__(self, *, smoke: bool = False) -> None:
        self._state_file = get_data_dir() / "code_red_state.json"
        self.active = False
        self.active_mode = CodeRedMode.FIREWALL_LOCKDOWN
        self.activated_at = ""
        if not smoke:
            self._load_state()

    def _load_state(self) -> None:
        state = json_dict(self._state_file.read_text(encoding="utf-8-sig")) if self._state_file.exists() else {}
        self.active_mode = state.get("mode", CodeRedMode.FIREWALL_LOCKDOWN)
        self.active = bool(state.get("active")) and self.active_mode != CodeRedMode.SAFE_DRILL
        self.activated_at = str(state.get("activated_at") or "") if self.active else ""

    def activate_code_red(self, mode: str = CodeRedMode.FIREWALL_LOCKDOWN) -> tuple[bool, str]:
        if mode == CodeRedMode.SAFE_DRILL:
            self.active = True
            self.active_mode = mode
            self.activated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            return True, "已进入红色警戒演练，真实网络连接保持畅通。"
        if mode not in (CodeRedMode.FIREWALL_LOCKDOWN, CodeRedMode.ADAPTER_CUTOFF):
            return False, f"未知隔离模式 · {mode}"
        ok, message = change_windows(f"red-{mode}")
        self._load_state()
        return (True, "红色警戒已生效，恢复快照已保存。") if ok else (False, message)

    def deactivate_code_red(self) -> tuple[bool, str]:
        if self.active_mode == CodeRedMode.SAFE_DRILL:
            self.active = False
            self.activated_at = ""
            return True, "已退出红色警戒演练。"
        ok, message = change_windows("red-restore")
        self._load_state()
        return (True, "已按快照恢复红色警戒前的网络设置。") if ok else (False, message)
