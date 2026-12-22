"""按固定出口节点位置可选校准系统时区与当前用户地区，并按所有权可逆恢复。

安全与可逆原则（v1.2.4）：
1. 默认关闭，仅在用户显式勾选启用后才在布防状态下运行；旧版默认开启生成的配置不视为显式授权。
2. 时区（Windows Timezone）与当前用户地区（HKCU Geo\\Nation）分开追踪所有权：
   - 首次由神盾修改前读取并持久化原始值（original / original_known）；
   - 仅当对应系统写入实际成功时才记录 applied 与 owned=True（覆盖部分失败）；
   - 重复调用或切换出口节点时不覆盖最初记录的 original；若检测到用户已手动改为其他值，立即释放所有权并保留用户值。
3. 安全退出与卸载清理时：
   - 仅当当前系统值仍等于神盾最后一次成功写入的 applied 时才恢复回 original；
   - 若用户后来手动改过当前值，保留用户手动修改的值；
   - 若原始值未知（original_known=False），保留现场不猜测，并返回明确状态 original_unknown；
   - 若恢复写入或读取校验失败，保留磁盘恢复快照以便重试安全退出或重试卸载。
4. 退出与后台写入顺序保证：
   - LocaleSyncCoordinator 用关闭门闩（_closing）与互斥锁（_io_lock）串行化全部写入和恢复；
   - 一旦进入关闭/恢复流程，排队中或刚唤醒的后台任务禁止再写入系统设置，杜绝恢复后被晚到后台任务覆写或进程退出后继续写入。
"""
from __future__ import annotations

import json
import os
import subprocess
import threading
from pathlib import Path
from typing import Callable, Mapping, Optional

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
STATE_FILENAME = "locale_sync_state.json"
GEO_REG_PATH = r"Control Panel\International\Geo"
GEO_REG_VALUE = "Nation"

IANA_TO_WINDOWS_TZ = {
    "America/New_York": "Eastern Standard Time",
    "America/Toronto": "Eastern Standard Time",
    "America/Chicago": "Central Standard Time",
    "America/Denver": "Mountain Standard Time",
    "America/Phoenix": "US Mountain Standard Time",
    "America/Los_Angeles": "Pacific Standard Time",
    "America/Vancouver": "Pacific Standard Time",
    "America/Anchorage": "Alaskan Standard Time",
    "Pacific/Honolulu": "Hawaiian Standard Time",
    "America/Sao_Paulo": "E. South America Standard Time",
    "Europe/London": "GMT Standard Time",
    "Europe/Paris": "W. Europe Standard Time",
    "Europe/Berlin": "W. Europe Standard Time",
    "Europe/Madrid": "Romance Standard Time",
    "Europe/Rome": "W. Europe Standard Time",
    "Europe/Amsterdam": "W. Europe Standard Time",
    "Europe/Zurich": "W. Europe Standard Time",
    "Europe/Warsaw": "Central European Standard Time",
    "Europe/Prague": "Central Europe Standard Time",
    "Europe/Vienna": "W. Europe Standard Time",
    "Europe/Stockholm": "W. Europe Standard Time",
    "Europe/Helsinki": "FLE Standard Time",
    "Europe/Athens": "GTB Standard Time",
    "Europe/Istanbul": "Turkey Standard Time",
    "Europe/Moscow": "Russian Standard Time",
    "Asia/Dubai": "Arabian Standard Time",
    "Asia/Karachi": "Pakistan Standard Time",
    "Asia/Kolkata": "India Standard Time",
    "Asia/Dhaka": "Bangladesh Standard Time",
    "Asia/Bangkok": "SE Asia Standard Time",
    "Asia/Jakarta": "SE Asia Standard Time",
    "Asia/Singapore": "Singapore Standard Time",
    "Asia/Shanghai": "China Standard Time",
    "Asia/Hong_Kong": "China Standard Time",
    "Asia/Taipei": "Taipei Standard Time",
    "Asia/Manila": "Singapore Standard Time",
    "Asia/Tokyo": "Tokyo Standard Time",
    "Asia/Seoul": "Korea Standard Time",
    "Australia/Sydney": "AUS Eastern Standard Time",
    "Australia/Perth": "W. Australia Standard Time",
    "Pacific/Auckland": "New Zealand Standard Time",
}

# Windows GeoId（常用国家）
COUNTRY_TO_GEOID = {
    "US": 244, "CA": 39, "MX": 166, "BR": 32, "GB": 242, "IE": 68,
    "FR": 84, "DE": 94, "ES": 217, "IT": 118, "NL": 176, "CH": 223,
    "AT": 14, "BE": 21, "SE": 221, "NO": 177, "DK": 61, "FI": 77,
    "PL": 191, "CZ": 75, "PT": 193, "GR": 98, "TR": 235, "RU": 203,
    "AE": 224, "SA": 205, "IL": 117, "IN": 113, "PK": 190, "BD": 23,
    "TH": 227, "VN": 251, "ID": 111, "MY": 167, "SG": 215, "PH": 201,
    "CN": 45, "HK": 104, "TW": 237, "JP": 122, "KR": 134, "AU": 12,
    "NZ": 183, "ZA": 209,
}


def windows_tz_for(iana: str) -> str:
    return IANA_TO_WINDOWS_TZ.get((iana or "").strip(), "")


def geoid_for_country(country: str) -> str:
    code = (country or "").strip().upper()
    geoid = COUNTRY_TO_GEOID.get(code)
    return str(geoid) if geoid is not None else ""


def _decode_bytes(raw: bytes) -> str:
    for enc in ("utf-8-sig", "utf-8", "gbk", "cp936"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def read_windows_timezone() -> Optional[str]:
    try:
        proc = subprocess.run(
            ["tzutil", "/g"],
            capture_output=True,
            timeout=10,
            creationflags=CREATE_NO_WINDOW,
        )
        if proc.returncode != 0:
            return None
        value = _decode_bytes(proc.stdout or b"").strip()
        return value or None
    except Exception:
        return None


def write_windows_timezone(win_tz: str) -> bool:
    if not win_tz:
        return False
    try:
        proc = subprocess.run(
            ["tzutil", "/s", str(win_tz)],
            capture_output=True,
            timeout=20,
            creationflags=CREATE_NO_WINDOW,
        )
        return proc.returncode == 0
    except Exception:
        return False


def read_user_geo() -> Optional[str]:
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, GEO_REG_PATH, 0, winreg.KEY_READ) as key:
            value, _ = winreg.QueryValueEx(key, GEO_REG_VALUE)
        text = str(value).strip()
        return text or None
    except Exception:
        return None


def write_user_geo(nation: str) -> bool:
    text = str(nation or "").strip()
    if not text:
        return False
    try:
        import winreg

        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, GEO_REG_PATH, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, GEO_REG_VALUE, 0, winreg.REG_SZ, text)
        return True
    except Exception:
        return False


def resync_system_time() -> bool:
    try:
        proc = subprocess.run(
            ["w32tm", "/resync", "/nowait"],
            capture_output=True,
            timeout=20,
            creationflags=CREATE_NO_WINDOW,
        )
        return proc.returncode == 0
    except Exception:
        return False


def apply_locale(timezone: str, country: str, *, runner: Optional[Callable] = None,
                 registry_setter: Optional[Callable] = None) -> dict:
    """无状态底层应用接口（兼容旧调用与既有单测）；带所有权快照与恢复请用 LocaleSyncCoordinator。"""
    result = {"timezone": "", "tz_applied": False, "country": (country or "").upper(),
              "geo_applied": False, "time_sync": False}
    run = runner or (lambda cmd: subprocess.run(cmd, capture_output=True, timeout=20,
                                                creationflags=CREATE_NO_WINDOW).returncode)
    win_tz = windows_tz_for(timezone)
    result["timezone"] = win_tz
    if win_tz:
        try:
            result["tz_applied"] = run(["tzutil", "/s", win_tz]) == 0
        except Exception:
            pass
    geoid = COUNTRY_TO_GEOID.get(result["country"])
    if geoid:
        try:
            if registry_setter:
                registry_setter(geoid)
                result["geo_applied"] = True
            else:
                result["geo_applied"] = write_user_geo(str(geoid))
        except Exception:
            pass
    try:
        result["time_sync"] = run(["w32tm", "/resync", "/nowait"]) == 0
    except Exception:
        pass
    return result


def _empty_field_state() -> dict:
    return {
        "owned": False,
        "original": None,
        "original_known": False,
        "applied": None,
        "pending": None,
    }


def _normalize_field_state(raw: object) -> dict:
    entry = _empty_field_state()
    if not isinstance(raw, Mapping):
        return entry
    owned = bool(raw.get("owned"))
    orig_raw = raw.get("original")
    orig = str(orig_raw).strip() if isinstance(orig_raw, str) and orig_raw.strip() else None
    orig_known = bool(raw.get("original_known")) and orig is not None
    if orig is not None and "original_known" not in raw:
        orig_known = True
    app_raw = raw.get("applied")
    applied = str(app_raw).strip() if isinstance(app_raw, str) and app_raw.strip() else None
    pending_raw = raw.get("pending")
    pending = pending_raw.strip() if isinstance(pending_raw, str) and pending_raw.strip() else None
    if not owned or not (applied or pending):
        return entry
    return {
        "owned": True,
        "original": orig if orig_known else None,
        "original_known": orig_known,
        "applied": applied,
        "pending": pending,
    }


def load_locale_state(state_path: Path) -> dict:
    default = {"schema": 1, "tz": _empty_field_state(), "geo": _empty_field_state()}
    if not state_path.is_file():
        return default
    try:
        raw = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default
    if not isinstance(raw, Mapping):
        return default
    return {
        "schema": 1,
        "tz": _normalize_field_state(raw.get("tz")),
        "geo": _normalize_field_state(raw.get("geo")),
    }


def save_locale_state(state_path: Path, state: Mapping) -> None:
    normalized = {
        "schema": 1,
        "tz": _normalize_field_state(state.get("tz")),
        "geo": _normalize_field_state(state.get("geo")),
    }
    if not normalized["tz"]["owned"] and not normalized["geo"]["owned"]:
        state_path.unlink(missing_ok=True)
        return
    state_path.parent.mkdir(parents=True, exist_ok=True)
    temp = state_path.with_suffix(".json.tmp")
    temp.write_text(json.dumps(normalized, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temp, state_path)


class LocaleSyncCoordinator:
    """线程安全、带所有权快照与退出顺序门闩的时区/地区同步协调器。"""

    def __init__(
        self,
        data_dir: Path,
        *,
        tz_reader: Optional[Callable[[], Optional[str]]] = None,
        tz_writer: Optional[Callable[[str], bool]] = None,
        geo_reader: Optional[Callable[[], Optional[str]]] = None,
        geo_writer: Optional[Callable[[str], bool]] = None,
        time_resync: Optional[Callable[[], bool]] = None,
    ):
        self.data_dir = Path(data_dir)
        self.state_path = self.data_dir / STATE_FILENAME
        self._tz_reader = tz_reader or read_windows_timezone
        self._tz_writer = tz_writer or write_windows_timezone
        self._geo_reader = geo_reader or read_user_geo
        self._geo_writer = geo_writer or write_user_geo
        self._time_resync = time_resync or resync_system_time
        self._io_lock = threading.Lock()
        self._ctl_lock = threading.Lock()
        self._idle_cond = threading.Condition(self._ctl_lock)
        self._in_flight = 0
        self._closing = False

    def is_busy(self) -> bool:
        with self._ctl_lock:
            return self._in_flight > 0

    def is_closing(self) -> bool:
        with self._ctl_lock:
            return self._closing

    def begin_closing(self) -> None:
        """立即封闭后续后台写入请求（不阻塞 UI 线程）。"""
        with self._ctl_lock:
            self._closing = True

    def reopen(self) -> None:
        """安全退出被用户取消并选择留在程序内时，重新允许后续同步。"""
        with self._ctl_lock:
            self._closing = False

    def stop_and_wait(self, timeout: float = 15.0) -> bool:
        """封闭写入并等待在途后台任务彻底收尾，返回是否已全部空闲。"""
        with self._ctl_lock:
            self._closing = True
            if self._in_flight == 0:
                return True
            self._idle_cond.wait(timeout=max(0.0, timeout))
            return self._in_flight == 0

    def _enter_work(self) -> bool:
        with self._ctl_lock:
            if self._closing:
                return False
            self._in_flight += 1
            return True

    def _leave_work(self) -> None:
        with self._ctl_lock:
            self._in_flight = max(0, self._in_flight - 1)
            if self._in_flight == 0:
                self._idle_cond.notify_all()

    def _apply_one_field(
        self,
        state: dict,
        field_key: str,
        target: str,
        reader: Callable[[], Optional[str]],
        writer: Callable[[str], bool],
    ) -> dict:
        if not target:
            return {"status": "skipped_unmapped", "applied": False, "target": ""}
        if self.is_closing():
            return {"status": "cancelled_closing", "applied": False, "target": target}

        entry = dict(state[field_key])
        current = reader()
        if entry["owned"]:
            if current is None:
                return {"status": "read_failed", "applied": False, "target": target}
            if current not in (entry["applied"], entry["pending"]):
                state[field_key] = _empty_field_state()
                save_locale_state(self.state_path, state)
                return {
                    "status": "kept_user_change",
                    "applied": False,
                    "target": target,
                    "current": current,
                }
            # 进程可能在完成写入后、提交记录前退出。用当前值确认上一次实际写入。
            previous = {**entry, "applied": current, "pending": None}
            if current == target:
                if entry["pending"]:
                    state[field_key] = previous
                    save_locale_state(self.state_path, state)
                return {"status": "noop_already_applied", "applied": True, "target": target}
        elif current == target:
            return {"status": "already_target", "applied": False, "target": target}
        else:
            previous = entry

        if self.is_closing():
            return {"status": "cancelled_closing", "applied": False, "target": target}

        original = previous["original"] if previous["owned"] else current
        original_known = original is not None and bool(str(original).strip())
        # 首次及后续写入均先持久化意图，保留前一已确认应用值。
        state[field_key] = {
            "owned": True,
            "original": str(original).strip() if original_known else None,
            "original_known": original_known,
            "applied": previous["applied"],
            "pending": target,
        }
        save_locale_state(self.state_path, state)

        if self.is_closing():
            state[field_key] = previous
            save_locale_state(self.state_path, state)
            return {"status": "cancelled_closing", "applied": False, "target": target}

        if not writer(target):
            # 命令报错或超时时，只有确认系统值仍为原来的值才撤销意图。
            if current is not None and reader() == current:
                state[field_key] = previous
                save_locale_state(self.state_path, state)
            return {"status": "write_failed", "applied": False, "target": target}

        returned = original_known and str(original).strip() == target
        state[field_key] = (_empty_field_state() if returned else
                            {**state[field_key], "applied": target, "pending": None})
        save_locale_state(self.state_path, state)
        return {
            "status": "returned_to_original" if returned else "applied",
            "applied": True,
            "target": target,
            "original": original,
        }

    def apply_for_exit(self, iana_timezone: str, country: str) -> dict:
        """按已验证出口应用系统时区与用户地区；在关闭流程中自动拒绝写入。"""
        win_tz = windows_tz_for(iana_timezone)
        geoid = geoid_for_country(country)
        if not self._enter_work():
            return {
                "status": "cancelled_closing",
                "timezone": win_tz,
                "tz_applied": False,
                "country": (country or "").upper(),
                "geo_applied": False,
                "time_sync": False,
            }
        try:
            with self._io_lock:
                if self.is_closing():
                    return {
                        "status": "cancelled_closing",
                        "timezone": win_tz,
                        "tz_applied": False,
                        "country": (country or "").upper(),
                        "geo_applied": False,
                        "time_sync": False,
                    }
                state = load_locale_state(self.state_path)
                tz_res = self._apply_one_field(state, "tz", win_tz, self._tz_reader, self._tz_writer)
                geo_res = self._apply_one_field(state, "geo", geoid, self._geo_reader, self._geo_writer)
                synced = False
                if (tz_res.get("status") == "applied") and not self.is_closing():
                    synced = bool(self._time_resync())
                return {
                    "status": "ok",
                    "timezone": win_tz,
                    "tz_applied": bool(tz_res.get("applied")),
                    "tz_detail": tz_res,
                    "country": (country or "").upper(),
                    "geo_applied": bool(geo_res.get("applied")),
                    "geo_detail": geo_res,
                    "time_sync": synced,
                }
        finally:
            self._leave_work()

    def _restore_one_field(
        self,
        state: dict,
        field_key: str,
        label: str,
        reader: Callable[[], Optional[str]],
        writer: Callable[[str], bool],
    ) -> dict:
        entry = dict(state[field_key])
        if not entry["owned"] or not (entry["applied"] or entry["pending"]):
            return {"status": "not_owned", "ok": True, "detail": f"{label}未由神盾修改"}

        if not entry["original_known"] or not entry["original"]:
            state[field_key] = _empty_field_state()
            return {
                "status": "original_unknown",
                "ok": True,
                "preserved": True,
                "detail": f"原始{label}未知，已保留当前系统设置",
            }

        try:
            current = reader()
        except Exception:
            current = None
        if current is None:
            return {
                "status": "read_failed",
                "ok": False,
                "detail": f"无法读取当前{label}以核验所有权，已保留恢复记录供重试",
            }

        if current == entry["original"]:
            state[field_key] = _empty_field_state()
            return {
                "status": "already_original",
                "ok": True,
                "detail": f"{label}已处于原始值 {current}",
            }

        if current not in (entry["applied"], entry["pending"]):
            state[field_key] = _empty_field_state()
            return {
                "status": "kept_user_change",
                "ok": True,
                "preserved": True,
                "current": current,
                "detail": f"检测到{label}已被用户手动改为 {current}，已保留用户设置",
            }

        target_orig = entry["original"]
        if writer(target_orig):
            state[field_key] = _empty_field_state()
            return {
                "status": "restored",
                "ok": True,
                "restored_to": target_orig,
                "detail": f"已恢复{label}至 {target_orig}",
            }

        # 恢复写入失败：保留磁盘 entry 供重试安全退出或重试卸载
        return {
            "status": "restore_failed",
            "ok": False,
            "detail": f"恢复{label}至 {target_orig} 失败，已保留快照供重试",
        }

    def shutdown_restore(self) -> dict:
        """封闭后续写入、等待在途后台同步结束，并按所有权恢复系统时区与用户地区。"""
        self.begin_closing()
        with self._io_lock:
            state = load_locale_state(self.state_path)
            tz_res = self._restore_one_field(state, "tz", "系统时区", self._tz_reader, self._tz_writer)
            geo_res = self._restore_one_field(state, "geo", "当前用户地区", self._geo_reader, self._geo_writer)
            save_locale_state(self.state_path, state)
            if tz_res.get("status") == "restored":
                self._time_resync()
            ok = bool(tz_res.get("ok") and geo_res.get("ok"))
            parts = [r["detail"] for r in (tz_res, geo_res) if r.get("status") != "not_owned" and r.get("detail")]
            return {
                "ok": ok,
                "tz": tz_res,
                "geo": geo_res,
                "message": "；".join(parts) if parts else "无需恢复系统时区与地区",
            }
