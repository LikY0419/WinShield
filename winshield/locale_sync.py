"""按固定出口节点位置自动校准系统时区与地区。

出口元数据给出 IANA 时区（如 America/New_York）与国家代码（如 US）。
本模块把系统时区切到对应 Windows 时区、把用户地区（Geo Nation）切到
对应国家，并触发一次时间同步。只在布防且出口已验证时由界面层调用，
同一目标只应用一次，避免反复改系统设置。
"""
from __future__ import annotations

import subprocess
from typing import Callable, Optional

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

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


def apply_locale(timezone: str, country: str, *, runner: Optional[Callable] = None,
                 registry_setter: Optional[Callable] = None) -> dict:
    """应用时区+地区+时间同步，返回每项结果。失败不抛错。"""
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
            else:
                import winreg
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                    r"Control Panel\International\Geo", 0,
                                    winreg.KEY_SET_VALUE) as key:
                    winreg.SetValueEx(key, "Nation", 0, winreg.REG_SZ, str(geoid))
            result["geo_applied"] = True
        except Exception:
            pass
    try:
        result["time_sync"] = run(["w32tm", "/resync", "/nowait"]) == 0
    except Exception:
        pass
    return result
