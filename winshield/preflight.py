"""神盾 WinShield 环境预检（只读信息层，无 GUI 依赖，可单测）。

与 deploy.py 的衔接建议（不改 deploy.py 本体）：
- Deployment.stage_preflight 是硬校验层：不满足直接抛 DeployError 中止部署。
  本模块是信息层：部署向导第一步先 collect_preflight() 展示预检卡片
  （虚拟机/物理机、系统、CPU、内存、磁盘、WebView2、出口网卡、
  已有组件、端口占用），recommend_mode() 给出模式推荐与理由，
  用户确认后再走 stage_preflight 的硬校验，两层口径一致、互不替代。
- format_preflight_report() 生成脱敏人话报告，供说明书导出与
  「AI 配合安装」复制给 AI 定位问题；报告不含订阅链接与节点密钥。
- 本模块不导入 winshield.deploy，避免循环导入；Clash Verge 检测为
  独立小函数（与 deploy._installed_verge 口径一致：进程→卸载注册表→
  常见目录），后续合并时可改为共用。
- 所有系统读取都可注入假数据（registry / environ / probes 参数），
  非 Windows 返回 unknown/空值而不抛错，方便在任意平台跑单测。
"""
from __future__ import annotations

import os
import platform
import shutil
import socket
import sys
from pathlib import Path
from typing import Callable, Mapping, Optional

BIOS_KEY = r"HARDWARE\DESCRIPTION\System\BIOS"
EDGEUPDATE_CLIENTS_KEY = r"SOFTWARE\Microsoft\EdgeUpdate\Clients"
# WebView2 Runtime 的 EdgeUpdate 客户端 GUID（微软官方固定值）
WEBVIEW2_GUID = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
VERGE_UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Clash Verge"
CHECK_PORTS = (17896, 7897)

# 虚拟化厂商指纹：(关键词, 类型) —— 在制造商/产品名/BIOS 厂商中匹配
_VIRT_FINGERPRINTS = (
    (("virtualbox", "innotek"), "VirtualBox"),
    (("vmware",), "VMware"),
    (("hyper-v", "microsoft corporation", "virtual machine"), "Hyper-V"),
    (("qemu", "kvm", "bochs"), "QEMU"),
    (("xen",), "Xen"),
    (("parallels",), "Parallels"),
)


def _read_registry(hive: str, key: str, registry=None) -> dict:
    """读注册表键下全部字符串值；registry 可注入假对象（dict 或带 read 的对象）。

    注入协议：registry 是 Mapping 时按 {(hive, key): {name: value}} 查；
    否则视为 winreg 模块替身，需提供 HKEY_* 常量与 OpenKey/EnumValue。
    真实环境 registry=None 时在 Windows 上 import winreg 读取。
    """
    if isinstance(registry, Mapping):
        values = registry.get((hive, key)) or registry.get(key) or {}
        return {str(k): str(v) for k, v in dict(values).items()}
    if sys.platform != "win32" and registry is None:
        return {}
    winreg = registry
    if winreg is None:
        import winreg as _winreg  # type: ignore
        winreg = _winreg
    root = getattr(winreg, hive, None)
    if root is None:
        return {}
    result: dict[str, str] = {}
    try:
        with winreg.OpenKey(root, key) as handle:
            index = 0
            while True:
                try:
                    name, value, _kind = winreg.EnumValue(handle, index)
                except OSError:
                    break
                if isinstance(value, str):
                    result[str(name)] = value
                index += 1
    except OSError:
        return {}
    return result


def detect_virtualization(bios: Optional[Mapping[str, str]] = None, registry=None) -> dict:
    """判断运行环境：VirtualBox/VMware/Hyper-V/QEMU/Xen/Parallels/物理机/unknown。

    bios 可直接注入假 SMBIOS 数据（SystemManufacturer/SystemProductName/
    BIOSVendor）；不注入时从注册表 HKLM BIOS 键读取。
    返回 {"type": str, "is_virtual": bool|None, "manufacturer": str,
          "product": str, "bios_vendor": str}
    is_virtual=None 表示无法判断（非 Windows 且无注入数据）。
    """
    if bios is None:
        bios = _read_registry("HKEY_LOCAL_MACHINE", BIOS_KEY, registry)
    manufacturer = str(bios.get("SystemManufacturer", "")).strip()
    product = str(bios.get("SystemProductName", "")).strip()
    vendor = str(bios.get("BIOSVendor", "")).strip()
    haystack = " ".join((manufacturer, product, vendor)).casefold()
    if not haystack.strip():
        return {"type": "unknown", "is_virtual": None, "manufacturer": manufacturer,
                "product": product, "bios_vendor": vendor}
    # Hyper-V 的 "Microsoft Corporation" 太宽泛：须同时出现 Virtual Machine
    # 或 BIOSVendor 为 Microsoft 才判定，避免把微软物理机误判为虚拟机。
    for keywords, kind in _VIRT_FINGERPRINTS:
        if kind == "Hyper-V":
            if "hyper-v" in haystack or (
                "microsoft" in haystack and "virtual machine" in haystack
            ):
                return {"type": kind, "is_virtual": True, "manufacturer": manufacturer,
                        "product": product, "bios_vendor": vendor}
            continue
        if any(word in haystack for word in keywords):
            return {"type": kind, "is_virtual": True, "manufacturer": manufacturer,
                    "product": product, "bios_vendor": vendor}
    return {"type": "物理机", "is_virtual": False, "manufacturer": manufacturer,
            "product": product, "bios_vendor": vendor}


def _webview2_installed(registry=None) -> Optional[bool]:
    """注册表 EdgeUpdate Clients 下存在 WebView2 GUID 且有版本即已装。"""
    if sys.platform != "win32" and registry is None:
        return None
    for hive in ("HKEY_LOCAL_MACHINE", "HKEY_CURRENT_USER"):
        values = _read_registry(hive, EDGEUPDATE_CLIENTS_KEY + "\\" + WEBVIEW2_GUID, registry)
        if values.get("pv") or values.get("name"):
            return True
    # 注入了假注册表但查无此键 = 未装；真实 Windows 查无 = 未装
    return False


def _installed_verge(environ: Optional[Mapping[str, str]] = None, registry=None,
                     process_names: Optional[Callable[[], list]] = None) -> Optional[str]:
    """检测已有 Clash Verge（独立小实现，口径与 deploy._installed_verge 一致）。"""
    if process_names is not None:
        for name, exe in process_names():
            if (name or "").casefold() == "clash-verge.exe" and exe:
                return str(exe)
    else:
        try:
            import psutil
            for proc in psutil.process_iter(["name", "exe"]):
                if (proc.info["name"] or "").casefold() == "clash-verge.exe" and proc.info["exe"]:
                    return str(proc.info["exe"])
        except Exception:
            pass
    for hive in ("HKEY_CURRENT_USER", "HKEY_LOCAL_MACHINE"):
        values = _read_registry(hive, VERGE_UNINSTALL_KEY, registry)
        folder = values.get("InstallLocation") or values.get("")
        if folder:
            exe = Path(os.path.expandvars(folder.strip('"'))) / "clash-verge.exe"
            if exe.is_file():
                return str(exe)
    env = environ if environ is not None else os.environ
    for var in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
        if not env.get(var):
            continue
        root = Path(env[var])
        for folder in (root / "Clash Verge", root / "Programs" / "Clash Verge"):
            exe = folder / "clash-verge.exe"
            if exe.is_file():
                return str(exe)
    return None


def _python_installed(environ: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """检测系统 Python（打包版自带运行时，此项仅作信息展示）。"""
    found = shutil.which("python") or shutil.which("python3")
    if found:
        return found
    env = environ if environ is not None else os.environ
    local = env.get("LOCALAPPDATA")
    if local:
        exe = Path(local) / "Programs" / "Python" / "Python312" / "python.exe"
        if exe.is_file():
            return str(exe)
    return None


def _port_occupied(port: int) -> bool:
    """尝试绑定回环端口判断占用（与 deploy 的 probe_port 互补，只读）。"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.2)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def _default_interface() -> str:
    """出口网卡名（尽力而为，失败返回空串）。"""
    try:
        import psutil
        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()
        for name, stat in stats.items():
            if not stat.isup:
                continue
            for addr in addrs.get(name, []):
                if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                    return name
    except Exception:
        pass
    return ""


def collect_preflight(registry=None, environ: Optional[Mapping[str, str]] = None,
                      probes: Optional[Mapping[str, Callable]] = None) -> dict:
    """收集环境预检信息（只读，不提权，不抛错）。

    probes 可注入覆盖任一采集项以便单测：
    virtualization/cpu/memory/disk/webview2/interface/verge/python/ports。
    返回 dict，字段见 format_preflight_report 的使用处。
    """
    probes = dict(probes or {})

    def probe(name, fallback):
        fn = probes.get(name)
        if fn is None:
            return fallback()
        try:
            return fn()
        except Exception:
            return fallback()

    def cpu_info():
        model = platform.processor() or ""
        if sys.platform == "win32" and not model:
            values = _read_registry(
                "HKEY_LOCAL_MACHINE",
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", registry)
            model = values.get("ProcessorNameString", "")
        return {"model": model.strip(), "threads": os.cpu_count() or 0}

    def memory_info():
        try:
            import psutil
            vm = psutil.virtual_memory()
            return {"total": int(vm.total), "available": int(vm.available)}
        except Exception:
            return {"total": 0, "available": 0}

    def disk_info():
        root = Path(os.environ.get("SystemDrive", "C:") + "\\") if sys.platform == "win32" else Path("/")
        try:
            usage = shutil.disk_usage(root)
            return {"drive": str(root), "free": int(usage.free), "total": int(usage.total)}
        except OSError:
            return {"drive": str(root), "free": 0, "total": 0}

    version = platform.version()
    build = 0
    if sys.platform == "win32":
        try:
            build = int(sys.getwindowsversion().build)
        except Exception:
            build = 0
    return {
        "platform": sys.platform,
        "os_name": platform.system(),
        "os_release": platform.release(),
        "os_version": version,
        "windows_build": build,
        "architecture": platform.machine(),
        "virtualization": probe("virtualization",
                                lambda: detect_virtualization(registry=registry)),
        "cpu": probe("cpu", cpu_info),
        "memory": probe("memory", memory_info),
        "disk": probe("disk", disk_info),
        "webview2": probe("webview2", lambda: _webview2_installed(registry)),
        "interface": probe("interface", _default_interface),
        "clash_verge": probe("verge", lambda: _installed_verge(environ, registry)),
        "python": probe("python", lambda: _python_installed(environ)),
        "ports": probe("ports", lambda: {str(p): _port_occupied(p) for p in CHECK_PORTS}),
    }


def recommend_mode(preflight: Mapping) -> dict:
    """按预检结果推荐部署模式，附人话理由。

    返回 {"mode": "vm_direct"|"physical"|"unknown", "label": str, "reason": str}
    """
    virt = preflight.get("virtualization") or {}
    kind = virt.get("type", "unknown")
    if virt.get("is_virtual"):
        return {
            "mode": "vm_direct",
            "label": "虚拟机内直装（免 ISO）",
            "reason": f"已识别运行在虚拟机内部（{kind}），无需 ISO 镜像，"
                      "填好订阅即可在当前虚拟机内一键完成全套防泄露加固；"
                      "装前建议打快照，装坏可一键还原。",
        }
    if virt.get("is_virtual") is False:
        return {
            "mode": "physical",
            "label": "物理机模式",
            "reason": "已识别为物理机，将在本机直接部署；部署会改动防火墙与代理规则，"
                      "全程先快照可回滚，应急恢复脚本会同步生成。",
        }
    return {
        "mode": "unknown",
        "label": "未能识别运行环境",
        "reason": "无法判断是虚拟机还是物理机，请确认后手动选择部署模式；"
                  "其余预检项不受影响。",
    }


def _gb(num_bytes: int) -> str:
    return f"{num_bytes / 1024 ** 3:.2f} GB" if num_bytes else "未知"


def format_preflight_report(preflight: Mapping) -> str:
    """人话版预检报告（脱敏：不含订阅、节点、密钥），供复制给 AI 或存说明书。"""
    virt = preflight.get("virtualization") or {}
    cpu = preflight.get("cpu") or {}
    memory = preflight.get("memory") or {}
    disk = preflight.get("disk") or {}
    ports = preflight.get("ports") or {}
    mode = recommend_mode(preflight)
    webview2 = preflight.get("webview2")
    lines = [
        "神盾 WinShield 环境预检报告",
        f"运行环境：{virt.get('type', 'unknown')}"
        + (f"（{virt.get('manufacturer', '')} {virt.get('product', '')}）".strip()
           if virt.get("manufacturer") or virt.get("product") else ""),
        f"推荐模式：{mode['label']}。{mode['reason']}",
        f"系统：{preflight.get('os_name', '')} {preflight.get('os_release', '')} ("
        + (f"Build {preflight['windows_build']}, " if preflight.get("windows_build") else "")
        + f"{preflight.get('architecture', '')})",
        f"CPU：{cpu.get('model') or '未知'}（{cpu.get('threads') or '?'} 线程）",
        f"内存：空闲 {_gb(memory.get('available', 0))} / 总计 {_gb(memory.get('total', 0))}",
        f"系统盘：{disk.get('drive', '')} 剩余 {_gb(disk.get('free', 0))}",
        "WebView2：" + ("已装" if webview2 else "未装" if webview2 is False else "未知"),
        f"出口网卡：{preflight.get('interface') or '未知'}",
        f"已有 Clash Verge：{preflight.get('clash_verge') or '未发现'}",
        f"已有 Python：{preflight.get('python') or '未发现（打包版自带运行时，不影响部署）'}",
        "端口占用：" + "，".join(
            f"{port} {'已占用' if occupied else '空闲'}" for port, occupied in ports.items()),
    ]
    return "\n".join(lines)
