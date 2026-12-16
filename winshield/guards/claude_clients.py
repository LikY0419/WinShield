"""发现实际网络进程、审计原生桌面包隔离可行性并构造受保护会话。"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import subprocess

import psutil

from winshield.guards.app_split import WEB_ENTRIES
from winshield.guards.claude_policy import CLEAN_BROWSER_SWITCHES, browser_command, proxy_environment
from winshield.guards.claude_probe import POWERSHELL
from winshield.utils import CREATE_NO_WINDOW


RESTRICTED_NATIVE_ACTIONS = ("muse_desktop", "chatgpt_desktop")


@dataclass(frozen=True)
class NativeClientAudit:
    key: str
    name: str
    installed: bool
    package_family: str = ""
    main_exe: str = ""
    helpers: tuple[str, ...] = ()
    shared_webview2: bool = False
    other_webview2_hosts: tuple[str, ...] = ()
    running_unprotected: bool = False
    isolatable: bool = False
    launch_enabled: bool = False
    badge: str = "未安装"
    reason: str = ""


@dataclass(frozen=True)
class Clients:
    browser: Path | None
    desktop: Path | None
    cli: Path | None
    terminal: Path | None
    cli_script: Path | None = None

    def programs(self) -> tuple[Path, ...]:
        return tuple(dict.fromkeys(path for path in (self.browser, self.desktop, self.cli) if path is not None))


def _first(paths) -> Path | None:
    for path in paths:
        try:
            if path.is_file():
                return path.resolve()
        except OSError:
            pass
    return None


def discover_clients(browser_name: str, packaged_desktop: str = "") -> Clients:
    local = Path(os.environ["LOCALAPPDATA"])
    roots = [Path(os.environ[key]) for key in ("ProgramFiles", "ProgramFiles(x86)") if os.environ.get(key)]
    relative = Path("Google/Chrome/Application/chrome.exe") if browser_name == "chrome" else Path("Microsoft/Edge/Application/msedge.exe")
    browser = _first(root / relative for root in [*roots, local])
    desktop_candidates = [Path(packaged_desktop)] if packaged_desktop else []
    desktop_candidates += [local / "AnthropicClaude/Claude.exe", local / "Programs/Claude/Claude.exe"]
    desktop_candidates += sorted((local / "AnthropicClaude").glob("app-*/Claude.exe"),
                                 key=lambda p: p.stat().st_mtime, reverse=True)
    desktop = _first(desktop_candidates)
    if desktop is None:
        for process in psutil.process_iter(["name", "exe"]):
            name = process.info["name"] or ""
            if name.lower() == "claude.exe" and process.info["exe"]:
                exe = Path(process.info["exe"])
                if "windowsapps" in str(exe).lower():
                    desktop = _first((exe,))
                    break
    cli_file = shutil.which("claude.exe")
    native_paths = [Path(cli_file)] if cli_file else []
    native = _first([*native_paths, Path.home() / ".local/bin/claude.exe"])
    cli_script = None
    if native is None:
        shim = shutil.which("claude.cmd")
        node = shutil.which("node.exe")
        if shim and node:
            cli_script = _first([Path(shim).parent / "node_modules/@anthropic-ai/claude-code/cli.js"])
            if cli_script:
                native = Path(node).resolve()
    terminal_path = shutil.which("wt.exe")
    return Clients(browser, desktop, native, Path(terminal_path) if terminal_path else None, cli_script)


def _scan_running_runtime_facts() -> tuple[set[str], set[str], set[str]]:
    """扫描当前内存进程，返回 (运行中进程名小写集合, Muse以外使用WebView2的宿主集合, ChatGPT外部宿主集合)。"""
    running_names: set[str] = set()
    other_webview_hosts: set[str] = set()
    chatgpt_parents: set[str] = set()
    pid_names: dict[int, str] = {}

    rows = []
    for proc in psutil.process_iter(["pid", "ppid", "name", "cmdline"]):
        try:
            info = proc.info
            pname = str(info.get("name") or "")
            pid_names[proc.pid] = pname
            running_names.add(pname.casefold())
            rows.append((proc.pid, info.get("ppid") or 0, pname, info.get("cmdline") or ()))
        except psutil.Error:
            continue

    for _pid, ppid, pname, cmdline in rows:
        low = pname.casefold()
        if low == "msedgewebview2.exe":
            for arg in cmdline:
                if isinstance(arg, str) and arg.startswith("--webview-exe-name="):
                    host = arg.partition("=")[2].strip('"')
                    if host and host.casefold() != "muse.root.exe":
                        other_webview_hosts.add(host)
        elif low == "chatgpt.exe" and not any(isinstance(a, str) and a.startswith("--type=") for a in cmdline):
            parent_name = pid_names.get(ppid, "")
            if parent_name and parent_name.casefold() not in {"explorer.exe", "sihost.exe", "svchost.exe", "chatgpt.exe"}:
                chatgpt_parents.add(parent_name)

    return running_names, other_webview_hosts, chatgpt_parents


def _audit_muse_desktop(pkg: dict | None, system_proxy: str, running_names: set[str], other_wv2: set[str]) -> NativeClientAudit:
    if not isinstance(pkg, dict) or not pkg.get("family"):
        return NativeClientAudit(
            key="muse_desktop", name="Muse 桌面版", installed=False,
            badge="未安装", reason="未检测到 Facebook.Muse 桌面包，请使用受保护的 Muse 网页版。",
        )

    family = str(pkg.get("family") or "")
    exes = tuple(str(x) for x in (pkg.get("exes") or ()) if x)
    main_exe = next((x for x in exes if x.casefold().endswith("muse.root.exe")), "Muse.Root.exe")
    helpers = tuple(x for x in exes if x != main_exe)
    full_trust = bool(pkg.get("fullTrust", True))
    uses_wv2 = bool(pkg.get("webview2", True))
    is_running = "muse.root.exe" in running_names
    peers = tuple(sorted(other_wv2))

    reasons = []
    if full_trust:
        reasons.append(f"包 {family} 为 Windows.FullTrustApplication (非 AppContainer)，Windows 防火墙 -Package 规则不拦截其流量")
    if uses_wv2:
        peer_note = f"（当前与 {'、'.join(peers)} 共用）" if peers else ""
        reasons.append(f"网页网络服务运行在系统共享 msedgewebview2.exe{peer_note}，按路径封禁会误伤其他 WebView2 应用")
    bypass = f"从开始菜单启动会走系统回环代理 {system_proxy} 绕过护盾中继" if system_proxy else "从开始菜单直接启动会绕过神盾中继"
    reasons.append(bypass)
    if is_running:
        reasons.append("检测到未受保护的 Muse.Root.exe 正在后台运行")

    return NativeClientAudit(
        key="muse_desktop",
        name="Muse 桌面版",
        installed=True,
        package_family=family,
        main_exe=main_exe,
        helpers=helpers,
        shared_webview2=uses_wv2,
        other_webview2_hosts=peers,
        running_unprotected=is_running,
        isolatable=False,
        launch_enabled=False,
        badge="已受限禁用 · 请用净室网页版",
        reason="；".join(reasons) + "。已保持原生入口受限，请使用 Muse 网页版。",
    )


def _audit_chatgpt_desktop(
    pkg: dict | None, system_proxy: str, running_names: set[str], chatgpt_parents: set[str],
) -> NativeClientAudit:
    local_standalone = _first([
        Path(os.environ.get("LOCALAPPDATA", ".")) / "Programs/ChatGPT/ChatGPT.exe",
    ])
    if (not isinstance(pkg, dict) or not pkg.get("family")) and local_standalone is None:
        return NativeClientAudit(
            key="chatgpt_desktop", name="ChatGPT 桌面版", installed=False,
            badge="未安装", reason="未检测到本机 ChatGPT 桌面包，请使用受保护的 ChatGPT 网页版。",
        )

    if isinstance(pkg, dict) and pkg.get("family"):
        family = str(pkg.get("family") or "")
        exes = tuple(str(x) for x in (pkg.get("exes") or ()) if x)
        main_exe = next((x for x in exes if x.casefold().endswith("chatgpt.exe")), "app\\ChatGPT.exe")
        helpers = tuple(x for x in exes if x != main_exe)
        full_trust = bool(pkg.get("fullTrust", True))
    else:
        family = ""
        main_exe = str(local_standalone)
        helpers = ()
        full_trust = True

    is_running = "chatgpt.exe" in running_names
    hosts = tuple(sorted(chatgpt_parents))
    reasons = []
    if family and full_trust:
        reasons.append(f"包 {family} 为 runFullTrust 非 AppContainer 应用，WFP -Package 规则不生效且商店更新会变更版本路径")
    if any("codex.exe" in h.casefold() or "node.exe" in h.casefold() or "sandbox-service" in h.casefold() for h in helpers):
        reasons.append("包内含无包身份的 codex.exe、内嵌 node.exe 与 LocalSystem 服务等多网络进程")
    if hosts:
        reasons.append(f"主进程当前正由 {'、'.join(hosts)} 宿主复用，强制封禁或重启会影响开发工具正常工作")
    bypass = f"从开始菜单或别名启动会直连系统回环代理 {system_proxy} 绕过护盾中继" if system_proxy else "从开始菜单直接启动会绕过神盾中继"
    reasons.append(bypass)
    if is_running and not hosts:
        reasons.append("检测到未受保护的 ChatGPT.exe 正在运行")

    return NativeClientAudit(
        key="chatgpt_desktop",
        name="ChatGPT 桌面版",
        installed=True,
        package_family=family,
        main_exe=main_exe,
        helpers=helpers,
        shared_webview2=False,
        running_unprotected=is_running,
        isolatable=False,
        launch_enabled=False,
        badge="已受限禁用 · 请用净室网页版",
        reason="；".join(reasons) + "。已保持原生入口受限，请使用 ChatGPT 网页版。",
    )


def audit_native_clients(
    clients: Clients, windows_info: dict, verified_programs: set[str], ready: bool,
) -> tuple[NativeClientAudit, ...]:
    running_names, other_wv2, chatgpt_parents = _scan_running_runtime_facts()
    system_proxy = str(windows_info.get("systemProxy") or "")

    muse = _audit_muse_desktop(windows_info.get("musePackage"), system_proxy, running_names, other_wv2)
    chatgpt = _audit_chatgpt_desktop(windows_info.get("chatgptPackage"), system_proxy, running_names, chatgpt_parents)

    if clients.desktop is None:
        claude_desktop = NativeClientAudit(
            key="desktop", name="Claude Desktop", installed=False,
            badge="未安装", reason="本机未检测到 Claude Desktop 安装。",
        )
    else:
        fw_ok = str(clients.desktop).casefold() in verified_programs
        bypass_hint = (f"注意：Windows 系统代理 {system_proxy} 开启时请勿从开始菜单直接启动，须经神盾启动以接入固定出口中继。"
                       if system_proxy else "已通过可执行文件直连锁限制非回环直连。")
        claude_desktop = NativeClientAudit(
            key="desktop", name="Claude Desktop", installed=True,
            main_exe=str(clients.desktop),
            isolatable=True,
            launch_enabled=bool(ready and fw_ok),
            badge="已受控可启动" if (ready and fw_ok) else ("等待出口安检通过" if fw_ok else "待安装直连锁"),
            reason=bypass_hint if fw_ok else "需在「泄露检测与封堵」页安装客户端直连锁后方可启用。",
        )

    if clients.cli is None:
        claude_cli = NativeClientAudit(
            key="cli", name="Claude Code", installed=False,
            badge="未安装", reason="本机未检测到 Claude Code CLI 安装。",
        )
    elif clients.terminal is None:
        claude_cli = NativeClientAudit(
            key="cli", name="Claude Code", installed=True, main_exe=str(clients.cli),
            isolatable=True, launch_enabled=False,
            badge="缺少 Windows Terminal", reason="启动受保护 CLI 会话需要安装 Windows Terminal (wt.exe)。",
        )
    else:
        fw_ok = str(clients.cli).casefold() in verified_programs
        claude_cli = NativeClientAudit(
            key="cli", name="Claude Code", installed=True, main_exe=str(clients.cli),
            isolatable=True, launch_enabled=bool(ready and fw_ok),
            badge="已受控可启动" if (ready and fw_ok) else ("等待出口安检通过" if fw_ok else "待安装直连锁"),
            reason="通过独立终端显式注入本地中继 HTTP(S)_PROXY 与出口时区 TZ。"
            if fw_ok else "需在「泄露检测与封堵」页安装客户端直连锁后方可启用。",
        )

    return (muse, chatgpt, claude_desktop, claude_cli)


def assert_closed(exe: Path, *, same_name: bool = False) -> None:
    for process in psutil.process_iter(["name", "exe"]):
        info = process.info
        if (info["name"] or "").casefold() != exe.name.casefold():
            continue
        if same_name or not info["exe"] or os.path.normcase(info["exe"]) == os.path.normcase(str(exe)):
            raise ValueError(f"请先完全退出已运行的 {exe.name}，包括托盘和后台窗口")


def _check_browser_profile(exe: Path, profile: Path, port: int) -> None:
    directory = os.path.normcase(str(profile))
    proxy = f"--proxy-server=http://127.0.0.1:{port}"
    for process in psutil.process_iter(["name", "cmdline"]):
        if (process.info["name"] or "").casefold() != exe.name.casefold():
            continue
        args = process.info.get("cmdline") or []
        profiles = [os.path.normcase(arg.partition("=")[2].strip('"')) for arg in args
                    if arg.startswith("--user-data-dir=")]
        if directory in profiles and not {proxy, *CLEAN_BROWSER_SWITCHES}.issubset(args):
            raise ValueError("上次的净室浏览器仍在运行，请关闭该净室的全部窗口后从神盾重新启动")


def launch_client(kind: str, clients: Clients, port: int, zone: str, profile: Path) -> None:
    if kind in RESTRICTED_NATIVE_ACTIONS:
        raise ValueError("该原生客户端存在共享进程或回环旁路风险，已禁用原生启动，请使用受保护净室网页版")
    env = proxy_environment(port, zone, dict(os.environ))
    if kind in WEB_ENTRIES and clients.browser:
        _check_browser_profile(clients.browser, profile, port)
        command = browser_command(clients.browser, profile, port, WEB_ENTRIES[kind][1])
    elif kind == "desktop" and clients.desktop:
        assert_closed(clients.desktop, same_name=True)
        command = browser_command(clients.desktop, profile, port, clean_browser=False)
        command = [arg for arg in command if not arg.startswith("--user-data-dir=") and arg != "https://claude.ai/"]
    elif kind == "cli" and clients.cli and clients.terminal:
        # Windows Terminal 会复用 GUI 进程，在新 tab 内显式设置代理环境。
        variables = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "TZ")
        assignments = [
            f"$env:{key}='{env.get(key, '').replace(chr(39), chr(39) * 2)}'" for key in variables
        ]
        args = [clients.cli, *([clients.cli_script] if clients.cli_script else [])]
        quoted = ["'" + str(arg).replace("'", "''") + "'" for arg in args]
        script = "; ".join([*assignments, "& " + " ".join(quoted)])
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        command = [str(clients.terminal), "--window", "new", "new-tab", "--inheritEnvironment",
                   str(POWERSHELL), "-NoLogo", "-NoProfile", "-NoExit", "-EncodedCommand", encoded]
    else:
        raise ValueError("未找到受支持的客户端安装，CLI 需要 Windows Terminal")
    subprocess.Popen(command, env=env, creationflags=CREATE_NO_WINDOW)
