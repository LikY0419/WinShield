"""神盾 WinShield 轻量环境隔离（Windows 本地原生，信息/编排层，无 GUI 依赖）。

诚实标注（文案红线）：
- 这是「轻量档」隔离：独立工作区目录 + 净室浏览器 profile + 显式共享目录
  + 环境变量隔离（HOME/APPDATA 指向隔离目录、敏感变量默认不透传）
  + 代理环境变量强制指向神盾入口。
- 它不是 VM 级隔离：不提供内核/文件系统强制边界，同一 Windows 用户下
  运行的进程理论上仍可访问宿主机文件；不承诺防恶意软件、不承诺防封号。
  需要强隔离请用虚拟机模式（预检识别后在 VM 内直装）。

与神盾的衔接（不改 deploy.py / claude_guard 本体）：
- 布防后：界面层用 build_launch_env() 生成环境，启动隔离终端/编辑器/
  净室浏览器（profile 目录用 profile.browser_profile_dir）。
- 熔断冻结：护盾熔断时界面层应挂起/提示隔离会话，恢复后解冻；
  本模块只提供 check_isolation() 报告，不直接控制进程。
- 代理掉线断网：由直连锁（防火墙仅放行 loopback）保证，本模块的
  代理环境变量只是让守规矩的程序走神盾入口，不替代直连锁。
- 所有路径/环境均可注入假数据，方便任意平台单测。
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Mapping, Optional

DEFAULT_PROXY_HOST = "127.0.0.1"
DEFAULT_PROXY_PORT = 17896  # 神盾专用入口
DEFAULT_TIMEZONE = "America/New_York"
DEFAULT_LANG = "en-US"

# 白名单透传：系统运行必需、且不含密钥的变量
ENV_WHITELIST = (
    "PATH", "SystemRoot", "SystemDrive", "windir", "ComSpec",
    "PATHEXT", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER", "OS", "TEMP", "TMP",
)
# 敏感变量模式：默认不透传（即使不在白名单外也要拦）
_SENSITIVE_PATTERNS = (
    re.compile(r"(?i)(^|_)(TOKEN|KEY|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH|SESSION|COOKIE)(_|$)"),
    re.compile(r"(?i)^SSH_"),
    re.compile(r"(?i)^(AWS_|AZURE_|GCP_|GOOGLE_APPLICATION_CREDENTIALS)"),
    re.compile(r"(?i)^(ANTHROPIC_|OPENAI_|CLAUDE_)"),
)
# 明确清除的宿主身份变量（由隔离值覆盖或删除）
_IDENTITY_VARS = (
    "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "HOMEDRIVE",
    "HOMEPATH", "USERNAME", "USERDOMAIN", "COMPUTERNAME",
)


@dataclass
class IsolationProfile:
    """轻量隔离配置。base_dir 为神盾 data 目录或其父目录均可。"""

    base_dir: Path
    shared_dirs: list = field(default_factory=list)  # 显式共享，默认空
    proxy_host: str = DEFAULT_PROXY_HOST
    proxy_port: int = DEFAULT_PROXY_PORT
    timezone: str = DEFAULT_TIMEZONE
    lang: str = DEFAULT_LANG

    @property
    def root(self) -> Path:
        base = Path(self.base_dir)
        # base 已是 .../data 时放 data/isolation_workspace，否则 base/data/...
        if base.name == "data":
            return base / "isolation_workspace"
        return base / "data" / "isolation_workspace"

    @property
    def workspace_dir(self) -> Path:
        return self.root / "workspace"

    @property
    def shared_dir(self) -> Path:
        return self.root / "shared"

    @property
    def browser_profile_dir(self) -> Path:
        return self.root / "browser_profile"

    @property
    def home_dir(self) -> Path:
        return self.root / "home"

    @property
    def proxy_url(self) -> str:
        return f"http://{self.proxy_host}:{self.proxy_port}"

    def add_shared_dir(self, path) -> Path:
        """显式添加共享目录（用户主动添加才共享，默认不共享任何宿主目录）。"""
        resolved = Path(path)
        existing = {os.path.normcase(str(Path(p))) for p in self.shared_dirs}
        if os.path.normcase(str(resolved)) not in existing:
            self.shared_dirs.append(resolved)
        return resolved

    def remove_shared_dir(self, path) -> bool:
        """移除显式共享目录（仅解除挂载登记，不删除宿主机原目录）。"""
        target = os.path.normcase(str(Path(path)))
        before = len(self.shared_dirs)
        self.shared_dirs = [p for p in self.shared_dirs if os.path.normcase(str(Path(p))) != target]
        return len(self.shared_dirs) < before


_README = """神盾 WinShield 轻量隔离工作区
================================

这是本地原生轻量隔离，不是虚拟机级隔离：
- workspace/  隔离工作区，AI 工具默认在这里读写
- shared/     显式共享区，只有放进这里（或你手动添加的目录）才与宿主机互通
- browser_profile/ 净室浏览器配置，不共享日常浏览器 cookie/扩展
- home/       隔离 HOME，工具的配置与缓存落在这里

流量经神盾固定出口；代理掉线时由直连锁阻断直连。
请勿把订阅链接、密钥放进 shared/。
"""


def prepare_workspace(base_dir, profile: Optional[IsolationProfile] = None) -> IsolationProfile:
    """创建隔离目录结构并写说明 README。幂等，不删除/覆盖已有文件。"""
    profile = profile or IsolationProfile(base_dir=Path(base_dir))
    for directory in (profile.workspace_dir, profile.shared_dir,
                      profile.browser_profile_dir, profile.home_dir,
                      profile.home_dir / "AppData" / "Roaming",
                      profile.home_dir / "AppData" / "Local"):
        directory.mkdir(parents=True, exist_ok=True)
    readme = profile.root / "README.txt"
    if not readme.exists():
        readme.write_text(_README, encoding="utf-8")
    return profile


def _is_sensitive(name: str) -> bool:
    return any(p.search(name) for p in _SENSITIVE_PATTERNS)


def build_launch_env(profile: IsolationProfile,
                     base_env: Optional[Mapping] = None) -> dict:
    """生成隔离启动环境：白名单透传 + 隔离覆盖，敏感变量默认不透传。"""
    base_env = dict(os.environ if base_env is None else base_env)
    env: dict = {}
    for name in ENV_WHITELIST:
        # Windows 环境变量大小写不敏感，优先精确匹配
        value = base_env.get(name)
        if value is None:
            for key, val in base_env.items():
                if key.upper() == name.upper():
                    value = val
                    break
        if value is not None and not _is_sensitive(name):
            env[name] = value
    home = str(profile.home_dir)
    env.update({
        "HOME": home,
        "USERPROFILE": home,
        "APPDATA": str(profile.home_dir / "AppData" / "Roaming"),
        "LOCALAPPDATA": str(profile.home_dir / "AppData" / "Local"),
        "TZ": profile.timezone,
        "LANG": profile.lang,
        "LANGUAGE": profile.lang,
        "HTTP_PROXY": profile.proxy_url,
        "HTTPS_PROXY": profile.proxy_url,
        "http_proxy": profile.proxy_url,
        "https_proxy": profile.proxy_url,
        "NO_PROXY": "127.0.0.1,localhost",
        "no_proxy": "127.0.0.1,localhost",
        "WINSHIELD_ISOLATION": "lightweight",
        "WINSHIELD_WORKSPACE": str(profile.workspace_dir),
        "WINSHIELD_SHARED": str(profile.shared_dir),
        "WINSHIELD_SHARED_DIRS": os.pathsep.join(str(Path(p)) for p in profile.shared_dirs),
    })
    return env


def check_isolation(profile: IsolationProfile,
                    env: Optional[Mapping] = None) -> dict:
    """检查隔离状态，返回结构化报告（不含密钥值）。"""
    env = build_launch_env(profile) if env is None else dict(env)
    issues: list = []
    leaked = sorted(k for k in env if _is_sensitive(k))
    if leaked:
        issues.append(f"环境变量泄漏项：{', '.join(leaked)}（仅列名，不含值）")
    for var in ("HTTP_PROXY", "HTTPS_PROXY"):
        if env.get(var) != profile.proxy_url:
            issues.append(f"{var} 未指向神盾入口 {profile.proxy_url}")
    no_proxy = env.get("NO_PROXY", "")
    if set(p.strip() for p in no_proxy.split(",") if p.strip()) - {"127.0.0.1", "localhost"}:
        issues.append("NO_PROXY 含 loopback 以外条目，可能绕过神盾入口")
    if env.get("HOME") != str(profile.home_dir):
        issues.append("HOME 未指向隔离 home")
    missing_dirs = [str(d) for d in (profile.workspace_dir, profile.shared_dir,
                                     profile.browser_profile_dir, profile.home_dir)
                    if not d.is_dir()]
    if missing_dirs:
        issues.append(f"隔离目录未创建：{', '.join(missing_dirs)}（先 prepare_workspace）")
    return {
        "level": "lightweight",
        "vm_grade": False,
        "ok": not issues,
        "issues": issues,
        "leaked_env_names": leaked,
        "proxy": profile.proxy_url,
        "shared_dirs": [str(p) for p in profile.shared_dirs],
        "visibility": (
            "默认仅 workspace/shared/browser_profile/home 可见；"
            "显式共享目录外文件不主动暴露（轻量档无文件系统强制边界，"
            "非 VM 级隔离）"
        ),
    }


def format_isolation_report(report: Mapping) -> str:
    """人话版报告（脱敏，供说明书/AI 配合安装复制）。"""
    lines = [
        "神盾轻量环境隔离报告（本地原生，非 VM 级隔离）",
        f"状态：{'正常' if report.get('ok') else '有问题'}",
        f"代理入口：{report.get('proxy', '')}",
        f"可见性：{report.get('visibility', '')}",
    ]
    shared = report.get("shared_dirs") or []
    lines.append(f"显式共享目录：{len(shared)} 个（默认不共享宿主目录）")
    for issue in report.get("issues") or []:
        lines.append(f"- {issue}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 共享目录校验、配置持久化、隔离终端/编辑器启动与熔断冻结会话管理（无 GUI 依赖）
# ---------------------------------------------------------------------------

_VSCODE_FAMILY = {"code", "code - insiders", "cursor", "windsurf", "vscodium"}
CREATE_NEW_CONSOLE = getattr(subprocess, "CREATE_NEW_CONSOLE", 0x00000010)
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


def validate_shared_dir(path, data_dir: Optional[Path] = None) -> Path:
    """校验用户主动选择的共享目录：禁止磁盘根目录与神盾自身 data 目录。"""
    candidate = Path(path).resolve()
    if not candidate.is_dir():
        raise ValueError(f"共享目录不存在：{candidate}")
    if candidate.parent == candidate:
        raise ValueError("禁止直接共享整个磁盘根目录，请选择具体项目子文件夹")
    if data_dir is not None:
        guard_data = Path(data_dir).resolve()
        cand_norm = os.path.normcase(str(candidate))
        data_norm = os.path.normcase(str(guard_data))
        if cand_norm == data_norm or cand_norm.startswith(data_norm + os.sep):
            raise ValueError("禁止共享神盾 data 目录（内含本机绑定配置与部署快照）")
    return candidate


def _config_file(data_dir: Path) -> Path:
    base = Path(data_dir)
    if base.name != "data" and (base / "data").is_dir():
        base = base / "data"
    return base / "isolation_config.json"


def load_isolation_config(data_dir: Path) -> dict:
    cfg_path = _config_file(data_dir)
    if not cfg_path.is_file():
        return {"shared_dirs": [], "editor_path": ""}
    try:
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"shared_dirs": [], "editor_path": ""}
    if not isinstance(raw, Mapping):
        return {"shared_dirs": [], "editor_path": ""}
    dirs = [str(p) for p in (raw.get("shared_dirs") or []) if isinstance(p, str) and p.strip()]
    editor = str(raw.get("editor_path") or "").strip()
    return {"shared_dirs": dirs, "editor_path": editor}


def save_isolation_config(data_dir: Path, shared_dirs: Iterable, editor_path: str = "") -> Path:
    cfg_path = _config_file(data_dir)
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "shared_dirs": [str(Path(p)) for p in shared_dirs],
        "editor_path": str(editor_path or "").strip(),
    }
    tmp = cfg_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(cfg_path)
    return cfg_path


def discover_editor(custom_path: str = "", environ: Optional[Mapping[str, str]] = None) -> tuple[Path, str, bool]:
    """发现可用编辑器，返回 (可执行文件路径, 显示名称, 是否支持 VS Code 独立数据目录参数)。"""
    env = os.environ if environ is None else environ
    if custom_path:
        custom = Path(custom_path)
        if custom.is_file():
            stem = custom.stem.casefold()
            return custom, custom.stem, stem in _VSCODE_FAMILY
    candidates: list[tuple[Path, str]] = []
    local = env.get("LOCALAPPDATA")
    prog = env.get("ProgramFiles")
    if local:
        lp = Path(local) / "Programs"
        candidates.extend([
            (lp / "Microsoft VS Code" / "Code.exe", "VS Code"),
            (lp / "cursor" / "Cursor.exe", "Cursor"),
            (lp / "Windsurf" / "Windsurf.exe", "Windsurf"),
            (lp / "VSCodium" / "VSCodium.exe", "VSCodium"),
        ])
    if prog:
        pp = Path(prog)
        candidates.extend([
            (pp / "Microsoft VS Code" / "Code.exe", "VS Code"),
            (pp / "VSCodium" / "VSCodium.exe", "VSCodium"),
        ])
    for exe, label in candidates:
        if exe.is_file():
            return exe, label, True
    for cmd, label in (("code.exe", "VS Code"), ("cursor.exe", "Cursor"), ("windsurf.exe", "Windsurf")):
        found = shutil.which(cmd)
        if found and Path(found).is_file():
            return Path(found), label, True
    sys_root = Path(env.get("SystemRoot") or r"C:\Windows")
    notepad = sys_root / "System32" / "notepad.exe"
    return notepad, "记事本 (Notepad)", False


@dataclass
class ManagedSession:
    kind: str  # "terminal" | "editor"
    label: str
    pid: int
    started: float
    suspended: bool = False


def _default_lookup(pid: int):
    import psutil

    return psutil.Process(pid)


class IsolationSessionManager:
    """管理轻量隔离会话：仅布防后可启动，熔断时自动冻结进程树，重新布防后解冻。"""

    def __init__(
        self,
        base_dir: Path,
        *,
        popen: Optional[Callable] = None,
        process_lookup: Optional[Callable] = None,
    ):
        self.base_dir = Path(base_dir)
        self._popen = popen or subprocess.Popen
        self._lookup = process_lookup or _default_lookup
        cfg = load_isolation_config(self.base_dir)
        self.shared_dirs: list[Path] = [Path(p) for p in cfg["shared_dirs"] if Path(p).is_dir()]
        self.editor_path: str = cfg["editor_path"]
        self.armed: bool = False
        self.frozen: bool = False
        self.freeze_reason: str = ""
        self.proxy_port: int = DEFAULT_PROXY_PORT
        self.timezone: str = DEFAULT_TIMEZONE
        self.sessions: list[ManagedSession] = []

    def build_profile(self) -> IsolationProfile:
        return IsolationProfile(
            base_dir=self.base_dir,
            shared_dirs=list(self.shared_dirs),
            proxy_port=self.proxy_port or DEFAULT_PROXY_PORT,
            timezone=self.timezone or DEFAULT_TIMEZONE,
        )

    def can_launch(self) -> bool:
        return bool(self.armed and not self.frozen)

    def add_shared_dir(self, path) -> Path:
        validated = validate_shared_dir(path, self.base_dir)
        profile = self.build_profile()
        profile.add_shared_dir(validated)
        self.shared_dirs = list(profile.shared_dirs)
        save_isolation_config(self.base_dir, self.shared_dirs, self.editor_path)
        return validated

    def remove_shared_dir(self, path) -> bool:
        profile = self.build_profile()
        removed = profile.remove_shared_dir(path)
        self.shared_dirs = list(profile.shared_dirs)
        save_isolation_config(self.base_dir, self.shared_dirs, self.editor_path)
        return removed

    def set_editor_path(self, path: str) -> None:
        if path and not Path(path).is_file():
            raise ValueError(f"编辑器可执行文件不存在：{path}")
        self.editor_path = str(path or "").strip()
        save_isolation_config(self.base_dir, self.shared_dirs, self.editor_path)

    def _verified_process(self, session: ManagedSession):
        try:
            proc = self._lookup(session.pid)
            if not proc.is_running():
                return None
            if session.started and abs(proc.create_time() - session.started) > 1e-3:
                return None
            return proc
        except Exception:
            return None

    def _process_tree(self, proc) -> list:
        nodes = [proc]
        try:
            nodes.extend(proc.children(recursive=True))
        except Exception:
            pass
        return nodes

    def prune(self) -> list[ManagedSession]:
        alive = [s for s in self.sessions if self._verified_process(s) is not None]
        self.sessions = alive
        return list(self.sessions)

    def freeze_all(self, reason: str = "") -> int:
        """熔断冻结：挂起全部受管隔离进程树，返回成功挂起的会话数。"""
        self.frozen = True
        self.freeze_reason = reason or self.freeze_reason or "护盾熔断触发"
        self.prune()
        count = 0
        for session in self.sessions:
            proc = self._verified_process(session)
            if proc is None:
                continue
            for node in self._process_tree(proc):
                try:
                    node.suspend()
                except Exception:
                    continue
            session.suspended = True
            count += 1
        return count

    def unfreeze_all(self) -> int:
        """恢复布防后解冻受管隔离进程树，返回恢复的会话数。"""
        self.prune()
        count = 0
        for session in self.sessions:
            proc = self._verified_process(session)
            if proc is None:
                continue
            if session.suspended:
                for node in reversed(self._process_tree(proc)):
                    try:
                        node.resume()
                    except Exception:
                        continue
                session.suspended = False
                count += 1
        self.frozen = False
        self.freeze_reason = ""
        return count

    def terminate_all(self) -> int:
        """主动结束全部受管隔离会话（先解挂再终止，避免挂起态残留）。"""
        self.prune()
        count = 0
        for session in list(self.sessions):
            proc = self._verified_process(session)
            if proc is None:
                continue
            for node in reversed(self._process_tree(proc)):
                try:
                    if session.suspended:
                        node.resume()
                    node.terminate()
                except Exception:
                    continue
            count += 1
        self.sessions.clear()
        return count

    def release_on_exit(self) -> None:
        """神盾主程序彻底退出时，本地中继已关闭，恢复被挂起窗口以便用户保存本地未存文件。"""
        self.unfreeze_all()

    def sync_guard_state(
        self,
        *,
        armed: bool,
        tripped: bool,
        reason: str = "",
        proxy_port: int = 0,
        timezone: str = "",
    ) -> dict:
        """由界面在护盾状态变化时调用，执行布防门禁与熔断冻结状态机。"""
        if proxy_port > 0:
            self.proxy_port = proxy_port
        if timezone:
            self.timezone = timezone
        self.prune()
        was_armed = self.armed
        if tripped or (was_armed and not armed and self.sessions):
            self.armed = False
            self.freeze_all(reason or "护盾布防已断开")
        elif armed:
            self.armed = True
            if self.frozen:
                self.unfreeze_all()
        else:
            self.armed = False
        return self.summary()

    def _require_launchable(self) -> IsolationProfile:
        if self.frozen:
            raise RuntimeError(f"隔离环境处于熔断冻结状态（{self.freeze_reason}），请排除故障并重新布防后再启动")
        if not self.armed:
            raise RuntimeError("护盾尚未布防：请先通过六项安检并点击「复检并布防」，布防后才可启动隔离会话")
        profile = prepare_workspace(self.base_dir, self.build_profile())
        return profile

    def _track_spawned(self, kind: str, label: str, spawned) -> ManagedSession:
        pid = int(getattr(spawned, "pid", 0) or 0)
        started = 0.0
        if pid:
            try:
                started = float(self._lookup(pid).create_time())
            except Exception:
                started = 0.0
        session = ManagedSession(kind=kind, label=label, pid=pid, started=started)
        self.sessions.append(session)
        return session

    def launch_terminal(self, base_env: Optional[Mapping] = None) -> ManagedSession:
        profile = self._require_launchable()
        env = build_launch_env(profile, base_env=base_env)
        sys_root = Path(env.get("SystemRoot") or r"C:\Windows")
        ps = sys_root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        exe = str(ps if ps.is_file() else "powershell.exe")
        banner = (
            "$Host.UI.RawUI.WindowTitle = 'WinShield 轻量隔离终端 (非 VM 级)'; "
            "Write-Host '[神盾轻量隔离终端 · 非虚拟机级隔离]' -ForegroundColor Cyan; "
            "Write-Host ('工作区: ' + $env:WINSHIELD_WORKSPACE); "
            "Write-Host ('受保护代理: ' + $env:HTTPS_PROXY + '  |  时区: ' + $env:TZ); "
            "Write-Host '提示: 敏感环境变量已隔离不透传；护盾熔断时本会话将自动断流并冻结。' -ForegroundColor DarkGray"
        )
        cmd = [exe, "-NoLogo", "-NoProfile", "-NoExit", "-Command", banner]
        spawned = self._popen(
            cmd,
            cwd=str(profile.workspace_dir),
            env=env,
            creationflags=CREATE_NEW_CONSOLE,
        )
        return self._track_spawned("terminal", "隔离终端 (PowerShell)", spawned)

    def launch_editor(self, base_env: Optional[Mapping] = None) -> ManagedSession:
        profile = self._require_launchable()
        env = build_launch_env(profile, base_env=base_env)
        exe, name, vscode_flags = discover_editor(self.editor_path, environ=env)
        if vscode_flags:
            data_dir = profile.home_dir / "editor_data"
            ext_dir = profile.home_dir / "editor_extensions"
            data_dir.mkdir(parents=True, exist_ok=True)
            ext_dir.mkdir(parents=True, exist_ok=True)
            folders = [str(profile.workspace_dir), *(str(p) for p in profile.shared_dirs if Path(p).is_dir())]
            cmd = [
                str(exe), "--new-window",
                "--user-data-dir", str(data_dir),
                "--extensions-dir", str(ext_dir),
                *folders,
            ]
        else:
            cmd = [str(exe), str(profile.root / "README.txt")]
        spawned = self._popen(
            cmd,
            cwd=str(profile.workspace_dir),
            env=env,
            creationflags=CREATE_NO_WINDOW,
        )
        return self._track_spawned("editor", f"隔离编辑器 ({name})", spawned)

    def launch_browser(self, url: str = "https://claude.ai/",
                       base_env: Optional[Mapping] = None) -> ManagedSession:
        """隔离浏览器：独立 profile + 强制代理 + WebRTC/QUIC 防泄露开关。"""
        profile = self._require_launchable()
        env = build_launch_env(profile, base_env=base_env)
        candidates = [
            Path(env.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Microsoft/Edge/Application/msedge.exe",
            Path(env.get("ProgramFiles", r"C:\Program Files")) / "Microsoft/Edge/Application/msedge.exe",
        ]
        exe = next((str(c) for c in candidates if c.is_file()), shutil.which("msedge", path=env.get("PATH")) or "")
        if not exe:
            raise RuntimeError("未发现 Microsoft Edge，无法启动隔离浏览器")
        cmd = [
            exe,
            f"--user-data-dir={profile.browser_profile_dir}",
            f"--proxy-server={profile.proxy_url}",
            "--proxy-bypass-list=<-loopback>",
            "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--disable-quic", "--disable-extensions", "--disable-sync",
            f"--lang={profile.lang}", "--no-first-run", url,
        ]
        spawned = self._popen(cmd, cwd=str(profile.workspace_dir), env=env,
                              creationflags=CREATE_NO_WINDOW)
        return self._track_spawned("browser", "隔离浏览器 (Edge 净室)", spawned)

    def launch_claude_code(self, base_env: Optional[Mapping] = None) -> ManagedSession:
        """隔离终端内启动 Claude Code；未安装时给出明确提示而非静默失败。"""
        profile = self._require_launchable()
        env = build_launch_env(profile, base_env=base_env)
        found = shutil.which("claude", path=env.get("PATH"))
        sys_root = Path(env.get("SystemRoot") or r"C:\Windows")
        ps = sys_root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        exe = str(ps if ps.is_file() else "powershell.exe")
        if found:
            script = ("$Host.UI.RawUI.WindowTitle = 'WinShield 隔离 Claude Code (非 VM 级)'; "
                      "Write-Host '[神盾隔离 Claude Code · 非虚拟机级隔离]' -ForegroundColor Cyan; claude")
        else:
            script = ("$Host.UI.RawUI.WindowTitle = 'WinShield 隔离终端 (非 VM 级)'; "
                      "Write-Host '未在 PATH 中发现 claude 命令。请先在隔离终端内安装 Claude Code，"
                      "或确认宿主机已安装且 PATH 可见。' -ForegroundColor Yellow")
        spawned = self._popen([exe, "-NoLogo", "-NoProfile", "-NoExit", "-Command", script],
                              cwd=str(profile.workspace_dir), env=env,
                              creationflags=CREATE_NEW_CONSOLE)
        return self._track_spawned("claude-code", "隔离 Claude Code", spawned)

    def summary(self) -> dict:
        self.prune()
        frozen_count = sum(1 for s in self.sessions if s.suspended)
        return {
            "armed": self.armed,
            "frozen": self.frozen,
            "freeze_reason": self.freeze_reason,
            "can_launch": self.can_launch(),
            "active_count": len(self.sessions),
            "frozen_count": frozen_count,
            "proxy_url": self.build_profile().proxy_url,
            "timezone": self.build_profile().timezone,
            "lang": self.build_profile().lang,
            "shared_dirs": [str(p) for p in self.shared_dirs],
            "sessions": [
                {"kind": s.kind, "label": s.label, "pid": s.pid, "suspended": s.suspended}
                for s in self.sessions
            ],
        }
