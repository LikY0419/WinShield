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
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Mapping, Optional

from winshield.utils import get_project_root


def resolve_container_asset(filename: str) -> Optional[Path]:
    """定位随安装包分发到容器不可写目录的容器档脚本或 seccomp.json。"""
    clean = Path(filename).name
    if not clean or clean != filename:
        return None
    candidates = []
    if getattr(sys, "frozen", False):
        candidates.append(Path(sys.executable).resolve().parent / "container" / clean)
    root = get_project_root()
    candidates.append(root / "container" / clean)
    candidates.append(root / "assets" / "container" / clean)
    for path in candidates:
        if path.is_file():
            return path
    return None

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

ISOLATED_HOST_RESOLVER_RULES = "MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"
ISOLATED_BROWSER_SECURITY_FLAGS = (
    "--proxy-bypass-list=<-loopback>",
    f"--host-resolver-rules={ISOLATED_HOST_RESOLVER_RULES}",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--disable-quic",
    "--disable-sync",
    "--no-first-run",
)


def discover_edge_browser(environ: Optional[Mapping[str, str]] = None, edge_path: str = "") -> str:
    """发现 Microsoft Edge 可执行文件路径；找不到时返回空串。"""
    if edge_path:
        custom = Path(edge_path)
        if custom.is_file():
            return str(custom)
    env = os.environ if environ is None else environ
    candidates = [
        Path(env.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Microsoft/Edge/Application/msedge.exe",
        Path(env.get("ProgramFiles", r"C:\Program Files")) / "Microsoft/Edge/Application/msedge.exe",
    ]
    local = env.get("LOCALAPPDATA")
    if local:
        candidates.append(Path(local) / "Microsoft/Edge/Application/msedge.exe")
    return next((str(c) for c in candidates if c.is_file()), shutil.which("msedge", path=env.get("PATH")) or "")


def isolated_browser_args(
    exe: str,
    user_data_dir: Path,
    proxy_url: str,
    *,
    lang: str = DEFAULT_LANG,
    url: str = "https://claude.ai/",
    extra_args: Iterable[str] = (),
) -> list[str]:
    """统一构造受保护隔离浏览器与指纹档案浏览器启动参数，复用同一 DNS 限制与防泄露策略。"""
    return [
        str(exe),
        f"--user-data-dir={Path(user_data_dir)}",
        f"--proxy-server={proxy_url}",
        *ISOLATED_BROWSER_SECURITY_FLAGS,
        f"--lang={lang or DEFAULT_LANG}",
        *list(extra_args),
        url,
    ]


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
    kind: str  # "terminal" | "editor" | "browser" | "fingerprint-browser" | "claude-code"
    label: str
    pid: int
    started: float
    suspended: bool = False
    exe_name: str = ""
    suspended_nodes: dict[tuple[int, float], object] = field(default_factory=dict, repr=False)


_PROCESS_UNVERIFIED = object()


def _default_lookup(pid: int):
    import psutil

    return psutil.Process(pid)


def _default_process_iter():
    import psutil

    return psutil.process_iter(["pid", "name", "cmdline"])


def _is_no_such_process(exc: BaseException) -> bool:
    return type(exc).__name__ == "NoSuchProcess"


def _is_permission_error(exc: BaseException) -> bool:
    return isinstance(exc, PermissionError) or type(exc).__name__ == "AccessDenied"


class IsolationSessionManager:
    """管理轻量隔离会话：仅布防且本地中继就绪后可启动，熔断/撤防时自动冻结进程树，重新布防后解冻。"""

    def __init__(
        self,
        base_dir: Path,
        *,
        popen: Optional[Callable] = None,
        process_lookup: Optional[Callable] = None,
        process_iter: Optional[Callable] = None,
    ):
        self.base_dir = Path(base_dir)
        self._popen = popen or subprocess.Popen
        self._lookup = process_lookup or _default_lookup
        self._process_iter = process_iter or _default_process_iter
        cfg = load_isolation_config(self.base_dir)
        self.shared_dirs: list[Path] = [Path(p) for p in cfg["shared_dirs"] if Path(p).is_dir()]
        self.editor_path: str = cfg["editor_path"]
        self.armed: bool = False
        self.frozen: bool = False
        self.freeze_reason: str = ""
        self.code_red: bool = False
        self.relay_ok: bool = True
        self.relay_error: str = ""
        self.proxy_port: int = DEFAULT_PROXY_PORT
        self.timezone: str = DEFAULT_TIMEZONE
        self.sessions: list[ManagedSession] = []
        self.last_diagnostics: list[str] = []

    def _record_diag(self, message: str) -> None:
        if message and message not in self.last_diagnostics:
            self.last_diagnostics.append(message)
            if len(self.last_diagnostics) > 20:
                self.last_diagnostics = self.last_diagnostics[-20:]

    def build_profile(self) -> IsolationProfile:
        return IsolationProfile(
            base_dir=self.base_dir,
            shared_dirs=list(self.shared_dirs),
            proxy_port=self.proxy_port if self.proxy_port > 0 else DEFAULT_PROXY_PORT,
            timezone=self.timezone or DEFAULT_TIMEZONE,
        )

    def can_launch(self) -> bool:
        return bool(
            self.armed
            and not self.frozen
            and not self.code_red
            and self.relay_ok
            and 0 < int(self.proxy_port or 0) <= 65535
        )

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
            if not proc.is_running() or abs(float(proc.create_time()) - session.started) > 1e-3:
                return None
            if session.exe_name:
                current_name = str(proc.name() or "").casefold()
                if current_name and current_name != session.exe_name:
                    return None
            return proc
        except Exception as exc:
            if _is_no_such_process(exc):
                return None
            kind = "权限不足" if _is_permission_error(exc) else type(exc).__name__
            self._record_diag(f"核实 {session.label} (PID {session.pid}) 进程身份失败 ({kind}: {exc})")
            return _PROCESS_UNVERIFIED

    def _process_tree(self, proc, session: ManagedSession) -> tuple[list, bool]:
        try:
            return [proc, *proc.children(recursive=True)], True
        except Exception as exc:
            if not _is_no_such_process(exc):
                self._record_node_error(session, proc.pid, "枚举子进程树", exc)
            return [proc], False

    def _record_node_error(self, session: ManagedSession, pid: int, action: str, exc: Exception) -> None:
        kind = "权限不足" if _is_permission_error(exc) else type(exc).__name__
        self._record_diag(f"{action} {session.label} 节点 PID {pid} 失败 ({kind}: {exc})")

    def prune(self) -> list[ManagedSession]:
        self.sessions = [
            session for session in self.sessions
            if session.suspended_nodes or self._verified_process(session) is not None
        ]
        return list(self.sessions)

    def freeze_all(self, reason: str = "") -> int:
        """对每个进程身份只取得一次挂起，后续状态更新仍会检查新子进程。"""
        self.frozen = True
        self.freeze_reason = reason or self.freeze_reason or "护盾熔断触发"
        self.prune()
        for session in self.sessions:
            session.suspended = False
            proc = self._verified_process(session)
            if proc is None or proc is _PROCESS_UNVERIFIED:
                continue
            nodes, complete = self._process_tree(proc, session)
            for node in nodes:
                try:
                    identity = (node.pid, float(node.create_time()))
                    if identity not in session.suspended_nodes:
                        node.suspend()
                        session.suspended_nodes[identity] = node
                except Exception as exc:
                    if not _is_no_such_process(exc):
                        complete = False
                        self._record_node_error(session, node.pid, "冻结", exc)
            session.suspended = complete and bool(session.suspended_nodes)
        return sum(session.suspended for session in self.sessions)

    def unfreeze_all(self) -> int:
        """只撤销本管理器确实取得的挂起，失败时保留对应进程供重试。"""
        self.prune()
        count = 0
        for session in self.sessions:
            prior_count = len(session.suspended_nodes)
            for identity, node in reversed(list(session.suspended_nodes.items())):
                try:
                    # psutil 的 Process 对象会检查 PID 重用；这里只处理原先挂起的对象。
                    if node.is_running():
                        node.resume()
                except Exception as exc:
                    if not _is_no_such_process(exc):
                        self._record_node_error(session, identity[0], "解冻", exc)
                        continue
                del session.suspended_nodes[identity]
            session.suspended = session.suspended and len(session.suspended_nodes) == prior_count
            if prior_count and not session.suspended_nodes:
                count += 1
        if not any(session.suspended_nodes for session in self.sessions):
            self.frozen = False
            self.freeze_reason = ""
        return count

    def terminate_all(self) -> int:
        """主动结束已核验的会话，保留无法确认或终止的会话供重试。"""
        self.prune()
        count = 0
        remaining = []
        for session in self.sessions:
            proc = self._verified_process(session)
            if proc is _PROCESS_UNVERIFIED:
                remaining.append(session)
                continue
            nodes, complete = self._process_tree(proc, session) if proc is not None else ([], True)
            known_nodes = {node.pid: node for node in [*session.suspended_nodes.values(), *nodes]}
            for node in reversed(list(known_nodes.values())):
                try:
                    identity = (node.pid, float(node.create_time()))
                    if node.is_running():
                        node.terminate()
                    session.suspended_nodes.pop(identity, None)
                except Exception as exc:
                    if not _is_no_such_process(exc):
                        complete = False
                        self._record_node_error(session, node.pid, "终止", exc)
            if complete:
                count += 1
            else:
                remaining.append(session)
        self.sessions = remaining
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
        code_red: bool = False,
        relay_ok: bool = True,
        relay_error: str = "",
    ) -> dict:
        """由界面在护盾状态变化时调用，执行布防门禁、本地中继核验与熔断/撤防冻结状态机。"""
        if proxy_port >= 0:
            self.proxy_port = int(proxy_port) if proxy_port else self.proxy_port
        if timezone:
            self.timezone = timezone
        self.code_red = bool(code_red)
        self.relay_ok = bool(relay_ok)
        self.relay_error = str(relay_error or "").strip()
        self.prune()
        was_armed = self.armed

        if self.code_red:
            self.armed = False
            self.freeze_all(reason or "红色警戒网络隔离中")
        elif tripped:
            self.armed = False
            self.freeze_all(reason or "护盾熔断触发")
        elif not self.relay_ok:
            if self.sessions or was_armed:
                self.freeze_all(self.relay_error or "本地受保护中继已失效")
            self.armed = bool(armed)
        elif armed:
            self.armed = True
            self.last_diagnostics.clear()
            if self.frozen:
                self.unfreeze_all()
        else:
            self.armed = False
            if self.sessions:
                self.freeze_all(reason or "护盾已撤防，受保护会话已冻结")
            elif self.frozen:
                self.frozen = False
                self.freeze_reason = ""
        return self.summary()

    def _require_launchable(self) -> IsolationProfile:
        if self.code_red:
            raise RuntimeError("红色警戒网络隔离生效中，已拒绝启动受保护会话")
        if self.frozen:
            raise RuntimeError(f"隔离环境处于熔断冻结状态（{self.freeze_reason}），请排除故障并重新布防后再启动")
        if not self.armed:
            raise RuntimeError("护盾尚未布防：请先通过六项安检并点击「复检并布防」，布防后才可启动受保护会话")
        if not self.relay_ok or not (0 < int(self.proxy_port or 0) <= 65535):
            raise RuntimeError(self.relay_error or "神盾本地受保护中继未就绪或已失效，已拒绝启动")
        profile = prepare_workspace(self.base_dir, self.build_profile())
        return profile

    def _assert_browser_profile_free(self, exe: str, user_data_dir: Path) -> None:
        """防止复用已打开同 profile 的旧浏览器实例而脱离当前中继端口或会话追踪。"""
        exe_name = Path(exe).name.casefold()
        target_dir = os.path.normcase(str(Path(user_data_dir).resolve()))
        try:
            iterator = self._process_iter()
        except Exception as exc:
            kind = "权限不足" if _is_permission_error(exc) else type(exc).__name__
            self._record_diag(f"检查浏览器档案进程占用受限 ({kind}: {exc})")
            return
        for proc in iterator:
            try:
                info = getattr(proc, "info", None) or {}
                pname = str(info.get("name") if "name" in info else proc.name() or "").casefold()
                if pname != exe_name:
                    continue
                args = info.get("cmdline") if "cmdline" in info else proc.cmdline()
                for arg in args or ():
                    if isinstance(arg, str) and arg.startswith("--user-data-dir="):
                        raw_dir = arg.partition("=")[2].strip('"')
                        if raw_dir and os.path.normcase(str(Path(raw_dir).resolve())) == target_dir:
                            raise ValueError("该浏览器档案已有窗口正在运行，请先关闭该档案的全部浏览器窗口后重新启动")
            except ValueError:
                raise
            except Exception as exc:
                if not _is_no_such_process(exc) and _is_permission_error(exc):
                    self._record_diag(f"读取浏览器进程命令行权限受限 ({type(exc).__name__})")
                continue

    def _track_spawned(self, kind: str, label: str, spawned) -> ManagedSession:
        pid = int(getattr(spawned, "pid", 0) or 0)
        try:
            if pid <= 0:
                raise ValueError("启动器未返回有效 PID")
            proc = self._lookup(pid)
            started = float(proc.create_time())
            if started <= 0 or not proc.is_running():
                raise ValueError("新进程已退出或缺少起始时间")
            name = getattr(proc, "name", None)
            exe_name = str(name() or "").casefold() if callable(name) else ""
        except Exception as exc:
            self._record_node_error(ManagedSession(kind, label, pid, 0.0), pid, "核验新进程身份", exc)
            try:
                # 只用本次 Popen 持有的句柄回收，避免按未经验证的 PID 终止其他进程。
                spawned.terminate()
                spawned.wait(timeout=1)
            except ProcessLookupError:
                pass
            except (OSError, subprocess.TimeoutExpired) as cleanup_error:
                message = f"无法核验新进程身份，清理也未确认：{cleanup_error}"
                self._record_diag(f"{label} (PID {pid})：{message}")
                raise RuntimeError(message) from cleanup_error
            raise RuntimeError("无法核验新进程身份，已收回本次启动") from exc

        session = ManagedSession(kind=kind, label=label, pid=pid, started=started, exe_name=exe_name)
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
                       base_env: Optional[Mapping] = None,
                       edge_path: str = "") -> ManagedSession:
        """隔离浏览器：独立 profile + 强制代理 + DNS/WebRTC/QUIC 防泄露开关。"""
        profile = self._require_launchable()
        env = build_launch_env(profile, base_env=base_env)
        exe = discover_edge_browser(env, edge_path=edge_path)
        if not exe:
            raise RuntimeError("未发现 Microsoft Edge，无法启动隔离浏览器")
        self._assert_browser_profile_free(exe, profile.browser_profile_dir)
        cmd = isolated_browser_args(
            exe,
            profile.browser_profile_dir,
            profile.proxy_url,
            lang=profile.lang,
            url=url,
            extra_args=("--disable-extensions",),
        )
        spawned = self._popen(cmd, cwd=str(profile.workspace_dir), env=env,
                              creationflags=CREATE_NO_WINDOW)
        return self._track_spawned("browser", "隔离浏览器 (Edge 净室)", spawned)

    def launch_fingerprint_profile(
        self,
        store,
        fp_profile,
        *,
        url: str = "https://claude.ai/",
        edge_path: str = "",
        base_env: Optional[Mapping] = None,
    ) -> ManagedSession:
        """受保护启动指纹档案浏览器：与隔离会话共用布防/熔断/中继门禁、DNS 封堵参数与进程树管理。"""
        iso_base = self._require_launchable()
        fp_iso = IsolationProfile(
            base_dir=self.base_dir,
            shared_dirs=list(self.shared_dirs),
            proxy_host=iso_base.proxy_host,
            proxy_port=iso_base.proxy_port,
            timezone=getattr(fp_profile, "timezone", "") or iso_base.timezone,
            lang=getattr(fp_profile, "language", "") or iso_base.lang,
        )
        env = build_launch_env(fp_iso, base_env=base_env)
        exe = discover_edge_browser(env, edge_path=edge_path)
        if not exe:
            raise RuntimeError("未发现 Microsoft Edge，无法启动指纹档案浏览器")
        user_data = store.profile_dir(fp_profile) / "browser"
        user_data.mkdir(parents=True, exist_ok=True)
        self._assert_browser_profile_free(exe, user_data)
        cmd = store.build_launch_args(
            fp_profile,
            proxy_port=fp_iso.proxy_port,
            url=url,
            edge_path=exe,
        )
        spawned = self._popen(
            cmd,
            cwd=str(iso_base.workspace_dir),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=CREATE_NO_WINDOW,
        )
        return self._track_spawned("fingerprint-browser", f"指纹档案 ({fp_profile.name})", spawned)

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
        prof = self.build_profile()
        return {
            "armed": self.armed,
            "frozen": self.frozen,
            "freeze_reason": self.freeze_reason,
            "code_red": self.code_red,
            "relay_ok": self.relay_ok,
            "relay_error": self.relay_error,
            "can_launch": self.can_launch(),
            "active_count": len(self.sessions),
            "frozen_count": frozen_count,
            "proxy_url": prof.proxy_url,
            "timezone": prof.timezone,
            "lang": prof.lang,
            "shared_dirs": [str(p) for p in self.shared_dirs],
            "diagnostics": list(self.last_diagnostics),
            "sessions": [
                {"kind": s.kind, "label": s.label, "pid": s.pid, "suspended": s.suspended}
                for s in self.sessions
            ],
        }
