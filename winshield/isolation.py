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

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Mapping, Optional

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
        if resolved not in [Path(p) for p in self.shared_dirs]:
            self.shared_dirs.append(resolved)
        return resolved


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
