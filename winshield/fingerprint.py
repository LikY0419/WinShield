"""内置指纹档案：每档案独立浏览器目录、UA、语言、时区、分辨率与指纹种子。

启动时生成一个本地扩展（content script 在页面脚本前注入），覆盖
navigator 硬件字段、Canvas 读回噪声、WebGL 厂商/渲染器与时区偏移，
并强制流量走神盾专用入口。指纹保持同一档案内稳定、档案间不同。
这是本地原生轻量档，不等同专业指纹浏览器内核级伪装。
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Optional

from winshield.isolation import DEFAULT_PROXY_HOST, discover_edge_browser, isolated_browser_args

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

UA_PRESETS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36 Edg/152.0.0.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36 Edg/151.0.0.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36",
]
WEBGL_PRESETS = [
    ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics 770 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon(TM) Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)"),
]
RESOLUTIONS = [(1920, 1080), (2560, 1440), (1536, 864), (1440, 900)]


@dataclass
class FingerprintProfile:
    id: str
    name: str
    user_agent: str = UA_PRESETS[0]
    language: str = "en-US"
    timezone: str = "America/New_York"
    width: int = 1920
    height: int = 1080
    hardware_concurrency: int = 8
    device_memory: int = 8
    webgl_vendor: str = WEBGL_PRESETS[0][0]
    webgl_renderer: str = WEBGL_PRESETS[0][1]
    seed: str = field(default_factory=lambda: uuid.uuid4().hex[:16])


class FingerprintStore:
    def __init__(self, data_dir: Path):
        self.data_dir = Path(data_dir)
        self.path = self.data_dir / "fingerprint_profiles.json"
        self.profiles: list[FingerprintProfile] = []
        self._load()

    def _load(self) -> None:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            self.profiles = [FingerprintProfile(**item) for item in raw]
        except Exception:
            self.profiles = []

    def _save(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps([asdict(p) for p in self.profiles],
                                        ensure_ascii=False, indent=2), encoding="utf-8")

    def create(self, name: str, *, timezone: str = "America/New_York",
               language: str = "en-US") -> FingerprintProfile:
        index = len(self.profiles)
        vendor, renderer = WEBGL_PRESETS[index % len(WEBGL_PRESETS)]
        width, height = RESOLUTIONS[index % len(RESOLUTIONS)]
        profile = FingerprintProfile(
            id=uuid.uuid4().hex[:12], name=name or f"档案 {index + 1}",
            user_agent=UA_PRESETS[index % len(UA_PRESETS)],
            language=language, timezone=timezone, width=width, height=height,
            hardware_concurrency=[8, 12, 16, 4][index % 4],
            device_memory=[8, 16, 8, 4][index % 4],
            webgl_vendor=vendor, webgl_renderer=renderer)
        self.profiles.append(profile)
        self._save()
        return profile

    def delete(self, profile_id: str) -> bool:
        before = len(self.profiles)
        self.profiles = [p for p in self.profiles if p.id != profile_id]
        if len(self.profiles) != before:
            self._save()
            return True
        return False

    def profile_dir(self, profile: FingerprintProfile) -> Path:
        return self.data_dir / "fingerprint" / profile.id

    def write_extension(self, profile: FingerprintProfile) -> Path:
        ext_dir = self.profile_dir(profile) / "extension"
        ext_dir.mkdir(parents=True, exist_ok=True)
        noise = int(hashlib.sha256(profile.seed.encode()).hexdigest()[:8], 16) % 7 + 1
        manifest = {"manifest_version": 3, "name": "WinShield Fingerprint",
                    "version": "1.0", "content_scripts": [{
                        "matches": ["<all_urls>"], "js": ["inject.js"],
                        "run_at": "document_start", "all_frames": True,
                        "world": "MAIN"}]}
        (ext_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        script = f"""
(() => {{
  const define = (obj, key, value) => {{ try {{ Object.defineProperty(obj, key, {{get: () => value}}); }} catch (e) {{}} }};
  define(navigator, 'hardwareConcurrency', {profile.hardware_concurrency});
  define(navigator, 'deviceMemory', {profile.device_memory});
  define(navigator, 'language', {json.dumps(profile.language)});
  define(navigator, 'languages', [{json.dumps(profile.language)}, 'en']);
  define(screen, 'width', {profile.width}); define(screen, 'height', {profile.height});
  define(screen, 'availWidth', {profile.width}); define(screen, 'availHeight', {profile.height - 40});
  const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
  HTMLCanvasElement.prototype.toDataURL = function (...args) {{
    try {{ const ctx = this.getContext('2d');
      if (ctx) {{ const s = ctx.fillStyle; ctx.fillStyle = 'rgba({noise},{noise},{noise},0.01)';
        ctx.fillRect(0, 0, 1, 1); ctx.fillStyle = s; }} }} catch (e) {{}}
    return origToDataURL.apply(this, args);
  }};
  const origGetParam = WebGLRenderingContext.prototype.getParameter;
  WebGLRenderingContext.prototype.getParameter = function (p) {{
    if (p === 37445) return {json.dumps(profile.webgl_vendor)};
    if (p === 37446) return {json.dumps(profile.webgl_renderer)};
    return origGetParam.call(this, p);
  }};
  const origResolved = Intl.DateTimeFormat.prototype.resolvedOptions;
  Intl.DateTimeFormat.prototype.resolvedOptions = function () {{
    const o = origResolved.call(this); o.timeZone = {json.dumps(profile.timezone)}; return o;
  }};
}})();
"""
        (ext_dir / "inject.js").write_text(script, encoding="utf-8")
        return ext_dir

    def build_launch_args(
        self,
        profile: FingerprintProfile,
        *,
        proxy_port: int,
        url: str = "https://claude.ai/",
        edge_path: str = "",
    ) -> list[str]:
        port = int(proxy_port or 0)
        if not 1 <= port <= 65535:
            raise ValueError("指纹档案启动需要有效的本地受保护中继端口")
        ext_dir = self.write_extension(profile)
        user_data = self.profile_dir(profile) / "browser"
        user_data.mkdir(parents=True, exist_ok=True)
        edge = edge_path or discover_edge_browser() or r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
        return isolated_browser_args(
            edge,
            user_data,
            f"http://{DEFAULT_PROXY_HOST}:{port}",
            lang=profile.language,
            url=url,
            extra_args=(
                f"--user-agent={profile.user_agent}",
                f"--window-size={profile.width},{profile.height}",
                f"--load-extension={ext_dir}",
            ),
        )

    def launch(self, profile: FingerprintProfile, *, proxy_port: int,
               url: str = "https://claude.ai/", edge_path: str = "",
               popen: Optional[Callable] = None) -> dict:
        args = self.build_launch_args(profile, proxy_port=proxy_port, url=url, edge_path=edge_path)
        spawn = popen or subprocess.Popen
        process = spawn(args, stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        creationflags=CREATE_NO_WINDOW)
        return {"pid": process.pid, "profile": profile.name, "args": args}
