"""Windows one-click setup, executed by the existing guard worker."""
from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from importlib.util import find_spec
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import time
from uuid import uuid4
from tempfile import TemporaryDirectory

import psutil

from winshield.deploy_journal import DeployError, Journal, atomic_write, fingerprint, read_file, seal, unseal
from winshield.guards.app_split import (
    SPLIT_LISTENER, SPLIT_PORT, audit_split_chain, fixed_node, merge_split_script, split_policy,
    verify_split_listener_loaded,
)
from winshield.guards.claude_clients import discover_clients
from winshield.guards.claude_policy import Exit, corroboration_issue, exit_issue, normalize_pins
from winshield.guards.claude_probe import (
    POWERSHELL, Proxy, cloudflare_exit, confirm_exit, controller_json, discover_proxy,
    inspect_windows, observe_primary_exit, probe_port, reload_mihomo,
)
from winshield.profile_source import LIMIT, download_profile, local_nodes, require_local_nodes
from winshield.utils import CREATE_NO_WINDOW, get_project_root, run_cmd_safe, run_elevated_wait
from winshield.vps_route import (
    VPS_NODE, VPS_TOPOLOGIES, VpsEndpoint, build_profiles, configured_front, direct_leaves, observe_front, preview_proxy,
)


STAGES = ("preflight", "components", "profile", "node", "route", "pin", "firewall", "shortcuts", "arm")
STAGE_NAMES = (
    "环境检查", "代理组件", "导入或读取订阅", "选择固定节点", "专用入口与出口探测",
    "确认并绑定出口", "Edge 直连锁", "快捷方式与自启", "六项安检与布防",
)
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_NAME = "WinShield"
DEFAULT_SCRIPT = b"function main(config) { return config; }\n"


class RouteRefreshRequired(DeployError):
    """Clash must rebuild its active profile before the deployment can be removed."""


def yaml_mapping(raw: bytes | None) -> dict:
    import yaml

    if not raw or len(raw) > LIMIT:
        raise DeployError("Clash YAML 为空或超过部署器的大小限制")
    try:
        result = yaml.safe_load(raw)
    except (yaml.YAMLError, UnicodeError, ValueError):
        raise DeployError("无法解析 Clash YAML，请检查文件或订阅格式") from None
    if not isinstance(result, dict):
        raise DeployError("Clash YAML 须包含一个配置对象")
    return result


def dump_yaml(value: dict) -> bytes:
    import yaml

    return yaml.safe_dump(value, sort_keys=False, allow_unicode=True).encode("utf-8")


def route_config(original: dict, node: str) -> dict:
    """Render the same policy for an immediate Mihomo reload."""
    listeners, rules = original.get("listeners") or [], original.get("rules") or []
    if not isinstance(listeners, list) or not all(isinstance(item, dict) for item in listeners):
        raise DeployError("Mihomo 监听器配置格式异常")
    if not isinstance(rules, list) or not all(isinstance(rule, str) for rule in rules):
        raise DeployError("Mihomo 规则配置格式异常")
    if any(str(item.get("port")) == str(SPLIT_PORT) and item.get("name") != SPLIT_LISTENER for item in listeners):
        raise DeployError(f"端口 {SPLIT_PORT} 已被其他监听器占用")
    if any(rule.replace(" ", "").startswith(f"IN-PORT,{SPLIT_PORT},") and
           not any(item.get("name") == SPLIT_LISTENER and item.get("proxy") == rule.split(",")[2]
                   for item in listeners) for rule in rules):
        raise DeployError(f"已有针对 {SPLIT_PORT} 的非神盾规则")
    added, listener = split_policy(node)
    return {
        **original,
        "listeners": [item for item in listeners if item.get("name") != SPLIT_LISTENER] + [listener],
        "find-process-mode": "always" if original.get("find-process-mode") == "always" else "strict",
        "rules": added + [rule for rule in rules if rule not in added and not rule.startswith(f"IN-PORT,{SPLIT_PORT},")],
    }


def strip_route_config(original: dict, previous_node: str = "") -> dict:
    """Remove WinShield's dedicated 17896 listener/rules from the current Clash config."""
    listeners, rules = original.get("listeners") or [], original.get("rules") or []
    if not isinstance(listeners, list) or not all(isinstance(item, dict) for item in listeners):
        raise DeployError("Mihomo 监听器配置格式异常")
    if not isinstance(rules, list) or not all(isinstance(rule, str) for rule in rules):
        raise DeployError("Mihomo 规则配置格式异常")
    if any(str(item.get("port")) == str(SPLIT_PORT) and item.get("name") != SPLIT_LISTENER for item in listeners):
        raise DeployError(f"端口 {SPLIT_PORT} 已被其他监听器占用")
    if any(rule.replace(" ", "").startswith(f"IN-PORT,{SPLIT_PORT},") and
           not any(item.get("name") == SPLIT_LISTENER and item.get("proxy") == rule.split(",")[2]
                   for item in listeners) for rule in rules):
        raise DeployError(f"已有针对 {SPLIT_PORT} 的非神盾规则")
    stripped = {
        **original,
        "listeners": [item for item in listeners if item.get("name") != SPLIT_LISTENER],
        "rules": [rule for rule in rules if not rule.replace(" ", "").startswith(f"IN-PORT,{SPLIT_PORT},")],
    }
    if previous_node:
        return route_config(stripped, previous_node)
    return stripped


def preview_local_profile(path: Path, topology: str) -> int:
    profile = yaml_mapping(download_profile(str(path)))
    if topology == "B":
        nodes = direct_leaves(profile)
        if not nodes:
            raise DeployError("拓扑 B · 本地 YAML 没有可独立连接的固定前置节点")
        return len(nodes)
    return len(importable_nodes(profile, topology))


def importable_nodes(profile: dict, topology: str) -> dict[str, bool]:
    if topology == "E":
        listeners = profile.get("listeners") or []
        if not isinstance(listeners, list) or any(not isinstance(item, dict) for item in listeners):
            raise DeployError("拓扑 E · listeners 必须是监听器列表")
        if any(str(item.get("port")) == str(SPLIT_PORT) for item in listeners):
            raise DeployError("拓扑 E · YAML 已包含 17896，请导入配置专用入口之前的原始 Clash YAML")
    return require_local_nodes(profile, topology)


def _deployment_primary_samples(pool: ThreadPoolExecutor, proxy) -> tuple[Exit, ...]:
    pending = {family: pool.submit(observe_primary_exit, proxy, family, {}) for family in (4, 6)}
    observed = {family: future.result() for family, future in pending.items()}
    samples = [result.sample for result in observed.values() if result.sample is not None]
    if samples:
        return tuple(samples)

    details = []
    for family, result in observed.items():
        failures = {failure.source: failure for failure in result.failures}
        retryable = tuple(source for source, failure in failures.items() if failure.retryable)
        if retryable:
            retry = observe_primary_exit(proxy, family, {}, sources=retryable, timeout=12)
            if retry.sample is not None:
                samples.append(retry.sample)
                continue
            failures.update((failure.source, failure) for failure in retry.failures)
        details.extend(f"IPv{family} {failure.source} · {failure.probe_error}" for failure in failures.values())
    if not samples:
        raise DeployError("\n".join(("未验证代理公网出口", *details)))
    return tuple(samples)


def sample_pins(proxy, node: str, rounds: int, *, expected_ip: str = "") -> list[str]:
    agreed: list[str] | None = None
    with ThreadPoolExecutor(max_workers=6) as pool:
        for _ in range(rounds):
            samples = _deployment_primary_samples(pool, proxy)
            pins = [sample.ip for sample in samples]
            issue = exit_issue(samples, tuple(pins))
            if not pins or issue or any(not sample.country for sample in samples):
                raise DeployError(issue or "未取得可验证的出口与地区")
            if expected_ip and (len(pins) != 1 or pins[0] != expected_ip):
                raise DeployError("实测出口与填写的 VPS 固定公网 IP 不一致，已阻止绑定")
            pending = []
            for sample in samples:
                if not sample.route or sample.route[-1] != node:
                    raise DeployError("主出口探针未命中所选节点")
                family = 6 if ":" in sample.ip else 4
                pending.extend((sample, family, check, pool.submit(check, proxy, family))
                               for check in (confirm_exit, cloudflare_exit))
            retries = []
            for sample, family, check, future in pending:
                result = future.result()
                if result.retryable:
                    retries.append((sample, family, check))
                elif error := corroboration_issue(sample, result, (sample.ip,), node):
                    raise DeployError(error)
            # After the parallel pass, retry only transient failures one at a time.
            for sample, family, check in retries:
                if error := corroboration_issue(sample, check(proxy, family), (sample.ip,), node):
                    raise DeployError(error)
            if agreed is not None and agreed != pins:
                raise DeployError("同一节点的出口在多次采样间变化，请换一个固定节点")
            agreed = pins
    return agreed or []


def _installed_verge() -> Path | None:
    import winreg

    for process in psutil.process_iter(["name", "exe"]):
        if (process.info["name"] or "").casefold() == "clash-verge.exe" and process.info["exe"]:
            return Path(process.info["exe"])
    location = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Clash Verge"
    for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for flags in (0, winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(root, location, 0, winreg.KEY_READ | flags) as key:
                    try:
                        folder = winreg.QueryValueEx(key, "InstallLocation")[0]
                    except FileNotFoundError:
                        folder = winreg.QueryValueEx(key, "")[0]
                    exe = Path(os.path.expandvars(folder.strip('"'))) / "clash-verge.exe"
                    if exe.is_file():
                        return exe
            except (OSError, TypeError):
                continue
    for env in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
        if not os.environ.get(env):
            continue
        root = Path(os.environ[env])
        for folder in (root / "Clash Verge", root / "Programs" / "Clash Verge"):
            if (exe := folder / "clash-verge.exe").is_file():
                return exe
    return None


def _verge_running() -> bool:
    return any((p.info["name"] or "").casefold() == "clash-verge.exe" for p in psutil.process_iter(["name"]))


def _launch_verge(exe: Path) -> subprocess.Popen:
    return subprocess.Popen([str(exe)], cwd=exe.parent, creationflags=CREATE_NO_WINDOW,
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _read_run() -> list | None:
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            raw, kind = winreg.QueryValueEx(key, RUN_NAME)
            if not isinstance(raw, str):
                raise DeployError("现有 WinShield 自启项格式无法安全快照")
            return [raw, kind]
    except FileNotFoundError:
        return None


def _write_run(value: list | None) -> None:
    import winreg

    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
        if value is None:
            try:
                winreg.DeleteValue(key, RUN_NAME)
            except FileNotFoundError:
                pass
        else:
            winreg.SetValueEx(key, RUN_NAME, 0, value[1], value[0])


def _host_arch() -> str:
    machine = platform.machine().lower()
    if machine in {"amd64", "x86_64"}:
        return "x64"
    if machine in {"arm64", "aarch64"}:
        return "arm64"
    return machine


def _mb(num_bytes: int) -> str:
    return f"{num_bytes / (1024 * 1024):.1f} MB"


class Deployment:
    def __init__(self, guard, report=None):
        self.guard = guard
        self.report = report
        self._package_progress: dict | None = None
        self.root = Path(os.environ["APPDATA"]) / "io.github.clash-verge-rev.clash-verge-rev"
        self.profile_dir = self.root / "profiles"
        self.script = self.profile_dir / "Script.js"
        self.index = self.root / "profiles.yaml"
        self.core_settings = self.root / "config.yaml"
        self.rendered = self.root / "clash-verge.yaml"
        self.windows = guard.data / "claude_guard_windows.json"
        self.journal = Journal(guard.data / "deploy_snapshot.json", STAGES)

    @property
    def options(self) -> dict:
        return self.journal.data["options"]

    @property
    def topology(self) -> str:
        return self.journal.data["topology"]

    @property
    def e_bootstrap(self) -> bool:
        return self.topology == "E" and self.options.get("e_bootstrap", False)

    @property
    def imported(self) -> Path:
        token = self.options.get("import_id", "")
        if not re.fullmatch(r"w[0-9a-f]{11}", token):
            raise DeployError("订阅快照的配置编号无效")
        return self.profile_dir / f"{token}.yaml"

    def status(self, message: str = "", *, stage: str = "") -> dict:
        data = self.journal.data
        options = data.get("options", {})
        steps = {name: item["state"] for name, item in data.get("steps", {}).items()}
        for optional_stage in ("firewall", "shortcuts"):
            if steps.get(optional_stage) == "done" and not options.get(optional_stage, True):
                steps[optional_stage] = "skipped"
        next_stage = self.journal.next if data else ""
        result = {"topology": data.get("topology", ""), "steps": steps, "next": next_stage,
                  "working_stage": stage, "rolling_back": data.get("rolling_back", False),
                  "nodes": options.get("nodes", {}), "node": options.get("node", ""),
                  "pins": options.get("pins", []), "firewall": bool(options.get("firewall")),
                  "autostart": bool(options.get("autostart")),
                  "package_report": options.get("package_report", ""),
                  "message": message or (options.get("finish", "") if next_stage is None else "")}
        if data.get("topology") == "E":
            result["e_bootstrap"] = options.get("e_bootstrap")
            result["e_profile_ready"] = data["steps"]["profile"]["undo"].get("prepared", False)
        if self._package_progress is not None:
            result["package_progress"] = dict(self._package_progress)
        return result

    def _report_stage(self, stage: str) -> None:
        if self.report:
            self.report(self.status(stage=stage))

    def _undo_stage(self, stage: str, undo: dict) -> None:
        self._report_stage(stage)
        self.undo(stage, undo)

    def perform(self, action: str, values: dict) -> str:
        if action == "status":
            return ""
        if action == "forget":
            if not self.journal.data or self.journal.next is not None:
                raise DeployError("只能清除已完成部署的快照")
            self.journal.path.unlink(missing_ok=True)
            self.journal.data = {}
            return "已保留部署配置，可以开始新的部署"
        if action == "rollback":
            if not self.journal.data:
                raise DeployError("当前没有可回滚的部署")
            self.guard.trip("部署正在回滚，受保护会话已断开")
            self.journal.rollback(self._undo_stage)
            self.guard.load_configuration()
            return "本次部署已回滚，请重新安检再布防"
        if action in {"skip", "choose"}:
            if not self.journal.data or self.journal.data.get("rolling_back"):
                raise DeployError("当前没有可调整的部署阶段")
            stage = self.journal.next
            eligible = {"firewall", "shortcuts"} if action == "skip" else {"route"}
            if stage not in eligible:
                raise DeployError("当前阶段不支持此操作")
            self.guard.trip("部署配置正在调整")
            step = self.journal.data["steps"][stage]
            self._undo_stage(stage, step["undo"])
            step.update(state="pending", undo={})
            if action == "skip":
                self.options[stage] = False
                self.journal.save()
            else:
                previous_node = self.journal.data["steps"]["node"]
                if self.topology == "B":
                    self._undo_stage("node", previous_node["undo"])
                    for key in ("source_hash", "import_id", "imported_at", "front", "expected_vps_ip"):
                        self.options.pop(key, None)
                previous_node.update(state="pending", undo={})
                self.options.pop("node", None)
                self.options.pop("pins", None)
                self.journal.save()
                return "请选择另一个固定节点"
        elif action != "advance":
            raise DeployError("无效的部署操作")
        if not self.journal.data:
            topology = values.get("topology")
            if topology not in {"A", "B", "C", "D", "E"}:
                raise DeployError("请选择 A、B、C、D 或 E 拓扑")
            if topology in VPS_TOPOLOGIES:
                VpsEndpoint.from_form(values.get("vps") or {})
            self.journal.begin(topology, {"firewall": bool(values.get("firewall")),
                                          "autostart": bool(values.get("autostart")), "shortcuts": True,
                                          "migration": values.get("migration", "")})
        if self.journal.next is None:
            return self.options.get("finish", "部署已完成")
        self.guard.trip("部署正在进行，受保护会话已断开")
        while stage := self.journal.next:
            if stage == "node" and self.topology != "D" and not values.get("node"):
                return "请选择机场前置节点" if self.topology == "B" else "请选择一个固定节点"
            if stage == "pin" and values.get("confirm") != self.options.get("pins"):
                return "核对上方三源实测出口，然后确认绑定"
            def run_stage(undo: dict) -> None:
                self._report_stage(stage)
                getattr(self, f"stage_{stage}")(undo, values)
            self.journal.run(stage, run_stage)
        return self.options.get("finish", "部署已完成")

    def stage_preflight(self, undo: dict, values: dict) -> None:
        if sys.platform != "win32" or sys.getwindowsversion().build < 19045:
            raise DeployError("部署器支持 Windows 10 22H2 及更新版本")
        if find_spec("yaml") is None:
            raise DeployError("部署组件缺少 PyYAML，请使用全量安装包或安装项目依赖")
        free = shutil.disk_usage(self.guard.data).free
        verge = _installed_verge()
        running = _verge_running()
        bootstrap = self.topology == "E" and self.options.get("e_bootstrap", verge is None and not running)
        if (self.topology != "E" or bootstrap) and verge is None and free < 512 * 1024 * 1024:
            raise DeployError("剩余磁盘空间不足 512 MB，无法安装代理组件")
        existing = discover_proxy(SPLIT_PORT)
        if probe_port(SPLIT_PORT):
            if bootstrap:
                raise DeployError("17896 已被占用。请先释放专用入口，再重试 E 首次部署")
            if self.topology != "E" or not existing.mihomo or not self.rendered.is_file():
                raise DeployError("17896 已占用，请先释放该端口，或用 E 接管已有神盾入口")
            rendered = yaml_mapping(self.rendered.read_bytes())
            if not any(isinstance(item, dict) and item.get("name") == SPLIT_LISTENER and
                       str(item.get("port")) == str(SPLIT_PORT) for item in (rendered.get("listeners") or [])):
                # An inline reload can be active while Clash's rendered file still has the original rules.
                from winshield.guards.claude_guard import mihomo_chain

                if not mihomo_chain(existing)[0]:
                    raise DeployError("17896 被其他监听器占用，部署未改动该端口")
        if not discover_clients("edge").browser:
            raise DeployError("未发现 Microsoft Edge，请先安装 Edge 再重试")
        if self.topology == "E" and not bootstrap:
            if not running:
                raise DeployError("已发现 Clash Verge。请先启动 Clash Verge 并切换到规则模式，再继续 E；也可回滚后改选拓扑")
            proxy = self.live_proxy()
            config = controller_json(proxy, "configs") if proxy.mihomo else {}
            if not config:
                raise DeployError("Clash Verge 已启动，但 Mihomo 控制器不可访问。请检查内核状态后重试，或回滚后改选拓扑")
            if str(config.get("mode", "")).casefold() != "rule":
                raise DeployError("请将现有 Clash Verge 切换到规则模式，再继续 E")
        if self.topology != "E" and running:
            raise DeployError("请从托盘退出 Clash Verge 后重试，防止覆盖它正在使用的订阅")
        network = inspect_windows()
        undo["inventory"] = {"windows": platform.version(), "verge": str(verge or ""), "free": free,
                             "ports": {str(port): probe_port(port) for port in (7890, 7897, SPLIT_PORT)},
                             "windows_rules": bool(network.get("firewall")),
                             "system_proxy": seal(str(network.get("systemProxy", "")).encode("utf-8"))}
        if self.topology == "E":
            self.options["e_bootstrap"] = bootstrap
        self.journal.save()
        self.migrate(undo)

    def migrate(self, undo: dict) -> None:
        if not self.options.get("migration"):
            return
        directory = Path(self.options["migration"])
        if not directory.is_dir():
            raise DeployError("找不到选定的旧数据目录")
        for destination in (self.guard.config_path, self.guard.data / "ui_settings.json"):
            source = directory / destination.name
            if destination.exists() or not source.is_file():
                continue
            raw = source.read_bytes()
            if len(raw) > 256 * 1024:
                raise DeployError(f"{source.name} 超过设置文件大小限制")
            original = json.loads(raw)
            if not isinstance(original, dict):
                raise DeployError(f"{source.name} 的格式无效")
            if destination == self.guard.config_path:
                pins = normalize_pins(" ".join(original.get("pins", [])))
                port = int(original.get("proxy_port", 0))
                browser = original.get("browser", "edge")
                if not 0 <= port <= 65535 or browser not in {"edge", "chrome"}:
                    raise DeployError("旧项目的代理端口或浏览器设置无效")
                selected = {"pins": pins, "proxy_port": port, "browser": browser}
            else:
                keys = {"theme_mode", "accent", "corner_radius", "font_size", "window_opacity", "background_blur",
                        "start_minimized", "close_to_tray", "hotkey_enabled", "recheck_interval", "tray_breathe",
                        "daily_tip", "trip_notifications", "trip_sound"}
                selected = {key: value for key, value in original.items()
                            if key in keys and isinstance(value, (str, int, bool))}
            data = json.dumps(selected, ensure_ascii=False, indent=2).encode("utf-8")
            self.journal.change_file(undo, destination, data)
        self.guard.load_configuration()

    def _emit_package_progress(self, pkg: dict, done: int, total: int | None, text: str,
                               *, indeterminate: bool = False) -> None:
        percent = int(done * 100 / total) if (total and total > 0) else (100 if done and total == done else 0)
        self._package_progress = {
            "name": pkg.get("display") or pkg.get("name", ""),
            "version": pkg.get("version", ""),
            "arch": pkg.get("arch", ""),
            "done": int(done),
            "total": int(total) if total is not None else None,
            "percent": max(0, min(100, percent)),
            "indeterminate": indeterminate,
            "text": text,
        }
        if self.report:
            self.report(self.status(text, stage="components"))

    def stage_components(self, undo: dict, values: dict, *,
                         manifest_file: Path | None = None, opener=None) -> None:
        if self.topology == "E" and not self.e_bootstrap:
            return
        if _installed_verge():
            if self.e_bootstrap and not undo.get("new_verge"):
                raise DeployError("预检后发现外部安装的 Clash Verge，请回滚后重新选择 E 接管")
            return
        from winshield.deploy_vendor import COMPONENT_NAME, installer_path, manifest_path
        from winshield.packages import (
            PackageError, download_package, format_package_report, load_manifest,
            select_package, sha256_file, verify_signature,
        )

        root = get_project_root()
        try:
            manifest = load_manifest(manifest_file or manifest_path(root))
            pkg = select_package(manifest, COMPONENT_NAME, _host_arch())
        except PackageError as exc:
            raise DeployError(str(exc)) from None

        title = f"{pkg.get('display') or pkg['name']} v{pkg['version']} ({pkg['arch']})"
        try:
            bundled = installer_path(root, pkg["filename"])
            if bundled is not None:
                size = bundled.stat().st_size
                self._emit_package_progress(pkg, 0, size, f"正在校验随包组件 {title} SHA-256…", indeterminate=True)
                actual = sha256_file(bundled)
                if actual != pkg["sha256"]:
                    raise DeployError(
                        f"随包 {title} SHA-256 校验失败（期望 {pkg['sha256'][:12]}…，实际 {actual[:12]}…），拒绝执行"
                    )
                installer = bundled
                records = [{
                    "status": "skipped", "path": str(bundled), "name": pkg["name"],
                    "version": pkg["version"], "arch": pkg["arch"], "sha256": pkg["sha256"],
                    "reason": "随包安装程序 SHA-256 校验通过",
                }]
                self._emit_package_progress(pkg, size, size, f"{title} 随包 SHA-256 校验通过")
            else:
                cache_dir = self.guard.data / "packages"
                last_emit = [0.0]
                self._emit_package_progress(pkg, 0, None, f"正在连接官方源下载 {title}（支持断点续传）…", indeterminate=True)

                def on_progress(done_bytes: int, total_bytes: int | None) -> None:
                    now = time.monotonic()
                    if total_bytes and done_bytes < total_bytes and now - last_emit[0] < 0.15:
                        return
                    last_emit[0] = now
                    if total_bytes:
                        pct = int(done_bytes * 100 / total_bytes)
                        detail = f"正在下载 {title}：{_mb(done_bytes)} / {_mb(total_bytes)} ({pct}%)"
                        self._emit_package_progress(pkg, done_bytes, total_bytes, detail)
                    else:
                        detail = f"正在下载 {title}：已接收 {_mb(done_bytes)}"
                        self._emit_package_progress(pkg, done_bytes, None, detail, indeterminate=True)

                try:
                    downloaded = download_package(pkg, cache_dir, opener=opener, progress=on_progress, resume=True)
                except PackageError as exc:
                    raise DeployError(str(exc)) from None
                installer = Path(downloaded["path"])
                size = installer.stat().st_size
                records = [downloaded]
                self._emit_package_progress(pkg, size, size, f"{title}：{downloaded['reason']}")

            if pkg.get("signature_publisher"):
                sig = verify_signature(installer, expected_publisher=pkg["signature_publisher"])
                records.append({**sig, "name": pkg["name"], "version": pkg["version"], "arch": pkg["arch"]})
                if sig.get("status") != "pass":
                    raise DeployError(f"{title} 签名校验未通过：{sig.get('reason', '未知')}，拒绝执行")

            self.options["package_report"] = format_package_report(records)
            undo["new_verge"] = True
            self.journal.save()
            self._emit_package_progress(pkg, 100, 100, f"{title} 校验通过，正在启动安装（请在 Windows 授权弹窗确认）…")
            ok, _ = run_elevated_wait(str(installer), "/S", timeout_ms=180_000)
            if not ok or not _installed_verge():
                raise DeployError("Clash Verge 安装未完成，请确认安装权限后重试")
            if _verge_running():
                raise DeployError("安装已完成。请从托盘退出 Clash Verge 后继续导入")
        finally:
            self._package_progress = None

    def stage_profile(self, undo: dict, values: dict) -> None:
        if self.topology in VPS_TOPOLOGIES:
            form = values.get("vps") or {}
            VpsEndpoint.from_form(form)
            nodes = {}
            if self.topology == "B":
                supplied = values.get("source", "").strip()
                if not supplied:
                    raise DeployError("B 拓扑须提供机场 HTTPS 订阅或 Clash YAML")
                contents = download_profile(supplied)
                nodes = {name: False for name in direct_leaves(yaml_mapping(contents))}
                if not nodes:
                    raise DeployError("机场订阅内没有可独立连接的固定前置节点")
                self.options["vps_subscription"] = seal(contents)
            self.options["vps_endpoint"] = seal(json.dumps(form).encode("utf-8"))
        elif self.e_bootstrap:
            nodes = self._bootstrap_e_profile(undo, values)
        elif self.topology == "E":
            proxy = self.live_proxy()
            proxies = controller_json(proxy, "proxies").get("proxies", {})
            nodes = {name: False for name in proxies if fixed_node(proxies, name)}
            if not nodes:
                raise DeployError("现有 Mihomo 未提供可验证的固定节点")
        else:
            nodes = self._import_profile(undo, values)
        self.options["nodes"] = nodes
        self.journal.save()

    def _import_profile(self, undo: dict, values: dict) -> dict[str, bool]:
        if _verge_running():
            raise DeployError("请先从托盘退出 Clash Verge，再重试导入")
        supplied = values.get("source", "").strip()
        contents = None
        if "import_id" not in self.options:
            if not supplied:
                raise DeployError("请输入该拓扑的订阅链接或本地 YAML")
            contents = download_profile(supplied)
            importable_nodes(yaml_mapping(contents), self.topology)
            identity = fingerprint(supplied.encode("utf-8")) if supplied.lower().startswith("https://") else fingerprint(contents)
            self.options.update(import_id="w" + identity[:11], source_hash=identity,
                                content_hash=fingerprint(contents))
            self.journal.save()
        before = read_file(self.index)
        index = yaml_mapping(before) if before else {"items": []}
        items = index.get("items") or []
        if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
            raise DeployError("Clash 订阅索引的结构无法安全更新")
        uid = self.options["import_id"]
        already = next((item for item in items if item.get("uid") == uid), None)
        ownership = "WinShield " + self.options["source_hash"]
        if already is not None and (already.get("type"), already.get("file"), already.get("desc")) != (
            "local", self.imported.name, ownership
        ):
            raise DeployError("Clash 订阅索引已包含同名条目")
        raw = read_file(self.imported)
        if raw is not None and already is None and str(self.imported.resolve()) not in undo.get("files", {}):
            raise DeployError("部署生成的配置编号与现有订阅冲突")
        if raw is not None and fingerprint(raw) == self.options["content_hash"]:
            contents = raw
        if contents is None and supplied:
            contents = download_profile(supplied)
        if contents is None or fingerprint(contents) != self.options["content_hash"]:
            raise DeployError("请提供相同的订阅内容以继续，或回滚后换订阅")
        nodes = importable_nodes(yaml_mapping(contents), self.topology)
        if not already:
            items = [*items, {"uid": uid, "type": "local", "name": f"WinShield {self.topology}", "desc": ownership,
                              "file": self.imported.name, "updated": self.options.setdefault("imported_at", int(time.time()))}]
        if self.e_bootstrap:
            script_items = [item for item in items if item.get("uid") == "Script"]
            if not script_items:
                items = [*items, {"uid": "Script", "type": "script", "name": "Script", "file": self.script.name,
                                  "desc": ownership, "updated": self.options.setdefault("imported_at", int(time.time()))}]
            elif len(script_items) != 1 or (script_items[0].get("type"), script_items[0].get("file")) != (
                "script", self.script.name
            ):
                raise DeployError("Clash 全局脚本条目有冲突，请核对原订阅索引后重试")
            if not self.script.is_file():
                self.journal.change_file(undo, self.script, DEFAULT_SCRIPT)
        self.journal.change_file(undo, self.imported, contents)
        self.journal.change_file(undo, self.index, dump_yaml({**index, "current": uid, "items": items}))
        return nodes

    def _verified_import(self) -> bytes:
        index = yaml_mapping(read_file(self.index))
        if index.get("current") != self.options["import_id"]:
            raise DeployError("Clash 当前订阅已改变，请回滚后重新部署")
        scripts = [item for item in (index.get("items") or []) if isinstance(item, dict) and item.get("uid") == "Script"]
        if len(scripts) != 1 or (scripts[0].get("type"), scripts[0].get("file")) != ("script", self.script.name):
            raise DeployError("Clash 未注册神盾所需的全局脚本，请恢复该条目或回滚")
        contents = read_file(self.imported)
        if contents is None or fingerprint(contents) != self.options["content_hash"]:
            raise DeployError("Clash 导入文件已改变，请恢复该文件或回滚")
        return contents

    def _bootstrap_e_profile(self, undo: dict, values: dict) -> dict[str, bool]:
        if not undo.get("prepared"):
            candidates = self._import_profile(undo, values)
            settings = read_file(self.core_settings)
            if settings:
                config = yaml_mapping(settings)
                if str(config.get("mode", "rule")).casefold() != "rule":
                    self.journal.change_file(undo, self.core_settings, dump_yaml({**config, "mode": "rule"}))
            rendered = read_file(self.rendered)
            undo["generated_config"] = {
                "before": None if rendered is None else seal(rendered), "before_hash": fingerprint(rendered),
            }
            undo["prepared"] = True
            self.journal.save()
        else:
            candidates = importable_nodes(yaml_mapping(self._verified_import()), "E")

        if _verge_running():
            if self._owned_verge(undo) is None:
                raise DeployError("检测到非本次启动的 Clash Verge，请从托盘退出后重试")
        else:
            exe = _installed_verge()
            if not exe:
                raise DeployError("找不到刚安装的 Clash Verge，请回滚后重新运行安装")
            if probe_port(SPLIT_PORT) or self.live_proxy().pid:
                raise DeployError("本机已有代理监听，请先释放冲突端口再继续 E")
            tracked = undo["generated_config"]
            if fingerprint(read_file(self.rendered)) not in (tracked["before_hash"], tracked.get("after_hash")):
                raise DeployError("Clash 运行配置已被外部修改，请核对后重试")
            self._start_verge(undo, exe)

        try:
            deadline = time.monotonic() + 35
            while time.monotonic() < deadline:
                if self._owned_verge(undo) is None:
                    raise DeployError("Clash Verge 启动后退出，请检查 WebView2 或 Clash 状态后重试")
                # Use the normal proxy port to verify rule mode before WinShield creates 17896.
                proxy = discover_proxy(0)
                if proxy.mihomo and proxy.port != SPLIT_PORT:
                    config = controller_json(proxy, "configs")
                    if config and str(config.get("mode", "")).casefold() != "rule":
                        raise DeployError("Clash Verge 已启动，但未进入规则模式。请在 Clash 中切换到规则后重试")
                    if config:
                        loaded = controller_json(proxy, "proxies").get("proxies", {})
                        available = {name: chained for name, chained in candidates.items()
                                     if isinstance(loaded, dict) and fixed_node(loaded, name)}
                        if available:
                            self._verified_import()
                            return available
                time.sleep(0.5)
            raise DeployError("已启动 Clash Verge，但控制器或导入节点未就绪。请检查 Clash 界面的内核及订阅状态后重试")
        finally:
            undo["generated_config"]["after_hash"] = fingerprint(read_file(self.rendered))
            self.journal.save()

    def _start_verge(self, undo: dict, exe: Path) -> None:
        undo["start_verge"] = True
        undo.pop("process", None)
        self.journal.save()
        process = _launch_verge(exe)
        try:
            undo["process"] = {"pid": process.pid, "started": psutil.Process(process.pid).create_time()}
        except psutil.NoSuchProcess:
            raise DeployError("Clash Verge 启动后退出，请检查安装状态后重试") from None
        self.journal.save()

    @staticmethod
    def _owned_verge(undo: dict) -> psutil.Process | None:
        if owner := undo.get("process"):
            try:
                process = psutil.Process(owner["pid"])
                if process.create_time() == owner["started"] and process.name().casefold() == "clash-verge.exe":
                    return process
            except psutil.NoSuchProcess:
                pass
        return None

    def _stop_verge(self, undo: dict) -> None:
        if not undo.get("start_verge") or not _verge_running():
            return
        if process := self._owned_verge(undo):
            try:
                process.terminate()
                process.wait(timeout=8)
            except psutil.NoSuchProcess:
                pass
        if _verge_running():
            raise DeployError("请从托盘退出 Clash Verge，再回滚订阅与脚本")

    def stage_node(self, undo: dict, values: dict) -> None:
        if self.topology in VPS_TOPOLOGIES:
            self._prepare_vps_profile(undo, values)
            return
        node = values["node"]
        if node not in self.options.get("nodes", {}):
            raise DeployError("请选择列表中的固定节点")
        self.options["node"] = node
        self.journal.save()

    def _prepare_vps_profile(self, undo: dict, values: dict) -> None:
        from uuid import uuid4

        if _verge_running():
            raise DeployError("请先从托盘退出 Clash Verge，再验证并保存 VPS 配置")
        entered = values.get("vps") or {}
        if entered.get("secret") and not undo.get("files"):
            VpsEndpoint.from_form(entered)
            self.options["vps_endpoint"] = seal(json.dumps(entered).encode("utf-8"))
            self.journal.save()
        endpoint = VpsEndpoint.from_form(json.loads(unseal(self.options["vps_endpoint"])))
        front = values.get("node", "") if self.topology == "B" else ""
        subscription = yaml_mapping(unseal(self.options["vps_subscription"])) if front else {}
        if self.topology == "B" and front not in self.options.get("nodes", {}):
            raise DeployError("请选择列表中的机场前置节点")
        profile, preview_nodes = build_profiles(endpoint, subscription, front)
        verge = _installed_verge()
        if verge is None:
            raise DeployError("请先完成 Clash Verge 组件安装")
        with preview_proxy(verge, preview_nodes) as proxy:
            if front:
                with observe_front(proxy, preview_nodes[0]):
                    sample_pins(proxy, VPS_NODE, 1, expected_ip=endpoint.expected_ip)
            else:
                sample_pins(proxy, VPS_NODE, 1, expected_ip=endpoint.expected_ip)

        if "import_id" not in self.options:
            identity = uuid4().hex
            self.options.update(import_id="w" + identity[:11], source_hash=identity, imported_at=int(time.time()))
            self.journal.save()
        raw_index = read_file(self.index)
        catalog = yaml_mapping(raw_index) if raw_index else {}
        entries = catalog.get("items") or []
        if not isinstance(entries, list) or not all(isinstance(entry, dict) for entry in entries):
            raise DeployError("Clash 订阅索引的结构无法安全更新")
        uid = self.options["import_id"]
        entry = {
            "uid": uid, "type": "local", "name": f"WinShield {self.topology}", "file": self.imported.name,
            "desc": "WinShield " + self.options["source_hash"], "updated": self.options["imported_at"],
        }
        matches = [item for item in entries if item.get("uid") == uid]
        if matches and matches != [entry]:
            raise DeployError("Clash 订阅索引已包含同名条目")
        if self.imported.is_file() and not matches and str(self.imported.resolve()) not in undo.get("files", {}):
            raise DeployError("VPS 配置文件与现有订阅冲突")
        self.journal.change_file(undo, self.imported, dump_yaml(profile))
        self.journal.change_file(undo, self.index, dump_yaml({**catalog, "current": uid, "items": entries if matches else [*entries, entry]}))
        self.options.update(node=VPS_NODE, front=front, expected_vps_ip=endpoint.expected_ip)
        self.journal.save()

    def live_proxy(self):
        proxy = discover_proxy(SPLIT_PORT)
        return proxy if proxy.mihomo and proxy.port == SPLIT_PORT else discover_proxy(0)

    def stage_route(self, undo: dict, values: dict) -> None:
        from winshield.guards.claude_guard import mihomo_chain

        node = self.options["node"]
        prior = read_file(self.script)
        original = prior if prior is not None else DEFAULT_SCRIPT
        encoding = "utf-8-sig" if original.startswith(b"\xef\xbb\xbf") else "utf-8"
        script = merge_split_script(original.decode(encoding), node).encode(encoding)
        proxy = self.live_proxy()
        if self.topology != "E":
            exe = _installed_verge()
            if not exe:
                raise DeployError("找不到 Clash Verge 程序")
            if not _verge_running() and proxy.pid:
                raise DeployError("有另一套本地代理仍在运行，请先退出以避免端口冲突")
            if _verge_running() and not undo.get("start_verge"):
                raise DeployError("Clash Verge 在部署中途启动，请先退出再重试")
            if not undo.get("start_verge") and probe_port(SPLIT_PORT):
                raise DeployError("17896 在部署过程中被占用，请先释放端口")
            if yaml_mapping(self.index.read_bytes()).get("current") != self.options["import_id"]:
                raise DeployError("Clash 当前订阅已改变，请回滚后重新部署")
            self.journal.change_file(undo, self.script, script)
            if not _verge_running():
                self._start_verge(undo, exe)
        else:
            if self.e_bootstrap:
                self._verified_import()
            config = controller_json(proxy, "configs")
            if not config or str(config.get("mode", "")).lower() != "rule":
                raise DeployError("请将现有 Clash Verge 切换为规则模式后重试")
            available = controller_json(proxy, "proxies").get("proxies", {})
            if not fixed_node(available, node):
                raise DeployError("所选固定节点已失效，请回滚并重新选择")
            baseline = self.rendered.read_bytes()
            rendered = route_config(yaml_mapping(baseline), node)
            old_proxy = discover_proxy(SPLIT_PORT)
            old_node = ""
            if probe_port(SPLIT_PORT):
                if old_proxy.pid != proxy.pid:
                    raise DeployError("17896 被另一进程占用，部署未改动该端口")
                old_node = audit_split_chain(SPLIT_PORT, controller_json(proxy, "rules").get("rules", []), available)[0]
                if not old_node:
                    raise DeployError("17896 已有未通过核验的监听器")
            self.journal.change_file(undo, self.script, script)
            proxy = self.live_proxy()
            if mihomo_chain(proxy)[0] != node or proxy.port != SPLIT_PORT:
                if probe_port(SPLIT_PORT) and not controller_json(proxy, "rules"):
                    raise DeployError("17896 监听状态不可核验")
                restore = dump_yaml(route_config(yaml_mapping(baseline), old_node)) if old_node else baseline
                if "runtime" not in undo:
                    undo["runtime"] = {"raw": seal(restore), "disk": fingerprint(baseline), "previous_node": old_node,
                                       "node": node, "pid": proxy.pid, "started": proxy.started}
                runtime = undo["runtime"]
                if fingerprint(baseline) != runtime["disk"] or (proxy.pid, proxy.started) != (runtime["pid"], runtime["started"]):
                    raise DeployError("Clash 已重载或更换运行配置，请先回滚")
                self.journal.save()
                if not reload_mihomo(proxy, dump_yaml(rendered).decode("utf-8")):
                    raise DeployError("Mihomo 未接受专用入口，请检查控制器与规则后重试")
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            dedicated = discover_proxy(SPLIT_PORT)
            if dedicated.mihomo and mihomo_chain(dedicated)[0] == node:
                break
            time.sleep(0.5)
        else:
            raise DeployError("专用入口、节点或国内直连规则未通过核验")
        self.options["pins"] = self._sample_route(dedicated, node, 3 if self.topology == "C" else 1)
        self.journal.save()

    def stage_pin(self, undo: dict, values: dict) -> None:
        from winshield.guards.claude_guard import mihomo_chain

        dedicated = discover_proxy(SPLIT_PORT)
        node = self.options["node"]
        if not dedicated.mihomo or mihomo_chain(dedicated)[0] != node:
            raise DeployError("17896 专用入口或固定节点尚未通过核验，恢复链路后重试")
        fresh = self._sample_route(dedicated, node, 1)
        if not dedicated.healthy() or mihomo_chain(dedicated)[0] != node:
            raise DeployError("确认前专用入口发生变化，请恢复链路后重试")
        if fresh != self.options["pins"]:
            self.options["pins"] = fresh
            self.journal.save()
            raise DeployError("确认前出口发生变化，请重新核对实测地址")
        pin = {"pins": fresh, "proxy_port": SPLIT_PORT, "browser": "edge", "topology": self.topology,
               "guard_scope": "edge-only", "fixed_node": self.options["node"]}
        existing = read_file(self.guard.config_path)
        settings = json.loads(existing) if existing else {}
        desired = (json.dumps({**settings, **pin}, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        self.journal.change_file(undo, self.guard.config_path, desired)
        self.guard.load_configuration()

    def _sample_route(self, proxy, node: str, rounds: int) -> list[str]:
        if self.topology == "B" and not configured_front(yaml_mapping(read_file(self.rendered)), self.options["front"]):
            raise DeployError("Mihomo 渲染配置尚未包含选定机场前置，已阻止绑定")
        if self.topology in VPS_TOPOLOGIES:
            return sample_pins(proxy, node, rounds, expected_ip=self.options["expected_vps_ip"])
        return sample_pins(proxy, node, rounds)

    def record_firewall_generation(self, undo: dict, info: dict) -> None:
        expected = {str(undo["install"]).casefold()}
        if (not info.get("firewall") or not info.get("generation")
                or info.get("deploymentOwner", "") != undo.get("owner", "")
                or info.get("ownedDns")
                or {str(path).casefold() for path in info.get("programs", [])} != expected
                or {str(path).casefold() for path in info.get("configured", [])} != expected):
            raise DeployError("直连锁安装后未通过部署归属与规则核验")
        undo["generation"] = info["generation"]
        self.journal.save()

    def firewall_reinstall_record(self, programs: tuple[Path, ...], info: dict) -> dict | None:
        if not self.journal.data or self.journal.data.get("rolling_back"):
            return None
        step = self.journal.data["steps"]["firewall"]
        undo = step["undo"]
        expected = str(undo.get("install", "")).casefold()
        if step["state"] != "done" or not expected or {str(p).casefold() for p in programs} != {expected}:
            return None
        if not self.windows.exists() and info and not info.get("guardRules", info.get("ownedRules")):
            if not undo.get("owner"):
                undo["owner"] = uuid4().hex
                self.journal.save()
            return undo
        if ({str(p).casefold() for p in info.get("configured", [])} != {expected}
                or info.get("ownedDns")):
            return None
        if undo.get("owner"):
            return undo if info.get("deploymentOwner") == undo["owner"] else None
        if (not info.get("deploymentOwner") and undo.get("generation")
                and undo["generation"] == info.get("generation")):
            return undo
        return None

    def stage_firewall(self, undo: dict, values: dict) -> None:
        from winshield.guards.claude_guard import change_windows

        if not self.options["firewall"]:
            return
        edge = discover_clients("edge").browser
        info = inspect_windows()
        if not edge or not info:
            raise DeployError("无法验证 Edge 路径或 Windows 防火墙")
        if info.get("firewall") and info.get("generation") and str(edge).casefold() in {
            path.casefold() for path in info.get("programs", [])
        }:
            if undo.get("install"):
                self.record_firewall_generation(undo, info)
            return
        if (self.windows.exists() or info.get("ownedRules")) and not undo.get("install"):
            raise DeployError("已有其他神盾防火墙或 DNS 配置，请先在主界面处理后再重试")
        undo["install"] = str(edge)
        if not undo.get("owner") and not self.windows.exists():
            undo["owner"] = uuid4().hex
        self.journal.save()
        ok, _ = change_windows("install", (edge,), owner=undo.get("owner", ""))
        if not ok:
            raise DeployError("安装 Edge 直连锁失败或 UAC 已取消，可重试或回滚")
        self.record_firewall_generation(undo, inspect_windows())

    def shortcut_paths(self) -> tuple[Path, Path]:
        import winreg

        keyname = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, keyname) as key:
            desktop = Path(os.path.expandvars(winreg.QueryValueEx(key, "Desktop")[0]))
            programs = Path(os.path.expandvars(winreg.QueryValueEx(key, "Programs")[0]))
        return tuple(folder / "神盾 WinShield.lnk" for folder in (desktop, programs))

    def stage_shortcuts(self, undo: dict, values: dict) -> None:
        if not self.options.get("shortcuts", True):
            return
        exe = Path(sys.executable)
        target = exe if getattr(sys, "frozen", False) else exe.with_name("pythonw.exe")
        args = [] if getattr(sys, "frozen", False) else [str(get_project_root() / "main.py")]
        if not target.is_file():
            raise DeployError("找不到快捷方式的无窗口启动程序")
        flags = subprocess.list2cmdline(args)
        icon = get_project_root() / "assets" / "winshield.ico"
        icon_location = f"{icon if icon.is_file() else target},0"
        if "shortcut" not in undo:
            with TemporaryDirectory() as temp:
                link = Path(temp) / "WinShield.lnk"
                quote = lambda v: "'" + str(v).replace("'", "''") + "'"
                cmd = (f"$ErrorActionPreference='Stop'; $s=(New-Object -ComObject WScript.Shell).CreateShortcut({quote(link)});"
                       f"$s.TargetPath={quote(target)}; $s.Arguments={quote(flags)};"
                       f"$s.WorkingDirectory={quote(get_project_root())}; $s.IconLocation={quote(icon_location)}; $s.Save()")
                code, _, _ = run_cmd_safe([str(POWERSHELL), "-NoProfile", "-NonInteractive", "-Command", cmd])
                if code or not link.is_file():
                    raise DeployError("无法生成神盾快捷方式")
                undo["shortcut"] = base64.b64encode(link.read_bytes()).decode("ascii")
                self.journal.save()
        for path in self.shortcut_paths():
            self.journal.change_file(undo, path, base64.b64decode(undo["shortcut"]))
        if self.options["autostart"]:
            current = _read_run()
            change = undo.setdefault("run", {"before": current, "after": [subprocess.list2cmdline([str(target), *args]), 1]})
            self.journal.save()
            if current not in (change["before"], change["after"]):
                raise DeployError("自启配置在部署期间发生了变化")
            _write_run(change["after"])

    def stage_arm(self, undo: dict, values: dict) -> None:
        if not self.options["firewall"]:
            self.guard.command("check", None)
            self.options["finish"] = "部署完成。已跳过直连锁，向导未布防"
        else:
            self.guard.command("arm", None)
            if not self.guard.gate.read()[0] or not self.guard.status.ready:
                failed = [check.detail for check in self.guard.status.checks if not check.passed]
                raise DeployError("安检未通过 · " + " / ".join(failed or [self.guard.status.windows]))
            self.options["finish"] = "部署完成，六项安检已通过并成功布防"
        self.journal.save()

    def undo(self, stage: str, undo: dict) -> None:
        if stage == "shortcuts":
            if run := undo.get("run"):
                current = _read_run()
                if current not in (run["before"], run["after"]):
                    raise DeployError("自启配置已被修改，请恢复后重试回滚")
                if current != run["before"]:
                    _write_run(run["before"])
            if undo.get("files"):
                self.journal.restore_files(undo, allowed=set(self.shortcut_paths()))
        elif stage == "firewall" and undo.get("install"):
            from winshield.guards.claude_guard import change_windows

            state = json.loads(self.windows.read_bytes()) if self.windows.exists() else {}
            if state.get("generation") and not (undo.get("owner") or undo.get("generation")):
                raise DeployError("旧部署缺少直连锁归属记录，请保留现场以便确认")
            if not state:
                info = inspect_windows()
                if info and not info.get("guardRules", info.get("ownedRules")):
                    return
            ok, _ = change_windows("remove-deployment", (Path(undo["install"]),), owner=undo.get("owner", ""))
            if not ok or self.windows.exists():
                raise DeployError("直连锁回滚未完成：规则归属或范围无法核验，或没有完成管理员授权")
            if state.get("generation") and state["generation"] != undo.get("generation"):
                self.journal.log(stage, "generation_drift_verified")
        elif stage == "pin":
            self.journal.restore_files(undo, allowed={self.guard.config_path})
            self.guard.load_configuration()
        elif stage == "route":
            if runtime := undo.get("runtime"):
                self._undo_route_runtime(undo, runtime)
            self._stop_verge(undo)
            self.journal.restore_files(undo, allowed={self.script})
        elif stage in {"profile", "node"} and (undo.get("files") or undo.get("start_verge")):
            if stage == "profile" and self.e_bootstrap:
                self._stop_verge(undo)
                if undo.get("start_verge"):
                    deadline = time.monotonic() + 5
                    while self.live_proxy().mihomo:
                        if time.monotonic() >= deadline:
                            raise DeployError("Mihomo 仍在运行，请完全退出 Clash Verge 后重试回滚")
                        time.sleep(0.25)
            if _verge_running():
                raise DeployError("请从托盘退出 Clash Verge，再重试回滚订阅")
            files = dict(undo.get("files", {}))
            settings_key = str(self.core_settings.resolve())
            if settings := files.pop(settings_key, None):
                self.journal.restore_files({"files": {settings_key: settings}}, allowed={self.core_settings})
            if generated := undo.get("generated_config"):
                record = {**generated, "after_hash": generated.get("after_hash", generated["before_hash"])}
                self.journal.restore_files({"files": {str(self.rendered.resolve()): record}}, allowed={self.rendered})
            index_key = str(self.index.resolve())
            if record := files.pop(index_key, None):
                current = read_file(self.index)
                if fingerprint(current) not in (record["before_hash"], record["after_hash"]):
                    self.restore_normalized_index(current, record)
                else:
                    self.journal.restore_files({"files": {index_key: record}}, allowed={self.index})
            if files:
                allowed = {self.imported, self.script} if stage == "profile" and self.e_bootstrap else {self.imported}
                self.journal.restore_files({"files": files}, allowed=allowed)
        elif stage == "components" and undo.get("new_verge"):
            exe = _installed_verge()
            if not exe:
                return
            if self.e_bootstrap and _verge_running():
                raise DeployError("请从托盘退出 Clash Verge，再重试卸载本次安装的组件")
            candidates = (exe.with_name("uninstall.exe"), exe.with_name("Uninstall.exe"))
            uninstall = next((path for path in candidates if path.is_file()), None)
            if not uninstall:
                raise DeployError("找不到本次安装的 Clash Verge 卸载程序")
            ok, _ = run_elevated_wait(str(uninstall), "/S", timeout_ms=180_000)
            if not ok:
                raise DeployError("Clash Verge 卸载未完成，请重试回滚")
            deadline = time.monotonic() + 15
            while _installed_verge() and time.monotonic() < deadline:
                time.sleep(0.5)
            if _installed_verge():
                raise DeployError("Clash Verge 卸载未完成，请重试回滚")
        elif stage == "preflight" and undo.get("files"):
            self.journal.restore_files(undo, allowed={self.guard.config_path, self.guard.data / "ui_settings.json"})

    def _undo_route_runtime(self, undo: dict, runtime: dict) -> None:
        proxy = self.live_proxy()
        if (self.e_bootstrap and self.journal.data.get("rolling_back")
                and not proxy.pid and not _verge_running()):
            return
        rendered = read_file(self.rendered)
        if (not runtime.get("refresh_pending") and proxy.pid
                and (proxy.pid, proxy.started) == (runtime["pid"], runtime["started"])
                and fingerprint(rendered) == runtime["disk"]):
            previous = unseal(runtime["raw"])
            if not reload_mihomo(proxy, previous.decode("utf-8-sig")):
                raise DeployError("Mihomo 未接受原始配置，请重试回滚")
            return

        # Rebuild from the user's current Clash profile after restoring our script.
        # A cached full config can contain stale subscriptions or local settings.
        self.journal.restore_files(undo, allowed={self.script})
        previous_node = str(runtime.get("previous_node") or "")
        if (self._route_refresh_verified(proxy, rendered, previous_node)
                and read_file(self.rendered) == rendered):
            return

        # If Clash Verge and Mihomo are completely stopped and 17896 is not listening,
        # stripping WinShield's dedicated entry from the rendered config cleanly finishes rollback.
        if not proxy.pid and not _verge_running() and not probe_port(SPLIT_PORT):
            if rendered:
                cleaned = dump_yaml(strip_route_config(yaml_mapping(rendered), previous_node))
                if cleaned != rendered and read_file(self.rendered) == rendered:
                    atomic_write(self.rendered, cleaned)
            return

        if not runtime.get("refresh_pending"):
            runtime["refresh_pending"] = True
            self.journal.save()

        # Self-heal: strip only WinShield's dedicated 17896 entry from the user's current
        # rendered config, reload Mihomo inline, wait for runtime verification, then sync disk.
        heal_reason = ""
        if proxy.mihomo and proxy.pid and proxy.healthy() and rendered:
            cleaned = dump_yaml(strip_route_config(yaml_mapping(rendered), previous_node))
            if reload_mihomo(proxy, cleaned.decode("utf-8")):
                deadline = time.monotonic() + 10.0
                verified_live = False
                while True:
                    live = self.live_proxy()
                    if self._runtime_refresh_verified(live, previous_node):
                        proxy = live
                        verified_live = True
                        break
                    if time.monotonic() >= deadline:
                        break
                    time.sleep(0.25)
                if verified_live:
                    if read_file(self.rendered) == rendered and cleaned != rendered:
                        atomic_write(self.rendered, cleaned)
                    current_rendered = read_file(self.rendered)
                    if self._route_refresh_verified(proxy, current_rendered, previous_node):
                        return
                    heal_reason = "磁盘运行配置在重载期间发生变化"
                else:
                    heal_reason = f"重载后 127.0.0.1:{SPLIT_PORT} 专用入口或规则仍未清理"
            else:
                heal_reason = "Mihomo 控制器拒绝了清理配置重载"
        elif not proxy.mihomo or not proxy.pid or not proxy.healthy():
            heal_reason = "Mihomo 内核离线或控制器不可访问"
        else:
            heal_reason = "无法读取 Clash 运行配置 clash-verge.yaml"

        raise RouteRefreshRequired(
            f"神盾已恢复扩展脚本，但自动清理 17896 专用入口未完成（{heal_reason}）。"
            "请完全退出 Clash Verge（从系统托盘退出）后重试卸载或回滚；"
            "若需保持 Clash Verge 运行，请先切换到其他订阅再切回后重试。")

    @staticmethod
    def _runtime_refresh_verified(proxy: Proxy, previous_node: str) -> bool:
        if not proxy.mihomo or not proxy.pid or not proxy.healthy():
            return False
        rules = controller_json(proxy, "rules").get("rules")
        if not isinstance(rules, list) or not rules or any(not isinstance(item, dict) for item in rules):
            return False
        if previous_node:
            proxies = controller_json(proxy, "proxies").get("proxies")
            node, _ = audit_split_chain(proxy.port, rules, proxies if isinstance(proxies, dict) else {})
            return node == previous_node and verify_split_listener_loaded(proxy.pid)[0] and proxy.healthy()
        return (not probe_port(SPLIT_PORT)
                and not any(str(item.get("type", "")).casefold().replace("-", "") == "inport"
                            and str(item.get("payload")) == str(SPLIT_PORT) for item in rules)
                and proxy.healthy())

    @classmethod
    def _route_refresh_verified(cls, proxy: Proxy, rendered: bytes | None, previous_node: str) -> bool:
        if not proxy.mihomo or not proxy.pid or not proxy.healthy() or not rendered:
            return False
        try:
            config = yaml_mapping(rendered)
        except DeployError:
            return False
        if str(config.get("mode", "rule")).casefold() != "rule":
            return False
        listeners = config.get("listeners") or []
        if not isinstance(listeners, list) or any(not isinstance(item, dict) for item in listeners):
            return False
        dedicated = [item for item in listeners
                     if item.get("name") == SPLIT_LISTENER or str(item.get("port")) == str(SPLIT_PORT)]
        if previous_node:
            _, expected = split_policy(previous_node)
            if len(dedicated) != 1 or any(dedicated[0].get(key) != value for key, value in expected.items()):
                return False
        elif dedicated:
            return False
        return cls._runtime_refresh_verified(proxy, previous_node)

    def restore_normalized_index(self, current: bytes | None, record: dict) -> None:
        """Clash may normalize its catalog when it first reads the imported profile."""
        if current is None:
            raise DeployError("Clash 订阅索引已被删除，无法安全回滚")
        old = yaml_mapping(unseal(record["before"])) if record["before"] is not None else {}
        current_index = yaml_mapping(current)
        uid = self.options["import_id"]
        old_current = old.get("current")
        if current_index.get("current") not in {uid, old_current}:
            raise DeployError("Clash 当前订阅已被切换，保留新选择以便人工核对")
        old_items = old.get("items") or []
        current_items = current_index.get("items") or []
        prior = next((item for item in old_items if item.get("uid") == uid), None)
        managed = next((item for item in current_items if item.get("uid") == uid), None)
        if managed and (managed.get("desc"), managed.get("file"), managed.get("type")) != (
            "WinShield " + self.options["source_hash"], self.imported.name, "local"
        ):
            raise DeployError("已导入订阅被外部修改，无法安全移除")
        if managed:
            current_items = [prior if item is managed else item for item in current_items if item is not managed or prior]
        elif prior:
            current_items = [*current_items, prior]
        if self.e_bootstrap and not any(item.get("uid") == "Script" for item in old_items):
            added_script = next((item for item in current_items if item.get("uid") == "Script"), None)
            if added_script:
                if (added_script.get("type"), added_script.get("file"), added_script.get("desc")) != (
                    "script", self.script.name, "WinShield " + self.options["source_hash"]
                ):
                    raise DeployError("Clash 全局脚本条目已改变，无法安全移除")
                current_items.remove(added_script)
        if old_current and not any(item.get("uid") == old_current for item in current_items):
            raise DeployError("部署前的活动订阅已不存在，无法安全恢复")
        if "current" in old:
            current_index["current"] = old_current
        else:
            current_index.pop("current", None)
        current_index["items"] = current_items
        if self.e_bootstrap and record["before"] is None and not current_items and set(current_index) == {"items"}:
            self.index.unlink()
            return
        atomic_write(self.index, dump_yaml(current_index))
