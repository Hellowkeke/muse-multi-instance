"""macOS .app bundle cloning, ad-hoc codesigning, isolated HOME launching, and uninstalling."""

from __future__ import annotations

import os
import plistlib
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, List, Optional

import psutil

from .config import INSTANCES_DIR, MuseInstance


@dataclass
class SourceMuseInfo:
    name: str
    version: str
    install_location: Path
    package_family_name: str  # On macOS, stores original CFBundleIdentifier
    package_full_name: str


def _real_desktop_user() -> Optional[str]:
    """Return the non-root macOS desktop user when invoked via sudo."""
    sudo_user = os.environ.get("SUDO_USER", "").strip()
    if sudo_user and sudo_user != "root":
        return sudo_user
    return None


def _candidate_app_paths() -> List[Path]:
    paths: List[Path] = []
    env_override = os.environ.get("MUSE_APP_PATH", "").strip()
    if env_override:
        paths.append(Path(env_override).expanduser())

    paths.append(Path("/Applications/Muse.app"))

    home_candidates = [Path.home()]
    real_user = _real_desktop_user()
    if real_user:
        home_candidates.append(Path(f"/Users/{real_user}"))
    for h in home_candidates:
        paths.append(h / "Applications" / "Muse.app")

    # Fallback scan for any *Muse*.app in /Applications
    apps_dir = Path("/Applications")
    if apps_dir.is_dir():
        for p in sorted(apps_dir.glob("*Muse*.app")):
            if p not in paths:
                paths.append(p)
    return paths


def read_app_plist(app_path: Path) -> dict:
    plist_path = app_path / "Contents" / "Info.plist"
    if not plist_path.exists():
        raise FileNotFoundError(f"未找到 Info.plist: {plist_path}")
    with plist_path.open("rb") as f:
        return plistlib.load(f)


def detect_source_muse() -> Optional[SourceMuseInfo]:
    """Detect installed official Muse.app on macOS."""
    for app_path in _candidate_app_paths():
        if app_path.is_dir() and (app_path / "Contents" / "Info.plist").exists():
            try:
                info = read_app_plist(app_path)
                bundle_id = str(info.get("CFBundleIdentifier", "com.meta.muse"))
                version = str(info.get("CFBundleShortVersionString") or info.get("CFBundleVersion") or "unknown")
                name = str(info.get("CFBundleDisplayName") or info.get("CFBundleName") or "Muse")
                return SourceMuseInfo(
                    name=name,
                    version=version,
                    install_location=app_path,
                    package_family_name=bundle_id,
                    package_full_name=f"{bundle_id} ({version})",
                )
            except Exception:
                continue
    return None


def patch_macos_info_plist(
    plist_path: Path,
    new_bundle_id: str,
    display_name: str,
) -> None:
    """Rewrite CFBundleIdentifier & DisplayName in a cloned .app Info.plist."""
    with plist_path.open("rb") as f:
        info = plistlib.load(f)

    info["CFBundleIdentifier"] = new_bundle_id
    info["CFBundleDisplayName"] = display_name
    info["CFBundleName"] = display_name

    # Remove custom URL schemes (e.g. hatch://) on clones to avoid hijacking the main app
    if "CFBundleURLTypes" in info:
        del info["CFBundleURLTypes"]

    with plist_path.open("wb") as f:
        plistlib.dump(info, f, fmt=plistlib.FMT_XML)


def _clone_app_bundle(src_app: Path, dst_app: Path, log: Callable[[str], None]) -> None:
    """Clone .app using APFS copy-on-write (cp -cR) when supported, fallback to cp -a / shutil."""
    if dst_app.exists():
        shutil.rmtree(dst_app, ignore_errors=True)
    dst_app.parent.mkdir(parents=True, exist_ok=True)

    # Try APFS instant clone first
    res = subprocess.run(["cp", "-cR", str(src_app), str(dst_app)], capture_output=True, text=True)
    if res.returncode != 0:
        if dst_app.exists():
            shutil.rmtree(dst_app, ignore_errors=True)
        res2 = subprocess.run(["cp", "-a", str(src_app), str(dst_app)], capture_output=True, text=True)
        if res2.returncode != 0:
            raise RuntimeError(f"复制 Muse.app 失败: {res2.stderr.strip() or res.stderr.strip()}")
    log(f"已克隆应用包至 {dst_app}")


def _codesign_adhoc(app_path: Path, log: Callable[[str], None]) -> None:
    """Remove quarantine attribute and apply ad-hoc signature so macOS allows launching."""
    subprocess.run(["xattr", "-dr", "com.apple.quarantine", str(app_path)], capture_output=True)
    res = subprocess.run(
        ["codesign", "--force", "--deep", "--sign", "-", str(app_path)],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"macOS 临时重签名 (codesign) 失败:\n{res.stderr.strip()}")
    log("已完成 macOS Ad-hoc 重签名 (codesign --force --deep --sign -)")


def _init_profile_home(profile_home: Path) -> None:
    for rel in (
        "Library/Application Support",
        "Library/Caches",
        "Library/Preferences",
        "Library/WebKit",
        "Library/HTTPStorages",
        "Library/Saved Application State",
        "Desktop",
        "Downloads",
        "Documents",
    ):
        (profile_home / rel).mkdir(parents=True, exist_ok=True)


def _fix_ownership_for_real_user(path: Path) -> None:
    real_user = _real_desktop_user()
    if real_user and os.geteuid() == 0:
        subprocess.run(["chown", "-R", f"{real_user}:staff", str(path)], capture_output=True)


def clone_and_install_instance(
    inst: MuseInstance,
    log: Callable[[str], None] = lambda msg: None,
) -> MuseInstance:
    """Clone /Applications/Muse.app into an isolated macOS .app bundle + isolated HOME."""
    src = detect_source_muse()
    if src is None:
        raise RuntimeError(
            "未检测到官方 Muse.app。请先将官方 MUSE 安装到 /Applications/Muse.app，"
            "或设置环境变量 MUSE_APP_PATH 指向其路径。"
        )

    log(f"检测到官方 MUSE v{src.version} ({src.install_location})，开始克隆 {inst.instance_id}...")

    base_bundle_id = src.package_family_name or "com.meta.muse"
    clone_bundle_id = f"{base_bundle_id}.{inst.instance_id.lower()}"

    inst_root = INSTANCES_DIR / inst.instance_id
    app_path = inst_root / f"Muse-{inst.instance_id}.app"
    profile_home = inst_root / "profile_home"

    _clone_app_bundle(src.install_location, app_path, log)
    patch_macos_info_plist(
        plist_path=app_path / "Contents" / "Info.plist",
        new_bundle_id=clone_bundle_id,
        display_name=inst.display_name,
    )
    log(f"已更新 Info.plist (CFBundleIdentifier={clone_bundle_id})")

    _codesign_adhoc(app_path, log)
    _init_profile_home(profile_home)
    _fix_ownership_for_real_user(inst_root)

    inst.package_name = clone_bundle_id
    inst.package_family_name = clone_bundle_id
    inst.package_full_name = f"{clone_bundle_id} ({src.version})"
    inst.install_dir = str(app_path)
    inst.profile_home = str(profile_home)
    inst.source_version = src.version
    log(f"macOS 克隆实例已就绪: {app_path}")
    return inst


def update_instance_display_name(
    inst: MuseInstance,
    new_display_name: str,
    log: Callable[[str], None] = lambda msg: None,
) -> None:
    inst.display_name = new_display_name
    app_path = Path(inst.install_dir)
    plist_path = app_path / "Contents" / "Info.plist"
    if not plist_path.exists():
        return
    patch_macos_info_plist(plist_path, inst.package_name or inst.package_family_name, new_display_name)
    _codesign_adhoc(app_path, log)
    log(f"已更新实例显示名称为: {new_display_name}")


def get_instance_local_state_dir(inst: MuseInstance) -> Optional[Path]:
    if inst.profile_home:
        return Path(inst.profile_home) / "Library" / "Application Support"
    return None


def find_instance_pids(inst: MuseInstance) -> List[int]:
    """Find all running PIDs belonging to this cloned macOS .app bundle."""
    pids = set()
    app_dir = os.path.abspath(inst.install_dir) if inst.install_dir else ""
    bundle_id = (inst.package_name or "").lower()

    all_procs = []
    for proc in psutil.process_iter(["pid", "ppid", "exe", "cmdline"]):
        try:
            info = proc.info
            all_procs.append(info)
            exe = info.get("exe") or ""
            if app_dir and exe.startswith(app_dir):
                pids.add(info["pid"])
                continue
            if bundle_id:
                cmdline = " ".join(info.get("cmdline") or []).lower()
                if bundle_id in cmdline:
                    pids.add(info["pid"])
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    changed = True
    while changed:
        changed = False
        for info in all_procs:
            if info["pid"] not in pids and info["ppid"] in pids:
                pids.add(info["pid"])
                changed = True

    return sorted(pids)


def launch_instance(inst: MuseInstance) -> None:
    """Launch a cloned macOS Muse .app with isolated HOME and per-instance proxy env vars."""
    app_path = Path(inst.install_dir)
    if not app_path.exists():
        raise RuntimeError(f"克隆应用不存在: {app_path}")

    info = read_app_plist(app_path)
    exec_name = info.get("CFBundleExecutable")
    if not exec_name:
        raise RuntimeError(f"Info.plist 缺少 CFBundleExecutable: {app_path}")

    binary = app_path / "Contents" / "MacOS" / str(exec_name)
    if not binary.exists():
        raise RuntimeError(f"未找到可执行文件: {binary}")

    env = os.environ.copy()
    if inst.profile_home:
        Path(inst.profile_home).mkdir(parents=True, exist_ok=True)
        env["HOME"] = inst.profile_home
        env["XDG_CONFIG_HOME"] = str(Path(inst.profile_home) / ".config")
        env["XDG_DATA_HOME"] = str(Path(inst.profile_home) / ".local" / "share")

    if inst.proxy.is_valid() and inst.local_tproxy_port:
        local_url = f"http://127.0.0.1:{inst.local_tproxy_port}"
        env["HTTP_PROXY"] = local_url
        env["HTTPS_PROXY"] = local_url
        env["ALL_PROXY"] = local_url
        env["http_proxy"] = local_url
        env["https_proxy"] = local_url
        env["all_proxy"] = local_url
        env["NO_PROXY"] = "localhost,127.0.0.1,::1"
        env["no_proxy"] = "localhost,127.0.0.1,::1"

    real_user = _real_desktop_user()
    if real_user and hasattr(os, "geteuid") and os.geteuid() == 0:
        # Drop privileges back to the desktop Aqua user while preserving isolated HOME & proxy vars
        env_args = [f"{k}={env[k]}" for k in (
            "HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
            "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
            "http_proxy", "https_proxy", "all_proxy",
            "NO_PROXY", "no_proxy",
        ) if k in env]
        cmd = ["sudo", "-u", real_user, "env", *env_args, str(binary)]
        subprocess.Popen(cmd, start_new_session=True, close_fds=True)
    else:
        subprocess.Popen([str(binary)], env=env, start_new_session=True, close_fds=True)


def stop_instance(inst: MuseInstance) -> int:
    pids = find_instance_pids(inst)
    count = 0
    for pid in pids:
        try:
            psutil.Process(pid).terminate()
            count += 1
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    _, alive = psutil.wait_procs([psutil.Process(pid) for pid in pids if psutil.pid_exists(pid)], timeout=2)
    for p in alive:
        try:
            p.kill()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    return count


def uninstall_instance(
    inst: MuseInstance,
    remove_files: bool = True,
    log: Callable[[str], None] = lambda msg: None,
) -> None:
    stop_instance(inst)
    inst_root = INSTANCES_DIR / inst.instance_id
    if remove_files:
        if inst_root.exists():
            shutil.rmtree(inst_root, ignore_errors=True)
            log(f"已删除 macOS 克隆应用与隔离数据目录: {inst_root}")
        elif inst.install_dir and Path(inst.install_dir).exists():
            shutil.rmtree(inst.install_dir, ignore_errors=True)
            log(f"已删除克隆应用: {inst.install_dir}")
