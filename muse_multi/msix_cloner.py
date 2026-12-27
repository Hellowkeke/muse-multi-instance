"""MSIX cloning, registration, launching, and uninstalling for Facebook.Muse."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import uuid
import winreg
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, List, Optional

import psutil

from .config import INSTANCES_DIR, MuseInstance

SOURCE_PACKAGE_NAME = "Facebook.Muse"
CLONE_PUBLISHER = "CN=MuseMultiInstance"

# Files from Store MSIX packages that must NOT be copied when registering an unsigned dev package
SKIP_ROOT_FILES = {
    "AppxSignature.p7x",
    "AppxBlockMap.xml",
    "AppxManifest.xml",
}


@dataclass
class SourceMuseInfo:
    name: str
    version: str
    install_location: Path
    package_family_name: str
    package_full_name: str


def _run_powershell(script: str, timeout: int = 120) -> subprocess.CompletedProcess:
    cmd = [
        "powershell",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ]
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=creation_flags,
    )


def detect_source_muse() -> Optional[SourceMuseInfo]:
    """Detect the installed official Facebook.Muse MSIX package."""
    ps = (
        f"$p = Get-AppxPackage -Name '{SOURCE_PACKAGE_NAME}' | Select-Object -First 1; "
        "if ($p) { $p | Select-Object Name, Version, InstallLocation, PackageFamilyName, PackageFullName | ConvertTo-Json -Compress }"
    )
    res = _run_powershell(ps, timeout=30)
    if res.returncode != 0 or not res.stdout.strip():
        return None
    data = json.loads(res.stdout.strip())
    return SourceMuseInfo(
        name=data["Name"],
        version=str(data["Version"]),
        install_location=Path(data["InstallLocation"]),
        package_family_name=data["PackageFamilyName"],
        package_full_name=data["PackageFullName"],
    )


def is_developer_mode_enabled() -> bool:
    """Check whether Windows Developer Mode (AllowDevelopmentWithoutDevLicense) is enabled."""
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock",
            0,
            winreg.KEY_READ,
        ) as key:
            val, _ = winreg.QueryValueEx(key, "AllowDevelopmentWithoutDevLicense")
            return int(val) == 1
    except OSError:
        return False


def ensure_developer_mode() -> None:
    """Enable Windows Developer Mode (requires Administrator privileges)."""
    if is_developer_mode_enabled():
        return
    with winreg.CreateKeyEx(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock",
        0,
        winreg.KEY_SET_VALUE,
    ) as key:
        winreg.SetValueEx(key, "AllowDevelopmentWithoutDevLicense", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(key, "AllowAllTrustedApps", 0, winreg.REG_DWORD, 1)


def _copy_package_tree(src: Path, dst: Path, log: Callable[[str], None]) -> None:
    """Copy MSIX package files from WindowsApps to dst, skipping Store signature artifacts."""
    if dst.exists():
        shutil.rmtree(dst, ignore_errors=True)
    dst.mkdir(parents=True, exist_ok=True)

    for root, dirs, files in os.walk(src):
        rel_root = Path(root).relative_to(src)
        target_root = dst / rel_root
        target_root.mkdir(parents=True, exist_ok=True)

        # Skip AppxMetadata\CodeIntegrity.cat if present
        for fname in files:
            if rel_root == Path(".") and fname in SKIP_ROOT_FILES:
                continue
            if rel_root == Path("AppxMetadata") and fname.lower() == "codeintegrity.cat":
                continue
            src_file = Path(root) / fname
            dst_file = target_root / fname
            shutil.copy2(src_file, dst_file)

    log(f"已复制 MUSE 核心文件至 {dst}")


def _patch_manifest(
    src_manifest_path: Path,
    dst_manifest_path: Path,
    package_name: str,
    display_name: str,
    toast_clsid: str,
    execution_alias: str,
    chrome_host_alias: str,
    startup_task_id: str,
) -> None:
    """Create a conflict-free AppxManifest.xml for a cloned MUSE instance."""
    xml_text = src_manifest_path.read_text(encoding="utf-8")

    # Preserve all original namespace prefixes so Windows AppxDeployment accepts the manifest
    ns_pairs = re.findall(r'xmlns(?::([A-Za-z0-9_]+))?="([^"]+)"', xml_text)
    for prefix, uri in ns_pairs:
        ET.register_namespace(prefix, uri)

    root = ET.fromstring(xml_text)

    ns_main = "http://schemas.microsoft.com/appx/manifest/foundation/windows10"
    ns_uap = "http://schemas.microsoft.com/appx/manifest/uap/windows10"
    ns_uap3 = "http://schemas.microsoft.com/appx/manifest/uap/windows10/3"
    ns_uap5 = "http://schemas.microsoft.com/appx/manifest/uap/windows10/5"
    ns_desktop = "http://schemas.microsoft.com/appx/manifest/desktop/windows10"
    ns_com = "http://schemas.microsoft.com/appx/manifest/com/windows10"
    ns_mp = "http://schemas.microsoft.com/appx/2014/phone/manifest"

    # 1. Identity
    ident = root.find(f"{{{ns_main}}}Identity")
    if ident is None:
        raise RuntimeError("AppxManifest.xml 缺少 Identity 节点")
    ident.set("Name", package_name)
    ident.set("Publisher", CLONE_PUBLISHER)

    # 2. Properties -> DisplayName
    props = root.find(f"{{{ns_main}}}Properties")
    if props is not None:
        dn = props.find(f"{{{ns_main}}}DisplayName")
        if dn is not None:
            dn.text = display_name

    # 3. Remove PhoneIdentity to avoid Store product ID conflicts
    phone_id = root.find(f"{{{ns_mp}}}PhoneIdentity")
    if phone_id is not None:
        root.remove(phone_id)

    # 4. Applications
    apps = root.find(f"{{{ns_main}}}Applications")
    if apps is None:
        raise RuntimeError("AppxManifest.xml 缺少 Applications 节点")

    for app in apps.findall(f"{{{ns_main}}}Application"):
        app_id = app.get("Id", "")
        vis = app.find(f"{{{ns_uap}}}VisualElements")
        if vis is not None:
            vis.set("DisplayName", display_name)
            vis.set("Description", display_name)

        exts = app.find(f"{{{ns_main}}}Extensions")
        if app_id == "App":
            if exts is None:
                exts = ET.SubElement(app, f"{{{ns_main}}}Extensions")

            # Remove duplicate hatch:// protocol extension on clones
            for ext in list(exts):
                cat = ext.get("Category", "")
                if cat == "windows.protocol":
                    exts.remove(ext)
                elif cat == "windows.startupTask":
                    st = ext.find(f"{{{ns_uap5}}}StartupTask")
                    if st is not None:
                        st.set("TaskId", startup_task_id)
                        st.set("DisplayName", display_name)
                elif cat == "windows.toastNotificationActivation":
                    tna = ext.find(f"{{{ns_desktop}}}ToastNotificationActivation")
                    if tna is not None:
                        tna.set("ToastActivatorCLSID", toast_clsid)
                elif cat == "windows.comServer":
                    cs = ext.find(f"{{{ns_com}}}ComServer")
                    if cs is not None:
                        es = cs.find(f"{{{ns_com}}}ExeServer")
                        if es is not None:
                            es.set("DisplayName", display_name)
                            cls_el = es.find(f"{{{ns_com}}}Class")
                            if cls_el is not None:
                                cls_el.set("Id", toast_clsid)

            # Add unique AppExecutionAlias for launching this clone cleanly
            alias_ext = ET.SubElement(
                exts,
                f"{{{ns_uap3}}}Extension",
                {
                    "Category": "windows.appExecutionAlias",
                    "Executable": "Muse.Root.exe",
                    "EntryPoint": "Windows.FullTrustApplication",
                },
            )
            aea = ET.SubElement(alias_ext, f"{{{ns_uap3}}}AppExecutionAlias")
            ET.SubElement(aea, f"{{{ns_desktop}}}ExecutionAlias", {"Alias": execution_alias})

        elif app_id == "ChromeHost" and exts is not None:
            for ext in exts:
                if ext.get("Category") == "windows.appExecutionAlias":
                    aea = ext.find(f"{{{ns_uap3}}}AppExecutionAlias")
                    if aea is not None:
                        ea = aea.find(f"{{{ns_desktop}}}ExecutionAlias")
                        if ea is not None:
                            ea.set("Alias", chrome_host_alias)

    tree = ET.ElementTree(root)
    if hasattr(ET, "indent"):
        ET.indent(tree, space="  ")
    tree.write(dst_manifest_path, encoding="utf-8", xml_declaration=True)


def get_registered_package_info(package_name: str) -> Optional[dict]:
    """Query Get-AppxPackage for a specific package name."""
    ps = (
        f"$p = Get-AppxPackage -Name '{package_name}' | Select-Object -First 1; "
        "if ($p) { $p | Select-Object Name, Version, InstallLocation, PackageFamilyName, PackageFullName | ConvertTo-Json -Compress }"
    )
    res = _run_powershell(ps, timeout=30)
    if res.returncode != 0 or not res.stdout.strip():
        return None
    return json.loads(res.stdout.strip())


def clone_and_install_instance(
    inst: MuseInstance,
    log: Callable[[str], None] = lambda msg: None,
) -> MuseInstance:
    """Clone the installed Facebook.Muse MSIX package into an independent registered instance."""
    src = detect_source_muse()
    if src is None:
        raise RuntimeError(
            "未在本机检测到官方 MUSE 桌面端 (Facebook.Muse)。请先从 Microsoft Store 安装一次官方 MUSE 客户端。"
        )

    ensure_developer_mode()
    log(f"检测到官方 MUSE 版本 {src.version}，准备克隆实例 {inst.instance_id}...")

    inst.package_name = f"Facebook.Muse.{inst.instance_id}"
    inst.execution_alias = f"Muse{inst.instance_id}.exe"
    inst.chrome_host_alias = f"MuseChromeHost_{inst.instance_id}.exe"
    if not inst.toast_clsid:
        inst.toast_clsid = str(uuid.uuid4()).upper()
    inst.source_version = src.version

    target_dir = INSTANCES_DIR / inst.instance_id
    inst.install_dir = str(target_dir)

    # Remove previous registration if re-installing
    existing = get_registered_package_info(inst.package_name)
    if existing:
        log(f"卸载旧注册包 {existing['PackageFullName']}...")
        _run_powershell(f"Remove-AppxPackage -Package '{existing['PackageFullName']}' -ErrorAction SilentlyContinue")

    _copy_package_tree(src.install_location, target_dir, log)

    manifest_path = target_dir / "AppxManifest.xml"
    _patch_manifest(
        src_manifest_path=src.install_location / "AppxManifest.xml",
        dst_manifest_path=manifest_path,
        package_name=inst.package_name,
        display_name=inst.display_name,
        toast_clsid=inst.toast_clsid,
        execution_alias=inst.execution_alias,
        chrome_host_alias=inst.chrome_host_alias,
        startup_task_id=f"MuseStartupTask_{inst.instance_id}",
    )
    log("已生成独立 AppxManifest.xml（独立包名/CLSID/启动别名）")

    reg_cmd = (
        f"Add-AppxPackage -Register '{manifest_path}' -DisableDevelopmentMode:$false -ForceApplicationShutdown"
    )
    res = _run_powershell(reg_cmd, timeout=90)
    if res.returncode != 0:
        raise RuntimeError(f"注册 MSIX 克隆包失败:\n{res.stderr.strip() or res.stdout.strip()}")

    info = get_registered_package_info(inst.package_name)
    if not info:
        raise RuntimeError("注册命令已返回成功，但未能查询到已安装的克隆包")

    inst.package_family_name = info["PackageFamilyName"]
    inst.package_full_name = info["PackageFullName"]
    log(f"克隆安装完成: {inst.package_family_name}")
    return inst


def update_instance_display_name(
    inst: MuseInstance,
    new_display_name: str,
    log: Callable[[str], None] = lambda msg: None,
) -> None:
    """Update DisplayName in manifest and re-register package without wiping LocalState."""
    inst.display_name = new_display_name
    manifest_path = Path(inst.install_dir) / "AppxManifest.xml"
    src = detect_source_muse()
    if not manifest_path.exists() or src is None:
        return
    _patch_manifest(
        src_manifest_path=src.install_location / "AppxManifest.xml",
        dst_manifest_path=manifest_path,
        package_name=inst.package_name,
        display_name=inst.display_name,
        toast_clsid=inst.toast_clsid,
        execution_alias=inst.execution_alias,
        chrome_host_alias=inst.chrome_host_alias,
        startup_task_id=f"MuseStartupTask_{inst.instance_id}",
    )
    res = _run_powershell(
        f"Add-AppxPackage -Register '{manifest_path}' -DisableDevelopmentMode:$false -ForceApplicationShutdown",
        timeout=60,
    )
    if res.returncode == 0:
        log(f"已更新实例显示名称为: {new_display_name}")


def get_instance_local_state_dir(inst: MuseInstance) -> Optional[Path]:
    if not inst.package_family_name:
        return None
    local_app = os.environ.get("LOCALAPPDATA", "")
    if not local_app:
        return None
    return Path(local_app) / "Packages" / inst.package_family_name / "LocalState"


def find_instance_pids(inst: MuseInstance) -> List[int]:
    """Find all running PIDs belonging to this MUSE clone (Muse.Root + WebView2 + helpers)."""
    pids = set()
    install_norm = os.path.normcase(os.path.abspath(inst.install_dir)) if inst.install_dir else ""
    pfn_lower = (inst.package_family_name or "").lower()

    # Pass 1: match direct executables inside install_dir or WebView2 user-data-dir containing PFN
    root_pids = set()
    all_procs = []
    for proc in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline"]):
        try:
            info = proc.info
            all_procs.append(info)
            exe = os.path.normcase(info.get("exe") or "")
            if install_norm and exe.startswith(install_norm):
                pids.add(info["pid"])
                root_pids.add(info["pid"])
                continue
            if pfn_lower:
                cmdline = " ".join(info.get("cmdline") or []).lower()
                if pfn_lower in cmdline:
                    pids.add(info["pid"])
                    root_pids.add(info["pid"])
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    # Pass 2: include all descendant processes of matched PIDs
    changed = True
    while changed:
        changed = False
        for info in all_procs:
            pid = info["pid"]
            ppid = info["ppid"]
            if pid not in pids and ppid in pids:
                pids.add(pid)
                changed = True

    return sorted(pids)


def launch_instance(inst: MuseInstance) -> None:
    """Launch a cloned MUSE instance via its AppExecutionAlias (fallback to shell:AppsFolder)."""
    alias_path = Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft" / "WindowsApps" / inst.execution_alias
    if alias_path.exists():
        subprocess.Popen([str(alias_path)], close_fds=True)
        return
    if inst.package_family_name:
        subprocess.Popen(
            ["explorer.exe", f"shell:AppsFolder\\{inst.package_family_name}!App"],
            close_fds=True,
        )
        return
    raise RuntimeError(f"实例 {inst.instance_id} 尚未完成 MSIX 注册，无法启动")


def stop_instance(inst: MuseInstance) -> int:
    """Terminate all processes belonging to this MUSE instance. Returns count terminated."""
    pids = find_instance_pids(inst)
    count = 0
    for pid in pids:
        try:
            p = psutil.Process(pid)
            p.terminate()
            count += 1
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    # Force kill survivors after brief wait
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
    """Stop, unregister MSIX package, and remove cloned files."""
    stop_instance(inst)
    if inst.package_name:
        info = get_registered_package_info(inst.package_name)
        if info:
            res = _run_powershell(f"Remove-AppxPackage -Package '{info['PackageFullName']}'", timeout=60)
            if res.returncode != 0:
                log(f"卸载包警告: {res.stderr.strip()}")
            else:
                log(f"已从系统注销 MSIX 包: {info['PackageFullName']}")
    if remove_files and inst.install_dir and Path(inst.install_dir).exists():
        shutil.rmtree(inst.install_dir, ignore_errors=True)
        log(f"已删除克隆目录: {inst.install_dir}")
