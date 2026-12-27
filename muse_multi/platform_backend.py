"""Cross-platform backend facade dispatching between Windows (MSIX + WinDivert) and macOS (.app + sing-box/Bridge)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Callable, Optional

IS_WINDOWS = sys.platform == "win32"
IS_MACOS = sys.platform == "darwin"

if IS_WINDOWS:
    from .msix_cloner import (
        SourceMuseInfo,
        clone_and_install_instance,
        detect_source_muse,
        get_instance_local_state_dir,
        is_developer_mode_enabled,
        launch_instance,
        stop_instance,
        uninstall_instance,
        update_instance_display_name,
    )
    from .windivert_router import WinDivertRouter as PlatformRouter
elif IS_MACOS:
    from .macos_cloner import (
        SourceMuseInfo,
        clone_and_install_instance,
        detect_source_muse,
        get_instance_local_state_dir,
        launch_instance,
        stop_instance,
        uninstall_instance,
        update_instance_display_name,
    )
    from .macos_router import MacOSRouter as PlatformRouter
    from .macos_router import download_singbox_macos, find_singbox_binary

    def is_developer_mode_enabled() -> bool:
        return True
else:
    raise RuntimeError(f"当前系统 {sys.platform} 暂不支持，仅支持 Windows 与 macOS。")


def platform_name() -> str:
    return "Windows" if IS_WINDOWS else "macOS"


def open_folder_in_file_manager(path: Path) -> None:
    if IS_WINDOWS:
        os.startfile(str(path))  # type: ignore[attr-defined]
    elif IS_MACOS:
        subprocess.Popen(["open", str(path)])


def get_env_status_text() -> tuple[str, bool]:
    """Return (status_label, is_ok) for the platform-specific prerequisite."""
    if IS_WINDOWS:
        if is_developer_mode_enabled():
            return ("开发者模式: 已开启", True)
        return ("开发者模式: 未开启(建克隆时自动开启)", False)
    sb = find_singbox_binary()
    if sb is not None:
        return (f"sing-box 内核: 已就绪 ({sb.name})", True)
    return ("sing-box 内核: 未安装(可点右侧按钮一键安装)", False)


def get_router_status_text(router: PlatformRouter) -> tuple[str, bool]:
    if not router.is_running:
        return ("分流引擎: 已停止", False)
    if IS_WINDOWS:
        return ("分流引擎: 运行中 (WinDivert)", True)
    return (router.engine_status_label(), True)


def install_macos_singbox(log: Callable[[str], None] = lambda msg: None) -> Optional[Path]:
    if not IS_MACOS:
        return None
    return download_singbox_macos(log=log)
