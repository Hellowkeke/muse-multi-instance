"""Cross-platform entry point for MUSE Multi-Instance & Per-Instance Proxy Manager (Windows + macOS)."""

from __future__ import annotations

import ctypes
import sys


def _is_windows_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _relaunch_windows_admin() -> None:
    params = " ".join(f'"{a}"' for a in sys.argv)
    ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)


def _enable_windows_high_dpi() -> None:
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def main() -> None:
    if sys.platform == "win32":
        if not _is_windows_admin():
            _relaunch_windows_admin()
            sys.exit(0)
        _enable_windows_high_dpi()

    from muse_multi.gui import MuseMultiApp

    app = MuseMultiApp()
    app.mainloop()


if __name__ == "__main__":
    main()
