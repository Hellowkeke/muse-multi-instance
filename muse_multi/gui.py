"""Windows Desktop GUI for MUSE Multi-Instance & Per-Instance Proxy Manager."""

from __future__ import annotations

import os
import queue
import threading
import time
import tkinter as tk
from datetime import datetime
from tkinter import messagebox, ttk
from typing import Callable, Optional

from . import __version__
from .config import ConfigStore, MuseInstance, ProxyConfig
from .platform_backend import (
    IS_MACOS,
    IS_WINDOWS,
    PlatformRouter,
    clone_and_install_instance,
    detect_source_muse,
    get_env_status_text,
    get_instance_local_state_dir,
    get_router_status_text,
    install_macos_singbox,
    launch_instance,
    open_folder_in_file_manager,
    platform_name,
    stop_instance,
    uninstall_instance,
    update_instance_display_name,
)
from .proxy_utils import parse_proxy_string, test_proxy_connectivity

UI_FONT = "Microsoft YaHei UI" if IS_WINDOWS else "PingFang SC"
MONO_FONT = "Consolas" if IS_WINDOWS else "Menlo"


def _fmt_bytes(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n / (1024 * 1024):.1f} MB"


class InstanceDialog(tk.Toplevel):
    """Modal dialog for creating or editing a MUSE clone instance & its proxy."""

    def __init__(
        self,
        parent: tk.Misc,
        title: str,
        instance_id: str,
        default_name: str,
        account_note: str = "",
        proxy: Optional[ProxyConfig] = None,
        is_edit: bool = False,
    ) -> None:
        super().__init__(parent)
        self.title(title)
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()

        self.result: Optional[dict] = None
        proxy = proxy or ProxyConfig(enabled=True, scheme="socks5")

        self.var_name = tk.StringVar(value=default_name)
        self.var_note = tk.StringVar(value=account_note)
        self.var_quick = tk.StringVar(value="")
        self.var_proxy_enabled = tk.BooleanVar(value=proxy.enabled)
        self.var_scheme = tk.StringVar(value=proxy.scheme or "socks5")
        self.var_host = tk.StringVar(value=proxy.host)
        self.var_port = tk.StringVar(value=str(proxy.port) if proxy.port else "")
        self.var_user = tk.StringVar(value=proxy.username)
        self.var_pass = tk.StringVar(value=proxy.password)
        self.var_block_quic = tk.BooleanVar(value=proxy.block_quic)
        self.var_block_webrtc = tk.BooleanVar(value=proxy.block_webrtc_udp)
        self.var_test_status = tk.StringVar(value="未检测")

        frm = ttk.Frame(self, padding=16)
        frm.pack(fill=tk.BOTH, expand=True)

        # Basic info
        basic = ttk.LabelFrame(frm, text=f"基础信息 (实例ID: {instance_id})", padding=10)
        basic.pack(fill=tk.X, pady=(0, 10))

        ttk.Label(basic, text="显示名称:").grid(row=0, column=0, sticky=tk.W, pady=4)
        ttk.Entry(basic, textvariable=self.var_name, width=38).grid(row=0, column=1, sticky=tk.EW, padx=(8, 0), pady=4)

        ttk.Label(basic, text="账号备注:").grid(row=1, column=0, sticky=tk.W, pady=4)
        ttk.Entry(basic, textvariable=self.var_note, width=38).grid(row=1, column=1, sticky=tk.EW, padx=(8, 0), pady=4)
        basic.columnconfigure(1, weight=1)

        # Proxy settings
        pbox = ttk.LabelFrame(frm, text="独立代理 IP 配置（防关联核心）", padding=10)
        pbox.pack(fill=tk.X, pady=(0, 10))

        ttk.Checkbutton(
            pbox,
            text="启用独立代理（该实例全部流量走指定 IP）",
            variable=self.var_proxy_enabled,
            command=self._toggle_proxy_fields,
        ).grid(row=0, column=0, columnspan=4, sticky=tk.W, pady=(0, 8))

        ttk.Label(pbox, text="快捷粘贴:").grid(row=1, column=0, sticky=tk.W, pady=4)
        self.ent_quick = ttk.Entry(pbox, textvariable=self.var_quick, width=34)
        self.ent_quick.grid(row=1, column=1, columnspan=2, sticky=tk.EW, padx=(8, 6), pady=4)
        self.btn_parse = ttk.Button(pbox, text="自动解析", command=self._parse_quick)
        self.btn_parse.grid(row=1, column=3, sticky=tk.E, pady=4)

        ttk.Label(
            pbox,
            text="支持格式: socks5://user:pass@ip:port  |  http://ip:port  |  ip:port:user:pass",
            foreground="#666666",
            font=(UI_FONT, 8),
        ).grid(row=2, column=1, columnspan=3, sticky=tk.W, padx=(8, 0), pady=(0, 6))

        ttk.Label(pbox, text="代理协议:").grid(row=3, column=0, sticky=tk.W, pady=4)
        self.cmb_scheme = ttk.Combobox(
            pbox, textvariable=self.var_scheme, values=["socks5", "http", "https"], state="readonly", width=12
        )
        self.cmb_scheme.grid(row=3, column=1, sticky=tk.W, padx=(8, 0), pady=4)

        ttk.Label(pbox, text="端口:").grid(row=3, column=2, sticky=tk.E, padx=(10, 4), pady=4)
        self.ent_port = ttk.Entry(pbox, textvariable=self.var_port, width=10)
        self.ent_port.grid(row=3, column=3, sticky=tk.W, pady=4)

        ttk.Label(pbox, text="代理主机:").grid(row=4, column=0, sticky=tk.W, pady=4)
        self.ent_host = ttk.Entry(pbox, textvariable=self.var_host, width=38)
        self.ent_host.grid(row=4, column=1, columnspan=3, sticky=tk.EW, padx=(8, 0), pady=4)

        ttk.Label(pbox, text="用户名:").grid(row=5, column=0, sticky=tk.W, pady=4)
        self.ent_user = ttk.Entry(pbox, textvariable=self.var_user, width=16)
        self.ent_user.grid(row=5, column=1, sticky=tk.EW, padx=(8, 0), pady=4)

        ttk.Label(pbox, text="密码:").grid(row=5, column=2, sticky=tk.E, padx=(10, 4), pady=4)
        self.ent_pass = ttk.Entry(pbox, textvariable=self.var_pass, show="*", width=16)
        self.ent_pass.grid(row=5, column=3, sticky=tk.EW, pady=4)

        self.chk_quic = ttk.Checkbutton(
            pbox, text="阻断 QUIC (UDP 443) 强制走代理 TCP", variable=self.var_block_quic
        )
        self.chk_quic.grid(row=6, column=0, columnspan=4, sticky=tk.W, pady=(8, 2))

        self.chk_webrtc = ttk.Checkbutton(
            pbox, text="阻断 WebRTC 非代理 UDP 防止真实 IP 泄漏（同时自动阻断 IPv6 泄漏）", variable=self.var_block_webrtc
        )
        self.chk_webrtc.grid(row=7, column=0, columnspan=4, sticky=tk.W, pady=(0, 8))

        test_row = ttk.Frame(pbox)
        test_row.grid(row=8, column=0, columnspan=4, sticky=tk.EW, pady=(4, 0))
        self.btn_test = ttk.Button(test_row, text="🌐 检测代理连通性与出口 IP", command=self._test_proxy)
        self.btn_test.pack(side=tk.LEFT)
        ttk.Label(test_row, textvariable=self.var_test_status, foreground="#0066cc").pack(side=tk.LEFT, padx=(10, 0))

        pbox.columnconfigure(1, weight=1)
        pbox.columnconfigure(3, weight=1)

        # Bottom buttons
        btns = ttk.Frame(frm)
        btns.pack(fill=tk.X, pady=(6, 0))
        ok_text = "保存修改" if is_edit else "创建并安装实例"
        ttk.Button(btns, text=ok_text, command=self._on_ok).pack(side=tk.RIGHT, padx=(8, 0))
        ttk.Button(btns, text="取消", command=self.destroy).pack(side=tk.RIGHT)

        self._toggle_proxy_fields()
        self.update_idletasks()
        self._center_over_parent(parent)

    def _center_over_parent(self, parent: tk.Misc) -> None:
        px = parent.winfo_rootx() + (parent.winfo_width() - self.winfo_width()) // 2
        py = parent.winfo_rooty() + (parent.winfo_height() - self.winfo_height()) // 2
        self.geometry(f"+{max(40, px)}+{max(40, py)}")

    def _toggle_proxy_fields(self) -> None:
        state = "normal" if self.var_proxy_enabled.get() else "disabled"
        for w in (
            self.ent_quick,
            self.btn_parse,
            self.ent_host,
            self.ent_port,
            self.ent_user,
            self.ent_pass,
            self.chk_quic,
            self.chk_webrtc,
            self.btn_test,
        ):
            w.configure(state=state)
        self.cmb_scheme.configure(state="readonly" if self.var_proxy_enabled.get() else "disabled")

    def _parse_quick(self) -> None:
        raw = self.var_quick.get().strip()
        if not raw:
            return
        try:
            cfg = parse_proxy_string(raw, default_scheme=self.var_scheme.get() or "socks5")
            self.var_proxy_enabled.set(True)
            self.var_scheme.set(cfg.scheme)
            self.var_host.set(cfg.host)
            self.var_port.set(str(cfg.port))
            self.var_user.set(cfg.username)
            self.var_pass.set(cfg.password)
            self._toggle_proxy_fields()
            self.var_test_status.set("已解析，可点击检测")
        except Exception as exc:
            messagebox.showerror("解析失败", str(exc), parent=self)

    def _build_proxy_config(self) -> ProxyConfig:
        enabled = self.var_proxy_enabled.get()
        if not enabled:
            return ProxyConfig(enabled=False)
        host = self.var_host.get().strip()
        port_s = self.var_port.get().strip()
        if not host:
            raise ValueError("启用代理时，代理主机不能为空")
        if not port_s.isdigit() or not (1 <= int(port_s) <= 65535):
            raise ValueError("代理端口必须是 1-65535 的整数")
        return ProxyConfig(
            enabled=True,
            scheme=self.var_scheme.get().strip().lower() or "socks5",
            host=host,
            port=int(port_s),
            username=self.var_user.get().strip(),
            password=self.var_pass.get(),
            block_quic=self.var_block_quic.get(),
            block_webrtc_udp=self.var_block_webrtc.get(),
        )

    def _test_proxy(self) -> None:
        try:
            cfg = self._build_proxy_config()
        except Exception as exc:
            messagebox.showerror("配置错误", str(exc), parent=self)
            return

        self.var_test_status.set("检测中...")
        self.btn_test.configure(state="disabled")

        def worker() -> None:
            res = test_proxy_connectivity(cfg, timeout=10.0)
            self.after(0, lambda: self._on_test_done(res))

        threading.Thread(target=worker, daemon=True).start()

    def _on_test_done(self, res) -> None:
        if not self.winfo_exists():
            return
        self.btn_test.configure(state="normal")
        if res.ok:
            loc = f" ({res.location})" if res.location else ""
            self.var_test_status.set(f"可用! 出口 IP: {res.exit_ip}{loc} [{res.latency_ms}ms]")
        else:
            self.var_test_status.set(f"失败: {res.error}")

    def _on_ok(self) -> None:
        name = self.var_name.get().strip()
        if not name:
            messagebox.showerror("提示", "显示名称不能为空", parent=self)
            return
        try:
            proxy = self._build_proxy_config()
        except Exception as exc:
            messagebox.showerror("代理配置错误", str(exc), parent=self)
            return

        self.result = {
            "display_name": name,
            "account_note": self.var_note.get().strip(),
            "proxy": proxy,
        }
        self.destroy()


class MuseMultiApp(tk.Tk):
    """Main application window for MUSE Multi-Instance Manager."""

    def __init__(self) -> None:
        super().__init__()
        self.title(f"MUSE {platform_name()} 多开与独立 IP 防关联管理器 v{__version__}")
        self.geometry("1120x680")
        self.minsize(960, 560)

        self.store = ConfigStore()
        self._log_queue: queue.Queue[str] = queue.Queue()
        self.router = PlatformRouter(log=self.log)

        self._configure_style()
        self._build_ui()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        # Startup checks & auto-start WinDivert router
        self.after(100, self._startup_init)
        self.after(200, self._drain_logs)
        self.after(1500, self._periodic_refresh)

    def _configure_style(self) -> None:
        style = ttk.Style(self)
        preferred = ("vista", "clam", "default") if IS_WINDOWS else ("aqua", "clam", "default")
        for theme in preferred:
            if theme in style.theme_names():
                style.theme_use(theme)
                break
        style.configure(".", font=(UI_FONT, 9))
        style.configure("Treeview", rowheight=28, font=(UI_FONT, 9))
        style.configure("Treeview.Heading", font=(UI_FONT, 9, "bold"))
        style.configure("Title.TLabel", font=(UI_FONT, 13, "bold"))
        style.configure("StatusOk.TLabel", foreground="#0b7a3e", font=(UI_FONT, 9, "bold"))
        style.configure("StatusWarn.TLabel", foreground="#c45100", font=(UI_FONT, 9, "bold"))

    def _build_ui(self) -> None:
        # Header
        header = ttk.Frame(self, padding=(14, 12, 14, 8))
        header.pack(fill=tk.X)

        left = ttk.Frame(header)
        left.pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Label(left, text="MUSE 多开与独立 IP 防关联管理器", style="Title.TLabel").pack(anchor=tk.W)

        status_row = ttk.Frame(left)
        status_row.pack(anchor=tk.W, pady=(4, 0))
        self.lbl_source = ttk.Label(status_row, text="官方 MUSE: 检测中...")
        self.lbl_source.pack(side=tk.LEFT, padx=(0, 18))
        self.lbl_devmode = ttk.Label(status_row, text="开发者模式: 检测中...")
        self.lbl_devmode.pack(side=tk.LEFT, padx=(0, 18))
        self.lbl_router = ttk.Label(status_row, text="分流引擎: 未启动", style="StatusWarn.TLabel")
        self.lbl_router.pack(side=tk.LEFT)

        right = ttk.Frame(header)
        right.pack(side=tk.RIGHT)
        self.btn_router = ttk.Button(right, text="停止分流引擎", command=self._toggle_router)
        self.btn_router.pack(side=tk.RIGHT, padx=(6, 0))
        if IS_MACOS:
            self.btn_singbox = ttk.Button(right, text="⬇ 安装 sing-box 内核", command=self._on_install_singbox)
            self.btn_singbox.pack(side=tk.RIGHT, padx=(6, 0))
        ttk.Button(right, text="➕ 新建多开实例", command=self._on_create_instance).pack(side=tk.RIGHT)

        ttk.Separator(self, orient=tk.HORIZONTAL).pack(fill=tk.X)

        # Action toolbar
        bar = ttk.Frame(self, padding=(14, 8))
        bar.pack(fill=tk.X)
        ttk.Button(bar, text="▶ 启动选中", command=self._on_launch_selected).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(bar, text="⏹ 停止选中", command=self._on_stop_selected).pack(side=tk.LEFT, padx=(0, 12))
        ttk.Button(bar, text="▶▶ 启动全部", command=self._on_launch_all).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(bar, text="⏹⏹ 停止全部", command=self._on_stop_all).pack(side=tk.LEFT, padx=(0, 12))
        ttk.Button(bar, text="⚙ 编辑代理/备注", command=self._on_edit_selected).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(bar, text="🌐 检测出口IP", command=self._on_test_selected_proxy).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(bar, text="📁 打开数据目录", command=self._on_open_data_dir).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(bar, text="🗑 卸载实例", command=self._on_uninstall_selected).pack(side=tk.RIGHT)

        # Main table
        table_frame = ttk.Frame(self, padding=(14, 0, 14, 8))
        table_frame.pack(fill=tk.BOTH, expand=True)

        cols = ("id", "name", "note", "proxy", "exit_ip", "status", "traffic")
        self.tree = ttk.Treeview(table_frame, columns=cols, show="headings", selectmode="browse")
        headings = {
            "id": ("实例ID", 76),
            "name": ("显示名称", 130),
            "note": ("账号备注", 130),
            "proxy": ("绑定代理", 230),
            "exit_ip": ("检测出口 IP / 地区", 190),
            "status": ("运行状态", 110),
            "traffic": ("代理分流统计", 200),
        }
        for key, (label, width) in headings.items():
            self.tree.heading(key, text=label)
            self.tree.column(key, width=width, anchor=tk.W)

        yscroll = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=yscroll.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        yscroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.bind("<Double-1>", lambda _e: self._on_edit_selected())

        # Log panel
        log_frame = ttk.LabelFrame(self, text="运行与分流日志", padding=(8, 4))
        log_frame.pack(fill=tk.X, padx=14, pady=(0, 12))
        self.txt_log = tk.Text(
            log_frame,
            height=8,
            state="disabled",
            wrap=tk.WORD,
            font=(MONO_FONT, 9),
            bg="#1e1e1e",
            fg="#dcdcdc",
        )
        log_scroll = ttk.Scrollbar(log_frame, orient=tk.VERTICAL, command=self.txt_log.yview)
        self.txt_log.configure(yscrollcommand=log_scroll.set)
        self.txt_log.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        log_scroll.pack(side=tk.RIGHT, fill=tk.Y)

    def log(self, message: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        self._log_queue.put(f"[{ts}] {message}")

    def _drain_logs(self) -> None:
        try:
            while True:
                line = self._log_queue.get_nowait()
                self.txt_log.configure(state="normal")
                self.txt_log.insert(tk.END, line + "\n")
                self.txt_log.see(tk.END)
                self.txt_log.configure(state="disabled")
        except queue.Empty:
            pass
        if self.winfo_exists():
            self.after(200, self._drain_logs)

    def _startup_init(self) -> None:
        self._refresh_header_status()
        self._refresh_table()
        try:
            self.router.start(self.store.list_instances())
        except Exception as exc:
            self.log(f"分流引擎启动失败: {exc}")
        self._refresh_header_status()

    def _refresh_header_status(self) -> None:
        src = detect_source_muse()
        if src:
            self.lbl_source.configure(text=f"官方 MUSE: v{src.version} (已检测到)", style="StatusOk.TLabel")
        else:
            self.lbl_source.configure(text="官方 MUSE: 未检测到 (请先安装官方版)", style="StatusWarn.TLabel")

        env_text, env_ok = get_env_status_text()
        self.lbl_devmode.configure(text=env_text, style="StatusOk.TLabel" if env_ok else "StatusWarn.TLabel")

        router_text, router_ok = get_router_status_text(self.router)
        self.lbl_router.configure(text=router_text, style="StatusOk.TLabel" if router_ok else "StatusWarn.TLabel")
        self.btn_router.configure(text="停止分流引擎" if router_ok else "启动分流引擎")

    def _periodic_refresh(self) -> None:
        if not self.winfo_exists():
            return
        self._refresh_table()
        self.after(1500, self._periodic_refresh)

    def _refresh_table(self) -> None:
        selected = self._get_selected_id()
        instances = self.store.list_instances()
        existing_ids = set(self.tree.get_children())
        target_ids = [i.instance_id for i in instances]

        for iid in existing_ids - set(target_ids):
            self.tree.delete(iid)

        for inst in instances:
            pids = self.router.get_instance_pids(inst.instance_id)
            status_text = f"运行中 ({len(pids)}进程)" if pids else "已停止"
            exit_ip = inst.last_exit_ip
            if exit_ip and inst.last_exit_location:
                exit_ip = f"{exit_ip} ({inst.last_exit_location})"
            elif not exit_ip:
                exit_ip = "未检测"

            st = self.router.proxy_manager.stats.get(inst.instance_id)
            if not inst.proxy.is_valid():
                traffic_text = "直连模式"
            elif st and st.total_connections > 0:
                traffic_text = (
                    f"{st.total_connections}连接 | ↑{_fmt_bytes(st.bytes_sent)} ↓{_fmt_bytes(st.bytes_recv)}"
                )
            else:
                traffic_text = f"就绪 (:{inst.local_tproxy_port})"

            values = (
                inst.instance_id,
                inst.display_name,
                inst.account_note or "-",
                inst.proxy.display_url(mask_password=True),
                exit_ip,
                status_text,
                traffic_text,
            )
            if inst.instance_id in existing_ids:
                self.tree.item(inst.instance_id, values=values)
            else:
                self.tree.insert("", tk.END, iid=inst.instance_id, values=values)

        if selected and self.tree.exists(selected):
            self.tree.selection_set(selected)

    def _get_selected_id(self) -> Optional[str]:
        sel = self.tree.selection()
        return sel[0] if sel else None

    def _get_selected_instance(self) -> Optional[MuseInstance]:
        iid = self._get_selected_id()
        if not iid:
            messagebox.showinfo("提示", "请先在列表中选择一个 MUSE 实例。", parent=self)
            return None
        return self.store.get(iid)

    def _toggle_router(self) -> None:
        if self.router.is_running:
            self.router.stop()
        else:
            try:
                self.router.start(self.store.list_instances())
            except Exception as exc:
                messagebox.showerror("启动失败", str(exc), parent=self)
        self._refresh_header_status()

    def _on_create_instance(self) -> None:
        iid = self.store.next_instance_id()
        num = iid.replace("Clone", "")
        dlg = InstanceDialog(
            self,
            title="新建 MUSE 多开实例",
            instance_id=iid,
            default_name=f"Muse #{num}",
            is_edit=False,
        )
        self.wait_window(dlg)
        if not dlg.result:
            return

        inst = MuseInstance(
            instance_id=iid,
            display_name=dlg.result["display_name"],
            account_note=dlg.result["account_note"],
            local_tproxy_port=self.store.allocate_local_port(),
            proxy=dlg.result["proxy"],
        )

        self.log(f"开始克隆并安装实例 {iid} ({inst.display_name})...")

        def worker() -> None:
            try:
                clone_and_install_instance(inst, log=self.log)
                self.store.upsert(inst)
                self.router.sync_instances(self.store.list_instances())
                self.after(0, self._refresh_header_status)
                self.after(0, self._refresh_table)
                self.log(f"实例 {iid} 已就绪！可点击“启动选中”登录新账号。")
            except Exception as exc:
                self.log(f"创建实例 {iid} 失败: {exc}")
                self.after(0, lambda e=exc: messagebox.showerror("创建失败", str(e), parent=self))

        threading.Thread(target=worker, daemon=True).start()

    def _on_edit_selected(self) -> None:
        inst = self._get_selected_instance()
        if not inst:
            return
        dlg = InstanceDialog(
            self,
            title=f"编辑实例 - {inst.instance_id}",
            instance_id=inst.instance_id,
            default_name=inst.display_name,
            account_note=inst.account_note,
            proxy=inst.proxy,
            is_edit=True,
        )
        self.wait_window(dlg)
        if not dlg.result:
            return

        old_name = inst.display_name
        inst.display_name = dlg.result["display_name"]
        inst.account_note = dlg.result["account_note"]
        inst.proxy = dlg.result["proxy"]
        self.store.upsert(inst)
        self.router.sync_instances(self.store.list_instances())
        self.log(f"已更新实例 {inst.instance_id} 配置 -> {inst.proxy.display_url()}")

        if old_name != inst.display_name:
            threading.Thread(
                target=lambda: update_instance_display_name(inst, inst.display_name, log=self.log),
                daemon=True,
            ).start()
        self._refresh_table()

    def _on_launch_selected(self) -> None:
        inst = self._get_selected_instance()
        if not inst:
            return
        self._launch_one(inst)

    def _launch_one(self, inst: MuseInstance) -> None:
        if inst.proxy.is_valid() and not self.router.is_running:
            try:
                self.router.start(self.store.list_instances())
                self._refresh_header_status()
            except Exception as exc:
                messagebox.showerror("分流引擎未运行", f"无法启动 WinDivert 分流引擎: {exc}", parent=self)
                return
        try:
            self.router.sync_instances(self.store.list_instances())
            launch_instance(inst)
            self.log(f"已启动 {inst.instance_id} ({inst.display_name}) -> {inst.proxy.display_url()}")
        except Exception as exc:
            self.log(f"启动 {inst.instance_id} 失败: {exc}")
            messagebox.showerror("启动失败", str(exc), parent=self)

    def _on_stop_selected(self) -> None:
        inst = self._get_selected_instance()
        if not inst:
            return
        cnt = stop_instance(inst)
        self.log(f"已停止 {inst.instance_id} (终止 {cnt} 个进程)")
        self._refresh_table()

    def _on_launch_all(self) -> None:
        for inst in self.store.list_instances():
            self._launch_one(inst)
            time.sleep(0.3)

    def _on_stop_all(self) -> None:
        for inst in self.store.list_instances():
            stop_instance(inst)
        self.log("已停止全部 MUSE 克隆实例")
        self._refresh_table()

    def _on_test_selected_proxy(self) -> None:
        inst = self._get_selected_instance()
        if not inst:
            return
        self.log(f"正在检测 {inst.instance_id} 的出口 IP ({inst.proxy.display_url()})...")

        def worker() -> None:
            res = test_proxy_connectivity(inst.proxy, timeout=10.0)
            if res.ok:
                inst.last_exit_ip = res.exit_ip
                inst.last_exit_location = res.location
                self.store.upsert(inst)
                self.log(f"[{inst.instance_id}] 检测成功: 出口 IP = {res.exit_ip} ({res.location}) 延迟 {res.latency_ms}ms")
            else:
                self.log(f"[{inst.instance_id}] 代理检测失败: {res.error}")
            self.after(0, self._refresh_table)

        threading.Thread(target=worker, daemon=True).start()

    def _on_install_singbox(self) -> None:
        if not IS_MACOS:
            return
        self.btn_singbox.configure(state="disabled")
        self.log("开始下载官方 macOS sing-box 内核...")

        def worker() -> None:
            try:
                install_macos_singbox(log=self.log)
                self.router.sync_instances(self.store.list_instances())
                self.after(0, self._refresh_header_status)
                self.after(0, lambda: messagebox.showinfo("安装完成", "sing-box 内核已安装就绪！", parent=self))
            except Exception as exc:
                self.log(f"sing-box 安装失败: {exc}")
                self.after(0, lambda e=exc: messagebox.showerror("安装失败", str(e), parent=self))
            finally:
                self.after(0, lambda: self.btn_singbox.configure(state="normal"))

        threading.Thread(target=worker, daemon=True).start()

    def _on_open_data_dir(self) -> None:
        inst = self._get_selected_instance()
        if not inst:
            return
        p = get_instance_local_state_dir(inst)
        if p and p.exists():
            open_folder_in_file_manager(p)
        else:
            messagebox.showinfo(
                "提示",
                "数据目录尚未生成（请先至少启动一次该实例，系统会自动创建隔离数据目录）。",
                parent=self,
            )

    def _on_uninstall_selected(self) -> None:
        inst = self._get_selected_instance()
        if not inst:
            return
        ok = messagebox.askyesno(
            "确认卸载",
            f"确定要卸载实例 {inst.instance_id} ({inst.display_name}) 吗？\n\n"
            "这将移除该克隆客户端并删除其安装目录与隔离账号数据。",
            parent=self,
        )
        if not ok:
            return

        def worker() -> None:
            uninstall_instance(inst, remove_files=True, log=self.log)
            self.store.remove(inst.instance_id)
            self.router.sync_instances(self.store.list_instances())
            self.after(0, self._refresh_table)

        threading.Thread(target=worker, daemon=True).start()

    def _on_close(self) -> None:
        if self.router.is_running:
            running_any = any(self.router.get_instance_pids(i.instance_id) for i in self.store.list_instances())
            if running_any:
                ok = messagebox.askyesno(
                    "退出确认",
                    "仍有 MUSE 克隆实例正在运行。\n关闭本管理器会停止独立代理分流（运行中的实例将失去独立 IP 代理）。\n\n确定要退出吗？",
                    parent=self,
                )
                if not ok:
                    return
            self.router.stop()
        self.destroy()
