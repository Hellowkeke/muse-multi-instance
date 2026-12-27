"""WinDivert 2.2 per-process-tree transparent proxy router for MUSE multi-instance.

How it works:
1. Process tree tracker maps every MUSE clone's PIDs (Muse.Root.exe + all child/grandchild
   msedgewebview2.exe, Muse.FileWorker.exe, Muse.ChromeHost.exe) -> instance_id.
2. WINDIVERT_LAYER_FLOW captures outbound TCP/UDP flow creation with kernel ProcessId,
   recording (local_ip, local_port, proto) -> instance_id in O(1).
3. WINDIVERT_LAYER_NETWORK intercepts:
   - Outbound IPv4 TCP from tracked proxied MUSE PIDs -> rewrites DstAddr=SrcAddr,
     DstPort=instance.local_tproxy_port, Outbound=0 (inbound delivery to local proxy).
   - Return IPv4 TCP from local proxy (SrcPort in [28100..28900]) -> rewrites
     SrcAddr=orig_dst_ip, SrcPort=orig_dst_port, Outbound=0 (inbound delivery to MUSE).
   - Outbound IPv6 (non-loopback) from tracked proxied MUSE PIDs -> DROPPED (no IPv6 leak).
   - Outbound UDP 443 (QUIC) and non-53 UDP (WebRTC) from tracked proxied MUSE PIDs ->
     DROPPED when configured (forces WebView2 fallback to proxied TCP, prevents WebRTC leak).
"""

from __future__ import annotations

import ctypes
import ipaddress
import os
import shutil
import socket
import struct
import tempfile
import threading
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Callable, Dict, Optional, Set, Tuple

import psutil

from .config import (
    LOCAL_TPROXY_PORT_END,
    LOCAL_TPROXY_PORT_START,
    MuseInstance,
    WINDIVERT_DIR,
)
from .proxy_server import NatEntry, NatTable, TransparentProxyManager

# WinDivert 2.2 constants
WINDIVERT_LAYER_NETWORK = 0
WINDIVERT_LAYER_SOCKET = 3
WINDIVERT_FLAG_SNIFF = 1
WINDIVERT_FLAG_RECV_ONLY = 4
WINDIVERT_EVENT_SOCKET_BIND = 3
WINDIVERT_EVENT_SOCKET_CONNECT = 4
WINDIVERT_EVENT_SOCKET_CLOSE = 7
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


class WINDIVERT_DATA_NETWORK(ctypes.Structure):
    _fields_ = [
        ("IfIdx", ctypes.c_uint32),
        ("SubIfIdx", ctypes.c_uint32),
    ]


class WINDIVERT_DATA_FLOW(ctypes.Structure):
    _fields_ = [
        ("EndpointId", ctypes.c_uint64),
        ("ParentEndpointId", ctypes.c_uint64),
        ("ProcessId", ctypes.c_uint32),
        ("LocalAddr", ctypes.c_uint32 * 4),
        ("RemoteAddr", ctypes.c_uint32 * 4),
        ("LocalPort", ctypes.c_uint16),
        ("RemotePort", ctypes.c_uint16),
        ("Protocol", ctypes.c_uint8),
    ]


class _WINDIVERT_UNION(ctypes.Union):
    _fields_ = [
        ("Network", WINDIVERT_DATA_NETWORK),
        ("Flow", WINDIVERT_DATA_FLOW),
        ("Reserved3", ctypes.c_uint8 * 64),
    ]


class WINDIVERT_ADDRESS(ctypes.Structure):
    _fields_ = [
        ("Timestamp", ctypes.c_int64),
        ("Layer", ctypes.c_uint32, 8),
        ("Event", ctypes.c_uint32, 8),
        ("Sniffed", ctypes.c_uint32, 1),
        ("Outbound", ctypes.c_uint32, 1),
        ("Loopback", ctypes.c_uint32, 1),
        ("Impostor", ctypes.c_uint32, 1),
        ("IPv6", ctypes.c_uint32, 1),
        ("IPChecksum", ctypes.c_uint32, 1),
        ("TCPChecksum", ctypes.c_uint32, 1),
        ("UDPChecksum", ctypes.c_uint32, 1),
        ("Reserved1", ctypes.c_uint32, 8),
        ("Reserved2", ctypes.c_uint32),
        ("u", _WINDIVERT_UNION),
    ]


assert ctypes.sizeof(WINDIVERT_ADDRESS) == 80, f"Unexpected WINDIVERT_ADDRESS size: {ctypes.sizeof(WINDIVERT_ADDRESS)}"


def _is_loopback_or_linklocal_ipv4(ip_bytes: bytes) -> bool:
    first = ip_bytes[0]
    if first == 127 or first == 0:
        return True
    if first == 169 and ip_bytes[1] == 254:
        return True
    if first >= 224:  # multicast / broadcast
        return True
    return False


class WinDivertRouter:
    """Coordinates WinDivert FLOW + NETWORK layers and per-instance transparent proxies."""

    def __init__(self, log: Callable[[str], None] = lambda msg: None) -> None:
        self.log = log
        self.nat_table = NatTable()
        self.proxy_manager = TransparentProxyManager(self.nat_table, log=log)

        self._wd: Optional[ctypes.WinDLL] = None
        self._h_flow = INVALID_HANDLE_VALUE
        self._h_net = INVALID_HANDLE_VALUE
        self._running = False
        self._lock = threading.Lock()

        # Instance registry
        self._instances: Dict[str, MuseInstance] = {}
        self._install_dirs: Dict[str, str] = {}  # instance_id -> normcase abs install dir
        self._pfn_map: Dict[str, str] = {}  # instance_id -> lower package_family_name
        self._upstream_bypass: Dict[str, Set[Tuple[str, int]]] = {}  # resolved upstream proxy IP:port

        # Live PID & Flow tracking
        self._pid_to_inst: Dict[int, str] = {}
        self._pid_negative_cache: Dict[int, float] = {}
        # (local_ip_bytes_4, local_port_int, proto_int) -> instance_id
        self._flow_map: Dict[Tuple[bytes, int, int], str] = {}
        # IPv6 flow tracking: (local_ip_bytes_16, local_port_int, proto_int) -> instance_id
        self._flow_map6: Dict[Tuple[bytes, int, int], str] = {}

        self._threads: list[threading.Thread] = []

    @property
    def is_running(self) -> bool:
        return self._running

    def _ensure_windivert_files(self) -> None:
        dll_path = WINDIVERT_DIR / "WinDivert.dll"
        sys_path = WINDIVERT_DIR / "WinDivert64.sys"
        if dll_path.exists() and sys_path.exists():
            return
        url = "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip"
        self.log("首次运行：正在自动下载官方 WinDivert 2.2.2 (x64) 驱动...")
        WINDIVERT_DIR.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory() as td:
            zip_path = Path(td) / "WinDivert-2.2.2-A.zip"
            req = urllib.request.Request(url, headers={"User-Agent": "MuseMultiManager/1.0"})
            with urllib.request.urlopen(req, timeout=60) as r, zip_path.open("wb") as out:
                shutil.copyfileobj(r, out)
            with zipfile.ZipFile(zip_path, "r") as zf:
                for member in zf.namelist():
                    lower = member.replace("\\", "/").lower()
                    if lower.endswith("x64/windivert.dll"):
                        with zf.open(member) as src, dll_path.open("wb") as dst:
                            shutil.copyfileobj(src, dst)
                    elif lower.endswith("x64/windivert64.sys"):
                        with zf.open(member) as src, sys_path.open("wb") as dst:
                            shutil.copyfileobj(src, dst)
        if not (dll_path.exists() and sys_path.exists()):
            raise FileNotFoundError(f"自动下载 WinDivert 失败，请手动解压至: {WINDIVERT_DIR}")
        self.log("WinDivert 2.2.2 驱动已准备就绪")

    def _load_dll(self) -> ctypes.WinDLL:
        if self._wd is not None:
            return self._wd
        self._ensure_windivert_files()
        dll_path = WINDIVERT_DIR / "WinDivert.dll"
        if not dll_path.exists():
            raise FileNotFoundError(f"缺少 WinDivert 驱动文件: {dll_path}")
        wd = ctypes.WinDLL(str(dll_path), use_last_error=True)
        wd.WinDivertOpen.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int16, ctypes.c_uint64]
        wd.WinDivertOpen.restype = ctypes.c_void_p
        wd.WinDivertRecv.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.POINTER(ctypes.c_uint),
            ctypes.POINTER(WINDIVERT_ADDRESS),
        ]
        wd.WinDivertRecv.restype = ctypes.c_bool
        wd.WinDivertSend.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.POINTER(ctypes.c_uint),
            ctypes.POINTER(WINDIVERT_ADDRESS),
        ]
        wd.WinDivertSend.restype = ctypes.c_bool
        wd.WinDivertClose.argtypes = [ctypes.c_void_p]
        wd.WinDivertClose.restype = ctypes.c_bool
        wd.WinDivertShutdown.argtypes = [ctypes.c_void_p, ctypes.c_int]
        wd.WinDivertShutdown.restype = ctypes.c_bool
        wd.WinDivertHelperCalcChecksums.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.POINTER(WINDIVERT_ADDRESS),
            ctypes.c_uint64,
        ]
        wd.WinDivertHelperCalcChecksums.restype = ctypes.c_bool
        self._wd = wd
        return wd

    def sync_instances(self, instances: list[MuseInstance]) -> None:
        """Update tracked instances and their local transparent proxy servers."""
        new_ids = {i.instance_id for i in instances}
        with self._lock:
            old_ids = set(self._instances.keys())
            for removed in old_ids - new_ids:
                self._instances.pop(removed, None)
                self._install_dirs.pop(removed, None)
                self._pfn_map.pop(removed, None)
                self._upstream_bypass.pop(removed, None)

            for inst in instances:
                self._instances[inst.instance_id] = inst
                if inst.install_dir:
                    self._install_dirs[inst.instance_id] = os.path.normcase(os.path.abspath(inst.install_dir))
                if inst.package_family_name:
                    self._pfn_map[inst.instance_id] = inst.package_family_name.lower()
                # Resolve upstream proxy host IPs so we never loop-redirect proxy traffic
                bypass_set: Set[Tuple[str, int]] = set()
                if inst.proxy.is_valid():
                    try:
                        infos = socket.getaddrinfo(inst.proxy.host, int(inst.proxy.port), socket.AF_INET)
                        for info in infos:
                            bypass_set.add((info[4][0], int(inst.proxy.port)))
                    except OSError:
                        pass
                self._upstream_bypass[inst.instance_id] = bypass_set

        if self._running:
            for removed in old_ids - new_ids:
                self.proxy_manager.remove_instance(removed)
            for inst in instances:
                if inst.local_tproxy_port:
                    self.proxy_manager.configure_instance(inst.instance_id, inst.local_tproxy_port, inst.proxy)

    def start(self, instances: list[MuseInstance]) -> None:
        """Start WinDivert driver handles and local transparent proxies."""
        if self._running:
            self.sync_instances(instances)
            return

        wd = self._load_dll()
        self.proxy_manager.start()
        self._running = True
        self.sync_instances(instances)

        # Open SOCKET handle (fires BEFORE SYN/UDP packet is sent, with exact kernel ProcessId)
        h_flow = wd.WinDivertOpen(
            b"tcp or udp",
            WINDIVERT_LAYER_SOCKET,
            0,
            WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY,
        )
        if h_flow == INVALID_HANDLE_VALUE:
            err = ctypes.get_last_error()
            self._running = False
            raise RuntimeError(f"无法打开 WinDivert SOCKET 层 (错误码 {err})，请确认以管理员权限运行。")

        # Open NETWORK handle (captures outbound IPv4 TCP/UDP, outbound IPv6, and local proxy return TCP)
        net_filter = (
            f"(outbound and ((ip and (tcp or udp)) or ipv6)) "
            f"or (ip and tcp and tcp.SrcPort >= {LOCAL_TPROXY_PORT_START} and tcp.SrcPort <= {LOCAL_TPROXY_PORT_END})"
        ).encode("ascii")
        h_net = wd.WinDivertOpen(net_filter, WINDIVERT_LAYER_NETWORK, 0, 0)
        if h_net == INVALID_HANDLE_VALUE:
            err = ctypes.get_last_error()
            wd.WinDivertClose(h_flow)
            self._running = False
            raise RuntimeError(f"无法打开 WinDivert NETWORK 层 (错误码 {err})，请确认以管理员权限运行。")

        self._h_flow = h_flow
        self._h_net = h_net

        self._refresh_process_tree()

        self._threads = [
            threading.Thread(target=self._proc_poll_loop, name="MuseProcWatcher", daemon=True),
            threading.Thread(target=self._flow_loop, name="MuseFlowLoop", daemon=True),
            threading.Thread(target=self._network_loop, name="MuseNetLoop", daemon=True),
        ]
        for t in self._threads:
            t.start()

        self.log("WinDivert 进程树透明代理分流引擎已启动")

    def stop(self) -> None:
        if not self._running:
            return
        self._running = False
        wd = self._wd
        for h in (self._h_net, self._h_flow):
            if wd and h != INVALID_HANDLE_VALUE:
                try:
                    wd.WinDivertShutdown(h, 3)  # WINDIVERT_SHUTDOWN_BOTH
                except Exception:
                    pass
                try:
                    wd.WinDivertClose(h)
                except Exception:
                    pass
        self._h_net = INVALID_HANDLE_VALUE
        self._h_flow = INVALID_HANDLE_VALUE

        for t in self._threads:
            t.join(timeout=2.0)
        self._threads.clear()
        self.proxy_manager.stop()
        self.log("WinDivert 分流引擎已停止")

    def get_instance_pids(self, instance_id: str) -> list[int]:
        with self._lock:
            return sorted([pid for pid, iid in self._pid_to_inst.items() if iid == instance_id])

    def _classify_pid_instant(self, pid: int) -> Optional[str]:
        """Fast on-demand classification for a PID seen in WinDivert FLOW layer."""
        if pid <= 4 or pid == os.getpid():
            return None
        with self._lock:
            if pid in self._pid_to_inst:
                return self._pid_to_inst[pid]
            neg_ts = self._pid_negative_cache.get(pid)
            if neg_ts is not None and (time.monotonic() - neg_ts) < 3.0:
                return None
            install_dirs = dict(self._install_dirs)
            pfn_map = dict(self._pfn_map)

        try:
            proc = psutil.Process(pid)
            # Check self and parent chain up to 4 levels
            curr: Optional[psutil.Process] = proc
            visited = []
            matched: Optional[str] = None
            for _ in range(5):
                if curr is None or curr.pid <= 4:
                    break
                visited.append(curr.pid)
                with self._lock:
                    if curr.pid in self._pid_to_inst:
                        matched = self._pid_to_inst[curr.pid]
                        break
                try:
                    exe = os.path.normcase(curr.exe() or "")
                except (psutil.AccessDenied, psutil.NoSuchProcess):
                    exe = ""
                for iid, idir in install_dirs.items():
                    if idir and exe.startswith(idir):
                        matched = iid
                        break
                if matched:
                    break
                try:
                    cmdline = " ".join(curr.cmdline() or []).lower()
                except (psutil.AccessDenied, psutil.NoSuchProcess):
                    cmdline = ""
                if cmdline:
                    for iid, pfn in pfn_map.items():
                        if pfn and pfn in cmdline:
                            matched = iid
                            break
                if matched:
                    break
                curr = curr.parent()

            with self._lock:
                if matched:
                    for vpid in visited:
                        self._pid_to_inst[vpid] = matched
                    return matched
                self._pid_negative_cache[pid] = time.monotonic()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        return None

    def _refresh_process_tree(self) -> None:
        with self._lock:
            install_dirs = dict(self._install_dirs)
            pfn_map = dict(self._pfn_map)

        if not install_dirs and not pfn_map:
            return

        new_map: Dict[int, str] = {}
        all_procs = []
        for proc in psutil.process_iter(["pid", "ppid", "exe", "cmdline"]):
            try:
                info = proc.info
                all_procs.append(info)
                exe = os.path.normcase(info.get("exe") or "")
                matched = None
                for iid, idir in install_dirs.items():
                    if idir and exe.startswith(idir):
                        matched = iid
                        break
                if not matched and pfn_map:
                    cmdline = " ".join(info.get("cmdline") or []).lower()
                    if cmdline:
                        for iid, pfn in pfn_map.items():
                            if pfn and pfn in cmdline:
                                matched = iid
                                break
                if matched:
                    new_map[info["pid"]] = matched
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        # Propagate to all descendant processes
        changed = True
        while changed:
            changed = False
            for info in all_procs:
                pid = info["pid"]
                ppid = info["ppid"]
                if pid not in new_map and ppid in new_map:
                    new_map[pid] = new_map[ppid]
                    changed = True

        with self._lock:
            self._pid_to_inst = new_map

    def _proc_poll_loop(self) -> None:
        last_cleanup = time.monotonic()
        while self._running:
            try:
                self._refresh_process_tree()
                now = time.monotonic()
                if now - last_cleanup > 60.0:
                    self.nat_table.cleanup_stale()
                    with self._lock:
                        self._pid_negative_cache = {
                            k: v for k, v in self._pid_negative_cache.items() if now - v < 10.0
                        }
                    last_cleanup = now
            except Exception:
                pass
            time.sleep(0.5)

    def _flow_loop(self) -> None:
        wd = self._wd
        assert wd is not None
        addr = WINDIVERT_ADDRESS()
        recv_len = ctypes.c_uint(0)

        while self._running:
            ok = wd.WinDivertRecv(self._h_flow, None, 0, ctypes.byref(recv_len), ctypes.byref(addr))
            if not ok:
                if not self._running:
                    break
                continue

            flow = addr.u.Flow
            pid = int(flow.ProcessId)
            proto = int(flow.Protocol)
            local_port = int(flow.LocalPort)

            if addr.Event in (WINDIVERT_EVENT_SOCKET_CONNECT, WINDIVERT_EVENT_SOCKET_BIND):
                iid = self._classify_pid_instant(pid)
                if not iid:
                    continue
                if addr.IPv6:
                    ip6_b = struct.pack("!4I", flow.LocalAddr[3], flow.LocalAddr[2], flow.LocalAddr[1], flow.LocalAddr[0])
                    self._flow_map6[(ip6_b, local_port, proto)] = iid
                    if ip6_b == b"\x00" * 16:
                        self._flow_map6[(b"", local_port, proto)] = iid
                else:
                    ip4_b = struct.pack("!I", flow.LocalAddr[0])
                    self._flow_map[(ip4_b, local_port, proto)] = iid
                    if ip4_b == b"\x00\x00\x00\x00":
                        self._flow_map[(b"", local_port, proto)] = iid

            elif addr.Event == WINDIVERT_EVENT_SOCKET_CLOSE:
                if addr.IPv6:
                    ip6_b = struct.pack("!4I", flow.LocalAddr[3], flow.LocalAddr[2], flow.LocalAddr[1], flow.LocalAddr[0])
                    self._flow_map6.pop((ip6_b, local_port, proto), None)
                    self._flow_map6.pop((b"", local_port, proto), None)
                else:
                    ip4_b = struct.pack("!I", flow.LocalAddr[0])
                    self._flow_map.pop((ip4_b, local_port, proto), None)
                    self._flow_map.pop((b"", local_port, proto), None)

    def _network_loop(self) -> None:
        wd = self._wd
        assert wd is not None
        buf = (ctypes.c_ubyte * 65536)()
        addr = WINDIVERT_ADDRESS()
        recv_len = ctypes.c_uint(0)
        send_len = ctypes.c_uint(0)

        while self._running:
            ok = wd.WinDivertRecv(
                self._h_net,
                ctypes.byref(buf),
                65536,
                ctypes.byref(recv_len),
                ctypes.byref(addr),
            )
            if not ok:
                if not self._running:
                    break
                continue

            plen = recv_len.value
            if plen < 20:
                wd.WinDivertSend(self._h_net, ctypes.byref(buf), plen, ctypes.byref(send_len), ctypes.byref(addr))
                continue

            raw = bytearray(buf[:plen])
            ver = raw[0] >> 4

            # ---- IPv6 leak guard for tracked proxied MUSE instances ----
            if ver == 6 and plen >= 48 and addr.Outbound:
                next_hdr = raw[6]
                src_ip6 = bytes(raw[8:24])
                dst_ip6 = bytes(raw[24:40])
                if next_hdr in (6, 17) and dst_ip6 != b"\x00" * 15 + b"\x01":
                    src_port = (raw[40] << 8) | raw[41]
                    iid = self._flow_map6.get((src_ip6, src_port, next_hdr)) or self._flow_map6.get(
                        (b"", src_port, next_hdr)
                    )
                    if iid:
                        inst = self._instances.get(iid)
                        if inst and inst.proxy.is_valid():
                            # Drop IPv6 outbound so WebView2/Muse uses IPv4 through proxy
                            continue
                wd.WinDivertSend(self._h_net, ctypes.byref(buf), plen, ctypes.byref(send_len), ctypes.byref(addr))
                continue

            # ---- IPv4 handling ----
            if ver != 4:
                wd.WinDivertSend(self._h_net, ctypes.byref(buf), plen, ctypes.byref(send_len), ctypes.byref(addr))
                continue

            ihl = (raw[0] & 0x0F) * 4
            if plen < ihl + 8:
                wd.WinDivertSend(self._h_net, ctypes.byref(buf), plen, ctypes.byref(send_len), ctypes.byref(addr))
                continue

            proto = raw[9]
            src_ip_b = bytes(raw[12:16])
            dst_ip_b = bytes(raw[16:20])
            src_port = (raw[ihl] << 8) | raw[ihl + 1]
            dst_port = (raw[ihl + 2] << 8) | raw[ihl + 3]

            # Case 1: Return TCP packet from our local transparent proxy server -> rewrite back to MUSE
            if proto == 6 and LOCAL_TPROXY_PORT_START <= src_port <= LOCAL_TPROXY_PORT_END:
                dst_ip_str = socket.inet_ntoa(dst_ip_b)
                nat = self.nat_table.get(dst_ip_str, dst_port)
                if nat is not None and nat.tproxy_port == src_port:
                    orig_ip_b = socket.inet_aton(nat.orig_dst_ip)
                    raw[12:16] = orig_ip_b
                    raw[ihl] = (nat.orig_dst_port >> 8) & 0xFF
                    raw[ihl + 1] = nat.orig_dst_port & 0xFF
                    addr.Outbound = 0
                    addr.Impostor = 1
                    out_buf = (ctypes.c_ubyte * plen).from_buffer(raw)
                    wd.WinDivertHelperCalcChecksums(ctypes.byref(out_buf), plen, ctypes.byref(addr), 0)
                    wd.WinDivertSend(self._h_net, ctypes.byref(out_buf), plen, ctypes.byref(send_len), ctypes.byref(addr))
                    continue

            # Case 2: Outbound packet from a tracked proxied MUSE instance
            if addr.Outbound and proto in (6, 17) and not _is_loopback_or_linklocal_ipv4(dst_ip_b):
                iid = self._flow_map.get((src_ip_b, src_port, proto)) or self._flow_map.get((b"", src_port, proto))
                if iid is not None:
                    inst = self._instances.get(iid)
                    if inst and inst.proxy.is_valid() and inst.local_tproxy_port:
                        # UDP leak protection (QUIC UDP 443 & WebRTC non-53 UDP)
                        if proto == 17:
                            if dst_port == 443 and inst.proxy.block_quic:
                                continue  # Drop QUIC -> force TCP 443 through proxy
                            if dst_port != 53 and dst_port != 443 and inst.proxy.block_webrtc_udp:
                                continue  # Drop WebRTC/STUN UDP -> prevent real-IP leak
                        # TCP transparent NAT redirect to instance's local proxy port
                        elif proto == 6 and plen >= ihl + 20:
                            dst_ip_str = socket.inet_ntoa(dst_ip_b)
                            # Never redirect connections to the upstream proxy itself
                            if (dst_ip_str, dst_port) not in self._upstream_bypass.get(iid, ()):
                                src_ip_str = socket.inet_ntoa(src_ip_b)
                                tport = inst.local_tproxy_port
                                self.nat_table.put(
                                    src_ip_str,
                                    src_port,
                                    NatEntry(
                                        orig_dst_ip=dst_ip_str,
                                        orig_dst_port=dst_port,
                                        instance_id=iid,
                                        tproxy_port=tport,
                                        created_at=time.monotonic(),
                                    ),
                                )
                                # Rewrite DstAddr = SrcAddr, DstPort = tport, Outbound = 0 (inbound)
                                raw[16:20] = src_ip_b
                                raw[ihl + 2] = (tport >> 8) & 0xFF
                                raw[ihl + 3] = tport & 0xFF
                                addr.Outbound = 0
                                addr.Impostor = 1
                                out_buf = (ctypes.c_ubyte * plen).from_buffer(raw)
                                wd.WinDivertHelperCalcChecksums(ctypes.byref(out_buf), plen, ctypes.byref(addr), 0)
                                wd.WinDivertSend(
                                    self._h_net, ctypes.byref(out_buf), plen, ctypes.byref(send_len), ctypes.byref(addr)
                                )
                                continue

            # Default: re-inject untouched
            wd.WinDivertSend(self._h_net, ctypes.byref(buf), plen, ctypes.byref(send_len), ctypes.byref(addr))
