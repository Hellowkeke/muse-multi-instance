"""macOS per-instance IP router: Local HTTP/CONNECT Proxy Bridge + sing-box TUN per-process routing.

Layer 1 (Always active, zero external deps):
  Runs a dedicated local auth-free HTTP/CONNECT proxy on 127.0.0.1:<inst.local_tproxy_port>
  for each MUSE clone and forwards upstream to its configured SOCKS5/HTTP/HTTPS proxy
  (with username/password auth). Used by env vars (HTTP_PROXY/HTTPS_PROXY/ALL_PROXY).

Layer 2 (Kernel-level full-traffic isolation via sing-box TUN, when sing-box + root available):
  Generates data/singbox_macos.json with per-clone `process_path_regex` rules matching
  each cloned `.app` bundle path, routing 100% of that clone's traffic to its assigned
  upstream proxy and blocking QUIC (UDP 443) & WebRTC non-DNS UDP leaks, while leaving
  all other macOS apps on `direct`.
"""

from __future__ import annotations

import asyncio
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import threading
import urllib.request
from pathlib import Path
from typing import Callable, Dict, List, Optional
from urllib.parse import urlparse

from .config import DATA_DIR, MuseInstance, ProxyConfig, SINGBOX_DIR
from .macos_cloner import find_instance_pids
from .proxy_server import InstanceProxyStats, _open_upstream_connection

SINGBOX_CONFIG_FILE = DATA_DIR / "singbox_macos.json"


def find_singbox_binary() -> Optional[Path]:
    """Locate sing-box binary in vendor/, Homebrew, or PATH."""
    candidates = [
        SINGBOX_DIR / "sing-box",
        Path("/opt/homebrew/bin/sing-box"),
        Path("/usr/local/bin/sing-box"),
    ]
    for c in candidates:
        if c.is_file():
            return c
    which = shutil.which("sing-box")
    return Path(which) if which else None


def download_singbox_macos(log: Callable[[str], None] = lambda msg: None) -> Path:
    """Download official macOS sing-box binary (arm64 or amd64) from GitHub Releases."""
    machine = platform.machine().lower()
    arch = "arm64" if machine in ("arm64", "aarch64") else "amd64"
    log(f"正在查询最新版 sing-box (darwin-{arch})...")

    api_url = "https://api.github.com/repos/SagerNet/sing-box/releases/latest"
    req = urllib.request.Request(api_url, headers={"User-Agent": "MuseMultiManager/1.0"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        release = json.loads(resp.read().decode("utf-8"))

    suffix = f"darwin-{arch}.tar.gz"
    asset_url = ""
    asset_name = ""
    for asset in release.get("assets", []):
        name = str(asset.get("name", ""))
        if name.endswith(suffix) and "legacy" not in name:
            asset_url = str(asset.get("browser_download_url", ""))
            asset_name = name
            break
    if not asset_url:
        raise RuntimeError(f"未在 sing-box 最新版本中找到 {suffix} 安装包")

    log(f"正在下载 {asset_name}...")
    SINGBOX_DIR.mkdir(parents=True, exist_ok=True)
    target_bin = SINGBOX_DIR / "sing-box"

    with tempfile.TemporaryDirectory() as td:
        tar_path = Path(td) / asset_name
        dl_req = urllib.request.Request(asset_url, headers={"User-Agent": "MuseMultiManager/1.0"})
        with urllib.request.urlopen(dl_req, timeout=120) as r, tar_path.open("wb") as out:
            shutil.copyfileobj(r, out)

        with tarfile.open(tar_path, "r:gz") as tf:
            member = next((m for m in tf.getmembers() if m.isfile() and Path(m.name).name == "sing-box"), None)
            if member is None:
                raise RuntimeError("压缩包中未找到 sing-box 可执行文件")
            extracted = tf.extractfile(member)
            assert extracted is not None
            with target_bin.open("wb") as out:
                shutil.copyfileobj(extracted, out)

    target_bin.chmod(target_bin.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    log(f"sing-box 已安装至 {target_bin}")
    return target_bin


def build_singbox_config(instances: List[MuseInstance]) -> dict:
    """Build a sing-box TUN config with per-clone process_path_regex proxy routing."""
    outbounds: List[dict] = [
        {"type": "direct", "tag": "direct"},
        {"type": "block", "tag": "block"},
    ]
    rules: List[dict] = [
        {"protocol": "dns", "outbound": "direct"},
        {"ip_is_private": True, "outbound": "direct"},
    ]

    for inst in instances:
        if not inst.proxy.is_valid() or not inst.install_dir:
            continue
        tag = f"proxy_{inst.instance_id}"
        p = inst.proxy

        if p.scheme == "socks5":
            ob: dict = {
                "type": "socks",
                "tag": tag,
                "server": p.host,
                "server_port": int(p.port),
                "version": "5",
            }
        else:
            ob = {
                "type": "http",
                "tag": tag,
                "server": p.host,
                "server_port": int(p.port),
            }
            if p.scheme == "https":
                ob["tls"] = {"enabled": True, "server_name": p.host}

        if p.username:
            ob["username"] = p.username
        if p.password:
            ob["password"] = p.password
        outbounds.append(ob)

        # Match any executable inside this clone's .app bundle path
        escaped_app = re.escape(os.path.abspath(inst.install_dir).rstrip("/"))
        path_regex = f"^{escaped_app}/.*$"

        if p.block_quic:
            rules.append(
                {
                    "process_path_regex": [path_regex],
                    "network": "udp",
                    "port": [443],
                    "outbound": "block",
                }
            )
        if p.block_webrtc_udp:
            rules.append(
                {
                    "process_path_regex": [path_regex],
                    "network": "udp",
                    "port": [53],
                    "invert": False,
                    "outbound": "direct",
                }
            )
            rules.append(
                {
                    "process_path_regex": [path_regex],
                    "network": "udp",
                    "outbound": "block",
                }
            )

        rules.append(
            {
                "process_path_regex": [path_regex],
                "outbound": tag,
            }
        )

    return {
        "log": {"level": "warn", "timestamp": True},
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "interface_name": "utun99",
                "address": ["172.19.0.1/30"],
                "auto_route": True,
                "strict_route": False,
                "stack": "system",
                "sniff": True,
            }
        ],
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": True,
            "rules": rules,
            "final": "direct",
        },
    }


class LocalHttpProxyBridgeManager:
    """Asyncio local HTTP/CONNECT proxy servers (one port per instance) bridging to upstream."""

    def __init__(self, log: Callable[[str], None] = lambda msg: None) -> None:
        self.log = log
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None
        self._ready = threading.Event()
        self._servers: Dict[str, asyncio.base_events.Server] = {}
        self._proxies: Dict[str, ProxyConfig] = {}
        self._ports: Dict[str, int] = {}
        self.stats: Dict[str, InstanceProxyStats] = {}
        self._lock = threading.Lock()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._ready.clear()
        self._thread = threading.Thread(target=self._run_loop, name="MacProxyBridgeLoop", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=5.0)

    def stop(self) -> None:
        loop = self._loop
        if loop and loop.is_running():
            fut = asyncio.run_coroutine_threadsafe(self._close_all(), loop)
            try:
                fut.result(timeout=3.0)
            except Exception:
                pass
            loop.call_soon_threadsafe(loop.stop)
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        self._loop = None
        self._thread = None

    def _run_loop(self) -> None:
        self._loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self._loop)
        self._ready.set()
        try:
            self._loop.run_forever()
        finally:
            pending = asyncio.all_tasks(self._loop)
            for t in pending:
                t.cancel()
            try:
                self._loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            except Exception:
                pass
            self._loop.close()

    async def _close_all(self) -> None:
        for srv in list(self._servers.values()):
            srv.close()
            try:
                await srv.wait_closed()
            except Exception:
                pass
        self._servers.clear()

    def configure_instance(self, instance_id: str, local_port: int, proxy: ProxyConfig) -> None:
        if not self._loop or not self._loop.is_running():
            self.start()
        with self._lock:
            self._proxies[instance_id] = proxy
            self.stats.setdefault(instance_id, InstanceProxyStats())
        fut = asyncio.run_coroutine_threadsafe(
            self._sync_server(instance_id, local_port, proxy),
            self._loop,
        )
        fut.result(timeout=5.0)

    def remove_instance(self, instance_id: str) -> None:
        with self._lock:
            self._proxies.pop(instance_id, None)
            self._ports.pop(instance_id, None)
        if self._loop and self._loop.is_running():
            fut = asyncio.run_coroutine_threadsafe(self._stop_server(instance_id), self._loop)
            try:
                fut.result(timeout=3.0)
            except Exception:
                pass

    async def _stop_server(self, instance_id: str) -> None:
        srv = self._servers.pop(instance_id, None)
        if srv is not None:
            srv.close()
            try:
                await srv.wait_closed()
            except Exception:
                pass

    async def _sync_server(self, instance_id: str, local_port: int, proxy: ProxyConfig) -> None:
        if not proxy.is_valid():
            await self._stop_server(instance_id)
            return
        if instance_id in self._servers and self._ports.get(instance_id) == local_port:
            return
        await self._stop_server(instance_id)
        srv = await asyncio.start_server(
            lambda r, w: self._handle_client(instance_id, r, w),
            host="127.0.0.1",
            port=local_port,
            reuse_address=True,
        )
        self._servers[instance_id] = srv
        self._ports[instance_id] = local_port
        self.log(f"[{instance_id}] 本地代理桥接已监听 127.0.0.1:{local_port} -> {proxy.display_url()}")

    async def _handle_client(
        self,
        instance_id: str,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        with self._lock:
            proxy = self._proxies.get(instance_id)
            st = self.stats.setdefault(instance_id, InstanceProxyStats())
            st.total_connections += 1
            st.active_connections += 1

        up_writer: Optional[asyncio.StreamWriter] = None
        try:
            header_bytes = await asyncio.wait_for(client_reader.readuntil(b"\r\n\r\n"), timeout=15.0)
            first_line = header_bytes.split(b"\r\n", 1)[0].decode("latin1", "ignore")
            parts = first_line.split()
            if len(parts) < 2:
                raise ConnectionError("无效的 HTTP 代理请求")
            method, target = parts[0].upper(), parts[1]

            if proxy is None or not proxy.is_valid():
                raise ConnectionError("实例未启用有效代理")

            if method == "CONNECT":
                host, port_s = target.rsplit(":", 1)
                port = int(port_s)
                st.last_target = f"{host}:{port}"
                up_reader, up_writer = await _open_upstream_connection(proxy, host, port, timeout=15.0)
                client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await client_writer.drain()
            else:
                parsed = urlparse(target)
                host = parsed.hostname or ""
                port = parsed.port or 80
                if not host:
                    raise ConnectionError(f"无法解析目标主机: {target}")
                st.last_target = f"{host}:{port}"
                up_reader, up_writer = await _open_upstream_connection(proxy, host, port, timeout=15.0)
                # Rewrite absolute-form request line to origin-form for upstream server
                rel_path = parsed.path or "/"
                if parsed.query:
                    rel_path += f"?{parsed.query}"
                rest = header_bytes.split(b"\r\n", 1)[1]
                rebuilt = f"{method} {rel_path} HTTP/1.1\r\n".encode("latin1") + rest
                up_writer.write(rebuilt)
                await up_writer.drain()
                st.bytes_sent += len(rebuilt)

            async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter, is_up: bool) -> None:
                try:
                    while True:
                        chunk = await src.read(32768)
                        if not chunk:
                            break
                        dst.write(chunk)
                        await dst.drain()
                        if is_up:
                            st.bytes_sent += len(chunk)
                        else:
                            st.bytes_recv += len(chunk)
                except Exception:
                    pass
                finally:
                    try:
                        if dst.can_write_eof():
                            dst.write_eof()
                    except Exception:
                        pass

            await asyncio.gather(
                pipe(client_reader, up_writer, True),
                pipe(up_reader, client_writer, False),
                return_exceptions=True,
            )
        except Exception as exc:
            st.last_error = str(exc)
            try:
                client_writer.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                await client_writer.drain()
            except Exception:
                pass
        finally:
            with self._lock:
                st.active_connections = max(0, st.active_connections - 1)
            for w in (up_writer, client_writer):
                if w is not None:
                    try:
                        w.close()
                    except Exception:
                        pass


class MacOSRouter:
    """Unified macOS router combining LocalHttpProxyBridgeManager + optional sing-box TUN."""

    def __init__(self, log: Callable[[str], None] = lambda msg: None) -> None:
        self.log = log
        self.proxy_manager = LocalHttpProxyBridgeManager(log=log)
        self._running = False
        self._singbox_proc: Optional[subprocess.Popen] = None
        self._instances: Dict[str, MuseInstance] = {}
        self._lock = threading.Lock()

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def is_tun_active(self) -> bool:
        return self._singbox_proc is not None and self._singbox_proc.poll() is None

    def engine_status_label(self) -> str:
        if not self._running:
            return "分流引擎: 已停止"
        if self.is_tun_active:
            return "分流引擎: 运行中 (sing-box TUN + 本地桥接)"
        return "分流引擎: 运行中 (本地代理桥接 | 未启用 TUN)"

    def sync_instances(self, instances: List[MuseInstance]) -> None:
        new_ids = {i.instance_id for i in instances}
        with self._lock:
            old_ids = set(self._instances.keys())
            self._instances = {i.instance_id: i for i in instances}

        if not self._running:
            return

        for removed in old_ids - new_ids:
            self.proxy_manager.remove_instance(removed)
        for inst in instances:
            if inst.local_tproxy_port:
                self.proxy_manager.configure_instance(inst.instance_id, inst.local_tproxy_port, inst.proxy)

        self._restart_singbox_if_available(instances)

    def start(self, instances: List[MuseInstance]) -> None:
        if self._running:
            self.sync_instances(instances)
            return
        self.proxy_manager.start()
        self._running = True
        self.sync_instances(instances)
        self.log("macOS 分流引擎已启动")

    def stop(self) -> None:
        if not self._running:
            return
        self._running = False
        self._stop_singbox()
        self.proxy_manager.stop()
        self.log("macOS 分流引擎已停止")

    def _stop_singbox(self) -> None:
        proc = self._singbox_proc
        self._singbox_proc = None
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()

    def _restart_singbox_if_available(self, instances: List[MuseInstance]) -> None:
        self._stop_singbox()
        has_proxied = any(i.proxy.is_valid() and i.install_dir for i in instances)
        if not has_proxied:
            return

        sb_bin = find_singbox_binary()
        if sb_bin is None:
            self.log("提示: 未检测到 sing-box，当前仅启用环境变量代理桥接。点击顶部“安装 sing-box 内核”可开启全流量 TUN 防泄漏。")
            return

        if hasattr(os, "geteuid") and os.geteuid() != 0:
            self.log("提示: 非 root 权限，已跳过 sing-box TUN（请通过 run_mac.command 授权管理员密码以开启 TUN 全流量分流）。")
            return

        cfg = build_singbox_config(instances)
        SINGBOX_CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
        SINGBOX_CONFIG_FILE.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")

        self._singbox_proc = subprocess.Popen(
            [str(sb_bin), "run", "-c", str(SINGBOX_CONFIG_FILE)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.log(f"sing-box TUN 按进程路径分流已启动 ({sb_bin.name})")

    def get_instance_pids(self, instance_id: str) -> List[int]:
        with self._lock:
            inst = self._instances.get(instance_id)
        if not inst:
            return []
        return find_instance_pids(inst)
