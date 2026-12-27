"""Asyncio local transparent TCP proxy servers (one port per MUSE instance).

Each instance gets a dedicated local listening port (e.g. 28100, 28101, ...).
WinDivert redirects outbound TCP connections from that instance's process tree
to its dedicated port. This server looks up the original (dst_ip, dst_port) in
the shared NAT table, peeks TLS SNI / HTTP Host when available so DNS resolves
on the upstream proxy side, and relays traffic through the instance's configured
HTTP/HTTPS/SOCKS5 upstream proxy.
"""

from __future__ import annotations

import asyncio
import base64
import socket
import ssl
import struct
import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict, Optional, Tuple

from .config import ProxyConfig


@dataclass
class NatEntry:
    orig_dst_ip: str
    orig_dst_port: int
    instance_id: str
    tproxy_port: int
    created_at: float


class NatTable:
    """Thread-safe NAT mapping keyed by (client_ip, client_port)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: Dict[Tuple[str, int], NatEntry] = {}

    def put(self, client_ip: str, client_port: int, entry: NatEntry) -> None:
        with self._lock:
            self._entries[(client_ip, client_port)] = entry

    def get(self, client_ip: str, client_port: int) -> Optional[NatEntry]:
        with self._lock:
            return self._entries.get((client_ip, client_port))

    def remove(self, client_ip: str, client_port: int) -> None:
        with self._lock:
            self._entries.pop((client_ip, client_port), None)

    def cleanup_stale(self, max_age_seconds: float = 600.0) -> None:
        cutoff = time.monotonic() - max_age_seconds
        with self._lock:
            stale = [k for k, v in self._entries.items() if v.created_at < cutoff]
            for k in stale:
                self._entries.pop(k, None)


@dataclass
class InstanceProxyStats:
    total_connections: int = 0
    active_connections: int = 0
    bytes_sent: int = 0
    bytes_recv: int = 0
    last_target: str = ""
    last_error: str = ""


def extract_tls_sni(data: bytes) -> Optional[str]:
    """Parse SNI hostname from a TLS ClientHello record, if present."""
    try:
        if len(data) < 43 or data[0] != 0x16 or data[1] != 0x03:
            return None
        # TLS Record header (5) + Handshake type (1, must be 0x01 ClientHello) + len (3)
        if data[5] != 0x01:
            return None
        pos = 5 + 4 + 2 + 32  # skip version(2) + random(32)
        if pos >= len(data):
            return None
        session_id_len = data[pos]
        pos += 1 + session_id_len
        if pos + 2 > len(data):
            return None
        cipher_suites_len = struct.unpack("!H", data[pos : pos + 2])[0]
        pos += 2 + cipher_suites_len
        if pos + 1 > len(data):
            return None
        comp_len = data[pos]
        pos += 1 + comp_len
        if pos + 2 > len(data):
            return None
        ext_total_len = struct.unpack("!H", data[pos : pos + 2])[0]
        pos += 2
        end = min(len(data), pos + ext_total_len)
        while pos + 4 <= end:
            ext_type, ext_len = struct.unpack("!HH", data[pos : pos + 4])
            pos += 4
            if ext_type == 0x0000 and pos + 5 <= end:  # server_name
                list_len = struct.unpack("!H", data[pos : pos + 2])[0]
                s_pos = pos + 2
                s_end = min(end, s_pos + list_len)
                while s_pos + 3 <= s_end:
                    name_type = data[s_pos]
                    name_len = struct.unpack("!H", data[s_pos + 1 : s_pos + 3])[0]
                    s_pos += 3
                    if name_type == 0 and s_pos + name_len <= s_end:
                        return data[s_pos : s_pos + name_len].decode("ascii", "ignore")
                    s_pos += name_len
            pos += ext_len
    except Exception:
        return None
    return None


def extract_http_host(data: bytes) -> Optional[str]:
    """Parse HTTP Host header from plaintext HTTP request."""
    try:
        head = data[:2048].decode("latin1", "ignore")
        first_line = head.split("\r\n", 1)[0]
        if not any(
            first_line.startswith(m)
            for m in ("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ")
        ):
            return None
        for line in head.split("\r\n")[1:]:
            if line.lower().startswith("host:"):
                val = line.split(":", 1)[1].strip()
                if ":" in val and not val.startswith("["):
                    val = val.split(":", 1)[0]
                return val or None
    except Exception:
        return None
    return None


async def _open_upstream_connection(
    proxy: ProxyConfig,
    target_host: str,
    target_port: int,
    timeout: float = 15.0,
) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Open an async TCP tunnel to (target_host, target_port) via HTTP/HTTPS/SOCKS5 proxy."""
    if not proxy.is_valid():
        return await asyncio.wait_for(asyncio.open_connection(target_host, target_port), timeout=timeout)

    ssl_ctx = ssl.create_default_context() if proxy.scheme == "https" else None
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(proxy.host, int(proxy.port), ssl=ssl_ctx),
        timeout=timeout,
    )
    try:
        if proxy.scheme in ("http", "https"):
            headers = [
                f"CONNECT {target_host}:{target_port} HTTP/1.1",
                f"Host: {target_host}:{target_port}",
                "Proxy-Connection: Keep-Alive",
            ]
            if proxy.username:
                token = base64.b64encode(f"{proxy.username}:{proxy.password}".encode("utf-8")).decode("ascii")
                headers.append(f"Proxy-Authorization: Basic {token}")
            writer.write(("\r\n".join(headers) + "\r\n\r\n").encode("utf-8"))
            await asyncio.wait_for(writer.drain(), timeout=timeout)

            resp = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout)
            status_line = resp.split(b"\r\n", 1)[0].decode("latin1", "ignore")
            if " 200 " not in status_line:
                raise ConnectionError(f"HTTP CONNECT 失败: {status_line}")
            return reader, writer

        if proxy.scheme == "socks5":
            methods = b"\x00\x02" if proxy.username else b"\x00"
            writer.write(b"\x05" + bytes([len(methods)]) + methods)
            await asyncio.wait_for(writer.drain(), timeout=timeout)

            greeting = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
            if greeting[0] != 5:
                raise ConnectionError("上游不是 SOCKS5 服务")
            if greeting[1] == 0xFF:
                raise ConnectionError("SOCKS5 认证方式被拒绝")
            if greeting[1] == 0x02:
                u = proxy.username.encode("utf-8")
                p = proxy.password.encode("utf-8")
                writer.write(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
                await asyncio.wait_for(writer.drain(), timeout=timeout)
                auth_resp = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
                if auth_resp[1] != 0:
                    raise ConnectionError("SOCKS5 账密认证失败")

            try:
                atyp = b"\x01" + socket.inet_pton(socket.AF_INET, target_host)
            except OSError:
                try:
                    atyp = b"\x04" + socket.inet_pton(socket.AF_INET6, target_host)
                except OSError:
                    hb = target_host.encode("utf-8")
                    atyp = b"\x03" + bytes([len(hb)]) + hb

            writer.write(b"\x05\x01\x00" + atyp + struct.pack("!H", int(target_port)))
            await asyncio.wait_for(writer.drain(), timeout=timeout)

            hdr = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
            if hdr[0] != 5 or hdr[1] != 0:
                raise ConnectionError(f"SOCKS5 CONNECT 失败: 0x{hdr[1]:02x}")
            rep_atyp = hdr[3]
            if rep_atyp == 1:
                await asyncio.wait_for(reader.readexactly(6), timeout=timeout)
            elif rep_atyp == 3:
                alen = (await asyncio.wait_for(reader.readexactly(1), timeout=timeout))[0]
                await asyncio.wait_for(reader.readexactly(alen + 2), timeout=timeout)
            elif rep_atyp == 4:
                await asyncio.wait_for(reader.readexactly(18), timeout=timeout)
            return reader, writer

        raise ValueError(f"未知代理协议: {proxy.scheme}")
    except Exception:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        raise


class TransparentProxyManager:
    """Manages local asyncio transparent proxy servers for all MUSE instances."""

    def __init__(
        self,
        nat_table: NatTable,
        log: Callable[[str], None] = lambda msg: None,
    ) -> None:
        self.nat_table = nat_table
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
        self._thread = threading.Thread(target=self._run_loop, name="MuseTProxyLoop", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=5.0)

    def stop(self) -> None:
        loop = self._loop
        if loop and loop.is_running():
            fut = asyncio.run_coroutine_threadsafe(self._close_all_servers(), loop)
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
            for task in pending:
                task.cancel()
            try:
                self._loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            except Exception:
                pass
            self._loop.close()

    async def _close_all_servers(self) -> None:
        for srv in list(self._servers.values()):
            srv.close()
            try:
                await srv.wait_closed()
            except Exception:
                pass
        self._servers.clear()

    def configure_instance(self, instance_id: str, local_port: int, proxy: ProxyConfig) -> None:
        """Start, update, or stop the local transparent proxy listener for an instance."""
        if not self._loop or not self._loop.is_running():
            self.start()
        with self._lock:
            self._proxies[instance_id] = proxy
            self.stats.setdefault(instance_id, InstanceProxyStats())
        fut = asyncio.run_coroutine_threadsafe(
            self._sync_instance_server(instance_id, local_port, proxy),
            self._loop,
        )
        fut.result(timeout=5.0)

    def remove_instance(self, instance_id: str) -> None:
        with self._lock:
            self._proxies.pop(instance_id, None)
            self._ports.pop(instance_id, None)
        if self._loop and self._loop.is_running():
            fut = asyncio.run_coroutine_threadsafe(self._stop_instance_server(instance_id), self._loop)
            try:
                fut.result(timeout=3.0)
            except Exception:
                pass

    async def _stop_instance_server(self, instance_id: str) -> None:
        srv = self._servers.pop(instance_id, None)
        if srv is not None:
            srv.close()
            try:
                await srv.wait_closed()
            except Exception:
                pass

    async def _sync_instance_server(self, instance_id: str, local_port: int, proxy: ProxyConfig) -> None:
        if not proxy.is_valid():
            await self._stop_instance_server(instance_id)
            return

        existing_port = self._ports.get(instance_id)
        if instance_id in self._servers and existing_port == local_port:
            return

        await self._stop_instance_server(instance_id)
        srv = await asyncio.start_server(
            lambda r, w: self._handle_client(instance_id, r, w),
            host="0.0.0.0",
            port=local_port,
            reuse_address=True,
        )
        self._servers[instance_id] = srv
        self._ports[instance_id] = local_port
        self.log(f"[{instance_id}] 本地透明代理已监听 0.0.0.0:{local_port} -> {proxy.display_url()}")

    async def _handle_client(
        self,
        instance_id: str,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        peer = client_writer.get_extra_info("peername")
        if not peer:
            client_writer.close()
            return
        client_ip, client_port = peer[0], int(peer[1])
        nat = self.nat_table.get(client_ip, client_port)
        if nat is None:
            client_writer.close()
            return

        with self._lock:
            proxy = self._proxies.get(instance_id)
            st = self.stats.setdefault(instance_id, InstanceProxyStats())
            st.total_connections += 1
            st.active_connections += 1

        upstream_writer: Optional[asyncio.StreamWriter] = None
        try:
            # Peek initial client bytes to extract TLS SNI / HTTP Host
            initial_data = b""
            try:
                initial_data = await asyncio.wait_for(client_reader.read(4096), timeout=0.25)
            except asyncio.TimeoutError:
                initial_data = b""

            sni = extract_tls_sni(initial_data) if initial_data else None
            http_host = extract_http_host(initial_data) if (initial_data and not sni) else None
            target_host = sni or http_host or nat.orig_dst_ip
            target_port = nat.orig_dst_port
            st.last_target = f"{target_host}:{target_port}"

            if proxy is None or not proxy.is_valid():
                raise ConnectionError("实例未启用有效代理")

            up_reader, upstream_writer = await _open_upstream_connection(
                proxy, target_host, target_port, timeout=15.0
            )
            if initial_data:
                upstream_writer.write(initial_data)
                await upstream_writer.drain()
                st.bytes_sent += len(initial_data)

            async def pipe(
                src: asyncio.StreamReader,
                dst: asyncio.StreamWriter,
                is_upload: bool,
            ) -> None:
                try:
                    while True:
                        chunk = await src.read(32768)
                        if not chunk:
                            break
                        dst.write(chunk)
                        await dst.drain()
                        if is_upload:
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
                pipe(client_reader, upstream_writer, True),
                pipe(up_reader, client_writer, False),
                return_exceptions=True,
            )
        except Exception as exc:
            st.last_error = str(exc)
        finally:
            with self._lock:
                st.active_connections = max(0, st.active_connections - 1)
            for w in (upstream_writer, client_writer):
                if w is not None:
                    try:
                        w.close()
                    except Exception:
                        pass
