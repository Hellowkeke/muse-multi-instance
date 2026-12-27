"""Proxy string parsing and upstream exit-IP connectivity testing."""

from __future__ import annotations

import base64
import json
import socket
import ssl
import struct
import time
from dataclasses import dataclass
from typing import Optional, Tuple
from urllib.parse import unquote, urlparse

from .config import ProxyConfig


@dataclass
class ProxyTestResult:
    ok: bool
    exit_ip: str = ""
    location: str = ""
    latency_ms: int = 0
    error: str = ""


def parse_proxy_string(text: str, default_scheme: str = "socks5") -> ProxyConfig:
    """Parse flexible proxy strings:
    - socks5://user:pass@1.2.3.4:1080
    - http://user:pass@1.2.3.4:8080
    - 1.2.3.4:1080
    - 1.2.3.4:1080:user:pass
    - user:pass@1.2.3.4:1080
    """
    raw = text.strip()
    if not raw:
        return ProxyConfig(enabled=False, scheme=default_scheme)

    if "://" in raw:
        parsed = urlparse(raw)
        scheme = (parsed.scheme or default_scheme).lower()
        if scheme in ("socks5h", "socks"):
            scheme = "socks5"
        if scheme not in ("socks5", "http", "https"):
            raise ValueError(f"不支持的代理协议: {scheme}")
        if not parsed.hostname or not parsed.port:
            raise ValueError("代理地址缺少主机或端口")
        return ProxyConfig(
            enabled=True,
            scheme=scheme,
            host=parsed.hostname,
            port=int(parsed.port),
            username=unquote(parsed.username or ""),
            password=unquote(parsed.password or ""),
        )

    if "@" in raw:
        auth_part, host_part = raw.rsplit("@", 1)
        user, pwd = (auth_part.split(":", 1) + [""])[:2]
        host, port_s = host_part.rsplit(":", 1)
        return ProxyConfig(
            enabled=True,
            scheme=default_scheme,
            host=host.strip("[]"),
            port=int(port_s),
            username=user,
            password=pwd,
        )

    parts = raw.split(":")
    if len(parts) == 2:
        return ProxyConfig(enabled=True, scheme=default_scheme, host=parts[0], port=int(parts[1]))
    if len(parts) == 4:
        return ProxyConfig(
            enabled=True,
            scheme=default_scheme,
            host=parts[0],
            port=int(parts[1]),
            username=parts[2],
            password=parts[3],
        )

    raise ValueError("无法识别代理格式，支持 socks5://user:pass@host:port 或 host:port:user:pass")


def open_tunnel_via_proxy(
    proxy: ProxyConfig,
    target_host: str,
    target_port: int,
    timeout: float = 10.0,
) -> socket.socket:
    """Open a blocking TCP tunnel to (target_host, target_port) through an HTTP/HTTPS/SOCKS5 proxy."""
    if not proxy.is_valid():
        return socket.create_connection((target_host, target_port), timeout=timeout)

    sock = socket.create_connection((proxy.host, int(proxy.port)), timeout=timeout)
    try:
        if proxy.scheme == "https":
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=proxy.host)

        if proxy.scheme in ("http", "https"):
            headers = [
                f"CONNECT {target_host}:{target_port} HTTP/1.1",
                f"Host: {target_host}:{target_port}",
                "Proxy-Connection: Keep-Alive",
            ]
            if proxy.username:
                token = base64.b64encode(f"{proxy.username}:{proxy.password}".encode("utf-8")).decode("ascii")
                headers.append(f"Proxy-Authorization: Basic {token}")
            req = ("\r\n".join(headers) + "\r\n\r\n").encode("utf-8")
            sock.sendall(req)

            resp = b""
            while b"\r\n\r\n" not in resp:
                chunk = sock.recv(4096)
                if not chunk:
                    raise ConnectionError("HTTP 代理提前断开连接")
                resp += chunk
                if len(resp) > 16384:
                    raise ConnectionError("HTTP 代理响应头过大")
            status_line = resp.split(b"\r\n", 1)[0].decode("latin1", "ignore")
            if " 200 " not in status_line:
                raise ConnectionError(f"HTTP 代理 CONNECT 失败: {status_line}")
            return sock

        if proxy.scheme == "socks5":
            methods = b"\x00\x02" if proxy.username else b"\x00"
            sock.sendall(b"\x05" + bytes([len(methods)]) + methods)
            greeting = _recv_exact(sock, 2)
            if greeting[0] != 5:
                raise ConnectionError("非 SOCKS5 协议响应")
            method = greeting[1]
            if method == 0xFF:
                raise ConnectionError("SOCKS5 代理拒绝认证方式")
            if method == 0x02:
                u = proxy.username.encode("utf-8")
                p = proxy.password.encode("utf-8")
                sock.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
                auth_resp = _recv_exact(sock, 2)
                if auth_resp[1] != 0:
                    raise ConnectionError("SOCKS5 代理用户名或密码错误")

            # Build CONNECT request (domain name so upstream resolves DNS)
            try:
                packed_ip = socket.inet_pton(socket.AF_INET, target_host)
                atyp = b"\x01" + packed_ip
            except OSError:
                try:
                    packed_ip6 = socket.inet_pton(socket.AF_INET6, target_host)
                    atyp = b"\x04" + packed_ip6
                except OSError:
                    host_b = target_host.encode("utf-8")
                    atyp = b"\x03" + bytes([len(host_b)]) + host_b

            req = b"\x05\x01\x00" + atyp + struct.pack("!H", int(target_port))
            sock.sendall(req)
            hdr = _recv_exact(sock, 4)
            if hdr[0] != 5 or hdr[1] != 0:
                raise ConnectionError(f"SOCKS5 CONNECT 失败，错误码: 0x{hdr[1]:02x}")
            rep_atyp = hdr[3]
            if rep_atyp == 1:
                _recv_exact(sock, 4 + 2)
            elif rep_atyp == 3:
                alen = _recv_exact(sock, 1)[0]
                _recv_exact(sock, alen + 2)
            elif rep_atyp == 4:
                _recv_exact(sock, 16 + 2)
            return sock

        raise ValueError(f"不支持的代理协议: {proxy.scheme}")
    except Exception:
        sock.close()
        raise


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("代理连接意外关闭")
        buf.extend(chunk)
    return bytes(buf)


def test_proxy_connectivity(proxy: ProxyConfig, timeout: float = 10.0) -> ProxyTestResult:
    """Test proxy (or direct connection) by querying ipinfo.io / api.ipify.org over HTTPS."""
    endpoints: Tuple[Tuple[str, str], ...] = (
        ("ipinfo.io", "/json"),
        ("api.ipify.org", "/?format=json"),
    )
    last_err = ""
    for host, path in endpoints:
        t0 = time.perf_counter()
        raw_sock: Optional[socket.socket] = None
        tls_sock: Optional[ssl.SSLSocket] = None
        try:
            raw_sock = open_tunnel_via_proxy(proxy, host, 443, timeout=timeout)
            ctx = ssl.create_default_context()
            tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
            tls_sock.settimeout(timeout)
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"User-Agent: MuseMultiManager/1.0\r\n"
                f"Accept: application/json\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            tls_sock.sendall(req)
            chunks = []
            while True:
                data = tls_sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
            latency_ms = int((time.perf_counter() - t0) * 1000)
            body = b"".join(chunks).split(b"\r\n\r\n", 1)[-1].decode("utf-8", "ignore").strip()
            # Handle chunked transfer encoding if present
            if "{" in body:
                body = body[body.index("{") : body.rindex("}") + 1]
            info = json.loads(body)
            ip = str(info.get("ip", "")).strip()
            loc_parts = [info.get("country", ""), info.get("region", ""), info.get("city", "")]
            location = " / ".join([p for p in loc_parts if p])
            if ip:
                return ProxyTestResult(ok=True, exit_ip=ip, location=location, latency_ms=latency_ms)
        except Exception as exc:
            last_err = str(exc)
        finally:
            for s in (tls_sock, raw_sock):
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass
    return ProxyTestResult(ok=False, error=last_err or "检测超时或失败")
