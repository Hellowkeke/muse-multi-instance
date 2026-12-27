"""Configuration models and JSON persistence for MUSE multi-instance manager."""

from __future__ import annotations

import json
import os
import re
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
INSTANCES_DIR = BASE_DIR / "instances"
CONFIG_FILE = DATA_DIR / "instances.json"
WINDIVERT_DIR = BASE_DIR / "vendor" / "windivert"
SINGBOX_DIR = BASE_DIR / "vendor" / "sing-box"

# Local transparent proxy port range allocated per instance
LOCAL_TPROXY_PORT_START = 28100
LOCAL_TPROXY_PORT_END = 28900


@dataclass
class ProxyConfig:
    """Upstream proxy configuration for a MUSE instance."""

    enabled: bool = False
    scheme: str = "socks5"  # "socks5", "http", "https"
    host: str = ""
    port: int = 0
    username: str = ""
    password: str = ""
    block_quic: bool = True  # Drop UDP 443 to force TCP through proxy
    block_webrtc_udp: bool = True  # Drop non-DNS UDP to prevent WebRTC real-IP leak

    def is_valid(self) -> bool:
        return bool(self.enabled and self.host.strip() and 1 <= int(self.port) <= 65535)

    def display_url(self, mask_password: bool = True) -> str:
        if not self.enabled or not self.host:
            return "直连 (未配置代理)"
        auth = ""
        if self.username:
            pwd = "***" if mask_password and self.password else self.password
            auth = f"{self.username}:{pwd}@" if self.password else f"{self.username}@"
        return f"{self.scheme}://{auth}{self.host}:{self.port}"

    def full_url(self) -> str:
        return self.display_url(mask_password=False)


@dataclass
class MuseInstance:
    """Represents one cloned MUSE Windows MSIX instance."""

    instance_id: str  # e.g. "Clone01"
    display_name: str  # e.g. "Muse #1"
    account_note: str = ""
    package_name: str = ""  # e.g. "Facebook.Muse.Clone01"
    package_family_name: str = ""  # Filled after Add-AppxPackage -Register
    package_full_name: str = ""
    execution_alias: str = ""  # e.g. "MuseClone01.exe"
    chrome_host_alias: str = ""  # e.g. "MuseChromeHost_Clone01.exe"
    toast_clsid: str = ""  # Unique GUID per clone
    install_dir: str = ""  # Windows: .../instances/Clone01 | macOS: .../instances/Clone01/Muse-Clone01.app
    profile_home: str = ""  # macOS isolated HOME directory for this clone
    source_version: str = ""
    local_tproxy_port: int = 0
    proxy: ProxyConfig = field(default_factory=ProxyConfig)
    last_exit_ip: str = ""
    last_exit_location: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict) -> "MuseInstance":
        proxy_raw = raw.get("proxy") or {}
        proxy = ProxyConfig(
            enabled=bool(proxy_raw.get("enabled", False)),
            scheme=str(proxy_raw.get("scheme", "socks5")).lower(),
            host=str(proxy_raw.get("host", "")),
            port=int(proxy_raw.get("port", 0) or 0),
            username=str(proxy_raw.get("username", "")),
            password=str(proxy_raw.get("password", "")),
            block_quic=bool(proxy_raw.get("block_quic", True)),
            block_webrtc_udp=bool(proxy_raw.get("block_webrtc_udp", True)),
        )
        return cls(
            instance_id=str(raw.get("instance_id", "")),
            display_name=str(raw.get("display_name", "")),
            account_note=str(raw.get("account_note", "")),
            package_name=str(raw.get("package_name", "")),
            package_family_name=str(raw.get("package_family_name", "")),
            package_full_name=str(raw.get("package_full_name", "")),
            execution_alias=str(raw.get("execution_alias", "")),
            chrome_host_alias=str(raw.get("chrome_host_alias", "")),
            toast_clsid=str(raw.get("toast_clsid", "") or str(uuid.uuid4()).upper()),
            install_dir=str(raw.get("install_dir", "")),
            profile_home=str(raw.get("profile_home", "")),
            source_version=str(raw.get("source_version", "")),
            local_tproxy_port=int(raw.get("local_tproxy_port", 0) or 0),
            proxy=proxy,
            last_exit_ip=str(raw.get("last_exit_ip", "")),
            last_exit_location=str(raw.get("last_exit_location", "")),
        )


class ConfigStore:
    """Thread-safe JSON persistence for instances."""

    def __init__(self, path: Path = CONFIG_FILE) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        INSTANCES_DIR.mkdir(parents=True, exist_ok=True)
        self.instances: Dict[str, MuseInstance] = {}
        self.load()

    def load(self) -> None:
        if not self.path.exists():
            self.instances = {}
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            items = raw.get("instances", [])
            self.instances = {}
            for item in items:
                inst = MuseInstance.from_dict(item)
                if inst.instance_id:
                    self.instances[inst.instance_id] = inst
        except Exception:
            self.instances = {}

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "instances": [inst.to_dict() for inst in self.list_instances()],
        }
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    def list_instances(self) -> List[MuseInstance]:
        return sorted(self.instances.values(), key=lambda x: x.instance_id)

    def get(self, instance_id: str) -> Optional[MuseInstance]:
        return self.instances.get(instance_id)

    def upsert(self, inst: MuseInstance) -> None:
        if not inst.local_tproxy_port:
            inst.local_tproxy_port = self.allocate_local_port()
        self.instances[inst.instance_id] = inst
        self.save()

    def remove(self, instance_id: str) -> None:
        if instance_id in self.instances:
            del self.instances[instance_id]
            self.save()

    def next_instance_id(self) -> str:
        used_nums = set()
        for key in self.instances:
            m = re.match(r"^Clone(\d+)$", key, re.IGNORECASE)
            if m:
                used_nums.add(int(m.group(1)))
        n = 1
        while n in used_nums:
            n += 1
        return f"Clone{n:02d}"

    def allocate_local_port(self) -> int:
        used = {inst.local_tproxy_port for inst in self.instances.values() if inst.local_tproxy_port}
        for port in range(LOCAL_TPROXY_PORT_START, LOCAL_TPROXY_PORT_END):
            if port not in used:
                return port
        raise RuntimeError("没有可用的本地透明代理端口 (28100-28900)")
