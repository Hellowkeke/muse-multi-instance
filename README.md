# MUSE Multi-Instance Manager (Windows & macOS)

<p align="center">
  <img src="assets/social-preview.png" alt="MUSE Multi-Instance Manager Banner" width="100%" />
</p>

> **English** | **[中文说明](#中文说明)**
>
> A cross-platform desktop multi-instance & per-instance proxy IP isolation manager for **MUSE** on **Windows** and **macOS (Apple Silicon / Intel)**.

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS-lightgrey.svg)](#)

---

## English

### Key Features

- **Native Multi-Instance & Full Data Isolation**: Each cloned instance runs with an independent app identity, cache, cookies, login session, and device/install ID — allowing multiple MUSE windows to run simultaneously with different accounts.
- **Per-Instance Proxy IP Routing (Anti-Association)**: Assign an independent **SOCKS5 / HTTP / HTTPS** proxy to each client (supports username/password authentication, one-click proxy string parsing, and live exit-IP / latency testing).
- **Multi-Layer IP Leak Protection**: Automatically blocks **QUIC (UDP 443)**, non-DNS **WebRTC UDP**, and outbound **IPv6** for proxied instances, and extracts TLS SNI hostnames so DNS resolves remotely on the upstream proxy.
- **Desktop GUI Manager**: One-click clone & install, account notes, single/batch start & stop, live process count & proxy traffic stats, and clean uninstall.

### Platform Comparison

| Capability | Windows | macOS (Apple Silicon / Intel) |
|---|---|---|
| Cloning Method | Native MSIX package cloning (unique `PackageFamilyName`, `DisplayName`, `CLSID`, and execution alias) | Native `.app` bundle cloning (APFS `cp -cR` copy-on-write, patched `CFBundleIdentifier`, ad-hoc `codesign`) |
| Data Isolation | Isolated `Packages\<PFN>\LocalState` per clone | Unique `CFBundleIdentifier` + isolated `HOME` profile per clone |
| Per-Instance Proxy Routing | **WinDivert 2.2** kernel-level process-tree transparent routing (auto-downloads official WHQL-signed driver on first run) | Built-in local proxy bridge + **sing-box TUN** per-`.app` process-path routing (one-click official binary download in GUI) |

### Quick Start

#### 1. Clone & Install Dependencies

```bash
git clone https://github.com/Hellowkeke/muse-multi-instance.git
cd muse-multi-instance
pip install -r requirements.txt
```

#### 2. Run on Windows

1. Ensure the official MUSE desktop app (`Facebook.Muse` from Microsoft Store) is installed.
2. Double-click `run.bat` (or run `python main.py`) and approve the Administrator UAC prompt (required for WinDivert & MSIX registration).
3. On first launch, the official WinDivert 2.2.2 driver is automatically downloaded into `vendor/windivert/`.
4. Click **「➕ 新建多开实例」** (New Instance), configure and test a dedicated proxy IP, then click **「▶ 启动选中」** (Launch) to sign in with a separate account.

#### 3. Run on macOS

1. Ensure official `Muse.app` is installed (default `/Applications/Muse.app`; set `export MUSE_APP_PATH="/path/to/Muse.app"` if located elsewhere).
2. Ensure Python 3 and Tkinter are installed (with Homebrew: `brew install python python-tk`).
3. Make the launcher executable and start:
   ```bash
   chmod +x run_mac.command
   ./run_mac.command
   ```
4. Click **「⬇ 安装 sing-box 内核」** (Install sing-box) in the top-right bar to enable full-traffic TUN leak protection.

> **Note**: Keep the manager window open while using per-instance proxies; closing it stops the traffic routing engine.

### Third-Party Components

- [WinDivert](https://github.com/basil00/WinDivert) (LGPLv3 / GPLv2): Kernel-level packet diversion driver for Windows (downloaded automatically from official releases at runtime; not bundled in this repository).
- [sing-box](https://github.com/SagerNet/sing-box) (GPLv3): TUN per-process router for macOS (downloaded on demand from official releases via the GUI; not bundled in this repository).

### Disclaimer

This project is intended solely for multi-account productivity, network isolation, and development/testing purposes. Please comply with applicable local laws and target platform terms of service. Users assume all responsibility and risk associated with using this software.

---

## 中文说明

> 支持 **Windows** 与 **macOS（Apple Silicon / Intel）** 的 MUSE 桌面端多开与独立代理 IP 防关联管理工具。

### 核心特性

- **原生多开与账号数据彻底隔离**：每个克隆实例拥有独立的应用标识、缓存、Cookie、登录态与设备标识，可同时打开多个窗口登录不同 MUSE 账号。
- **每实例独立代理 IP 分流（防关联）**：支持为每个客户端单独绑定 **SOCKS5 / HTTP / HTTPS** 代理（支持用户名密码认证、快捷粘贴解析、一键检测出口 IP 与延迟）。
- **多层防真实 IP 泄漏**：自动阻断受控实例的 **QUIC (UDP 443)**、**WebRTC 非代理 UDP** 及 **IPv6 出站**，并提取 TLS SNI 域名由上游代理远程解析 DNS。
- **可视化桌面管理**：一键新建克隆、备注管理、批量启停、实时进程数与代理流量统计、一键卸载清理。

### 平台实现对比

| 能力 | Windows | macOS (Apple Silicon / Intel) |
|---|---|---|
| 多开克隆方式 | 原生 MSIX 包克隆（独立 `PackageFamilyName` / `DisplayName` / `CLSID` / 启动别名） | 原生 `.app` 包克隆（APFS `cp -cR` + 改写 `CFBundleIdentifier` + Ad-hoc `codesign`） |
| 数据隔离 | 独立 `Packages\<PFN>\LocalState` | 独立 `CFBundleIdentifier` + 独立隔离 `HOME` |
| 独立 IP 分流 | **WinDivert 2.2** 内核级进程树透明分流（首次运行自动下载官方 WHQL 签名驱动） | 内置本地代理桥接 + **sing-box TUN** 按 `.app` 路径内核级分流（界面一键下载官方内核） |

### 快速开始

#### 1. 克隆仓库并安装依赖

```bash
git clone https://github.com/Hellowkeke/muse-multi-instance.git
cd muse-multi-instance
pip install -r requirements.txt
```

#### 2. Windows 运行

1. 确保本机已从 Microsoft Store 安装官方 MUSE 桌面端（`Facebook.Muse`）。
2. 双击 `run.bat`（或运行 `python main.py`），同意管理员权限弹窗（WinDivert 驱动与 MSIX 注册需要）。
3. 首次启动会自动下载官方 WinDivert 2.2.2 驱动至 `vendor/windivert/`。
4. 点击 **「➕ 新建多开实例」**，配置独立代理 IP 并测速，创建完成后点击 **「▶ 启动选中」** 登录不同账号即可。

#### 3. macOS 运行

1. 确保本机已安装官方 `Muse.app`（默认 `/Applications/Muse.app`，如在其他路径可设置 `export MUSE_APP_PATH="/path/to/Muse.app"`）。
2. 确保已安装 Python 3 与 Tkinter（Homebrew 用户可执行 `brew install python python-tk`）。
3. 首次运行赋予启动脚本执行权限并启动：
   ```bash
   chmod +x run_mac.command
   ./run_mac.command
   ```
4. 首次使用建议点击界面右上角 **「⬇ 安装 sing-box 内核」** 开启全流量 TUN 防泄漏。

> **提示**：使用独立代理期间请保持管理器窗口运行，关闭管理器将停止分流引擎。

### 致谢与第三方组件

- [WinDivert](https://github.com/basil00/WinDivert)（LGPLv3 / GPLv2）：Windows 端内核级网络包分流驱动（首次运行时自动从官方 Release 下载，未包含在本仓库中）。
- [sing-box](https://github.com/SagerNet/sing-box)（GPLv3）：macOS 端 TUN 进程分流内核（通过界面按钮按需从官方 Release 下载，未包含在本仓库中）。

### 免责声明

本项目仅供多账号效率管理、网络环境隔离及开发测试学习使用，请遵守所在地区法律法规及目标平台服务条款。使用本项目所产生的一切风险与责任由使用者自行承担。
