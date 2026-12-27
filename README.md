# MUSE Multi-Instance Manager (Windows & macOS)

> 支持 **Windows** 与 **macOS（Apple Silicon / Intel）** 的 MUSE 桌面端多开与独立代理 IP 防关联管理工具。

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS-lightgrey.svg)](#)

---

## 核心特性

- **原生多开与账号数据彻底隔离**：每个克隆实例拥有独立的应用标识、缓存、Cookie、登录态与设备标识，可同时打开多个窗口登录不同 MUSE 账号。
- **每实例独立代理 IP 分流（防关联）**：支持为每个客户端单独绑定 **SOCKS5 / HTTP / HTTPS** 代理（支持用户名密码认证、快捷粘贴解析、一键检测出口 IP 与延迟）。
- **多层防真实 IP 泄漏**：自动阻断受控实例的 **QUIC (UDP 443)**、**WebRTC 非代理 UDP** 及 **IPv6 出站**，并提取 TLS SNI 域名由上游代理远程解析 DNS。
- **可视化桌面管理**：一键新建克隆、备注管理、批量启停、实时进程数与代理流量统计、一键卸载清理。

## 平台实现对比

| 能力 | Windows | macOS (Apple Silicon / Intel) |
|---|---|---|
| 多开克隆方式 | 原生 MSIX 包克隆（独立 `PackageFamilyName` / `DisplayName` / `CLSID` / 启动别名） | 原生 `.app` 包克隆（APFS `cp -cR` + 改写 `CFBundleIdentifier` + Ad-hoc `codesign`） |
| 数据隔离 | 独立 `Packages\<PFN>\LocalState` | 独立 `CFBundleIdentifier` + 独立隔离 `HOME` |
| 独立 IP 分流 | **WinDivert 2.2** 内核级进程树透明分流（首次运行自动下载官方 WHQL 签名驱动） | 内置本地代理桥接 + **sing-box TUN** 按 `.app` 路径内核级分流（界面一键下载官方内核） |

---

## 快速开始

### 1. 克隆仓库并安装依赖

```bash
git clone https://github.com/Hellowkeke/muse-multi-instance.git
cd muse-multi-instance
pip install -r requirements.txt
```

### 2. Windows 运行

1. 确保本机已从 Microsoft Store 安装官方 MUSE 桌面端（`Facebook.Muse`）。
2. 双击 `run.bat`（或运行 `python main.py`），同意管理员权限弹窗（WinDivert 驱动与 MSIX 注册需要）。
3. 首次启动会自动下载官方 WinDivert 2.2.2 驱动至 `vendor/windivert/`。
4. 点击 **「➕ 新建多开实例」**，配置独立代理 IP 并测速，创建完成后点击 **「▶ 启动选中」** 登录不同账号即可。

### 3. macOS 运行

1. 确保本机已安装官方 `Muse.app`（默认 `/Applications/Muse.app`，如在其他路径可设置 `export MUSE_APP_PATH="/path/to/Muse.app"`）。
2. 确保已安装 Python 3 与 Tkinter（Homebrew 用户可执行 `brew install python python-tk`）。
3. 首次运行赋予启动脚本执行权限并启动：
   ```bash
   chmod +x run_mac.command
   ./run_mac.command
   ```
4. 首次使用建议点击界面右上角 **「⬇ 安装 sing-box 内核」** 开启全流量 TUN 防泄漏。

> **提示**：使用独立代理期间请保持管理器窗口运行，关闭管理器将停止分流引擎。

---

## 致谢与第三方组件

- [WinDivert](https://github.com/basil00/WinDivert)（LGPLv3 / GPLv2）：Windows 端内核级网络包分流驱动（首次运行时自动从官方 Release 下载，未包含在本仓库中）。
- [sing-box](https://github.com/SagerNet/sing-box)（GPLv3）：macOS 端 TUN 进程分流内核（通过界面按钮按需从官方 Release 下载，未包含在本仓库中）。

## 免责声明

本项目仅供多账号效率管理、网络环境隔离及开发测试学习使用，请遵守所在地区法律法规及目标平台服务条款。使用本项目所产生的一切风险与责任由使用者自行承担。
