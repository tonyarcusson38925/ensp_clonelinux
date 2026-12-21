<div align="center">

# eNSP Linux (`ensp-linux`)

**Native Linux Compatibility Runner & GTK4 Visual Workbench for eNSP**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776ab.svg)](pyproject.toml)
[![UI](https://img.shields.io/badge/GUI-GTK4%20%2B%20VTE%203.91-4a86cf.svg)](#)
[![Virtualization](https://img.shields.io/badge/Runtime-QEMU%2FKVM%20%26%20Wine32-orange.svg)](#)

[简体中文](#简体中文) · [English](#english)

</div>

---

## 简体中文

### 项目简介

**eNSP Linux** 是一个面向 Linux 桌面环境的第三方、非官方 eNSP（`V100R003C00SPC200T`）原生兼容运行器与 GTK4 可视化实验工作台。项目通过 **QEMU/KVM** 与 **32 位 Wine (`wine32`)** 在 Linux 上直接驱动真实设备系统镜像与程序，**无需 VirtualBox，也无需 root 权限**。

> [!IMPORTANT]
> **仓库范围与免责声明**
> - 本仓库**仅包含**自主编写的开源启动器、虚拟网络交换引擎、GTK4 界面与测试代码，**不包含也不分发**任何华为 eNSP 安装包、VRP 磁盘镜像（`.vdi` / `.qcow2`）、Win32 二进制（`eNSP_Switch.exe` / `eNSP_Firewall.exe`）、官方图标或示例拓扑文件（上述文件均已在 `.gitignore` 中排除）。
> - 请通过合法渠道自行获取原版 eNSP 安装包并遵守其软件许可协议；**Huawei / eNSP** 商标归华为技术有限公司所有，本项目与其无任何官方关联、授权或背书关系。

### 核心特性

- **真实路由器与无线控制器/AP（QEMU/KVM）**：基于逆向还原的 `agentd` COM2 / FTP / TCP `56789` / TCP `40000` / UDP 数据面协议，以 `qemu-system-i386 -enable-kvm` 直接启动原版 VRP 镜像，并通过宿主机 `TcpConsoleProxy` 实现控制台多连接复用与断线重连。
- **真实交换机与防火墙（32 位 Wine）**：在隔离工作目录中通过 `wine32`（`WINEARCH=win32`）运行原版 `eNSP_Switch.exe`（`S3700` / `S5700`）与 `eNSP_Firewall.exe`（`USG5500` 及 `P1`/`P2` vCPU 子进程），内置运行时内存与 DWARF/socket 兼容性补丁、纯 Python 构造的 `packet.dll` 桩库、以及跨实例不冲突的动态 `SetWinSockOffset` 端口分配。
- **原生虚拟终端与二层桥接**：内置 `PC`、`Server`、`Hub`、`Cloud` 原生节点与用户态以太网交换矩阵 `NetFabric`，支持 ARP/IPv4/ICMP/`tracert` 协议栈与 `.pcap` 抓包。
- **GTK4 + VTE 3.91 可视化工作台**：
  - 左侧紧凑方形设备面板，支持**拖放放置**与单击添加；
  - 参照原版 eNSP 的**指针 / 网线 / 注释**工具与设备接口选择菜单、虚线连线预览；
  - 双击 `PC` / `Server` 打开**图形化配置窗口**（主机名、IPv4/掩码/网关/MAC 热更新、清除 IP、异步 `Ping` / `Tracert` 与快捷 `ipconfig`/`arp`）；双击网络设备打开**独立 TTY 终端窗口**（已适配 VRP `0x08` 退格键）；
  - 支持未保存标记（`*`）与放弃确认、`Ctrl+S/O/N` 快捷键、鼠标中心缩放、后台异步启动设备；
  - 画布设备与链路右键菜单（配置、启停、连线、抓包、删除）及多行文字注释增改删；
  - 完整支持原版 `.topo` 导入/导出（40 个官方示例拓扑节点、连线与注释坐标已全量校验，且导出 `.topo` 保留节点 `settings`）及中英文实时切换。

### 支持设备列表

| 类别 | 型号 | 运行后端 | 说明 |
| :--- | :--- | :--- | :--- |
| 路由器 | `AR1220` / `AR2220` / `AR2240` / `AR3260` | QEMU/KVM (`AR_Base.qcow2`) | 真机 VRP 路由系统 |
| 交换机 | `S3700` / `S5700` | 32 位 Wine (`eNSP_Switch.exe`) | 真机 VRP L2/L3 交换机 |
| 防火墙 | `USG5500` | 32 位 Wine (`eNSP_Firewall.exe` + P1/P2) | 真机 VRP 防火墙（安全域/策略/NAT） |
| 无线 WLAN | `AC6005` / `AC6605` / `AP2030DN` / `AP6050DN` / `AD9430DN` | QEMU/KVM (`WLAN_*_Base.qcow2`) | 已接入镜像与控制协议（建议按需测试） |
| 终端与桥接 | `PC` / `Server` / `Hub` / `Cloud` | 原生 Python 引擎 | `NativeHost` / `NativeHubBridge` |

### 运行环境要求（Fedora / Linux）

- `qemu-system-i386`、`qemu-img`（建议开启 `/dev/kvm` 硬件虚拟化）
- `wine` / `wine32`（32 位 Wine，用于运行 `S3700` / `S5700` / `USG5500`）
- `innoextract`、`unzip`（用于从安装包提取本地资产）
- Python `3.10+` 与 PyGObject（`Gtk 4.0`、`Rsvg 2.0`、`Vte 3.91`、`GdkPixbuf 2.0`）

### 快速开始

1. **准备本地安装包**
   将自行获取的 `eNSP_V1_emuapps.com.zip` 或 `eNSP V100R003C00SPC200T Setup.exe` 放在仓库根目录、`$HOME/下载` 或 `$HOME/Downloads`。
2. **提取本地运行资产**（生成到本地 `assets/` 目录）：
   ```bash
   ./ensp init-assets
   ```
3. **启动图形工作台**（可选安装桌面菜单快捷方式）：
   ```bash
   ./ensp gui
   ./ensp install-desktop
   ```
4. **命令行管理实验**：
   ```bash
   ./ensp models
   ./ensp init lab.ensp.json --name mylab
   ./ensp add-node lab.ensp.json AR1220 --name R1
   ./ensp add-node lab.ensp.json S5700 --name LSW1
   ./ensp add-node lab.ensp.json USG5500 --name FW1
   ./ensp add-node lab.ensp.json PC --name PC1
   ./ensp add-link lab.ensp.json R1:GE0/0/0 LSW1:GE0/0/1
   ./ensp add-link lab.ensp.json LSW1:GE0/0/2 PC1:Ethernet0/0/1
   ./ensp up -d lab.ensp.json
   ./ensp status lab.ensp.json
   ./ensp console lab.ensp.json R1
   ./ensp capture start lab.ensp.json R1:GE0/0/0 --out r1.pcap
   ./ensp down lab.ensp.json
   ```

### 项目结构

```text
ensp_linux/       核心包（QEMU/Wine 运行器、网络交换矩阵、.topo 解析、CLI 与 GTK4 GUI）
tests/            单元测试、GTK4 GUI 测试及真机端到端集成测试
ensp              CLI / GUI 启动入口脚本
pyproject.toml    包元数据与入口配置
LICENSE           MIT 开源协议
assets/           本地提取的镜像/图标/二进制资产（被 .gitignore 忽略）
projects/         本地实验运行目录（被 .gitignore 忽略）
```

### 测试

```bash
# 运行核心单元测试与 GUI 测试
python3 -m unittest tests/test_core.py tests/test_gui.py -v

# 运行包含真实 QEMU/KVM 与 Wine 联调在内的完整测试套件
python3 -m unittest discover -s tests -v
```

### 开源协议

本项目源代码采用 [MIT License](LICENSE) 开源；用户本地自行提取的第三方镜像与程序仍受原版权方许可条款约束。

---

## English

### Overview

**eNSP Linux** is an unofficial, open-source Linux compatibility runner and GTK4 visual workbench for **eNSP (`V100R003C00SPC200T`)**. It runs VRP routers, switches, and firewalls natively on Linux via **QEMU/KVM** and **32-bit Wine (`wine32`)** — **no VirtualBox, no root privileges required**.

> [!IMPORTANT]
> **Repository Scope & Disclaimer**
> - This repository contains **only** original open-source runner, virtual fabric, CLI, GUI, and test source code. It intentionally does **not** include or redistribute any Huawei eNSP installer, VRP disk images (`.vdi` / `.qcow2`), Win32 executables/DLLs (`eNSP_Switch.exe` / `eNSP_Firewall.exe`), UI icons, or `.topo` labs — all such third-party files are excluded via `.gitignore`.
> - Obtain the original eNSP installer through legitimate channels and comply with its license. **Huawei** and **eNSP** are trademarks of Huawei Technologies Co., Ltd. This project is an independent interoperability tool and is **not** affiliated with, endorsed by, or an official release of Huawei Technologies Co., Ltd.

### Key Features

- **Real VRP Routers & WLAN (QEMU/KVM)**: Boots `AR1220`–`AR3260` and WLAN images directly with `qemu-system-i386 -enable-kvm` using the reverse-engineered `agentd` COM2 / FTP / TCP `56789` / TCP `40000` / UDP dataplane protocol, fronted by a host-side `TcpConsoleProxy` so early console connections never race VM boot readiness.
- **Real VRP Switches & Firewall (32-bit Wine)**: Runs `eNSP_Switch.exe` (`S3700` / `S5700`) and `eNSP_Firewall.exe` (`USG5500` with `P1`/`P2` vCPU child processes) under 32-bit `wine32` (`WINEARCH=win32`), featuring runtime PE compatibility patches, a pure-Python stub `packet.dll`, and dynamic `SetWinSockOffset` port isolation for running multiple switches and firewalls concurrently.
- **Native Hosts & Ethernet Fabric**: Userspace `NetFabric` L2 switching with `.pcap` packet capture plus native `PC`, `Server`, `Hub`, and `Cloud` nodes supporting ARP/IPv4/ICMP/`tracert`.
- **GTK4 + VTE 3.91 Visual Workbench**:
  - Compact square device palette supporting both **drag-and-drop** and click-to-place;
  - eNSP-style **Select / Copper Cable / Note** tools with per-device port menus and rubber-band preview;
  - Double-click `PC` / `Server` to open the **graphical configuration dialog** (live hostname, IPv4/mask/gateway/MAC editing, Clear IP, async `Ping` / `Tracert`, quick `ipconfig`/`arp`); double-click network devices for standalone **TTY terminal windows** (configured with `ASCII_BACKSPACE` for VRP compatibility);
  - Unsaved-changes guard (`*`), `Ctrl+S/O/N` shortcuts, mouse-anchored zooming, and background async startup for QEMU/Wine nodes;
  - Context menus on canvas nodes and links (configure, start, stop, connect, capture, delete) and editable multi-line text annotations;
  - Bilingual **English / 简体中文** UI (including live updates on open config dialogs) and full `.topo` XML import/export (verified across all 40 official example topologies, preserving node `settings`).

### Supported Models

| Category | Models | Backend | Notes |
| :--- | :--- | :--- | :--- |
| Routers | `AR1220`, `AR2220`, `AR2240`, `AR3260` | QEMU/KVM (`AR_Base.qcow2`) | Genuine VRP router VM |
| Switches | `S3700`, `S5700` | 32-bit Wine (`eNSP_Switch.exe`) | Genuine Win32 VRP switch |
| Firewall | `USG5500` | 32-bit Wine (`eNSP_Firewall.exe` + P1/P2) | Genuine VRP firewall (zones, policies, NAT) |
| WLAN | `AC6005`, `AC6605`, `AP2030DN`, `AP6050DN`, `AD9430DN` | QEMU/KVM (`WLAN_*_Base.qcow2`) | Wired to `QemuVrpRunner` |
| Hosts & Bridge | `PC`, `Server`, `Hub`, `Cloud` | Native Python | `NativeHost` / `NativeHubBridge` |

### Requirements (Fedora / Linux)

- `qemu-system-i386`, `qemu-img` (with `/dev/kvm`)
- `wine` / `wine32` (32-bit Wine for `S3700` / `S5700` / `USG5500`)
- `innoextract`, `unzip`
- Python `3.10+` with PyGObject (`Gtk 4.0`, `Rsvg 2.0`, `Vte 3.91`, `GdkPixbuf 2.0`)

### Quick Start

1. Place your locally obtained `eNSP_V1_emuapps.com.zip` (or `eNSP V100R003C00SPC200T Setup.exe`) in the repository root, `~/Downloads`, or `~/下载`.
2. Extract local assets (`assets/images/*.qcow2`, `assets/icons/`, `assets/templates/`, `assets/examples/`, `assets/wine_bins/`):
   ```bash
   ./ensp init-assets
   ```
3. Launch the GTK4 workbench (optionally install desktop entry and `~/.local/bin/ensp`):
   ```bash
   ./ensp gui
   ./ensp install-desktop
   ```
4. Or manage labs from the CLI:
   ```bash
   ./ensp models
   ./ensp init lab.ensp.json --name mylab
   ./ensp add-node lab.ensp.json AR1220 --name R1
   ./ensp add-node lab.ensp.json S5700 --name LSW1
   ./ensp add-node lab.ensp.json USG5500 --name FW1
   ./ensp add-node lab.ensp.json PC --name PC1
   ./ensp add-link lab.ensp.json R1:GE0/0/0 LSW1:GE0/0/1
   ./ensp add-link lab.ensp.json LSW1:GE0/0/2 PC1:Ethernet0/0/1
   ./ensp up -d lab.ensp.json
   ./ensp status lab.ensp.json
   ./ensp console lab.ensp.json R1
   ./ensp capture start lab.ensp.json R1:GE0/0/0 --out r1.pcap
   ./ensp down lab.ensp.json
   ```

### Project Layout

```text
ensp_linux/       Runners, virtual NetFabric, .topo XML parser, CLI, and GTK4 GUI
tests/            Unit, GTK4 GUI, and live QEMU/Wine integration tests
ensp              CLI / GUI launcher entrypoint
pyproject.toml    Project metadata and console entrypoint
LICENSE           MIT License
assets/           Locally extracted images, icons, and Win32 binaries (gitignored)
projects/         Local lab working directories (gitignored)
```

### Tests

```bash
# Run fast unit and GUI tests
python3 -m unittest tests/test_core.py tests/test_gui.py -v

# Run full suite including live QEMU/KVM & Wine integration tests
python3 -m unittest discover -s tests -v
```

### License

All source code in this repository is licensed under the [MIT License](LICENSE). Third-party software, binaries, and images extracted locally by the user remain subject to their respective owners' terms.
