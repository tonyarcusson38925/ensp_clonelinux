# Changelog

All notable changes to **eNSP Linux (`ensp-linux`)** are documented in this file.

## [0.2.11] - 2026-12-25

### Fixed
- **`.topo` 导出丢失原始 `model` 名导致 `Client` 变 `PC`**：`NodeConfig` 新增 `raw_model` 字段，`import_topo()` 记录原始 XML `model` 属性，`export_topo()` 优先写回 `n.raw_model or n.model`，确保 `Client`、`Laptop`、`STA`、`MCS`、`AP6050`、`S5700-52C-SI` 等别名/细分型号往返 Windows eNSP 时不再被归一化变形。

### Tests
- `test_s3700_and_client_topo_roundtrip` 新增 `model="Client"` 导出往返断言；`test_core.py` + `test_gui.py` 共 **33/33** 通过。

---

## [0.2.10] - 2026-12-25

### Added
- **Windows 同款 `Client` / `Server` 图形化业务选项卡**：对照原版 `eNSP_PCClient.exe` / `eNSP_PCServer.exe` 语言资源，在 `HostConfigDialog`（默认尺寸 `640×560`，中英双语实时切换、后台异步执行）中新增：
  - `PC` / `Client`：**`HttpClient`**（URL 获取、响应预览、保存至 `ftp/index.html`）与 **`FtpClient`**（地址/端口/账密、登录/刷新、双栏本地与服务器文件列表、上传/下载）；
  - `Server`：**`HttpServer`**、**`FtpServer`**（端口、启停、状态、根目录）与 **`DNSServer`**（启停、域名/IP 增改删与记录点选列表）。

### Fixed
- **Wine 交换机并发启动后个别端口卡在 `DOWN`**：`WineSwitchRunner._udp_loop()` 在进入 `running` 且配置重放结束后约 `2s`，对已连线端口执行一次 `DOWN → 0.25s → UP` keepalive 边沿脉冲，避免错过初始边沿（如 `LSW2` `GE0/0/2–GE0/0/4`）。
- **CLI `ensp up -d` 与 GUI 目录分裂导致未载入已保存配置**：`cli.py` 中 `_lab_dir_for()` 改为优先复用 GUI 同名目录 `projects/<topo.name>`（仅在无同名目录且存在旧哈希目录时回退），双方共享同一份 `flash.dat` / `disk.qcow2` / `host.json`。
- **AR 控制台 `\r\n` 误触空行**：`TcpConsoleProxy` 按客户端连接将 `client → VRP` 方向的 `\r\n`（含跨分片拆分）折叠为单个 `\r`，避免自动化脚本发送 `save\r\n` 时被 VRP 拒绝。
- **首次 `tracert` 超时与 Server/Client 出厂占位 IPv6**：`NativeHost.tracert()` 超时自动重试 1 次（单次 `1.2s`）；`_parse_win_ensp_host_settings()` 过滤 Server/Client 的出厂占位 `2000::2/64 gw 2000::1`（保留 `raw_settings` 无损写回）。

### Tests
- 新增 CLI/GUI 目录统一、Server 占位 IPv6 过滤、`TcpConsoleProxy` `\r\n` 折叠与 `HttpClient`/`FtpClient`/`HttpServer`/`FtpServer`/`DNSServer` 选项卡测试；`test_core.py` + `test_gui.py` 共 **33/33** 通过，并额外通过 `test_wine_multiple_switches_concurrent_boot` 与 `test_two_ar1220_routers_boot_and_ping` 真机集成回归（**2/2**）。

---

## [0.2.9] - 2026-12-25

### Added
- **原生主机 HTTP / DNS / FTP 协议栈与 `Cloud` UDP 隧道**：新增 [net_services.py](ensp_linux/net_services.py) 并在 `NativeHost` 中接入用户态真实 TCP 三次握手/顺序重组/`FIN`/`RST`、HTTP/1.1 服务端（`Server` 默认 TCP `80`）与 `http get` / `curl` 客户端、RFC 1035 DNS 服务端（`Server` 默认 UDP `53`，支持 `A`/`AAAA`/`NXDOMAIN`）与 `nslookup`、FTP 服务端（`Server` 默认 TCP `21`，`PASV` 模式）与 `ftp ls/get/put` 客户端；`NativeHubBridge`（`Cloud`）新增可选 `udp_bindings` 宿主机 UDP 隧道桥接。
- **原生主机 IPv6 / NDP / ICMPv6 与 GUI 配置**：支持以太网 `0x86DD`、NDP `NS`/`NA`、ICMPv6 Echo/Time Exceeded、`ipv6` / `ping6` / `ping <ipv6>` / `ndp` 命令；`HostConfigDialog` 新增中英双语 IPv6 地址/前缀/网关编辑与清除，`.topo` 完整双向解析/回写 PC/MCS `-simpc_ipv6*` 与 Server/Client `-ipv6addr*`（实测 3 份 Windows IPv6 实验拓扑往返零差异）。
- **全部 22/22 官方 WLAN 模板精确建模与 `FRSW` 显式识别**：按 `assets/templates/resource_*.cfg` 补齐 `AP1010SN`–`AP9131DN`（含独立 `AP7050DE` `dt=261`）与 `R230D`/`R250D`（`WLAN_SAP_Base.qcow2`），`InterfaceDef` 增加 `panel_port` 字段，`FRSW` 注册为 `backend="unsupported"`（启动抛出明确 `NotImplementedError`，不再静默回退 `AR1220`）。

### Fixed
- **`S3700` 接口映射错位导致上行 `GE0/0/1..2` 保持 DOWN**：`models.py` 中 `_s3700_interfaces()` 由 `range(24)` / `24 + j` 修正为 `range(22)` / `22 + j`，与 `wine_switch.py` 及官方 `.topo` 对齐（`中级实训小综合项目.topo` 实测 `LSW3` `GE0/0/1..2` 均 `up/up`，且 `Client1 -> 23.0.0.3:8080` 经 `AR1` NAT + `AR3` NAT-Server 返回真实 `HTTP/1.1 200 OK`）。
- **`Client` 型号缺失别名被误判为 `AR1220`**：`MODEL_ALIASES` 新增 `"Client": "PC"` 与 `"AP6050": "AP6050DN"`，移除指向 `AP2030DN` 的错误别名（`AP4050DN`/`AP5030DN`/`AP7050DE`）；`resolve_model()` 按精确前缀保留 `AR201`/`AR2220`/`AR2240`/`AR3260`/`AR1220` 各自真实 `device_type_id`。
- **`.topo` 自定义路由器 `<slot>` 顺序及 `MCS`/`STA` 参数损坏**：`export_topo()` 新增 `_export_slot_index()` 按 `raw_slots` 实际顺序导出索引（修复 `Campus_Network.topo` 重开后 `AR1220` 的 `Ethernet` ↔ `GE` 互换，42 个 `.topo` 往返零差异）；`_update_win_ensp_host_settings()` 优先按 `raw_settings` 格式判断并补齐 `-simsta_*` 解析/回写。
- **GUI 退出残留子进程与升级兼容细节**：`launch_gui()` 通过 `GLib.unix_signal_add` 注册 `SIGTERM`/`SIGINT` 清理回调调用 `manager.stop_all()`；旧 `host.json` 缺少 `ipv6` 字段时不再覆盖 `.topo` 导入值；FTP `RETR/STOR` 报错时立即释放 `PASV` 端口；修复 `ftp server` 子命令参数偏移及测试 `ResourceWarning`。

### Tests
- 完整测试套件（`test_core.py`、`test_gui.py`、真实 QEMU/KVM 与 Wine 联调 `test_integration.py`）**36/36 全部通过**（含全部 22 个官方 `resource_*.cfg` 字段级零差异校验、42 个 `.topo` 往返零差异校验及 3 份 IPv6 实验拓扑往返零差异校验）。

---

## [0.2.8] - 2026-12-24

### Added
- **保存/导出自动同步设备配置到拓扑目录**：在 `startup_cfg.py` 新增 `atomic_write_bytes()`、字节级对齐原版 Windows eNSP 的 `encode_flash_efz()` / `decode_flash_efz()`（32MB `flash.dat` 编码约 `2.5ms`），以及关机状态下从 `disk.qcow2` 提取 `dev/download/vrpcfg.zip` 的 `extract_vrpcfg_from_qcow2()`（依赖 `qemu-img` + `7z`）。
- **`LabManager.export_device_configs()`**：统一同步 `qemu_vrp` 路由器的 `vrpcfg.zip`（运行中 FTP 拉取、关机从镜像提取、兜底读缓存）及 `wine_switch` / `wine_fw` 交换机与防火墙的 `flash.efz` 到 `<topo_dir>/<node_id>/`，并在本地保存时调用 `mark_applied()` 避免下次启动重复通过 CLI 灌入配置；接入 GUI 的保存 / 另存为 / 导出 `.topo` 与 CLI `./ensp export-topo`。

### Fixed
- **`export_topo()` 跳过已存在旧配置及覆盖刚导出配置**：移除 `and not dst_file.exists()` 允许新版配置覆盖旧文件，并新增 `skip_cfg_nodes` 参数防止导出时旧 `node.startup_cfg` 反向覆盖刚刚同步的最新配置。

### Changed
- **全面移除 `.ensp.json`，统一使用 `.topo`**：删除 `Topology.to_dict()` / `from_dict()`，`save()` 与 `load()` 仅接受 `.topo`（其余后缀抛出 `ValueError`）；GUI 打开/另存为对话框、CLI 帮助文案及 `README.md` 示例均统一为 `.topo`。

### Tests
- 新增 `test_flash_efz_codec_roundtrip`、`test_export_topo_overwrites_stale_sibling_cfg`（含 `skip_cfg_nodes`）与 `test_export_device_configs_writes_vrpcfg_and_flash_efz`；既有 3 条读写用例迁移至 `.topo` 并补充拒绝 `.ensp.json` 断言。`test_core.py` + `test_gui.py` 共 **28/28** 通过。
- 经 `./ensp export-topo` 端到端实测及真实 Windows 版 eNSP（`windows10` 容器）打开验证通过（5 台 `vrpcfg.zip` + 4 台 `flash.efz` 全部正常加载）。

---

## [0.2.7] - 2026-12-23

### Added
- **Windows eNSP `.topo` 无损双向互转**：导出纯正 Windows eNSP 格式（移除 `srcIfName`、`tarIfName`、`startup_cfg` 等非标属性），采用与真实 Windows eNSP 一致的 `<?xml version="1.0" encoding="UNICODE" ?>` 声明与 `GB18030` 编码；完整保留 `topo_version`、`extra_dev_attrs`、`raw_slots`、`raw_settings`（含 IPv6/IGMP/DNS 等字段）、`<interfacePair>` 标签偏移 `extra_attrs` 与 `<txttip>` 样式 `extra_attrs`；支持 PC `-simpc_*` 与 Server `-ipaddr` 参数双向解析/写回、AR 扩展板卡 `<slot isMainBoard="0" id="3" type="9" />` 及 `GE4/0/x` 位置映射，并在导出时自动将外部 `startup_cfg` 拷贝至 `<topo_dir>/<node_id>/` 同级目录。

### Changed
- **打开 `.topo` 后直接保存回原 `.topo` 文件**：`EnspWindow._load_path()` 保留 `.topo` 路径（不再清空为 `None` 而弹另存为 `.ensp.json`）。
- **独立主窗口层级**：移除 `ConsoleWindow` 与 `HostConfigDialog` 的 `transient_for` / `destroy_with_parent` 绑定（改用 `application=parent.get_application()`），主窗口可自由置于 CLI 和配置窗口之上。

### Tests
- 扩展 `test_topology_crud_and_roundtrip` 覆盖纯 Windows XML 零非标属性、`GB18030` 编码、`<slot isMainBoard="0" id="3" type="9" />`、`GE4/0/2` 往返、PC/Server 参数及外部 `startup_cfg` 同级复制；`test_gui.py` 新增 `get_transient_for() is None` 断言。
- 在真实 Windows 版 eNSP（`windows10` 容器）中实测通过：Linux 导出含中文批注拓扑无乱码、`4GEW-T` 扩展卡与 `GE4/0/0` 链路正常、PC1 DHCP/PC2 静态/Server1 静态参数一致、Linux 从零新建拓扑可正常打开并识别扩展卡，以及 Windows 保存后回导 Linux 零链路差异（`15/15`）。

---

## [0.2.6] - 2026-12-23

### Added
- **PC / Server 原生 DHCPv4 客户端**：在 `NativeHost` 中实现完整 RFC 2131 DORA（`Discover` / `Offer` / `Request` / `Ack`）与 `DHCPRELEASE`（真实 Ethernet/IPv4/UDP 68↔67，含 UDP 伪首部校验和，无 IP 状态下直接接收 DHCP 响应），支持 `ipconfig /all`、`ipconfig /renew`、`ipconfig /release`、`dhcp [renew|release|status]` CLI 命令；`LabManager`、`host.json` 与画布角标完整持久化并展示 `ip_mode` 与 `dns`；`.topo` 导入识别 `-simpc_dhcp_state 1`；设备启动且处于 DHCP 模式时自动发起获取租约。
- **PC 图形化配置 DHCP 交互**：`HostConfigDialog` 新增 `Static / DHCP` 模式切换、`DNS` 字段、DHCP 状态栏与 `获取/续约` / `释放租约` 按钮，工具页新增 `ipconfig /renew` 与 `ipconfig /release` 快捷按钮。
- **QEMU `resource.cfg` 扩展板卡 `slotinfo` 支持**：`DeviceModel` 新增 `slot_info` 字段，`_build_resource_cfg()` 自动输出 `slotinfo[<slot>] = <card_type>`，打通 AR 路由器扩展 `4GEW-T`（`slotinfo[3] = 9`）板卡。

### Fixed
- **AR 路由器全部误用 AR201（`device_type=33`）导致 `Vlanif` 不支持 `nat outbound`**：依据 `eNSP_Client.exe` 与实机验证拆分为真实型号——`AR1220=8`（2× 三层 `GE0/0/0..1` + 8× 二层 `Ethernet0/0/0..7`）、`AR2220=3` / `AR2240=4` / `AR3260=5`（`GE0/0/0..2` + `4GEW-T` `GE4/0/0..3`，共 7 个三层路由口，全部支持 `nat outbound` / `nat server` / `nat static`），并保留显式 `AR201=33` 型号；`resolve_interface()` 与 `.topo` 导入仅在包含 `Ethernet0/0/8` 的型号上做 fallback。
- **WLAN 设备 `device_type` 错配**：依据官方 `assets/templates/resource_*.cfg` 修正 `AC6605`（`33 → 22`，并补齐 `_ac6605_interfaces()` 24 口 `GigabitEthernet` 模板）、`AP6050DN`（`111 → 258`）与 `AD9430DN`（`111 → 245`）。
- **Wine 交换机/防火墙自定义 `sysname` 导致开机一直自动回车**：`wine_switch.py` 原先仅匹配固定 `b"<Huawei>"`，设备保存自定义主机名后长期停在 `booting` 并每 1.2 秒发送 `\r\n`。现新增 `_is_vrp_ready_prompt()` 正则识别任意自定义用户视图/系统视图提示符（排除 `[V200R003C00]` 版本头与 `\x00`），并在应用启动配置期间暂停探测回车。

### Tests
- 新增/更新模型与 `slotinfo` 测试、DHCPv4 DORA/释放与 `.topo` 导入测试、GUI DHCP 模式切换测试以及 `_is_vrp_ready_prompt` 回归测试（共 25 项全部通过）；并通过双 `AR1220 (dt=8)` 互通集成测试及 `AR2220 (dt=3, 4GEW-T)` NAT+DHCP+Ping、`AC6605 (dt=22)`、`AP6050DN (dt=258)`、`AD9430DN (dt=245)` 真机启动验证。

---

## [0.2.5] - 2026-12-23

### Added
- **`.topo` 区划框（`<shapes>`）完整导入/导出与画布渲染**：新增 `TopoShape` 数据结构与 `Topology.shapes` 字段（兼容旧版不含 `shapes` 的 `.ensp.json`），支持矩形（`type=1`）、椭圆（`type=2`）、直线（`type=0`）、Windows `COLORREF` 颜色、填充选项、边框线宽与虚线/点线样式，并在深色画布背景网格之上、连线/注释/设备之下按 XML 顺序绘制；纯黑装饰线（`type=0, color=0`）自动提亮为浅灰蓝以适配深色主题。

### Fixed
- **GBK/GB18030 `.topo` 文件中文乱码**：新增 `_decode_topo_bytes()`，按 `UTF-16 BOM -> UTF-8 BOM -> 严格 UTF-8 -> GB18030` 顺序解码 `.topo` XML，修复声明 `encoding="UNICODE"` 但实际为 GBK/GB18030 编码的拓扑（含 4 个官方示例及实训拓扑）导入后出现乱码/替换符的问题。
- **画布中文显示方框（豆腐块）**：画布文本测量与绘制从 Cairo 简易 API（`cr.show_text` / `cr.text_extents`）迁移至 `PangoCairo`，启用 fontconfig 字体回退以正常渲染中文注释、设备名、接口标签与主机 IP 角标。

### Tests
- 新增 `test_import_gb18030_topo_notes`、`test_import_and_roundtrip_topo_shapes` 与 `test_canvas_renders_cjk_notes_with_pango`，并在 `test_import_official_example_topo` 中补充内置示例的 `shapes` 数量及注释无替换符校验（共 23 项全部通过）。

---

## [0.2.4] - 2026-12-21

### Added
- **全设备 `.cfg` / `vrpcfg.zip` 启动配置自动导入**：新增 [startup_cfg.py](ensp_linux/startup_cfg.py) 解析器与控制台重放器（自动识别缩进子视图并插入 `return` + `system-view`，通过 `.startup_cfg_applied.sha256` 避免重复覆盖已保存配置），并统一接入 `WineSwitchRunner`（`S3700`/`S5700`）、`WineFirewallRunner`（`USG5500`）与 `QemuVrpRunner`（`AR`/`WLAN`）。

### Fixed
- **QEMU 路由器仅上传 FTP 不一定自动应用明文/精简 `vrpcfg.zip`**：在 `QemuVrpRunner` 控制台就绪后补齐 `apply_startup_cfg_over_console()` 自动导入兜底。

### Tests
- 新增 `test_startup_cfg_command_extraction_and_marker`，并通过 `Demo-R1`（`AR2220`）和 `Demo-LSW1`（`S5700`）真机从 `.topo` 自动导入验证。

---

## [0.2.3] - 2026-12-21

### Fixed
- **COM2 静态配置 55 字节分帧竞态（根治 `R2` / `R4` FTP 超时）**：从实机 `R2`、`R4` 的 `com1.log` 定位出 `agentd` 在 COM2 首轮读取 28 字节 `buf1` 的循环未减去已读字节数（出现 `17 + 16 = 33`、`12 + 28 = 40` 越界吞入 27 字节 `buf2`），导致配置损坏且 `bftpd` 永不启动。现新增 `QemuVrpRunner._send_com2_framed()`：启用 `TCP_NODELAY`，先发前 28 字节并等待 `com1.log` 中 `Read data buf` 累计达到 28 字节后，再发送剩余 27 字节，彻底杜绝两帧串读。

### Tests
- 新增 `test_com2_framed_send_splits_28_and_27`，并使用 4 台并发启动的 `AR2220` / `AR3260` 真机验证通过。

---

## [0.2.2] - 2026-12-21

### Added
- **启动日志持久化**：`QemuVrpRunner` 新增追加写入的 `boot.log`（记录启动参数、重试信息、运行就绪及失败原因与 `qemu.log` 末尾输出），重启设备不再丢失上次失败现场。
- **GUI 异步错误可见性**：设备异步启动失败进入 `error` 状态时，底部状态栏与设备右键菜单头部会直接显示 `last_error` 详情。

### Changed
- **高并发冷启动容错**：`QemuVrpRunner` 为 FTP 上传新增自动重试（3 次，超时 15s），适当放宽 COM2 / FTP / Control / Console 超时，并在 `Start All` 中为非原生虚拟机增加 0.35s 错峰启动间隔以减轻 CPU 争抢。

### Tests
- 新增 `test_qemu_boot_log_and_ftp_retry` 及 GUI 异步错误状态栏展示断言（共 18 项全部通过）。

---

## [0.2.1] - 2026-12-21

### Fixed
- **并发启动随机端口碰撞**：在 `net_fabric.py` 中增加线程安全的进程级 TCP/UDP 端口预留表（`reserve_tcp_port` / `release_tcp_port` / `release_udp_port`），`alloc_free_tcp_port()`、`alloc_free_udp_port()` 及 `alloc_free_tcp_port_range()` 均避免重复分配已预留端口，并在 `NetFabric`、`QemuVrpRunner`、`NativeHost`、`WineSwitchRunner`、`WineFirewallRunner` 停止时统一释放，修复多台 QEMU/WLAN 设备并发启动时 `Address already in use`（实机 `AP2030DN` 撞端口）的问题。
- **QEMU 握手超时残留孤儿进程**：`QemuVrpRunner._bootstrap_sequence()` 在启动握手异常时改为终止子进程、释放端口、关闭控制台代理，并将状态正确标记为 `"error"`。

### Changed
- 更新 `models.py` 中 `PC` / `Server` 设备描述与 [README.md](README.md) 中英文特性说明，与 `v0.2.x` 实际功能对齐。

### Tests
- 新增 `test_concurrent_port_reservation_no_collision`，验证多端口并发分配与多台 `QemuVrpRunner` 端口互不重叠及 `stop()` 回收（共 17 项全部通过）。

---

## [0.2.0] - 2026-12-21

### Added
- **PC / Server 图形化配置窗口 (`HostConfigDialog`)**:
  - 双击画布上的 `PC` / `Server` 直接打开配置对话框（右键菜单顶部亦新增 **图形化配置 / Configure (GUI)**），同时保留独立 TTY CLI 终端入口。
  - **基础配置**：支持编辑设备名称、IPv4 地址、子网掩码（点分十进制或前缀长度）、默认网关与单播 MAC 地址，内置内联校验错误提示、**清除 IP**、启停切换及接口/对端连线状态展示，支持运行态热更新与 `node.settings` / `host.json` 双向持久化。
  - **命令行与测试**：内置后台异步 **Ping** 与 **Tracert** 工具、`ipconfig` / `arp` 快捷查看与独立 TTY 入口。
  - **画布展示**：配置 IP 的 `PC` / `Server` 在名称下方显示地址标签（如 `192.168.1.10/24`）。
- **`NativeHost` 诊断与协议增强**:
  - `_send_ipv4()` 支持自定义 `ttl`，新增 ICMP Time Exceeded (Type 11) 解析、`tracert <ip>` 命令与跨网段缺少网关时的明确错误提示。
- **GTK4 工作台体验优化**:
  - 新增未保存变更标记（窗口标题 `*`）及新建 / 打开 / 切换示例 / 关闭窗口时的放弃确认弹窗。
  - 支持快捷键 `Ctrl+S`（保存）、`Ctrl+Shift+S`（另存为）、`Ctrl+O`（打开）、`Ctrl+N`（新建），并在 `⚙` 菜单新增 **另存为** 和 **导出 `.topo`**。
  - 滚轮缩放改为以鼠标位置为中心（`_zoom_at`），背景网格改为视口裁剪渲染。
  - 非原生设备（QEMU/Wine）启动及 **全部启动** 改为后台线程异步执行，避免阻塞 GTK 主线程。
  - `HostConfigDialog` 实现 `refresh_lang()`，随主窗口中英文切换实时刷新。
  - `.topo` XML 导入/导出支持保留 JSON 格式的节点 `settings` 字段，兼容全部 40 个官方示例 `.topo`；保存拓扑前通过 `sync_host_settings()` 将 CLI `ipconfig` 更改回写至拓扑节点。

### Fixed
- **删除连线 / 节点未断开底层矩阵**：`_delete_link()` 与 `_delete_node()` 现在会立即调用 `NetFabric.disconnect()` / `disconnect_node()`。
- **全部停止后再启动 UDP 发送失效**：`NetFabric.start()` 现在会检测并重建已关闭的 `_udp_send_sock`。
- **默认 MAC 碰撞**：`Topology._next_mac()` 改为分配最小未占用编号，避免删除早期节点后新增节点出现重复 MAC。
- **CLI `up -d` 误报成功**：启动等待期间通过 `os.waitpid(pid, os.WNOHANG)` 检测子进程异常退出并提示查看 `daemon.log`；同时处理 `control.sock` 非法 JSON。
- **ICMP 串包防护**：`NativeHost` 接收 Echo Reply 时校验 `ident == 0x4321`。
- **异常可观测性**：`NetFabric`、`vm.py` 与 `gui.py` 关键路径补充 `logging` 记录，替换静默 `pass`。

### Tests
- 在 `tests/test_core.py` 与 `tests/test_gui.py` 中新增主机配置校验与热更新、MAC 唯一性、`NetFabric` 重启与断开、`tracert` 与 ICMP `ident` 过滤、CLI 回写与 `.topo` settings 往返、鼠标锚点缩放、脏标记及语言切换测试（共 16 项全部通过）。

---

## [0.1.0] - 2026-12-18

### Added
- 初始开源版本：基于 QEMU/KVM 的 VRP 路由器/WLAN 运行器、基于 32 位 Wine 的 `S3700`/`S5700`/`USG5500` 运行器、用户态 `NetFabric` 与原生 `PC`/`Server`/`Hub`/`Cloud` 节点、CLI 工具、GTK4 + VTE 3.91 可视化工作台、`.topo` XML 导入/导出（40 个官方示例拓扑校验）及 MIT 许可与中英双语 README。
