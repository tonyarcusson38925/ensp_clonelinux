# eNSP Linux (`ensp-linux`)

Native Linux runner and GTK4 visual workbench for **Huawei eNSP (`V100R003C00SPC200T`)** using QEMU/KVM, extracting base VDI virtual machine images, resource templates, UI icons, and example `.topo` labs directly from your local eNSP installer.

## Features
- **Real Huawei VRP Routers & WLAN (QEMU/KVM)**: Runs `AR1220`, `AR2220`, `AR2240`, `AR3260`, `AC6005`, `AC6605`, `AP2030DN`, `AP6050DN`, and `AD9430DN` directly via `qemu-system-i386 -enable-kvm` using the reverse-engineered `agentd` COM2 / FTP / TCP `56789` / TCP `40000` / UDP dataplane protocol — **no VirtualBox, no root privileges**.
- **Real Huawei VRP Switches & Firewall (32-bit Wine + Native Fallback)**: Runs original Win32 `eNSP_Switch.exe` (`S5700` / `S3700`) and `eNSP_Firewall.exe` (`USG5500` with security zones, interzone policies, NAT, etc.) directly on Linux via 32-bit `wine32` (`WINEARCH=win32`) with auto-patched memory layout/Wine fixes, pure-Python stub `packet.dll`, TCP console bridge, and UDP link-keepalive dataplane bridged seamlessly into `NetFabric` — automatically preferred when Wine + assets exist (`--backend auto|wine|native`, or `ENSP_SWITCH_BACKEND=native`). Also includes fast native Linux emulation (`S3700`, `S5700`, `USG5500`) when Wine is absent or `native` is selected.
- **Virtual Hosts & Cloud**: Native `PC`, `Server`, `Hub`, and `Cloud` nodes with real ARP/ICMP/IPv4 stacks.
- **GTK4 + VTE 3.91 Visual Workbench**: Topology canvas with extracted eNSP icons, drag-and-drop wiring, live link status, embedded VTE console tabs, bilingual **简体中文 / English** UI, `.topo` XML import/export, and `.pcap` packet capture.

## Requirements (Fedora / Linux)
- `qemu-system-i386`, `qemu-img` (with `/dev/kvm`)
- `wine` / `wine32` (32-bit Wine, optional — enables genuine Win32 `S5700`/`S3700` switches and `USG5500` firewalls)
- `innoextract`, `unzip`
- Python 3.10+ with PyGObject (`Gtk 4.0`, `Rsvg 2.0`, `Vte 3.91`, `GdkPixbuf 2.0`)

## Quick Start

1. Place your locally obtained `eNSP_V1_emuapps.com.zip` (or `eNSP V100R003C00SPC200T Setup.exe`) in the repository root or `~/下载` / `~/Downloads`.
2. Initialize assets (`assets/images/*.qcow2`, `assets/icons/`, `assets/templates/`, `assets/examples/`):
   ```bash
   ./ensp init-assets
   ```
3. Launch the visual GTK4 workbench:
   ```bash
   ./ensp gui
   ```
4. Or manage labs from the CLI:
   ```bash
   ./ensp models
   ./ensp init lab.ensp.json --name mylab
   ./ensp add-node lab.ensp.json AR1220 --name R1
   ./ensp add-node lab.ensp.json S5700 --name LSW1
   ./ensp add-node lab.ensp.json PC --name PC1
   ./ensp add-link lab.ensp.json R1:GE0/0/0 LSW1:GE0/0/1
   ./ensp add-link lab.ensp.json LSW1:GE0/0/2 PC1:Ethernet0/0/1
   ./ensp up -d lab.ensp.json
   ./ensp status lab.ensp.json
   ./ensp console lab.ensp.json R1
   ./ensp capture start lab.ensp.json R1:GE0/0/0 --out r1.pcap
   ./ensp down lab.ensp.json
   ```

## Tests

```bash
python3 -m unittest discover -s tests -v
```
