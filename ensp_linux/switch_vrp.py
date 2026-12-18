import ipaddress
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .models import DeviceModel, resolve_interface
from .net_fabric import NetFabric, alloc_free_tcp_port


def _mac_bytes(mac: str) -> bytes:
    return bytes.fromhex(mac.replace(":", "").replace("-", ""))


def _mac_str(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b[:6])


def _huawei_mac(b: bytes) -> str:
    h = b[:6].hex()
    return f"{h[0:4]}-{h[4:8]}-{h[8:12]}"


def _checksum(data: bytes) -> int:
    if len(data) % 2 == 1:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def _parse_vlan_tokens(tokens: list[str]) -> set[int]:
    if not tokens:
        return set()
    if tokens[0].lower() == "all":
        return set(range(1, 4095))
    vlans: set[int] = set()
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok.lower() == "to" and i > 0 and i + 1 < len(tokens):
            start = int(tokens[i - 1])
            end = int(tokens[i + 1])
            vlans.update(range(min(start, end), max(start, end) + 1))
            i += 2
            continue
        if tok.isdigit():
            v = int(tok)
            if 1 <= v <= 4094:
                vlans.add(v)
        i += 1
    return vlans


@dataclass
class SwitchPortCfg:
    name: str
    admin_up: bool = True
    link_type: str = "hybrid"       # Huawei default on S5700/S3700 is hybrid (VLAN 1 untagged)
    pvid: int = 1
    allowed_vlans: set[int] = field(default_factory=lambda: {1})
    untagged_vlans: set[int] = field(default_factory=lambda: {1})
    tagged_vlans: set[int] = field(default_factory=set)
    ip_addr: str = ""
    ip_prefix: int = 0
    zone: str = "trust"


@dataclass
class VlanifCfg:
    vid: int
    ip_addr: str = ""
    prefix: int = 24
    admin_up: bool = True


@dataclass
class MacEntry:
    mac: bytes
    vid: int
    port_name: str
    updated_at: float


@dataclass
class ArpEntry:
    ip: str
    mac: bytes
    vid: int
    out_port: str
    updated_at: float


@dataclass
class StaticRoute:
    network: ipaddress.IPv4Network
    nexthop: str


class NativeSwitchVrp:
    """Native Linux Huawei VRP-style L2/L3 Switch (S3700/S5700) and Firewall (USG5500) engine."""

    def __init__(
        self,
        node_id: str,
        node_name: str,
        model: DeviceModel,
        work_dir: Path,
        fabric: NetFabric,
        *,
        mac: str = "00:e0:fc:00:01:01",
        console_port: int = 0,
        on_state: Callable[[str], None] | None = None,
    ) -> None:
        self.node_id = node_id
        self.node_name = node_name
        self.sysname = node_name
        self.model = model
        self.work_dir = work_dir
        self.fabric = fabric
        self.mac = mac
        self.mac_bytes = _mac_bytes(mac)
        self.console_port = console_port or alloc_free_tcp_port()
        self.on_state = on_state

        self.state = "stopped"
        self._lock = threading.RLock()
        self._running = False
        self._srv_sock: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None

        self.vlans: dict[int, str] = {1: "VLAN0001"}
        self.ports: dict[str, SwitchPortCfg] = {
            iface.name: SwitchPortCfg(name=iface.name)
            for iface in model.interfaces
        }
        self.vlanifs: dict[int, VlanifCfg] = {}
        self.static_routes: list[StaticRoute] = []
        self.mac_table: dict[tuple[int, bytes], MacEntry] = {}
        self.arp_table: dict[str, ArpEntry] = {}
        self.stp_enabled: bool = True
        self._icmp_seq = 0
        self._pending_pings: dict[int, threading.Event] = {}
        self._ping_replies: dict[int, tuple[str, int, float]] = {}

    def _set_state(self, st: str) -> None:
        self.state = st
        if self.on_state:
            try:
                self.on_state(st)
            except Exception:
                pass

    def start(self) -> None:
        if self._running:
            return
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self._running = True
        for iface in self.model.interfaces:
            self.fabric.register_callback_port(
                self.node_id,
                iface.name,
                lambda frame, p=iface.name: self.on_frame(p, frame),
            )
        self._load_saved_config()
        self._srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv_sock.bind(("127.0.0.1", self.console_port))
        self._srv_sock.listen(8)
        self._srv_sock.settimeout(0.5)
        self._accept_thread = threading.Thread(
            target=self._console_accept_loop,
            daemon=True,
            name=f"sw-cli-{self.node_name}",
        )
        self._accept_thread.start()
        self._set_state("running")

    def stop(self) -> None:
        self._running = False
        if self._srv_sock is not None:
            try:
                self._srv_sock.close()
            except OSError:
                pass
            self._srv_sock = None
        self._set_state("stopped")

    def is_alive(self) -> bool:
        return self._running

    # ------------------------------------------------------------------
    # L2 / L3 Data Plane
    # ------------------------------------------------------------------
    def on_frame(self, in_port: str, raw_frame: bytes) -> None:
        if not self._running or len(raw_frame) < 14:
            return
        with self._lock:
            pcfg = self.ports.get(in_port)
            if pcfg is None or not pcfg.admin_up:
                return

            dst_mac = raw_frame[0:6]
            src_mac = raw_frame[6:12]
            ethertype = struct.unpack("!H", raw_frame[12:14])[0]
            if ethertype == 0x8100 and len(raw_frame) >= 18:
                tci = struct.unpack("!H", raw_frame[14:16])[0]
                vid = tci & 0x0FFF
                if vid == 0:
                    vid = pcfg.pvid
                payload = raw_frame[16:]
                inner_ethertype = struct.unpack("!H", payload[0:2])[0]
            else:
                vid = pcfg.pvid
                payload = raw_frame[12:]
                inner_ethertype = ethertype

            if vid not in pcfg.allowed_vlans:
                return

            # Learn source MAC
            self.mac_table[(vid, src_mac)] = MacEntry(
                mac=src_mac,
                vid=vid,
                port_name=in_port,
                updated_at=time.monotonic(),
            )

            # L3 check: ARP or IPv4 destined to our MAC / broadcast
            is_bcast = dst_mac == b"\xff\xff\xff\xff\xff\xff"
            is_mcast = bool(dst_mac[0] & 0x01) and not is_bcast
            is_ours = dst_mac == self.mac_bytes

            handled_l3_only = False
            if inner_ethertype == 0x0806 and len(payload) >= 30:
                self._handle_arp(in_port, vid, payload[2:])
            elif inner_ethertype == 0x0800 and (is_ours or is_bcast) and len(payload) >= 22:
                handled_l3_only = self._handle_ipv4_rx(in_port, vid, src_mac, payload[2:])

            if is_ours and handled_l3_only:
                return

            # L2 forwarding
            canonical = dst_mac + src_mac + payload
            if is_bcast or is_mcast:
                self._flood_vlan(vid, in_port, canonical)
                return

            entry = self.mac_table.get((vid, dst_mac))
            if entry is None:
                self._flood_vlan(vid, in_port, canonical)
            elif entry.port_name != in_port:
                self._tx_on_port(entry.port_name, vid, canonical)

    def _tx_on_port(self, out_port: str, vid: int, canonical_frame: bytes) -> None:
        pcfg = self.ports.get(out_port)
        if pcfg is None or not pcfg.admin_up:
            return
        if vid not in pcfg.allowed_vlans:
            return
        tagged = False
        if pcfg.link_type == "access":
            if vid != pcfg.pvid:
                return
            tagged = False
        elif pcfg.link_type == "trunk":
            tagged = (vid != pcfg.pvid)
        else:  # hybrid
            if vid in pcfg.tagged_vlans:
                tagged = True
            elif vid in pcfg.untagged_vlans:
                tagged = False
            else:
                return

        if tagged:
            wire = canonical_frame[:12] + struct.pack("!HH", 0x8100, vid & 0x0FFF) + canonical_frame[12:]
        else:
            wire = canonical_frame
        self.fabric.send_from(self.node_id, out_port, wire)

    def _flood_vlan(self, vid: int, exclude_port: str, canonical_frame: bytes) -> None:
        for pname in list(self.ports.keys()):
            if pname != exclude_port:
                self._tx_on_port(pname, vid, canonical_frame)

    def _local_l3_ips_for_vid(self, vid: int, port_name: str) -> list[tuple[str, int]]:
        ips: list[tuple[str, int]] = []
        svi = self.vlanifs.get(vid)
        if svi and svi.admin_up and svi.ip_addr:
            ips.append((svi.ip_addr, svi.prefix))
        pcfg = self.ports.get(port_name)
        if pcfg and pcfg.ip_addr:
            ips.append((pcfg.ip_addr, pcfg.ip_prefix))
        return ips

    def _handle_arp(self, in_port: str, vid: int, arp_pkt: bytes) -> None:
        htype, ptype, hlen, plen, oper = struct.unpack("!HHBBH", arp_pkt[:8])
        if htype != 1 or ptype != 0x0800 or hlen != 6 or plen != 4:
            return
        sha = arp_pkt[8:14]
        spa = socket.inet_ntoa(arp_pkt[14:18])
        tpa = socket.inet_ntoa(arp_pkt[24:28])
        self.arp_table[spa] = ArpEntry(ip=spa, mac=sha, vid=vid, out_port=in_port, updated_at=time.monotonic())

        if oper == 1:  # ARP Request
            for local_ip, _prefix in self._local_l3_ips_for_vid(vid, in_port):
                if local_ip == tpa:
                    reply_arp = (
                        struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2)
                        + self.mac_bytes
                        + socket.inet_aton(local_ip)
                        + sha
                        + socket.inet_aton(spa)
                    )
                    frame = sha + self.mac_bytes + struct.pack("!H", 0x0806) + reply_arp
                    self._tx_on_port(in_port, vid, frame)
                    break

    def _handle_ipv4_rx(self, in_port: str, vid: int, src_mac: bytes, ip_pkt: bytes) -> bool:
        ver_ihl = ip_pkt[0]
        ihl = (ver_ihl & 0x0F) * 4
        if ihl < 20 or len(ip_pkt) < ihl:
            return False
        total_len = struct.unpack("!H", ip_pkt[2:4])[0]
        proto = ip_pkt[9]
        ttl = ip_pkt[8]
        src_ip = socket.inet_ntoa(ip_pkt[12:16])
        dst_ip = socket.inet_ntoa(ip_pkt[16:20])
        self.arp_table[src_ip] = ArpEntry(ip=src_ip, mac=src_mac, vid=vid, out_port=in_port, updated_at=time.monotonic())

        local_ips = {ip for ip, _ in self._local_l3_ips_for_vid(vid, in_port)}
        all_local = {s.ip_addr for s in self.vlanifs.values() if s.admin_up and s.ip_addr}
        all_local.update(p.ip_addr for p in self.ports.values() if p.ip_addr)

        if dst_ip in all_local or dst_ip in local_ips:
            if proto == 1 and len(ip_pkt) >= ihl + 8:
                icmp = ip_pkt[ihl:total_len]
                icmp_type = icmp[0]
                if icmp_type == 8:  # Echo Request -> Reply
                    reply_icmp = b"\x00\x00\x00\x00" + icmp[4:]
                    csum = _checksum(reply_icmp)
                    reply_icmp = b"\x00\x00" + struct.pack("!H", csum) + icmp[4:]
                    self._send_ip_packet(dst_ip, src_ip, 1, reply_icmp)
                elif icmp_type == 0 and len(icmp) >= 8:  # Echo Reply for CLI ping
                    _ident, seq = struct.unpack("!HH", icmp[4:8])
                    ev = self._pending_pings.get(seq)
                    if ev is not None:
                        self._ping_replies[seq] = (src_ip, ttl, time.monotonic())
                        ev.set()
            return True

        # Route IPv4 packet between VLANs / static routes
        if ttl <= 1:
            return True
        new_ttl = ttl - 1
        hdr = bytearray(ip_pkt[:ihl])
        hdr[8] = new_ttl
        hdr[10:12] = b"\x00\x00"
        hdr[10:12] = struct.pack("!H", _checksum(bytes(hdr)))
        fwd_pkt = bytes(hdr) + ip_pkt[ihl:total_len]
        self._route_ipv4_packet(dst_ip, fwd_pkt)
        return True

    def _lookup_route(self, dst_ip: str) -> tuple[str, int, str] | None:
        """Returns (egress_src_ip, vid, next_hop_ip) or None."""
        addr = ipaddress.IPv4Address(dst_ip)
        for svi in self.vlanifs.values():
            if svi.admin_up and svi.ip_addr:
                net = ipaddress.IPv4Interface(f"{svi.ip_addr}/{svi.prefix}").network
                if addr in net:
                    return (svi.ip_addr, svi.vid, dst_ip)
        best: StaticRoute | None = None
        for r in self.static_routes:
            if addr in r.network:
                if best is None or r.network.prefixlen > best.network.prefixlen:
                    best = r
        if best is not None:
            nh_addr = ipaddress.IPv4Address(best.nexthop)
            for svi in self.vlanifs.values():
                if svi.admin_up and svi.ip_addr:
                    net = ipaddress.IPv4Interface(f"{svi.ip_addr}/{svi.prefix}").network
                    if nh_addr in net:
                        return (svi.ip_addr, svi.vid, best.nexthop)
        return None

    def _send_ip_packet(self, src_ip: str, dst_ip: str, proto: int, payload: bytes) -> None:
        total_len = 20 + len(payload)
        hdr = bytearray(
            struct.pack(
                "!BBHHHBBH4s4s",
                0x45,
                0,
                total_len,
                1,
                0,
                255,
                proto,
                0,
                socket.inet_aton(src_ip),
                socket.inet_aton(dst_ip),
            )
        )
        hdr[10:12] = struct.pack("!H", _checksum(bytes(hdr)))
        self._route_ipv4_packet(dst_ip, bytes(hdr) + payload)

    def _route_ipv4_packet(self, dst_ip: str, ip_pkt: bytes) -> None:
        route = self._lookup_route(dst_ip)
        if route is None:
            return
        src_ip, vid, next_hop = route
        arp = self.arp_table.get(next_hop)
        if arp is not None:
            frame = arp.mac + self.mac_bytes + struct.pack("!H", 0x0800) + ip_pkt
            entry = self.mac_table.get((vid, arp.mac))
            if entry is not None:
                self._tx_on_port(entry.port_name, vid, frame)
            else:
                self._flood_vlan(vid, "", frame)
        else:
            # Broadcast ARP Request for next_hop
            arp_req = (
                struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
                + self.mac_bytes
                + socket.inet_aton(src_ip)
                + b"\x00" * 6
                + socket.inet_aton(next_hop)
            )
            frame = b"\xff" * 6 + self.mac_bytes + struct.pack("!H", 0x0806) + arp_req
            self._flood_vlan(vid, "", frame)

    def ping(self, target_ip: str, count: int = 4) -> list[str]:
        route = self._lookup_route(target_ip)
        if route is None:
            return [f"  Error: No route to {target_ip}"]
        src_ip, _vid, _nh = route
        lines = [f"  PING {target_ip}: 56  data bytes, press CTRL_C to break"]
        ok = 0
        for _ in range(count):
            with self._lock:
                self._icmp_seq += 1
                seq = self._icmp_seq
                ev = threading.Event()
                self._pending_pings[seq] = ev
                t0 = time.monotonic()
                icmp = struct.pack("!BBHHH", 8, 0, 0, 0x1234, seq) + b"eNSP-Linux-ICMP!" * 3
                csum = _checksum(icmp)
                icmp = icmp[:2] + struct.pack("!H", csum) + icmp[4:]
                self._send_ip_packet(src_ip, target_ip, 1, icmp)
            if ev.wait(timeout=1.0):
                with self._lock:
                    rep = self._ping_replies.pop(seq, None)
                    self._pending_pings.pop(seq, None)
                if rep:
                    ip_r, ttl, t1 = rep
                    ms = max(1, int((t1 - t0) * 1000))
                    ok += 1
                    lines.append(f"    Reply from {ip_r}: bytes=56 Sequence={seq} ttl={ttl} time={ms} ms")
            else:
                with self._lock:
                    self._pending_pings.pop(seq, None)
                lines.append("    Request time out")
        loss = int(((count - ok) / max(1, count)) * 100)
        lines.append(f"  --- {target_ip} ping statistics ---")
        lines.append(f"    {count} packet(s) transmitted, {ok} packet(s) received, {loss}% packet loss")
        return lines

    # ------------------------------------------------------------------
    # Config persistence & CLI
    # ------------------------------------------------------------------
    def render_config(self) -> str:
        with self._lock:
            out = ["#", f"sysname {self.sysname}", "#"]
            custom_vlans = sorted(v for v in self.vlans if v != 1)
            if custom_vlans:
                out.append("vlan batch " + " ".join(str(v) for v in custom_vlans))
                out.append("#")
            for vid in sorted(self.vlanifs):
                svi = self.vlanifs[vid]
                out.append(f"interface Vlanif{vid}")
                if svi.ip_addr:
                    net = ipaddress.IPv4Network(f"0.0.0.0/{svi.prefix}")
                    out.append(f" ip address {svi.ip_addr} {net.netmask}")
                if not svi.admin_up:
                    out.append(" shutdown")
                out.append("#")
            for pname in sorted(self.ports):
                p = self.ports[pname]
                lines_p = [f"interface {pname}"]
                if p.link_type == "access":
                    lines_p.append(" port link-type access")
                    if p.pvid != 1:
                        lines_p.append(f" port default vlan {p.pvid}")
                elif p.link_type == "trunk":
                    lines_p.append(" port link-type trunk")
                    if p.pvid != 1:
                        lines_p.append(f" port trunk pvid vlan {p.pvid}")
                    extra = sorted(v for v in p.allowed_vlans if v != 1)
                    if extra:
                        lines_p.append(" port trunk allow-pass vlan " + " ".join(str(v) for v in extra))
                if not p.admin_up:
                    lines_p.append(" shutdown")
                if len(lines_p) > 1:
                    out.extend(lines_p)
                    out.append("#")
            for r in self.static_routes:
                out.append(f"ip route-static {r.network.network_address} {r.network.netmask} {r.nexthop}")
            out.append("return")
            return "\n".join(out) + "\n"

    def save_config(self) -> Path:
        cfg_path = self.work_dir / "vrpcfg.cfg"
        cfg_path.write_text(self.render_config(), encoding="utf-8")
        return cfg_path

    def _load_saved_config(self) -> None:
        cfg_path = self.work_dir / "vrpcfg.cfg"
        if not cfg_path.exists():
            return
        ctx: dict = {"mode": "sys", "if_name": "", "vlanif": 0}
        for raw in cfg_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line == "#":
                continue
            self.exec_line(line, ctx)

    def _console_accept_loop(self) -> None:
        while self._running and self._srv_sock is not None:
            try:
                conn, _addr = self._srv_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_cli_client, args=(conn,), daemon=True)
            t.start()

    def _prompt(self, ctx: dict) -> str:
        mode = ctx["mode"]
        if mode == "user":
            return f"<{self.sysname}>"
        if mode == "sys":
            return f"[{self.sysname}]"
        if mode == "vlan":
            return f"[{self.sysname}-vlan{ctx['vlan_id']}]"
        if mode == "if":
            return f"[{self.sysname}-{ctx['if_name']}]"
        if mode == "vlanif":
            return f"[{self.sysname}-Vlanif{ctx['vlanif']}]"
        return f"[{self.sysname}]"

    def _handle_cli_client(self, conn: socket.socket) -> None:
        ctx = {"mode": "user", "if_name": "", "vlan_id": 1, "vlanif": 1}
        banner = (
            f"\r\nHuawei Versatile Routing Platform Software\r\n"
            f"VRP (R) software, Version 5.170 ({self.model.model})\r\n"
            f"eNSP Linux Native Engine\r\n\r\n"
        )
        try:
            conn.sendall(banner.encode("utf-8"))
            conn.sendall(self._prompt(ctx).encode("utf-8"))
            buf = bytearray()
            while self._running:
                data = conn.recv(1024)
                if not data:
                    break
                for b in data:
                    if b in (13, 10):
                        conn.sendall(b"\r\n")
                        line = buf.decode("utf-8", errors="replace").strip()
                        buf.clear()
                        if line:
                            out = self.exec_line(line, ctx)
                            if out:
                                conn.sendall((out.replace("\n", "\r\n") + "\r\n").encode("utf-8"))
                        conn.sendall(self._prompt(ctx).encode("utf-8"))
                    elif b in (8, 127):
                        if buf:
                            buf.pop()
                            conn.sendall(b"\b \b")
                    elif b == 26:  # Ctrl+Z -> return to user view
                        ctx["mode"] = "user"
                        buf.clear()
                        conn.sendall(b"\r\n" + self._prompt(ctx).encode("utf-8"))
                    elif 32 <= b < 127:
                        buf.append(b)
                        conn.sendall(bytes([b]))
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def exec_line(self, line: str, ctx: dict) -> str:
        tokens = line.strip().split()
        if not tokens:
            return ""
        cmd = tokens[0].lower()
        args = tokens[1:]

        with self._lock:
            # Global commands
            if cmd == "return":
                ctx["mode"] = "user"
                return ""
            if cmd == "quit" or cmd == "q":
                if ctx["mode"] in ("if", "vlan", "vlanif"):
                    ctx["mode"] = "sys"
                elif ctx["mode"] == "sys":
                    ctx["mode"] = "user"
                return ""
            if cmd in ("display", "dis"):
                return self._exec_display(args)
            if cmd == "ping" and args:
                return "\n".join(self.ping(args[0]))
            if cmd == "save":
                self.save_config()
                return "Info: Save the configuration successfully."

            if ctx["mode"] == "user":
                if cmd in ("system-view", "sys", "system"):
                    ctx["mode"] = "sys"
                    return "Enter system view, return user view with Ctrl+Z."
                return "Error: Unrecognized command found at '^' position."

            if cmd == "sysname" and args:
                self.sysname = args[0]
                return ""
            if cmd == "stp" and args:
                self.stp_enabled = args[0].lower() != "disable"
                return ""
            if cmd == "vlan" and args:
                if args[0].lower() == "batch":
                    for vid in _parse_vlan_tokens(args[1:]):
                        self.vlans.setdefault(vid, f"VLAN{vid:04d}")
                    return ""
                if args[0].isdigit():
                    vid = int(args[0])
                    if 1 <= vid <= 4094:
                        self.vlans.setdefault(vid, f"VLAN{vid:04d}")
                        ctx["mode"] = "vlan"
                        ctx["vlan_id"] = vid
                        return ""
            if cmd == "undo" and args:
                return self._exec_undo(args, ctx)
            if cmd in ("interface", "int") and args:
                target = " ".join(args).replace(" ", "")
                if target.lower().startswith("vlanif"):
                    vid_str = target[6:]
                    if vid_str.isdigit():
                        vid = int(vid_str)
                        self.vlans.setdefault(vid, f"VLAN{vid:04d}")
                        self.vlanifs.setdefault(vid, VlanifCfg(vid=vid))
                        ctx["mode"] = "vlanif"
                        ctx["vlanif"] = vid
                        return ""
                try:
                    iface = resolve_interface(self.model, target)
                    ctx["mode"] = "if"
                    ctx["if_name"] = iface.name
                    return ""
                except ValueError:
                    return f"Error: Wrong parameter found at '{target}'."

            if cmd == "ip" and len(args) >= 4 and args[0].lower() == "route-static":
                try:
                    net = ipaddress.IPv4Network(f"{args[1]}/{args[2]}", strict=False)
                    nh = str(ipaddress.IPv4Address(args[3]))
                    self.static_routes.append(StaticRoute(network=net, nexthop=nh))
                    return ""
                except Exception as exc:
                    return f"Error: Invalid static route ({exc})"

            if ctx["mode"] == "if":
                return self._exec_iface_cmd(ctx["if_name"], cmd, args)
            if ctx["mode"] == "vlanif":
                return self._exec_vlanif_cmd(ctx["vlanif"], cmd, args)
            if ctx["mode"] == "vlan" and cmd == "name" and args:
                self.vlans[ctx["vlan_id"]] = args[0]
                return ""

            return "Error: Unrecognized command found at '^' position."

    def _exec_undo(self, args: list[str], ctx: dict) -> str:
        sub = args[0].lower()
        if sub == "vlan" and len(args) >= 2:
            vids = _parse_vlan_tokens(args[2:] if args[1].lower() == "batch" else args[1:])
            for v in vids:
                if v != 1:
                    self.vlans.pop(v, None)
                    self.vlanifs.pop(v, None)
            return ""
        if sub == "shutdown" and ctx["mode"] == "if":
            self.ports[ctx["if_name"]].admin_up = True
            return ""
        if sub == "shutdown" and ctx["mode"] == "vlanif":
            self.vlanifs[ctx["vlanif"]].admin_up = True
            return ""
        if sub == "ip" and len(args) >= 2 and args[1].lower() == "address" and ctx["mode"] == "vlanif":
            self.vlanifs[ctx["vlanif"]].ip_addr = ""
            return ""
        return ""

    def _exec_iface_cmd(self, if_name: str, cmd: str, args: list[str]) -> str:
        p = self.ports[if_name]
        if cmd == "shutdown":
            p.admin_up = False
            return ""
        if cmd == "port" and args:
            sub = args[0].lower()
            if sub == "link-type" and len(args) >= 2:
                lt = args[1].lower()
                if lt in ("access", "trunk", "hybrid"):
                    p.link_type = lt
                    if lt == "access":
                        p.allowed_vlans = {p.pvid}
                        p.untagged_vlans = {p.pvid}
                        p.tagged_vlans = set()
                    elif lt == "trunk":
                        p.allowed_vlans = {1}
                        p.untagged_vlans = {1}
                        p.tagged_vlans = set()
                    return ""
            if sub == "default" and len(args) >= 3 and args[1].lower() == "vlan" and args[2].isdigit():
                vid = int(args[2])
                self.vlans.setdefault(vid, f"VLAN{vid:04d}")
                p.link_type = "access"
                p.pvid = vid
                p.allowed_vlans = {vid}
                p.untagged_vlans = {vid}
                p.tagged_vlans = set()
                return ""
            if sub == "trunk" and len(args) >= 4 and args[1].lower() == "allow-pass" and args[2].lower() == "vlan":
                vids = _parse_vlan_tokens(args[3:])
                p.allowed_vlans.update(vids)
                for v in vids:
                    self.vlans.setdefault(v, f"VLAN{v:04d}")
                return ""
            if sub == "trunk" and len(args) >= 4 and args[1].lower() == "pvid" and args[2].lower() == "vlan" and args[3].isdigit():
                p.pvid = int(args[3])
                p.allowed_vlans.add(p.pvid)
                return ""
            if sub == "hybrid":
                if len(args) >= 4 and args[1].lower() == "pvid" and args[2].lower() == "vlan" and args[3].isdigit():
                    p.pvid = int(args[3])
                    p.allowed_vlans.add(p.pvid)
                    return ""
                if len(args) >= 4 and args[1].lower() == "untagged" and args[2].lower() == "vlan":
                    vids = _parse_vlan_tokens(args[3:])
                    p.untagged_vlans.update(vids)
                    p.allowed_vlans.update(vids)
                    p.tagged_vlans.difference_update(vids)
                    return ""
                if len(args) >= 4 and args[1].lower() == "tagged" and args[2].lower() == "vlan":
                    vids = _parse_vlan_tokens(args[3:])
                    p.tagged_vlans.update(vids)
                    p.allowed_vlans.update(vids)
                    p.untagged_vlans.difference_update(vids)
                    return ""
        return "Error: Unrecognized command found at '^' position."

    def _exec_vlanif_cmd(self, vid: int, cmd: str, args: list[str]) -> str:
        svi = self.vlanifs[vid]
        if cmd == "shutdown":
            svi.admin_up = False
            return ""
        if cmd == "ip" and len(args) >= 3 and args[0].lower() in ("address", "addr"):
            try:
                iface = ipaddress.IPv4Interface(f"{args[1]}/{args[2]}")
                svi.ip_addr = str(iface.ip)
                svi.prefix = iface.network.prefixlen
                return ""
            except Exception as exc:
                return f"Error: Invalid IP address ({exc})"
        return "Error: Unrecognized command found at '^' position."

    def _exec_display(self, args: list[str]) -> str:
        if not args:
            return "Error: Incomplete command."
        sub = args[0].lower()
        if sub in ("current-configuration", "cu", "cur"):
            return self.render_config()
        if sub == "vlan":
            lines = ["VID  Status  Ports", "-" * 56]
            for vid in sorted(self.vlans):
                members = []
                for pname, p in self.ports.items():
                    if vid in p.allowed_vlans:
                        tag = "T" if (p.link_type == "trunk" and vid != p.pvid) or (p.link_type == "hybrid" and vid in p.tagged_vlans) else "U"
                        members.append(f"{pname}({tag})")
                lines.append(f"{vid:<4} enable  {', '.join(members[:8])}")
            return "\n".join(lines)
        if sub in ("mac-address", "mac"):
            lines = ["MAC Address    VLAN  Type     Port", "-" * 48]
            for (vid, mac), e in sorted(self.mac_table.items(), key=lambda kv: (kv[0][0], kv[1].port_name)):
                lines.append(f"{_huawei_mac(mac)} {vid:<5} dynamic  {e.port_name}")
            return "\n".join(lines)
        if sub == "arp":
            lines = ["IP ADDRESS      MAC ADDRESS     VLAN  INTERFACE", "-" * 52]
            for ip, a in sorted(self.arp_table.items()):
                lines.append(f"{ip:<15} {_huawei_mac(a.mac)}  {a.vid:<5} {a.out_port}")
            return "\n".join(lines)
        if sub == "ip" and len(args) >= 2 and args[1].lower() == "interface":
            lines = ["Interface              IP Address/Mask      Physical  Protocol"]
            for vid, svi in sorted(self.vlanifs.items()):
                st = "up" if svi.admin_up else "down"
                ipm = f"{svi.ip_addr}/{svi.prefix}" if svi.ip_addr else "unassigned"
                lines.append(f"Vlanif{vid:<16} {ipm:<20} {st:<9} {st}")
            return "\n".join(lines)
        if sub in ("interface", "int") and len(args) >= 2 and args[1].lower() == "brief":
            lines = ["Interface              PHY   Protocol  LinkType  PVID"]
            for pname, p in self.ports.items():
                st = "up" if p.admin_up else "down"
                lines.append(f"{pname:<22} {st:<5} {st:<9} {p.link_type:<9} {p.pvid}")
            return "\n".join(lines)
        return "Info: Display output complete."
