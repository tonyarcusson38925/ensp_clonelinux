import ipaddress
import json
import socket
import struct
import threading
import time
from pathlib import Path
from typing import Callable

from .models import DeviceModel
from .net_fabric import NetFabric, alloc_free_tcp_port, release_tcp_port


def _mac_bytes(mac: str) -> bytes:
    return bytes.fromhex(mac.replace(":", "").replace("-", ""))


def _mac_str(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b[:6])


def normalize_mac(mac: str) -> str:
    """Validate and normalize a unicast Ethernet MAC address to xx:xx:xx:xx:xx:xx."""
    raw = mac.strip().lower().replace("-", ":")
    parts = raw.split(":")
    if len(parts) == 1 and len(raw) == 12:
        parts = [raw[i : i + 2] for i in range(0, 12, 2)]
    if len(parts) != 6 or any(len(p) != 2 for p in parts):
        raise ValueError(f"Invalid MAC address: {mac}")
    try:
        octets = bytes(int(p, 16) for p in parts)
    except ValueError as exc:
        raise ValueError(f"Invalid MAC address: {mac}") from exc
    if octets == b"\x00" * 6:
        raise ValueError("MAC address cannot be all zeros")
    if octets[0] & 0x01:
        raise ValueError("MAC address must be unicast")
    return _mac_str(octets)


def prefix_to_mask(prefix: int) -> str:
    if not (0 <= prefix <= 32):
        raise ValueError(f"Invalid prefix length: {prefix}")
    return str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask)


def _checksum(data: bytes) -> int:
    if len(data) % 2 == 1:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


class NativeHost:
    """Native Linux virtual PC / Server with real ARP, IPv4, ICMP, and TCP CLI."""

    def __init__(
        self,
        node_id: str,
        node_name: str,
        model: DeviceModel,
        work_dir: Path,
        fabric: NetFabric,
        *,
        mac: str = "00:e0:fc:aa:00:01",
        console_port: int = 0,
        ip_addr: str = "",
        prefix: int = 24,
        gateway: str = "",
        on_state: Callable[[str], None] | None = None,
    ) -> None:
        self.node_id = node_id
        self.node_name = node_name
        self.model = model
        self.work_dir = work_dir
        self.fabric = fabric
        self.mac = normalize_mac(mac) if mac else "00:e0:fc:aa:00:01"
        self.mac_bytes = _mac_bytes(self.mac)
        self._fixed_console_port = console_port
        self.console_port = console_port or alloc_free_tcp_port()
        self._owns_console_port = console_port == 0
        self.on_state = on_state
        self.if_name = model.interfaces[0].name

        self.ip_addr: str = ip_addr
        self.prefix: int = int(prefix) if 0 <= int(prefix) <= 32 else 24
        self.gateway: str = gateway
        self.state = "stopped"
        self._running = False
        self._lock = threading.RLock()
        self._srv_sock: socket.socket | None = None
        self.arp_table: dict[str, bytes] = {}
        self._arp_waiters: dict[str, threading.Event] = {}
        self._icmp_ident = 0x4321
        self._icmp_seq = 0
        self._ping_events: dict[int, threading.Event] = {}
        self._ping_results: dict[int, tuple[str, str, int, float]] = {}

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
        self._load_cfg()
        if self.console_port == 0:
            self.console_port = alloc_free_tcp_port()
            self._owns_console_port = True
        self._running = True
        self.fabric.register_callback_port(self.node_id, self.if_name, self.on_frame)
        self._srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv_sock.bind(("127.0.0.1", self.console_port))
        self._srv_sock.listen(8)
        self._srv_sock.settimeout(0.5)
        threading.Thread(target=self._accept_loop, daemon=True, name=f"pc-{self.node_name}").start()
        self._set_state("running")

    def stop(self) -> None:
        self._running = False
        if self._srv_sock is not None:
            try:
                self._srv_sock.close()
            except OSError:
                pass
            self._srv_sock = None
        if self._owns_console_port and self.console_port:
            release_tcp_port(self.console_port)
            self.console_port = 0
        self._set_state("stopped")

    def is_alive(self) -> bool:
        return self._running

    def _cfg_path(self) -> Path:
        return self.work_dir / "host.json"

    def _save_cfg(self) -> None:
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self._cfg_path().write_text(
            json.dumps({"ip": self.ip_addr, "prefix": self.prefix, "gateway": self.gateway}, indent=2),
            encoding="utf-8",
        )

    def _load_cfg(self) -> None:
        p = self._cfg_path()
        if p.exists():
            try:
                d = json.loads(p.read_text(encoding="utf-8"))
                self.ip_addr = d.get("ip", "")
                self.prefix = int(d.get("prefix", 24))
                self.gateway = d.get("gateway", "")
            except Exception:
                pass

    def configure_ip(self, ip: str, mask_or_prefix: str = "24", gateway: str = "") -> None:
        ip_s = ip.strip()
        gw_s = gateway.strip()
        if not ip_s:
            if gw_s:
                raise ValueError("Gateway requires an IP address")
            self.clear_ip()
            return
        mask_s = mask_or_prefix.strip() or "24"
        iface = ipaddress.IPv4Interface(f"{ip_s}/{mask_s}")
        gw_norm = str(ipaddress.IPv4Address(gw_s)) if gw_s else ""
        with self._lock:
            self.ip_addr = str(iface.ip)
            self.prefix = iface.network.prefixlen
            self.gateway = gw_norm
            self._save_cfg()

    def clear_ip(self) -> None:
        with self._lock:
            self.ip_addr = ""
            self.prefix = 24
            self.gateway = ""
            self._save_cfg()

    def set_mac(self, mac: str) -> str:
        norm = normalize_mac(mac)
        with self._lock:
            self.mac = norm
            self.mac_bytes = _mac_bytes(norm)
        return norm

    def get_config(self) -> dict:
        with self._lock:
            return {
                "ip": self.ip_addr,
                "prefix": self.prefix,
                "mask": prefix_to_mask(self.prefix) if self.ip_addr else "",
                "gateway": self.gateway,
                "mac": self.mac,
            }

    def on_frame(self, frame: bytes) -> None:
        if not self._running or len(frame) < 14:
            return
        dst_mac = frame[0:6]
        src_mac = frame[6:12]
        ethertype = struct.unpack("!H", frame[12:14])[0]
        payload = frame[14:]
        if ethertype == 0x8100 and len(frame) >= 18:
            ethertype = struct.unpack("!H", frame[16:18])[0]
            payload = frame[18:]

        if dst_mac not in (self.mac_bytes, b"\xff\xff\xff\xff\xff\xff"):
            return

        if ethertype == 0x0806 and len(payload) >= 28:
            htype, ptype, hlen, plen, oper = struct.unpack("!HHBBH", payload[:8])
            if htype != 1 or ptype != 0x0800 or hlen != 6 or plen != 4:
                return
            sha = payload[8:14]
            spa = socket.inet_ntoa(payload[14:18])
            tpa = socket.inet_ntoa(payload[24:28])
            with self._lock:
                self.arp_table[spa] = sha
                ev = self._arp_waiters.pop(spa, None)
                if ev:
                    ev.set()
            if oper == 1 and self.ip_addr and tpa == self.ip_addr:
                rep = (
                    struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2)
                    + self.mac_bytes
                    + socket.inet_aton(self.ip_addr)
                    + sha
                    + socket.inet_aton(spa)
                )
                self.fabric.send_from(self.node_id, self.if_name, sha + self.mac_bytes + struct.pack("!H", 0x0806) + rep)
            return

        if ethertype == 0x0800 and len(payload) >= 20 and self.ip_addr:
            ihl = (payload[0] & 0x0F) * 4
            if len(payload) < ihl:
                return
            total_len = struct.unpack("!H", payload[2:4])[0]
            ttl = payload[8]
            proto = payload[9]
            src_ip = socket.inet_ntoa(payload[12:16])
            dst_ip = socket.inet_ntoa(payload[16:20])
            with self._lock:
                self.arp_table[src_ip] = src_mac
            if dst_ip != self.ip_addr:
                return
            if proto == 1 and len(payload) >= ihl + 8:
                icmp = payload[ihl:total_len]
                if icmp[0] == 8:
                    rep_icmp = b"\x00\x00\x00\x00" + icmp[4:]
                    rep_icmp = b"\x00\x00" + struct.pack("!H", _checksum(rep_icmp)) + icmp[4:]
                    self._send_ipv4(src_ip, 1, rep_icmp, dst_mac_hint=src_mac)
                elif icmp[0] == 0 and len(icmp) >= 8:
                    ident, seq = struct.unpack("!HH", icmp[4:8])
                    if ident != self._icmp_ident:
                        return
                    with self._lock:
                        ev = self._ping_events.get(seq)
                        if ev:
                            self._ping_results[seq] = ("reply", src_ip, ttl, time.monotonic())
                            ev.set()
                elif icmp[0] == 11 and len(icmp) >= 36:
                    # ICMP Time Exceeded quotes original IPv4 header + first 8 bytes of payload
                    inner = icmp[8:]
                    if len(inner) >= 20:
                        inner_ihl = (inner[0] & 0x0F) * 4
                        if inner[9] == 1 and len(inner) >= inner_ihl + 8:
                            inner_icmp = inner[inner_ihl:]
                            if inner_icmp[0] == 8:
                                ident, seq = struct.unpack("!HH", inner_icmp[4:8])
                                if ident == self._icmp_ident:
                                    with self._lock:
                                        ev = self._ping_events.get(seq)
                                        if ev:
                                            self._ping_results[seq] = ("ttl_exceeded", src_ip, ttl, time.monotonic())
                                            ev.set()

    def _resolve_mac(self, target_ip: str, timeout: float = 1.0) -> bytes | None:
        with self._lock:
            mac = self.arp_table.get(target_ip)
            if mac:
                return mac
            ev = threading.Event()
            self._arp_waiters[target_ip] = ev
        req = (
            struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
            + self.mac_bytes
            + socket.inet_aton(self.ip_addr)
            + b"\x00" * 6
            + socket.inet_aton(target_ip)
        )
        self.fabric.send_from(
            self.node_id,
            self.if_name,
            b"\xff" * 6 + self.mac_bytes + struct.pack("!H", 0x0806) + req,
        )
        ev.wait(timeout=timeout)
        with self._lock:
            self._arp_waiters.pop(target_ip, None)
            return self.arp_table.get(target_ip)

    def _send_ipv4(
        self,
        dst_ip: str,
        proto: int,
        payload: bytes,
        dst_mac_hint: bytes | None = None,
        ttl: int = 64,
    ) -> bool:
        if not self.ip_addr:
            return False
        net = ipaddress.IPv4Interface(f"{self.ip_addr}/{self.prefix}").network
        next_hop = dst_ip if ipaddress.IPv4Address(dst_ip) in net else self.gateway
        if not next_hop:
            return False
        dst_mac = dst_mac_hint or self._resolve_mac(next_hop)
        if not dst_mac:
            return False
        total_len = 20 + len(payload)
        hdr = bytearray(
            struct.pack(
                "!BBHHHBBH4s4s",
                0x45,
                0,
                total_len,
                1,
                0,
                max(1, min(255, int(ttl))),
                proto,
                0,
                socket.inet_aton(self.ip_addr),
                socket.inet_aton(dst_ip),
            )
        )
        hdr[10:12] = struct.pack("!H", _checksum(bytes(hdr)))
        frame = dst_mac + self.mac_bytes + struct.pack("!H", 0x0800) + bytes(hdr) + payload
        self.fabric.send_from(self.node_id, self.if_name, frame)
        return True

    def _route_hint(self, target_ip: str) -> str:
        try:
            tgt = ipaddress.IPv4Address(target_ip)
            net = ipaddress.IPv4Interface(f"{self.ip_addr}/{self.prefix}").network
        except ValueError:
            return ""
        if tgt not in net and not self.gateway:
            return "No route to host: target is outside local subnet and default gateway is not set."
        return ""

    def ping(self, target_ip: str, count: int = 4) -> list[str]:
        if not self.ip_addr:
            return ["Error: IP address not configured. Run: ipconfig <ip> <mask> [gateway]"]
        try:
            ipaddress.IPv4Address(target_ip)
        except ValueError:
            return [f"Error: invalid IPv4 address '{target_ip}'"]
        hint = self._route_hint(target_ip)
        if hint:
            return [f"Ping {target_ip} failed: {hint}"]
        lines = [f"Ping {target_ip} with 32 bytes of data:"]
        ok = 0
        for _ in range(count):
            with self._lock:
                self._icmp_seq = (self._icmp_seq + 1) & 0xFFFF
                seq = self._icmp_seq
                ev = threading.Event()
                self._ping_events[seq] = ev
            t0 = time.monotonic()
            icmp = struct.pack("!BBHHH", 8, 0, 0, self._icmp_ident, seq) + b"eNSP-PC-Ping-32-Byte-Payload-00!"
            icmp = icmp[:2] + struct.pack("!H", _checksum(icmp)) + icmp[4:]
            sent = self._send_ipv4(target_ip, 1, icmp)
            if sent and ev.wait(timeout=1.2):
                with self._lock:
                    rep = self._ping_results.pop(seq, None)
                    self._ping_events.pop(seq, None)
                if rep and rep[0] == "reply":
                    _kind, ip_r, ttl, t1 = rep
                    ms = max(1, int((t1 - t0) * 1000))
                    ok += 1
                    lines.append(f"From {ip_r} bytes=32 seq={seq} ttl={ttl} time={ms} ms")
                    continue
            with self._lock:
                self._ping_events.pop(seq, None)
            lines.append("Request timeout!")
        lines.append(f"--- {target_ip} ping statistics: {count} sent, {ok} received ---")
        return lines

    def tracert(self, target_ip: str, max_hops: int = 8) -> list[str]:
        if not self.ip_addr:
            return ["Error: IP address not configured. Run: ipconfig <ip> <mask> [gateway]"]
        try:
            ipaddress.IPv4Address(target_ip)
        except ValueError:
            return [f"Error: invalid IPv4 address '{target_ip}'"]
        hint = self._route_hint(target_ip)
        if hint:
            return [f"Tracert {target_ip} failed: {hint}"]
        lines = [f"Traceroute to {target_ip}, {max_hops} hops max:"]
        for hop in range(1, max_hops + 1):
            with self._lock:
                self._icmp_seq = (self._icmp_seq + 1) & 0xFFFF
                seq = self._icmp_seq
                ev = threading.Event()
                self._ping_events[seq] = ev
            t0 = time.monotonic()
            icmp = struct.pack("!BBHHH", 8, 0, 0, self._icmp_ident, seq) + b"eNSP-PC-Ping-32-Byte-Payload-00!"
            icmp = icmp[:2] + struct.pack("!H", _checksum(icmp)) + icmp[4:]
            sent = self._send_ipv4(target_ip, 1, icmp, ttl=hop)
            rep = None
            if sent and ev.wait(timeout=1.0):
                with self._lock:
                    rep = self._ping_results.pop(seq, None)
                    self._ping_events.pop(seq, None)
            else:
                with self._lock:
                    self._ping_events.pop(seq, None)
            if rep is None:
                lines.append(f"  {hop:>2}   *  Request timeout")
                continue
            kind, ip_r, _ttl, t1 = rep
            ms = max(1, int((t1 - t0) * 1000))
            lines.append(f"  {hop:>2}   {ip_r:<15}  {ms} ms")
            if kind == "reply" or ip_r == target_ip:
                lines.append("Trace complete.")
                break
        return lines

    def exec_line(self, line: str) -> str:
        tokens = line.strip().split()
        if not tokens:
            return ""
        cmd = tokens[0].lower()
        args = tokens[1:]
        if cmd in ("help", "?"):
            return (
                "Commands:\n"
                "  ipconfig                     Show IP configuration\n"
                "  ipconfig <ip> <mask> [gw]    Configure static IPv4\n"
                "  ping <ip>                    Send ICMP echo requests\n"
                "  tracert <ip>                 Trace IPv4 hops to target\n"
                "  arp                          Show ARP table\n"
                "  save                         Save IP config"
            )
        if cmd in ("ipconfig", "ip"):
            if not args:
                mask = str(ipaddress.IPv4Network(f"0.0.0.0/{self.prefix}").netmask) if self.ip_addr else "-"
                return (
                    f"Host: {self.node_name} ({self.model.model})\n"
                    f"MAC : {self.mac}\n"
                    f"IP  : {self.ip_addr or 'unassigned'}\n"
                    f"Mask: {mask}\n"
                    f"GW  : {self.gateway or '-'}"
                )
            try:
                ip = args[0]
                mask = args[1] if len(args) >= 2 else "24"
                gw = args[2] if len(args) >= 3 else ""
                self.configure_ip(ip, mask, gw)
                return f"Configured {self.ip_addr}/{self.prefix} gw={self.gateway or '-'}"
            except Exception as exc:
                return f"Error: {exc}"
        if cmd == "ping" and args:
            return "\n".join(self.ping(args[0]))
        if cmd in ("tracert", "traceroute") and args:
            return "\n".join(self.tracert(args[0]))
        if cmd == "arp":
            lines = ["IP Address      MAC Address"]
            for ip, mac in sorted(self.arp_table.items()):
                lines.append(f"{ip:<15} {_mac_str(mac)}")
            return "\n".join(lines)
        if cmd == "save":
            self._save_cfg()
            return "Saved."
        return f"Unknown command: {cmd}. Type 'help'."

    def _accept_loop(self) -> None:
        while self._running and self._srv_sock is not None:
            try:
                conn, _ = self._srv_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_cli, args=(conn,), daemon=True).start()

    def _handle_cli(self, conn: socket.socket) -> None:
        prompt = f"{self.node_name}> "
        try:
            conn.sendall(f"\r\n{self.node_name} ({self.model.model}) Console\r\n{prompt}".encode("utf-8"))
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
                            out = self.exec_line(line)
                            if out:
                                conn.sendall((out.replace("\n", "\r\n") + "\r\n").encode("utf-8"))
                        conn.sendall(prompt.encode("utf-8"))
                    elif b in (8, 127):
                        if buf:
                            buf.pop()
                            conn.sendall(b"\b \b")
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


class NativeHubBridge:
    """Native Hub (repeater) and Cloud (L2 learning multi-port bridge)."""

    def __init__(
        self,
        node_id: str,
        node_name: str,
        model: DeviceModel,
        fabric: NetFabric,
        *,
        learn_mac: bool = False,
        on_state: Callable[[str], None] | None = None,
    ) -> None:
        self.node_id = node_id
        self.node_name = node_name
        self.model = model
        self.fabric = fabric
        self.learn_mac = learn_mac
        self.on_state = on_state
        self.console_port = 0
        self.state = "stopped"
        self._running = False
        self._lock = threading.Lock()
        self._mac_port: dict[bytes, str] = {}

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        for iface in self.model.interfaces:
            self.fabric.register_callback_port(
                self.node_id,
                iface.name,
                lambda frame, p=iface.name: self._on_frame(p, frame),
            )
        self.state = "running"
        if self.on_state:
            self.on_state("running")

    def stop(self) -> None:
        self._running = False
        self.state = "stopped"
        if self.on_state:
            self.on_state("stopped")

    def is_alive(self) -> bool:
        return self._running

    def _on_frame(self, in_port: str, frame: bytes) -> None:
        if not self._running or len(frame) < 14:
            return
        if not self.learn_mac:
            for iface in self.model.interfaces:
                if iface.name != in_port:
                    self.fabric.send_from(self.node_id, iface.name, frame)
            return

        dst_mac = frame[0:6]
        src_mac = frame[6:12]
        with self._lock:
            self._mac_port[src_mac] = in_port
            out_port = None if (dst_mac[0] & 0x01) else self._mac_port.get(dst_mac)
        if out_port and out_port != in_port:
            self.fabric.send_from(self.node_id, out_port, frame)
        elif out_port is None:
            for iface in self.model.interfaces:
                if iface.name != in_port:
                    self.fabric.send_from(self.node_id, iface.name, frame)
