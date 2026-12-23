import ipaddress
import json
import secrets
import socket
import struct
import threading
import time
from pathlib import Path
from typing import Callable

from .models import DeviceModel
from .net_fabric import NetFabric, alloc_free_tcp_port, release_tcp_port

DHCP_MAGIC_COOKIE = b"\x63\x82\x53\x63"
DHCP_CLIENT_PORT = 68
DHCP_SERVER_PORT = 67
DHCP_DISCOVER = 1
DHCP_OFFER = 2
DHCP_REQUEST = 3
DHCP_DECLINE = 4
DHCP_ACK = 5
DHCP_NAK = 6
DHCP_RELEASE = 7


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


def _udp_checksum(src_ip: bytes, dst_ip: bytes, udp_seg: bytes) -> int:
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 17, len(udp_seg))
    csum = _checksum(pseudo + udp_seg)
    return 0xFFFF if csum == 0 else csum


def _mask_to_prefix(mask: str) -> int:
    return ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen


def _build_dhcp_packet(
    xid: int,
    mac_bytes: bytes,
    msg_type: int,
    *,
    ciaddr: str = "0.0.0.0",
    requested_ip: str = "",
    server_id: str = "",
    hostname: str = "",
    broadcast: bool = True,
) -> bytes:
    flags = 0x8000 if broadcast else 0x0000
    header = struct.pack(
        "!BBBBIHH4s4s4s4s16s64s128s",
        1,  # BOOTREQUEST
        1,  # Ethernet
        6,  # hlen
        0,  # hops
        xid & 0xFFFFFFFF,
        0,  # secs
        flags,
        socket.inet_aton(ciaddr),
        b"\x00\x00\x00\x00",  # yiaddr
        b"\x00\x00\x00\x00",  # siaddr
        b"\x00\x00\x00\x00",  # giaddr
        mac_bytes[:6].ljust(16, b"\x00"),
        b"\x00" * 64,
        b"\x00" * 128,
    )
    opts = bytearray(DHCP_MAGIC_COOKIE)
    opts.extend(bytes([53, 1, msg_type]))
    if msg_type in (DHCP_DISCOVER, DHCP_REQUEST):
        opts.extend(bytes([61, 7, 1]) + mac_bytes[:6])
        if requested_ip:
            opts.extend(bytes([50, 4]) + socket.inet_aton(requested_ip))
        if server_id:
            opts.extend(bytes([54, 4]) + socket.inet_aton(server_id))
        if hostname:
            hb = hostname.encode("ascii", errors="ignore")[:32]
            if hb:
                opts.extend(bytes([12, len(hb)]) + hb)
        # Parameter request list: subnet mask, router, DNS, lease time, T1, T2
        opts.extend(bytes([55, 6, 1, 3, 6, 51, 58, 59]))
    elif msg_type == DHCP_RELEASE:
        if server_id:
            opts.extend(bytes([54, 4]) + socket.inet_aton(server_id))
        opts.extend(bytes([61, 7, 1]) + mac_bytes[:6])
    opts.append(255)  # END
    pkt = header + bytes(opts)
    if len(pkt) < 300:
        pkt += b"\x00" * (300 - len(pkt))
    return pkt


def _parse_dhcp_packet(data: bytes) -> dict | None:
    if len(data) < 240:
        return None
    op, htype, hlen, _hops, xid, _secs, _flags = struct.unpack("!BBBBIHH", data[:12])
    if op != 2 or htype != 1 or hlen != 6:
        return None
    if data[236:240] != DHCP_MAGIC_COOKIE:
        return None
    yiaddr = socket.inet_ntoa(data[16:20])
    siaddr = socket.inet_ntoa(data[20:24])
    chaddr = data[28:34]
    parsed: dict = {
        "xid": xid,
        "chaddr": chaddr,
        "yiaddr": yiaddr,
        "siaddr": siaddr if siaddr != "0.0.0.0" else "",
        "msg_type": 0,
        "mask": "",
        "router": "",
        "dns": [],
        "server_id": "",
        "lease_time": 0,
        "t1": 0,
        "t2": 0,
    }
    opts = data[240:]
    i = 0
    n = len(opts)
    while i < n:
        code = opts[i]
        if code == 0:
            i += 1
            continue
        if code == 255:
            break
        if i + 1 >= n:
            break
        length = opts[i + 1]
        val_start = i + 2
        val_end = val_start + length
        if val_end > n:
            break
        val = opts[val_start:val_end]
        if code == 53 and length >= 1:
            parsed["msg_type"] = val[0]
        elif code == 1 and length == 4:
            parsed["mask"] = socket.inet_ntoa(val)
        elif code == 3 and length >= 4:
            parsed["router"] = socket.inet_ntoa(val[:4])
        elif code == 6 and length >= 4:
            parsed["dns"] = [socket.inet_ntoa(val[j : j + 4]) for j in range(0, length - (length % 4), 4)]
        elif code == 54 and length == 4:
            parsed["server_id"] = socket.inet_ntoa(val)
        elif code == 51 and length == 4:
            parsed["lease_time"] = struct.unpack("!I", val)[0]
        elif code == 58 and length == 4:
            parsed["t1"] = struct.unpack("!I", val)[0]
        elif code == 59 and length == 4:
            parsed["t2"] = struct.unpack("!I", val)[0]
        i = val_end
    return parsed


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
        ip_mode: str = "static",
        dns: str = "",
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

        self.ip_mode: str = "dhcp" if str(ip_mode).lower() == "dhcp" else "static"
        self.ip_addr: str = ip_addr
        self.prefix: int = int(prefix) if 0 <= int(prefix) <= 32 else 24
        self.gateway: str = gateway
        self.dns: str = dns
        self.dhcp_server: str = ""
        self.dhcp_lease: int = 0
        self.dhcp_status: str = ""
        self.state = "stopped"
        self._running = False
        self._lock = threading.RLock()
        self._dhcp_lock = threading.Lock()
        self._dhcp_stop = threading.Event()
        self._dhcp_xid: int | None = None
        self._dhcp_event: threading.Event | None = None
        self._dhcp_replies: list[dict] = []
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
        self._dhcp_stop.clear()
        self._running = True
        self.fabric.register_callback_port(self.node_id, self.if_name, self.on_frame)
        self._srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv_sock.bind(("127.0.0.1", self.console_port))
        self._srv_sock.listen(8)
        self._srv_sock.settimeout(0.5)
        threading.Thread(target=self._accept_loop, daemon=True, name=f"pc-{self.node_name}").start()
        if self.ip_mode == "dhcp" and not self.ip_addr:
            threading.Thread(target=self._auto_dhcp_boot, daemon=True, name=f"dhcp-{self.node_name}").start()
        self._set_state("running")

    def _auto_dhcp_boot(self) -> None:
        if self._dhcp_stop.wait(timeout=0.3):
            return
        if self._running and self.ip_mode == "dhcp" and not self.ip_addr:
            self.dhcp_renew(timeout=2.5, retries=3)

    def stop(self) -> None:
        self._running = False
        self._dhcp_stop.set()
        with self._lock:
            ev = self._dhcp_event
            if ev is not None:
                ev.set()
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
            json.dumps(
                {
                    "ip_mode": self.ip_mode,
                    "ip": self.ip_addr,
                    "prefix": self.prefix,
                    "gateway": self.gateway,
                    "dns": self.dns,
                },
                indent=2,
            ),
            encoding="utf-8",
        )

    def _load_cfg(self) -> None:
        p = self._cfg_path()
        if p.exists():
            try:
                d = json.loads(p.read_text(encoding="utf-8"))
                mode = str(d.get("ip_mode", "static") or "static").lower()
                self.ip_mode = "dhcp" if mode == "dhcp" else "static"
                self.ip_addr = d.get("ip", "")
                self.prefix = int(d.get("prefix", 24))
                self.gateway = d.get("gateway", "")
                self.dns = str(d.get("dns", "") or "")
            except Exception:
                pass

    def configure_ip(self, ip: str, mask_or_prefix: str = "24", gateway: str = "", dns: str = "") -> None:
        ip_s = ip.strip()
        gw_s = gateway.strip()
        dns_s = dns.strip()
        if not ip_s:
            if gw_s:
                raise ValueError("Gateway requires an IP address")
            self.clear_ip()
            return
        mask_s = mask_or_prefix.strip() or "24"
        iface = ipaddress.IPv4Interface(f"{ip_s}/{mask_s}")
        gw_norm = str(ipaddress.IPv4Address(gw_s)) if gw_s else ""
        dns_norm = ", ".join(str(ipaddress.IPv4Address(x.strip())) for x in dns_s.split(",") if x.strip()) if dns_s else ""
        with self._lock:
            self.ip_mode = "static"
            self.ip_addr = str(iface.ip)
            self.prefix = iface.network.prefixlen
            self.gateway = gw_norm
            self.dns = dns_norm
            self.dhcp_server = ""
            self.dhcp_lease = 0
            self.dhcp_status = ""
            self._save_cfg()

    def set_dhcp_mode(self) -> None:
        with self._lock:
            self.ip_mode = "dhcp"
            self._save_cfg()

    def clear_ip(self) -> None:
        with self._lock:
            self.ip_mode = "static"
            self.ip_addr = ""
            self.prefix = 24
            self.gateway = ""
            self.dns = ""
            self.dhcp_server = ""
            self.dhcp_lease = 0
            self.dhcp_status = ""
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
                "ip_mode": self.ip_mode,
                "ip": self.ip_addr,
                "prefix": self.prefix,
                "mask": prefix_to_mask(self.prefix) if self.ip_addr else "",
                "gateway": self.gateway,
                "dns": self.dns,
                "dhcp_server": self.dhcp_server,
                "dhcp_lease": self.dhcp_lease,
                "dhcp_status": self.dhcp_status,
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

        if ethertype == 0x0800 and len(payload) >= 20:
            ihl = (payload[0] & 0x0F) * 4
            if len(payload) < ihl:
                return
            total_len = struct.unpack("!H", payload[2:4])[0]
            ip_end = min(len(payload), total_len) if total_len >= ihl else len(payload)
            ttl = payload[8]
            proto = payload[9]
            src_ip = socket.inet_ntoa(payload[12:16])
            dst_ip = socket.inet_ntoa(payload[16:20])

            # Handle DHCPv4 replies (UDP 67 -> 68) even before an IP is assigned
            if proto == 17 and ip_end >= ihl + 8:
                src_port, dst_port, udp_len, _udp_ck = struct.unpack("!HHHH", payload[ihl : ihl + 8])
                if src_port == DHCP_SERVER_PORT and dst_port == DHCP_CLIENT_PORT:
                    udp_end = min(ip_end, ihl + udp_len) if udp_len >= 8 else ip_end
                    parsed = _parse_dhcp_packet(payload[ihl + 8 : udp_end])
                    if parsed and parsed["chaddr"][:6] == self.mac_bytes:
                        parsed["ip_src"] = src_ip
                        with self._lock:
                            if self._dhcp_xid is not None and parsed["xid"] == self._dhcp_xid:
                                self._dhcp_replies.append(parsed)
                                if self._dhcp_event is not None:
                                    self._dhcp_event.set()
                    return

            if not self.ip_addr:
                return
            with self._lock:
                self.arp_table[src_ip] = src_mac
            if dst_ip != self.ip_addr:
                return
            if proto == 1 and ip_end >= ihl + 8:
                icmp = payload[ihl:ip_end]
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

    def _send_udp_dhcp(
        self,
        dhcp_payload: bytes,
        *,
        src_ip: str = "0.0.0.0",
        dst_ip: str = "255.255.255.255",
        dst_mac: bytes = b"\xff\xff\xff\xff\xff\xff",
    ) -> None:
        src_b = socket.inet_aton(src_ip)
        dst_b = socket.inet_aton(dst_ip)
        udp_len = 8 + len(dhcp_payload)
        udp_hdr = struct.pack("!HHHH", DHCP_CLIENT_PORT, DHCP_SERVER_PORT, udp_len, 0)
        udp_csum = _udp_checksum(src_b, dst_b, udp_hdr + dhcp_payload)
        udp_seg = struct.pack("!HHHH", DHCP_CLIENT_PORT, DHCP_SERVER_PORT, udp_len, udp_csum) + dhcp_payload
        total_len = 20 + len(udp_seg)
        ip_hdr = bytearray(
            struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, secrets.randbits(16), 0, 64, 17, 0, src_b, dst_b)
        )
        ip_hdr[10:12] = struct.pack("!H", _checksum(bytes(ip_hdr)))
        frame = dst_mac + self.mac_bytes + struct.pack("!H", 0x0800) + bytes(ip_hdr) + udp_seg
        self.fabric.send_from(self.node_id, self.if_name, frame)

    def _wait_dhcp_reply(self, expected_types: tuple[int, ...], timeout: float) -> dict | None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and self._running and not self._dhcp_stop.is_set():
            with self._lock:
                for idx, rep in enumerate(self._dhcp_replies):
                    if rep["msg_type"] in expected_types:
                        return self._dhcp_replies.pop(idx)
                ev = self._dhcp_event
                if ev is not None:
                    ev.clear()
            rem = max(0.0, deadline - time.monotonic())
            if ev is not None:
                ev.wait(timeout=min(0.25, rem))
        return None

    def dhcp_renew(self, timeout: float = 3.0, retries: int = 3) -> tuple[bool, str]:
        """Run RFC 2131 DHCPv4 DORA handshake (Discover -> Offer -> Request -> Ack)."""
        if not self._running:
            return False, "Error: host is not running."
        if not self._dhcp_lock.acquire(blocking=False):
            return False, "DHCP negotiation already in progress."
        try:
            with self._lock:
                self.ip_mode = "dhcp"
                self.dhcp_status = "discovering"
            xid = secrets.randbits(32)
            for _attempt in range(max(1, retries)):
                if not self._running or self._dhcp_stop.is_set():
                    break
                with self._lock:
                    self._dhcp_xid = xid
                    self._dhcp_replies = []
                    self._dhcp_event = threading.Event()
                disc = _build_dhcp_packet(
                    xid,
                    self.mac_bytes,
                    DHCP_DISCOVER,
                    hostname=self.node_name,
                    broadcast=True,
                )
                self._send_udp_dhcp(disc)
                offer = self._wait_dhcp_reply((DHCP_OFFER,), timeout=timeout)
                if not offer or offer["yiaddr"] == "0.0.0.0":
                    continue
                req_ip = offer["yiaddr"]
                srv_id = offer["server_id"] or offer["siaddr"] or offer.get("ip_src", "")
                with self._lock:
                    self._dhcp_replies = []
                    if self._dhcp_event is not None:
                        self._dhcp_event.clear()
                req = _build_dhcp_packet(
                    xid,
                    self.mac_bytes,
                    DHCP_REQUEST,
                    requested_ip=req_ip,
                    server_id=srv_id,
                    hostname=self.node_name,
                    broadcast=True,
                )
                self._send_udp_dhcp(req)
                ack = self._wait_dhcp_reply((DHCP_ACK, DHCP_NAK), timeout=timeout)
                if not ack or ack["msg_type"] == DHCP_NAK or ack["yiaddr"] == "0.0.0.0":
                    continue
                mask_s = ack["mask"] or offer["mask"] or "255.255.255.0"
                try:
                    prefix = _mask_to_prefix(mask_s)
                except ValueError:
                    prefix = 24
                gw_s = ack["router"] or offer["router"]
                dns_list = ack["dns"] or offer["dns"]
                dns_s = ", ".join(dns_list)
                server_s = ack["server_id"] or srv_id or ack["siaddr"]
                lease = int(ack["lease_time"] or offer["lease_time"] or 0)
                with self._lock:
                    self.ip_mode = "dhcp"
                    self.ip_addr = ack["yiaddr"]
                    self.prefix = prefix
                    self.gateway = gw_s
                    self.dns = dns_s
                    self.dhcp_server = server_s
                    self.dhcp_lease = lease
                    self.dhcp_status = "bound"
                    self._save_cfg()
                return (
                    True,
                    f"DHCP bound: {self.ip_addr}/{self.prefix} "
                    f"gw={self.gateway or '-'} dns={self.dns or '-'} "
                    f"server={self.dhcp_server or '-'} lease={self.dhcp_lease}s",
                )
            with self._lock:
                self.dhcp_status = "failed"
                self._save_cfg()
            return False, "DHCP failed: no DHCP server responded."
        finally:
            with self._lock:
                self._dhcp_xid = None
                self._dhcp_event = None
                self._dhcp_replies = []
            self._dhcp_lock.release()

    def dhcp_release(self) -> str:
        """Send DHCPRELEASE (if bound) and clear leased IPv4 address."""
        with self._lock:
            cur_ip = self.ip_addr
            srv_ip = self.dhcp_server
            mac_b = self.mac_bytes
        if self._running and cur_ip and srv_ip:
            dst_mac = self.arp_table.get(srv_ip) or b"\xff\xff\xff\xff\xff\xff"
            rel = _build_dhcp_packet(
                secrets.randbits(32),
                mac_b,
                DHCP_RELEASE,
                ciaddr=cur_ip,
                server_id=srv_ip,
                broadcast=False,
            )
            self._send_udp_dhcp(rel, src_ip=cur_ip, dst_ip=srv_ip, dst_mac=dst_mac)
        with self._lock:
            self.ip_mode = "dhcp"
            self.ip_addr = ""
            self.prefix = 24
            self.gateway = ""
            self.dns = ""
            self.dhcp_server = ""
            self.dhcp_lease = 0
            self.dhcp_status = "released"
            self._save_cfg()
        return f"DHCP lease released ({cur_ip})." if cur_ip else "DHCP lease cleared."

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
                "  ipconfig /all                Show detailed IP/DHCP configuration\n"
                "  ipconfig /renew              Obtain or renew IPv4 lease via DHCP\n"
                "  ipconfig /release            Release current DHCP IPv4 lease\n"
                "  ipconfig <ip> <mask> [gw]    Configure static IPv4\n"
                "  dhcp [renew|release|status]  Manage DHCPv4 client\n"
                "  ping <ip>                    Send ICMP echo requests\n"
                "  tracert <ip>                 Trace IPv4 hops to target\n"
                "  arp                          Show ARP table\n"
                "  save                         Save IP config"
            )
        if cmd == "dhcp":
            sub = args[0].lower() if args else "renew"
            if sub == "renew":
                _ok, msg = self.dhcp_renew()
                return msg
            if sub == "release":
                return self.dhcp_release()
            if sub == "status":
                return (
                    f"Mode   : {self.ip_mode.upper()}\n"
                    f"Status : {self.dhcp_status or '-'}\n"
                    f"Server : {self.dhcp_server or '-'}\n"
                    f"Lease  : {f'{self.dhcp_lease}s' if self.dhcp_lease else '-'}\n"
                    f"IP     : {self.ip_addr or 'unassigned'}\n"
                    f"Mask   : {prefix_to_mask(self.prefix) if self.ip_addr else '-'}\n"
                    f"GW     : {self.gateway or '-'}\n"
                    f"DNS    : {self.dns or '-'}"
                )
            return "Usage: dhcp [renew|release|status]"
        if cmd in ("ipconfig", "ip"):
            if not args or args[0].lower() == "/all":
                mask = prefix_to_mask(self.prefix) if self.ip_addr else "-"
                lines = [
                    f"Host: {self.node_name} ({self.model.model})",
                    f"Mode: {self.ip_mode.upper()}",
                    f"MAC : {self.mac}",
                    f"IP  : {self.ip_addr or 'unassigned'}",
                    f"Mask: {mask}",
                    f"GW  : {self.gateway or '-'}",
                ]
                if self.dns or (args and args[0].lower() == "/all"):
                    lines.append(f"DNS : {self.dns or '-'}")
                if self.ip_mode == "dhcp" or (args and args[0].lower() == "/all"):
                    lines.append(f"DHCP: {self.dhcp_server or '-'} (status={self.dhcp_status or '-'}, lease={self.dhcp_lease}s)")
                return "\n".join(lines)
            if args[0].lower() in ("/renew", "renew"):
                _ok, msg = self.dhcp_renew()
                return msg
            if args[0].lower() in ("/release", "release"):
                return self.dhcp_release()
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
