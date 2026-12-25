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
from .net_services import (
    DNS_PORT,
    DNS_TYPE_A,
    DNS_TYPE_AAAA,
    ICMPV6_ECHO_REPLY,
    ICMPV6_ECHO_REQUEST,
    ICMPV6_NA,
    ICMPV6_NS,
    ICMPV6_TIME_EXCEEDED,
    build_dns_query,
    build_dns_response,
    build_icmpv6_echo,
    build_icmpv6_na,
    build_icmpv6_ns,
    format_ftp_list,
    is_solicited_node_for,
    parse_dns_query,
    parse_dns_response,
    parse_ndp_option_mac,
)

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

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
_TCP_MSS = 1400
_TCP_CONN_TTL = 20.0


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


def _tcp_checksum(src_ip: bytes, dst_ip: bytes, tcp_seg: bytes) -> int:
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 6, len(tcp_seg))
    return _checksum(pseudo + tcp_seg)


def _build_tcp_segment(
    src_port: int,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes = b"",
    window: int = 65535,
) -> bytes:
    return (
        struct.pack(
            "!HHIIBBHHH",
            src_port & 0xFFFF,
            dst_port & 0xFFFF,
            seq & 0xFFFFFFFF,
            ack & 0xFFFFFFFF,
            (5 << 4),  # 20-byte header
            flags & 0xFF,
            window & 0xFFFF,
            0,
            0,
        )
        + payload
    )


def _parse_tcp_segment(data: bytes) -> dict | None:
    if len(data) < 20:
        return None
    src_port, dst_port, seq, ack, off_res, flags, window, _csum, _urg = struct.unpack("!HHIIBBHHH", data[:20])
    hdr_len = ((off_res >> 4) & 0x0F) * 4
    if hdr_len < 20 or len(data) < hdr_len:
        return None
    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "seq": seq,
        "ack": ack,
        "flags": flags,
        "window": window,
        "payload": data[hdr_len:],
    }


def _parse_http_url(url: str) -> tuple[str, int, str, str]:
    """Parse http://ip[:port][/path] or ip[:port][/path] -> (ip, port, path, host_hdr)."""
    raw = url.strip()
    if not raw:
        raise ValueError("URL is required")
    if "://" in raw:
        scheme, rest = raw.split("://", 1)
        if scheme.lower() != "http":
            raise ValueError(f"Unsupported URL scheme: {scheme} (only http:// is supported)")
    else:
        rest = raw
    if "/" in rest:
        hostport, path_part = rest.split("/", 1)
        path = "/" + path_part
    else:
        hostport, path = rest, "/"
    if ":" in hostport:
        host_s, port_s = hostport.rsplit(":", 1)
        port = int(port_s)
        if not (1 <= port <= 65535):
            raise ValueError(f"Invalid TCP port: {port}")
    else:
        host_s, port = hostport, 80
    ip_s = str(ipaddress.IPv4Address(host_s))
    host_hdr = f"{ip_s}:{port}" if port != 80 else ip_s
    return ip_s, port, path, host_hdr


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
        ipv6_addr: str = "",
        ipv6_prefix: int = 64,
        ipv6_gateway: str = "",
        dns_records: dict[str, str] | None = None,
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
        self.ipv6_addr: str = ipv6_addr
        self.ipv6_prefix: int = int(ipv6_prefix) if 0 <= int(ipv6_prefix) <= 128 else 64
        self.ipv6_gateway: str = ipv6_gateway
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
        self.ndp_table: dict[str, bytes] = {}
        self._ndp_waiters: dict[str, threading.Event] = {}
        self._icmp_ident = 0x4321
        self._icmp_seq = 0
        self._ping_events: dict[int, threading.Event] = {}
        self._ping_results: dict[int, tuple[str, str, int, float]] = {}
        self._ping6_events: dict[int, threading.Event] = {}
        self._ping6_results: dict[int, tuple[str, str, int, float]] = {}
        is_srv = model.backend == "native_server"
        self.http_enabled: bool = is_srv
        self.http_port: int = 80
        self.dns_enabled: bool = is_srv
        self.dns_records: dict[str, str] = {k.lower().rstrip("."): v for k, v in (dns_records or {}).items()}
        self._dns_waiters: dict[int, tuple[threading.Event, list[dict]]] = {}
        self.ftp_enabled: bool = is_srv
        self.ftp_port: int = 21
        self._ftp_sessions: dict[tuple[str, int, str, int], dict] = {}
        self._ftp_pasv: dict[int, dict] = {}
        self._ftp_data_conns: dict[tuple[str, int, str, int], dict] = {}
        self._tcp_server_conns: dict[tuple[str, int, str, int], dict] = {}
        self._tcp_client_conns: dict[tuple[str, int, str, int], dict] = {}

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
            self._tcp_server_conns.clear()
            self._ftp_sessions.clear()
            self._ftp_pasv.clear()
            self._ftp_data_conns.clear()
            for conn in self._tcp_client_conns.values():
                conn["event"].set()
            for ev, _lst in self._dns_waiters.values():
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
                    "ipv6": self.ipv6_addr,
                    "ipv6_prefix": self.ipv6_prefix,
                    "ipv6_gateway": self.ipv6_gateway,
                    "dns_records": self.dns_records,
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
                if "ipv6" in d:
                    self.ipv6_addr = str(d.get("ipv6", "") or "")
                if "ipv6_prefix" in d:
                    self.ipv6_prefix = int(d.get("ipv6_prefix", 64) or 64)
                if "ipv6_gateway" in d:
                    self.ipv6_gateway = str(d.get("ipv6_gateway", "") or "")
                recs = d.get("dns_records")
                if isinstance(recs, dict):
                    self.dns_records = {str(k).lower().rstrip("."): str(v) for k, v in recs.items()}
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

    def configure_ipv6(self, addr: str, prefix: int | str = 64, gateway: str = "") -> None:
        addr_s = addr.strip()
        gw_s = gateway.strip()
        if not addr_s:
            if gw_s:
                raise ValueError("IPv6 gateway requires an IPv6 address")
            self.clear_ipv6()
            return
        if "/" in addr_s:
            iface = ipaddress.IPv6Interface(addr_s)
        else:
            pfx = int(prefix) if str(prefix).strip() else 64
            iface = ipaddress.IPv6Interface(f"{addr_s}/{pfx}")
        gw_norm = str(ipaddress.IPv6Address(gw_s)) if gw_s else ""
        with self._lock:
            self.ipv6_addr = str(iface.ip)
            self.ipv6_prefix = iface.network.prefixlen
            self.ipv6_gateway = gw_norm
            self._save_cfg()

    def clear_ipv6(self) -> None:
        with self._lock:
            self.ipv6_addr = ""
            self.ipv6_prefix = 64
            self.ipv6_gateway = ""
            self._save_cfg()

    def get_config(self) -> dict:
        with self._lock:
            return {
                "ip_mode": self.ip_mode,
                "ip": self.ip_addr,
                "prefix": self.prefix,
                "mask": prefix_to_mask(self.prefix) if self.ip_addr else "",
                "gateway": self.gateway,
                "dns": self.dns,
                "ipv6": self.ipv6_addr,
                "ipv6_prefix": self.ipv6_prefix,
                "ipv6_gateway": self.ipv6_gateway,
                "dns_records": dict(self.dns_records),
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

        is_v6_mc = ethertype == 0x86DD and dst_mac[:2] == b"\x33\x33"
        if dst_mac not in (self.mac_bytes, b"\xff\xff\xff\xff\xff\xff") and not is_v6_mc:
            return

        if ethertype == 0x86DD and len(payload) >= 40:
            self._handle_ipv6(src_mac, payload)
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
            if proto == 17 and ip_end >= ihl + 8 and self.ip_addr and dst_ip == self.ip_addr:
                src_port, dst_port, udp_len, _udp_ck = struct.unpack("!HHHH", payload[ihl : ihl + 8])
                udp_end = min(ip_end, ihl + udp_len) if udp_len >= 8 else ip_end
                udp_data = payload[ihl + 8 : udp_end]
                if src_port == DNS_PORT:
                    resp = parse_dns_response(udp_data)
                    if resp:
                        with self._lock:
                            waiter = self._dns_waiters.get(resp["txid"])
                            if waiter is not None:
                                ev, lst = waiter
                                lst.append(resp)
                                ev.set()
                    return
                if dst_port == DNS_PORT and self.dns_enabled:
                    self._handle_dns_query(src_ip, src_mac, src_port, udp_data)
                    return
            if proto == 6 and ip_end >= ihl + 20:
                self._handle_tcp(src_ip, src_mac, dst_ip, payload[ihl:ip_end])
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

    def _send_tcp(
        self,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        seq: int,
        ack: int,
        flags: int,
        payload: bytes = b"",
        *,
        dst_mac_hint: bytes | None = None,
        window: int = 65535,
    ) -> bool:
        if not self.ip_addr:
            return False
        raw_seg = bytearray(_build_tcp_segment(src_port, dst_port, seq, ack, flags, payload, window=window))
        csum = _tcp_checksum(socket.inet_aton(self.ip_addr), socket.inet_aton(dst_ip), bytes(raw_seg))
        raw_seg[16:18] = struct.pack("!H", csum)
        return self._send_ipv4(dst_ip, 6, bytes(raw_seg), dst_mac_hint=dst_mac_hint)

    def _build_http_response(
        self,
        req_bytes: bytes,
        client_ip: str,
        client_port: int,
        srv_ip: str,
        srv_port: int,
    ) -> bytes:
        header_raw = req_bytes.split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="replace")
        lines = header_raw.splitlines()
        req_line = lines[0].strip() if lines else "GET / HTTP/1.1"
        parts = req_line.split()
        method = parts[0].upper() if parts else "GET"
        path = parts[1] if len(parts) >= 2 else "/"
        host_hdr = srv_ip
        for ln in lines[1:]:
            if ln.lower().startswith("host:"):
                host_hdr = ln.split(":", 1)[1].strip()
                break
        if method not in ("GET", "HEAD"):
            body = f"<html><body><h1>405 Method Not Allowed</h1><p>{method}</p></body></html>\n".encode("utf-8")
            status = "405 Method Not Allowed"
        else:
            body = (
                f"<html><body>"
                f"<h1>eNSP Server: {self.node_name}</h1>"
                f"<p>Server: {srv_ip}:{srv_port}</p>"
                f"<p>Client: {client_ip}:{client_port}</p>"
                f"<p>Host: {host_hdr}</p>"
                f"<p>Path: {path}</p>"
                f"</body></html>\n"
            ).encode("utf-8")
            status = "200 OK"
        resp_hdr = (
            f"HTTP/1.1 {status}\r\n"
            f"Server: eNSP-Linux-Host/1.0\r\n"
            f"Content-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode("ascii")
        return resp_hdr if method == "HEAD" else resp_hdr + body

    def _resolve_ndp_mac(self, target_ip: str, timeout: float = 1.0) -> bytes | None:
        tgt_norm = str(ipaddress.IPv6Address(target_ip))
        with self._lock:
            mac = self.ndp_table.get(tgt_norm)
            if mac:
                return mac
            ev = threading.Event()
            self._ndp_waiters[tgt_norm] = ev
        _dst_ip, dst_mac, pkt = build_icmpv6_ns(self.ipv6_addr, tgt_norm, self.mac_bytes)
        self.fabric.send_from(self.node_id, self.if_name, dst_mac + self.mac_bytes + struct.pack("!H", 0x86DD) + pkt)
        ev.wait(timeout=timeout)
        with self._lock:
            self._ndp_waiters.pop(tgt_norm, None)
            return self.ndp_table.get(tgt_norm)

    def _send_ipv6_raw(self, dst_ipv6: str, next_hdr: int, payload_pkt: bytes, dst_mac_hint: bytes | None = None) -> bool:
        if not self.ipv6_addr:
            return False
        net = ipaddress.IPv6Interface(f"{self.ipv6_addr}/{self.ipv6_prefix}").network
        next_hop = dst_ipv6 if ipaddress.IPv6Address(dst_ipv6) in net else self.ipv6_gateway
        if not next_hop:
            return False
        dst_mac = dst_mac_hint or self._resolve_ndp_mac(str(ipaddress.IPv6Address(next_hop)))
        if not dst_mac:
            return False
        self.fabric.send_from(self.node_id, self.if_name, dst_mac + self.mac_bytes + struct.pack("!H", 0x86DD) + payload_pkt)
        return True

    def _handle_ipv6(self, src_mac: bytes, payload: bytes) -> None:
        if not self.ipv6_addr or len(payload) < 40:
            return
        ver = payload[0] >> 4
        if ver != 6:
            return
        plen, next_hdr, hop_limit = struct.unpack("!HBB", payload[4:8])
        src_ip = str(ipaddress.IPv6Address(payload[8:24]))
        dst_ip = str(ipaddress.IPv6Address(payload[24:40]))
        body = payload[40 : 40 + plen] if 40 + plen <= len(payload) else payload[40:]
        if next_hdr != 58 or len(body) < 8:
            return
        icmp_type = body[0]
        if icmp_type == ICMPV6_NS and len(body) >= 24:
            target = str(ipaddress.IPv6Address(body[8:24]))
            if target != self.ipv6_addr:
                return
            if not (dst_ip == self.ipv6_addr or is_solicited_node_for(dst_ip, self.ipv6_addr)):
                return
            slla = parse_ndp_option_mac(body[24:], 1) or src_mac
            if src_ip != "::":
                with self._lock:
                    self.ndp_table[src_ip] = slla
            na_dst = "ff02::1" if src_ip == "::" else src_ip
            na_pkt = build_icmpv6_na(self.ipv6_addr, na_dst, self.ipv6_addr, self.mac_bytes, solicited=(src_ip != "::"))
            self.fabric.send_from(self.node_id, self.if_name, slla + self.mac_bytes + struct.pack("!H", 0x86DD) + na_pkt)
            return
        if icmp_type == ICMPV6_NA and len(body) >= 24:
            target = str(ipaddress.IPv6Address(body[8:24]))
            tlla = parse_ndp_option_mac(body[24:], 2) or src_mac
            with self._lock:
                self.ndp_table[target] = tlla
                ev = self._ndp_waiters.pop(target, None)
                if ev:
                    ev.set()
            return
        if dst_ip != self.ipv6_addr:
            return
        with self._lock:
            self.ndp_table[src_ip] = src_mac
        if icmp_type == ICMPV6_ECHO_REQUEST:
            ident, seq = struct.unpack("!HH", body[4:8])
            rep_pkt = build_icmpv6_echo(self.ipv6_addr, src_ip, ICMPV6_ECHO_REPLY, ident, seq, body[8:])
            self._send_ipv6_raw(src_ip, 58, rep_pkt, dst_mac_hint=src_mac)
        elif icmp_type == ICMPV6_ECHO_REPLY:
            ident, seq = struct.unpack("!HH", body[4:8])
            if ident != self._icmp_ident:
                return
            with self._lock:
                ev = self._ping6_events.get(seq)
                if ev:
                    self._ping6_results[seq] = ("reply", src_ip, hop_limit, time.monotonic())
                    ev.set()
        elif icmp_type == ICMPV6_TIME_EXCEEDED and len(body) >= 48 + 8:
            inner = body[8:]
            if (inner[0] >> 4) == 6 and inner[6] == 58 and len(inner) >= 48:
                inner_icmp = inner[40:]
                if inner_icmp[0] == ICMPV6_ECHO_REQUEST:
                    ident, seq = struct.unpack("!HH", inner_icmp[4:8])
                    if ident == self._icmp_ident:
                        with self._lock:
                            ev = self._ping6_events.get(seq)
                            if ev:
                                self._ping6_results[seq] = ("ttl_exceeded", src_ip, hop_limit, time.monotonic())
                                ev.set()

    def ping6(self, target_ip: str, count: int = 4) -> list[str]:
        if not self.ipv6_addr:
            return ["Error: IPv6 address not configured. Run: ipv6 <addr> <prefix> [gateway]"]
        try:
            tgt_norm = str(ipaddress.IPv6Address(target_ip))
        except ValueError:
            return [f"Error: invalid IPv6 address '{target_ip}'"]
        net = ipaddress.IPv6Interface(f"{self.ipv6_addr}/{self.ipv6_prefix}").network
        if ipaddress.IPv6Address(tgt_norm) not in net and not self.ipv6_gateway:
            return [f"Ping6 {tgt_norm} failed: No route to host (IPv6 default gateway is not set)."]
        lines = [f"Ping6 {tgt_norm} with 32 bytes of data:"]
        ok = 0
        for _ in range(count):
            with self._lock:
                self._icmp_seq = (self._icmp_seq + 1) & 0xFFFF
                seq = self._icmp_seq
                ev = threading.Event()
                self._ping6_events[seq] = ev
            t0 = time.monotonic()
            pkt = build_icmpv6_echo(self.ipv6_addr, tgt_norm, ICMPV6_ECHO_REQUEST, self._icmp_ident, seq, b"eNSP-PC-Ping6-32-Byte-Payload00!")
            sent = self._send_ipv6_raw(tgt_norm, 58, pkt)
            if sent and ev.wait(timeout=1.2):
                with self._lock:
                    rep = self._ping6_results.pop(seq, None)
                    self._ping6_events.pop(seq, None)
                if rep and rep[0] == "reply":
                    _k, ip_r, hl, t1 = rep
                    ms = max(1, int((t1 - t0) * 1000))
                    ok += 1
                    lines.append(f"From {ip_r} bytes=32 seq={seq} hop={hl} time={ms} ms")
                    continue
            with self._lock:
                self._ping6_events.pop(seq, None)
            lines.append("Request timeout!")
        lines.append(f"--- {tgt_norm} ping6 statistics: {count} sent, {ok} received ---")
        return lines

    def _send_udp(self, dst_ip: str, src_port: int, dst_port: int, payload: bytes, *, dst_mac_hint: bytes | None = None) -> bool:
        if not self.ip_addr:
            return False
        src_b = socket.inet_aton(self.ip_addr)
        dst_b = socket.inet_aton(dst_ip)
        udp_len = 8 + len(payload)
        udp_hdr = struct.pack("!HHHH", src_port & 0xFFFF, dst_port & 0xFFFF, udp_len, 0)
        udp_csum = _udp_checksum(src_b, dst_b, udp_hdr + payload)
        udp_seg = struct.pack("!HHHH", src_port & 0xFFFF, dst_port & 0xFFFF, udp_len, udp_csum) + payload
        return self._send_ipv4(dst_ip, 17, udp_seg, dst_mac_hint=dst_mac_hint)

    def _handle_dns_query(self, src_ip: str, src_mac: bytes, src_port: int, udp_data: bytes) -> None:
        q = parse_dns_query(udp_data)
        if not q:
            return
        qname = q["qname"]
        qtype = q["qtype"]
        records: list[tuple[int, bytes]] = []
        with self._lock:
            val = self.dns_records.get(qname)
        if val:
            try:
                if qtype == DNS_TYPE_A:
                    records.append((DNS_TYPE_A, socket.inet_aton(str(ipaddress.IPv4Address(val)))))
                elif qtype == DNS_TYPE_AAAA:
                    records.append((DNS_TYPE_AAAA, ipaddress.IPv6Address(val).packed))
            except ValueError:
                pass
        resp = build_dns_response(q, records)
        self._send_udp(src_ip, DNS_PORT, src_port, resp, dst_mac_hint=src_mac)

    def dns_query(self, domain: str, server_ip: str = "", qtype: int = DNS_TYPE_A, timeout: float = 2.0) -> list[str]:
        if not self._running or not self.ip_addr:
            return []
        srv = (server_ip or self.dns.split(",")[0]).strip()
        if not srv:
            return []
        try:
            srv = str(ipaddress.IPv4Address(srv))
        except ValueError:
            return []
        txid = secrets.randbits(16)
        ev = threading.Event()
        replies: list[dict] = []
        with self._lock:
            self._dns_waiters[txid] = (ev, replies)
        try:
            sport = 45000 + secrets.randbelow(15000)
            q_pkt = build_dns_query(txid, domain, qtype=qtype)
            if not self._send_udp(srv, sport, DNS_PORT, q_pkt):
                return []
            if not ev.wait(timeout=timeout) or not replies:
                return []
            ans = replies[0].get("answers", [])
            return [ip_s for _rn, rt, ip_s in ans if rt == qtype]
        finally:
            with self._lock:
                self._dns_waiters.pop(txid, None)

    def _resolve_host_ipv4(self, host: str) -> str:
        try:
            return str(ipaddress.IPv4Address(host))
        except ValueError:
            pass
        if self.dns:
            hits = self.dns_query(host, qtype=DNS_TYPE_A)
            if hits:
                return hits[0]
        raise ValueError(f"Could not resolve hostname '{host}'")

    def _ftp_root(self) -> Path:
        root = self.work_dir / "ftp"
        root.mkdir(parents=True, exist_ok=True)
        return root

    def _handle_tcp(self, src_ip: str, src_mac: bytes, dst_ip: str, tcp_data: bytes) -> None:
        seg = _parse_tcp_segment(tcp_data)
        if not seg:
            return
        sport = seg["src_port"]
        dport = seg["dst_port"]
        seq = seg["seq"]
        ack = seg["ack"]
        flags = seg["flags"]
        payload = seg["payload"]

        # Check active client connections first: (local_ip, local_port, remote_ip, remote_port)
        ckey = (dst_ip, dport, src_ip, sport)
        with self._lock:
            cconn = self._tcp_client_conns.get(ckey)
            if cconn is not None:
                cconn["src_mac"] = src_mac
                cconn["queue"].append(seg)
                cconn["event"].set()
                return

        # Server side: (remote_ip, remote_port, local_ip, local_port)
        now = time.monotonic()
        skey = (src_ip, sport, dst_ip, dport)
        to_send: list[tuple[int, int, int, bytes]] = []
        deferred_ctrl: tuple[dict, list[tuple[int, int, int, bytes]]] | None = None
        deferred_data_kick: tuple[tuple, list[tuple[int, int, int, bytes]]] | None = None
        with self._lock:
            expired = [k for k, v in self._tcp_server_conns.items() if now - v["ts"] > _TCP_CONN_TTL]
            for k in expired:
                self._tcp_server_conns.pop(k, None)

            if flags & TCP_RST:
                self._tcp_server_conns.pop(skey, None)
                return

            if (flags & TCP_SYN) and not (flags & TCP_ACK):
                is_http = self.http_enabled and dport == self.http_port
                is_ftp = self.ftp_enabled and dport == self.ftp_port
                pasv_sess = self._ftp_pasv.get(dport) if self.ftp_enabled else None
                if not (is_http or is_ftp or pasv_sess is not None):
                    to_send.append((0, (seq + 1) & 0xFFFFFFFF, TCP_RST | TCP_ACK, b""))
                else:
                    iss = secrets.randbits(31)
                    rcv_nxt = (seq + 1) & 0xFFFFFFFF
                    kind = "http" if is_http else ("ftp_ctrl" if is_ftp else "ftp_data")
                    self._tcp_server_conns[skey] = {
                        "state": "SYN_RCVD",
                        "kind": kind,
                        "snd_nxt": (iss + 1) & 0xFFFFFFFF,
                        "rcv_nxt": rcv_nxt,
                        "buf": bytearray(),
                        "responded": False,
                        "ts": now,
                        "pasv_port": dport if pasv_sess is not None else 0,
                        "ftp_sess": pasv_sess,
                    }
                    to_send.append((iss, rcv_nxt, TCP_SYN | TCP_ACK, b""))
            else:
                conn = self._tcp_server_conns.get(skey)
                if conn is None:
                    return
                conn["ts"] = now
                kind = conn.get("kind", "http")
                if conn["state"] == "SYN_RCVD" and (flags & TCP_ACK):
                    conn["state"] = "ESTABLISHED"
                    if kind == "ftp_ctrl":
                        self._ftp_sessions[skey] = {"ctrl_key": skey, "src_ip": src_ip, "src_mac": src_mac, "user": "", "logged_in": False, "pasv_port": 0, "pending": None, "data_key": None}
                        greet = b"220 eNSP Linux FTP Server Ready\r\n"
                        to_send.append((conn["snd_nxt"], conn["rcv_nxt"], TCP_PSH | TCP_ACK, greet))
                        conn["snd_nxt"] = (conn["snd_nxt"] + len(greet)) & 0xFFFFFFFF
                    elif kind == "ftp_data":
                        fsess = conn.get("ftp_sess")
                        if fsess is not None:
                            fsess["data_key"] = skey
                            pending = fsess.get("pending")
                            if pending is not None:
                                op, fname = pending
                                fsess["pending"] = None
                                if op in ("LIST", "RETR"):
                                    data_bytes = format_ftp_list(self._ftp_root()) if op == "LIST" else self._read_ftp_file(fname)
                                    self._ftp_ctrl_send_locked(fsess, b"150 Opening data connection.\r\n", to_send_other := [])
                                    cur_seq = conn["snd_nxt"]
                                    for off in range(0, len(data_bytes), _TCP_MSS):
                                        chunk = data_bytes[off : off + _TCP_MSS]
                                        to_send.append((cur_seq, conn["rcv_nxt"], TCP_PSH | TCP_ACK, chunk))
                                        cur_seq = (cur_seq + len(chunk)) & 0xFFFFFFFF
                                    to_send.append((cur_seq, conn["rcv_nxt"], TCP_FIN | TCP_ACK, b""))
                                    conn["snd_nxt"] = (cur_seq + 1) & 0xFFFFFFFF
                                    conn["state"] = "FIN_WAIT"
                                    self._ftp_pasv.pop(conn["pasv_port"], None)
                                    self._ftp_ctrl_send_locked(fsess, b"226 Transfer complete.\r\n", to_send_other)
                                    deferred_ctrl = (fsess, to_send_other)
                                else:
                                    deferred_ctrl = (fsess, [])
                                    self._ftp_ctrl_send_locked(fsess, b"150 Ready to receive data.\r\n", deferred_ctrl[1])
                                    conn["stor_file"] = fname
                if payload:
                    rcv_nxt = conn["rcv_nxt"]
                    rel = (seq - rcv_nxt) & 0xFFFFFFFF
                    new_data = b""
                    if rel == 0:
                        new_data = payload
                    elif rel > 0x80000000:
                        overlap = 0x100000000 - rel
                        if overlap < len(payload):
                            new_data = payload[overlap:]
                    if new_data:
                        conn["buf"].extend(new_data)
                        conn["rcv_nxt"] = (rcv_nxt + len(new_data)) & 0xFFFFFFFF
                    to_send.append((conn["snd_nxt"], conn["rcv_nxt"], TCP_ACK, b""))
                    if kind == "http" and not conn["responded"] and (b"\r\n\r\n" in conn["buf"] or b"\n\n" in conn["buf"]):
                        conn["responded"] = True
                        resp = self._build_http_response(bytes(conn["buf"]), src_ip, sport, dst_ip, dport)
                        cur_seq = conn["snd_nxt"]
                        for off in range(0, len(resp), _TCP_MSS):
                            chunk = resp[off : off + _TCP_MSS]
                            to_send.append((cur_seq, conn["rcv_nxt"], TCP_PSH | TCP_ACK, chunk))
                            cur_seq = (cur_seq + len(chunk)) & 0xFFFFFFFF
                        to_send.append((cur_seq, conn["rcv_nxt"], TCP_FIN | TCP_ACK, b""))
                        conn["snd_nxt"] = (cur_seq + 1) & 0xFFFFFFFF
                        conn["state"] = "FIN_WAIT"
                    elif kind == "ftp_ctrl":
                        while b"\n" in conn["buf"]:
                            idx_nl = conn["buf"].index(b"\n")
                            line_b = bytes(conn["buf"][: idx_nl + 1]).strip()
                            del conn["buf"][: idx_nl + 1]
                            if not line_b:
                                continue
                            resp_b, close_ctrl, start_data = self._handle_ftp_ctrl_line(skey, dst_ip, line_b.decode("utf-8", errors="replace"))
                            if resp_b:
                                to_send.append((conn["snd_nxt"], conn["rcv_nxt"], TCP_PSH | TCP_ACK, resp_b))
                                conn["snd_nxt"] = (conn["snd_nxt"] + len(resp_b)) & 0xFFFFFFFF
                            if start_data is not None:
                                deferred_data_kick = start_data
                            if close_ctrl:
                                to_send.append((conn["snd_nxt"], conn["rcv_nxt"], TCP_FIN | TCP_ACK, b""))
                                conn["snd_nxt"] = (conn["snd_nxt"] + 1) & 0xFFFFFFFF
                                conn["state"] = "FIN_WAIT"
                                break
                if flags & TCP_FIN:
                    end_seq = (seq + len(payload)) & 0xFFFFFFFF
                    if end_seq == conn["rcv_nxt"]:
                        conn["rcv_nxt"] = (conn["rcv_nxt"] + 1) & 0xFFFFFFFF
                    to_send.append((conn["snd_nxt"], conn["rcv_nxt"], TCP_ACK, b""))
                    if kind == "ftp_data" and conn.get("stor_file"):
                        safe = Path(conn["stor_file"]).name
                        (self._ftp_root() / safe).write_bytes(bytes(conn["buf"]))
                        self._ftp_pasv.pop(conn["pasv_port"], None)
                        fsess = conn.get("ftp_sess")
                        if fsess is not None:
                            c_msgs: list = []
                            self._ftp_ctrl_send_locked(fsess, b"226 Transfer complete.\r\n", c_msgs)
                            deferred_ctrl = (fsess, c_msgs)
                    if conn["state"] in ("FIN_WAIT", "CLOSING", "LAST_ACK"):
                        self._tcp_server_conns.pop(skey, None)
                    else:
                        to_send.append((conn["snd_nxt"], conn["rcv_nxt"], TCP_FIN | TCP_ACK, b""))
                        conn["snd_nxt"] = (conn["snd_nxt"] + 1) & 0xFFFFFFFF
                        self._tcp_server_conns.pop(skey, None)
                    if kind == "ftp_ctrl":
                        self._ftp_sessions.pop(skey, None)
                elif conn["state"] == "FIN_WAIT" and (flags & TCP_ACK) and ack == conn["snd_nxt"]:
                    pass

        for t_seq, t_ack, t_flags, t_payload in to_send:
            self._send_tcp(
                src_ip,
                dport,
                sport,
                t_seq,
                t_ack,
                t_flags,
                t_payload,
                dst_mac_hint=src_mac,
            )
        if deferred_ctrl is not None:
            fsess, c_pkts = deferred_ctrl
            ck = fsess["ctrl_key"]
            for t_seq, t_ack, t_flags, t_payload in c_pkts:
                self._send_tcp(ck[0], ck[3], ck[1], t_seq, t_ack, t_flags, t_payload, dst_mac_hint=fsess["src_mac"])
        if deferred_data_kick is not None:
            dk, d_pkts = deferred_data_kick
            for t_seq, t_ack, t_flags, t_payload in d_pkts:
                self._send_tcp(dk[0], dk[3], dk[1], t_seq, t_ack, t_flags, t_payload, dst_mac_hint=src_mac)

    def _read_ftp_file(self, fname: str) -> bytes:
        safe = Path(fname).name
        p = self._ftp_root() / safe
        if p.is_file():
            try:
                return p.read_bytes()
            except OSError:
                return b""
        return b""

    def _ftp_ctrl_send_locked(self, fsess: dict, msg: bytes, out_list: list[tuple[int, int, int, bytes]]) -> None:
        cc = self._tcp_server_conns.get(fsess["ctrl_key"])
        if cc is None:
            return
        out_list.append((cc["snd_nxt"], cc["rcv_nxt"], TCP_PSH | TCP_ACK, msg))
        cc["snd_nxt"] = (cc["snd_nxt"] + len(msg)) & 0xFFFFFFFF

    def _handle_ftp_ctrl_line(self, skey: tuple, srv_ip: str, line: str) -> tuple[bytes, bool, tuple | None]:
        parts = line.split(None, 1)
        cmd = parts[0].upper() if parts else ""
        arg = parts[1].strip() if len(parts) > 1 else ""
        fsess = self._ftp_sessions.get(skey)
        if fsess is None:
            return b"421 Service not available.\r\n", True, None
        if cmd == "USER":
            fsess["user"] = arg
            return b"331 Password required.\r\n", False, None
        if cmd == "PASS":
            fsess["logged_in"] = True
            return b"230 User logged in.\r\n", False, None
        if cmd == "SYST":
            return b"215 UNIX Type: L8\r\n", False, None
        if cmd == "PWD":
            return b'257 "/" is current directory.\r\n', False, None
        if cmd == "TYPE":
            return b"200 Type set.\r\n", False, None
        if cmd == "QUIT":
            return b"221 Goodbye.\r\n", True, None
        if cmd == "PASV":
            for _ in range(50):
                p = 21000 + secrets.randbelow(1000)
                if p not in self._ftp_pasv:
                    fsess["pasv_port"] = p
                    fsess["data_key"] = None
                    self._ftp_pasv[p] = fsess
                    h = srv_ip.replace(".", ",")
                    return f"227 Entering Passive Mode ({h},{p >> 8},{p & 0xFF}).\r\n".encode("ascii"), False, None
            return b"425 Cannot open passive port.\r\n", False, None
        if cmd in ("LIST", "NLST"):
            fsess["pending"] = ("LIST", "")
            return b"", False, None
        if cmd == "RETR":
            safe = Path(arg).name
            if not safe or not (self._ftp_root() / safe).is_file():
                self._ftp_pasv.pop(fsess["pasv_port"], None)
                return b"550 File not found.\r\n", False, None
            fsess["pending"] = ("RETR", safe)
            return b"", False, None
        if cmd == "STOR":
            safe = Path(arg).name
            if not safe:
                self._ftp_pasv.pop(fsess["pasv_port"], None)
                return b"501 Invalid filename.\r\n", False, None
            fsess["pending"] = ("STOR", safe)
            return b"", False, None
        return b"502 Command not implemented.\r\n", False, None

    def _tcp_open_client(self, target_ip: str, target_port: int, timeout: float = 3.0) -> dict | str:
        sport = 40000 + secrets.randbelow(20000)
        isn = secrets.randbits(31)
        ckey = (self.ip_addr, sport, target_ip, target_port)
        conn = {
            "ckey": ckey,
            "target_ip": target_ip,
            "target_port": target_port,
            "sport": sport,
            "queue": [],
            "event": threading.Event(),
            "src_mac": None,
            "snd_nxt": 0,
            "rcv_nxt": 0,
            "ooo": {},
            "buf": bytearray(),
            "got_fin": False,
        }
        with self._lock:
            self._tcp_client_conns[ckey] = conn
        syn_ack = None
        for _attempt in range(3):
            if not self._running:
                break
            if not self._send_tcp(target_ip, sport, target_port, isn, 0, TCP_SYN):
                with self._lock:
                    self._tcp_client_conns.pop(ckey, None)
                return f"could not resolve next-hop MAC for {target_ip}"
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline and self._running:
                seg = self._wait_tcp_seg(conn, max(0.05, deadline - time.monotonic()))
                if not seg:
                    break
                if seg["flags"] & TCP_RST:
                    with self._lock:
                        self._tcp_client_conns.pop(ckey, None)
                    return f"connection refused by {target_ip}:{target_port}"
                if (seg["flags"] & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK) and seg["ack"] == ((isn + 1) & 0xFFFFFFFF):
                    syn_ack = seg
                    break
            if syn_ack is not None:
                break
        if syn_ack is None:
            with self._lock:
                self._tcp_client_conns.pop(ckey, None)
            return f"connection timeout to {target_ip}:{target_port}"
        conn["snd_nxt"] = (isn + 1) & 0xFFFFFFFF
        conn["rcv_nxt"] = (syn_ack["seq"] + 1) & 0xFFFFFFFF
        self._send_tcp(target_ip, sport, target_port, conn["snd_nxt"], conn["rcv_nxt"], TCP_ACK, dst_mac_hint=conn["src_mac"])
        return conn

    def _tcp_send_client(self, conn: dict, data: bytes) -> None:
        for off in range(0, len(data), _TCP_MSS):
            chunk = data[off : off + _TCP_MSS]
            self._send_tcp(conn["target_ip"], conn["sport"], conn["target_port"], conn["snd_nxt"], conn["rcv_nxt"], TCP_PSH | TCP_ACK, chunk, dst_mac_hint=conn["src_mac"])
            conn["snd_nxt"] = (conn["snd_nxt"] + len(chunk)) & 0xFFFFFFFF

    def _tcp_pump_client(self, conn: dict, timeout: float = 2.0, *, stop_on_bytes: bytes | None = None) -> bytes:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and self._running and not conn["got_fin"]:
            if stop_on_bytes is not None and stop_on_bytes in conn["buf"]:
                break
            seg = self._wait_tcp_seg(conn, max(0.05, deadline - time.monotonic()))
            if not seg:
                break
            if seg["flags"] & TCP_RST:
                conn["got_fin"] = True
                break
            s_seq = seg["seq"]
            s_data = seg["payload"]
            s_fin = bool(seg["flags"] & TCP_FIN)
            if s_data or s_fin:
                rcv_nxt = conn["rcv_nxt"]
                rel = (s_seq - rcv_nxt) & 0xFFFFFFFF
                if rel == 0:
                    if s_data:
                        conn["buf"].extend(s_data)
                        rcv_nxt = (rcv_nxt + len(s_data)) & 0xFFFFFFFF
                    if s_fin:
                        rcv_nxt = (rcv_nxt + 1) & 0xFFFFFFFF
                        conn["got_fin"] = True
                    while rcv_nxt in conn["ooo"]:
                        od, ofin = conn["ooo"].pop(rcv_nxt)
                        if od:
                            conn["buf"].extend(od)
                            rcv_nxt = (rcv_nxt + len(od)) & 0xFFFFFFFF
                        if ofin:
                            rcv_nxt = (rcv_nxt + 1) & 0xFFFFFFFF
                            conn["got_fin"] = True
                            break
                elif rel > 0x80000000:
                    overlap = 0x100000000 - rel
                    if overlap < len(s_data):
                        tail = s_data[overlap:]
                        conn["buf"].extend(tail)
                        rcv_nxt = (rcv_nxt + len(tail)) & 0xFFFFFFFF
                    if s_fin and (s_seq + len(s_data)) & 0xFFFFFFFF == rcv_nxt:
                        rcv_nxt = (rcv_nxt + 1) & 0xFFFFFFFF
                        conn["got_fin"] = True
                else:
                    conn["ooo"][s_seq] = (s_data, s_fin)
                conn["rcv_nxt"] = rcv_nxt
                self._send_tcp(conn["target_ip"], conn["sport"], conn["target_port"], conn["snd_nxt"], rcv_nxt, TCP_ACK, dst_mac_hint=conn["src_mac"])
        out = bytes(conn["buf"])
        conn["buf"].clear()
        return out

    def _tcp_close_client(self, conn: dict) -> None:
        try:
            self._send_tcp(conn["target_ip"], conn["sport"], conn["target_port"], conn["snd_nxt"], conn["rcv_nxt"], TCP_FIN | TCP_ACK, dst_mac_hint=conn["src_mac"])
        finally:
            with self._lock:
                self._tcp_client_conns.pop(conn["ckey"], None)

    def _ftp_client_op(self, server_ref: str, op: str, remote_name: str = "", local_name: str = "", *, port: int = 21) -> str:
        if not self._running or not self.ip_addr:
            return "Error: host is not running or IP address not configured."
        try:
            target_ip = self._resolve_host_ipv4(server_ref)
        except ValueError as exc:
            return f"Error: {exc}"
        hint = self._route_hint(target_ip)
        if hint:
            return f"FTP failed: {hint}"
        ctrl = self._tcp_open_client(target_ip, int(port))
        if isinstance(ctrl, str):
            return f"FTP failed: {ctrl}"
        try:
            greet = self._tcp_pump_client(ctrl, timeout=3.0, stop_on_bytes=b"\n").decode("utf-8", errors="replace").strip()
            if not greet.startswith("220"):
                return f"FTP failed: unexpected greeting '{greet}'"
            self._tcp_send_client(ctrl, b"USER anonymous\r\n")
            self._tcp_pump_client(ctrl, timeout=2.0, stop_on_bytes=b"\n")
            self._tcp_send_client(ctrl, b"PASS ensp@\r\n")
            self._tcp_pump_client(ctrl, timeout=2.0, stop_on_bytes=b"\n")
            self._tcp_send_client(ctrl, b"PASV\r\n")
            pasv_line = self._tcp_pump_client(ctrl, timeout=2.0, stop_on_bytes=b"\n").decode("utf-8", errors="replace").strip()
            import re as _re
            m = _re.search(r"\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)", pasv_line)
            if not m:
                return f"FTP PASV failed: {pasv_line}"
            data_ip = ".".join(m.groups()[:4])
            data_port = (int(m.group(5)) << 8) + int(m.group(6))
            if op == "LIST":
                self._tcp_send_client(ctrl, b"LIST\r\n")
            elif op == "RETR":
                self._tcp_send_client(ctrl, f"RETR {remote_name}\r\n".encode("utf-8"))
            elif op == "STOR":
                src_p = self._ftp_root() / Path(local_name).name
                if not src_p.is_file():
                    return f"FTP PUT failed: local file not found: {src_p}"
                self._tcp_send_client(ctrl, f"STOR {remote_name or src_p.name}\r\n".encode("utf-8"))
            data_conn = self._tcp_open_client(data_ip, data_port)
            if isinstance(data_conn, str):
                return f"FTP data connection failed: {data_conn}"
            try:
                if op == "STOR":
                    payload = (self._ftp_root() / Path(local_name).name).read_bytes()
                    self._tcp_send_client(data_conn, payload)
                    self._tcp_close_client(data_conn)
                    reply = self._tcp_pump_client(ctrl, timeout=3.0, stop_on_bytes=b"226").decode("utf-8", errors="replace").strip()
                    return f"Uploaded {len(payload)} bytes ({reply})"
                data_bytes = self._tcp_pump_client(data_conn, timeout=4.0)
                reply = self._tcp_pump_client(ctrl, timeout=2.0, stop_on_bytes=b"226").decode("utf-8", errors="replace").strip()
                if op == "LIST":
                    return data_bytes.decode("utf-8", errors="replace").rstrip() or "(empty directory)"
                dst_p = self._ftp_root() / Path(local_name or remote_name).name
                dst_p.write_bytes(data_bytes)
                return f"Downloaded {len(data_bytes)} bytes to {dst_p} ({reply})"
            finally:
                with self._lock:
                    self._tcp_client_conns.pop(data_conn["ckey"], None)
        finally:
            try:
                self._tcp_send_client(ctrl, b"QUIT\r\n")
            except Exception:
                pass
            self._tcp_close_client(ctrl)

    def _wait_tcp_seg(self, conn: dict, timeout: float) -> dict | None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and self._running:
            with self._lock:
                if conn["queue"]:
                    return conn["queue"].pop(0)
                conn["event"].clear()
            rem = max(0.0, deadline - time.monotonic())
            conn["event"].wait(timeout=min(0.2, rem))
        return None

    def http_get(self, url: str, timeout: float = 3.0) -> str:
        """Perform an HTTP/1.1 GET request over the native userspace TCP stack."""
        if not self._running:
            return "Error: host is not running."
        if not self.ip_addr:
            return "Error: IP address not configured. Run: ipconfig <ip> <mask> [gateway]"
        try:
            raw = url.strip()
            rest = raw.split("://", 1)[1] if "://" in raw else raw
            if "://" in raw and raw.split("://", 1)[0].lower() != "http":
                raise ValueError("only http:// is supported")
            hostport, path = (rest.split("/", 1)[0], "/" + rest.split("/", 1)[1]) if "/" in rest else (rest, "/")
            host_s, port = (hostport.rsplit(":", 1)[0], int(hostport.rsplit(":", 1)[1])) if ":" in hostport else (hostport, 80)
            target_ip = self._resolve_host_ipv4(host_s)
            host_hdr = f"{host_s}:{port}" if port != 80 else host_s
            _ = _parse_http_url(f"http://{target_ip}:{port}{path}")
        except ValueError as exc:
            return f"Error: {exc}"
        hint = self._route_hint(target_ip)
        if hint:
            return f"HTTP GET {url} failed: {hint}"

        conn = self._tcp_open_client(target_ip, port, timeout=timeout)
        if isinstance(conn, str):
            return f"HTTP GET {url} failed: {conn}"
        try:
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host_hdr}\r\n"
                f"User-Agent: eNSP-Linux-Host/1.0\r\n"
                f"Connection: close\r\n"
                f"\r\n"
            ).encode("ascii")
            self._tcp_send_client(conn, req)
            resp_buf = self._tcp_pump_client(conn, timeout=max(timeout, 3.0))
            if not resp_buf:
                return f"HTTP GET {url} failed: empty response from {target_ip}:{port}"
            return resp_buf.decode("utf-8", errors="replace").rstrip()
        finally:
            self._tcp_close_client(conn)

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
            rep = None
            t0 = time.monotonic()
            for _probe in range(2):
                with self._lock:
                    self._icmp_seq = (self._icmp_seq + 1) & 0xFFFF
                    seq = self._icmp_seq
                    ev = threading.Event()
                    self._ping_events[seq] = ev
                t0 = time.monotonic()
                icmp = struct.pack("!BBHHH", 8, 0, 0, self._icmp_ident, seq) + b"eNSP-PC-Ping-32-Byte-Payload-00!"
                icmp = icmp[:2] + struct.pack("!H", _checksum(icmp)) + icmp[4:]
                sent = self._send_ipv4(target_ip, 1, icmp, ttl=hop)
                if sent and ev.wait(timeout=1.2):
                    with self._lock:
                        rep = self._ping_results.pop(seq, None)
                        self._ping_events.pop(seq, None)
                    if rep is not None:
                        break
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
                "  ipconfig /all                Show detailed IP/DHCP/IPv6 configuration\n"
                "  ipconfig /renew              Obtain or renew IPv4 lease via DHCP\n"
                "  ipconfig /release            Release current DHCP IPv4 lease\n"
                "  ipconfig <ip> <mask> [gw]    Configure static IPv4\n"
                "  ipv6 [<addr> <pfx> [gw]|clear]  Configure or show IPv6\n"
                "  dhcp [renew|release|status]  Manage DHCPv4 client\n"
                "  ping <ip|ipv6|host>          Send ICMP/ICMPv6 echo requests\n"
                "  ping6 <ipv6>                 Send ICMPv6 echo requests\n"
                "  tracert <ip>                 Trace IPv4 hops to target\n"
                "  http get <url>               Send HTTP GET request (alias: curl)\n"
                "  http server [start [port]|stop|status]  Manage built-in HTTP server\n"
                "  nslookup <domain> [server]   Query DNS A record\n"
                "  dns [server start|stop|status|add <name> <ip>|del <name>|list]\n"
                "  ftp [ls|get|put|server]      FTP client/server (PASV)\n"
                "  arp / ndp                    Show ARP / IPv6 neighbor table\n"
                "  save                         Save host config"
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
                if self.ipv6_addr or (args and args[0].lower() == "/all"):
                    lines.append(f"IPv6: {f'{self.ipv6_addr}/{self.ipv6_prefix}' if self.ipv6_addr else 'unassigned'} (gw={self.ipv6_gateway or '-'})")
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
        if cmd == "ipv6":
            if not args:
                return f"IPv6: {f'{self.ipv6_addr}/{self.ipv6_prefix}' if self.ipv6_addr else 'unassigned'}\nGWv6: {self.ipv6_gateway or '-'}"
            if args[0].lower() in ("clear", "reset"):
                self.clear_ipv6()
                return "IPv6 cleared."
            try:
                if "/" in args[0]:
                    gw = args[1] if len(args) >= 2 else ""
                    self.configure_ipv6(args[0], 64, gw)
                else:
                    pfx = args[1] if len(args) >= 2 else "64"
                    gw = args[2] if len(args) >= 3 else ""
                    self.configure_ipv6(args[0], pfx, gw)
                return f"Configured IPv6 {self.ipv6_addr}/{self.ipv6_prefix} gw={self.ipv6_gateway or '-'}"
            except Exception as exc:
                return f"Error: {exc}"
        if cmd == "ping6" and args:
            return "\n".join(self.ping6(args[0]))
        if cmd == "ping" and args:
            if ":" in args[0]:
                return "\n".join(self.ping6(args[0]))
            try:
                target_ip = self._resolve_host_ipv4(args[0])
            except ValueError as exc:
                return f"Error: {exc}"
            return "\n".join(self.ping(target_ip))
        if cmd == "nslookup" and args:
            dom = args[0]
            srv = args[1] if len(args) >= 2 else ""
            ips = self.dns_query(dom, server_ip=srv, qtype=DNS_TYPE_A)
            if not ips:
                return f"*** No A record found for {dom}"
            return f"Name: {dom}\nAddress: " + "\nAddress: ".join(ips)
        if cmd == "dns":
            sub = args[0].lower() if args else "status"
            if sub == "server":
                sub = args[1].lower() if len(args) >= 2 else "status"
            if sub == "start":
                self.dns_enabled = True
                return "DNS server started on UDP port 53"
            if sub == "stop":
                self.dns_enabled = False
                return "DNS server stopped"
            if sub == "status":
                return f"DNS server: {'running' if self.dns_enabled else 'stopped'} (port=53, records={len(self.dns_records)})"
            if sub == "add" and len(args) >= 3:
                name_k = args[1].lower().rstrip(".")
                val_v = args[2].strip()
                try:
                    ipaddress.ip_address(val_v)
                except ValueError:
                    return f"Error: invalid IP address '{val_v}'"
                with self._lock:
                    self.dns_records[name_k] = val_v
                    self._save_cfg()
                return f"DNS record added: {name_k} -> {val_v}"
            if sub in ("del", "remove") and len(args) >= 2:
                name_k = args[1].lower().rstrip(".")
                with self._lock:
                    existed = self.dns_records.pop(name_k, None)
                    self._save_cfg()
                return f"DNS record removed: {name_k}" if existed else f"DNS record not found: {name_k}"
            if sub == "list":
                if not self.dns_records:
                    return "(no DNS records)"
                return "\n".join(f"{k:<30} {v}" for k, v in sorted(self.dns_records.items()))
            return "Usage: dns [server start|stop|status|add <domain> <ip>|del <domain>|list]"
        if cmd == "ftp":
            sub = args[0].lower() if args else "status"
            rest_args = args[1:]
            if sub == "server":
                sub = rest_args[0].lower() if rest_args else "status"
                rest_args = rest_args[1:]
            if sub == "start":
                if rest_args:
                    try:
                        p = int(rest_args[0])
                        if not (1 <= p <= 65535):
                            return "Error: port must be 1..65535"
                        self.ftp_port = p
                    except ValueError:
                        return "Error: invalid port"
                self.ftp_enabled = True
                return f"FTP server started on TCP port {self.ftp_port} (PASV)"
            if sub == "stop":
                with self._lock:
                    self.ftp_enabled = False
                    self._ftp_sessions.clear()
                    self._ftp_pasv.clear()
                return "FTP server stopped"
            if sub == "status":
                return f"FTP server: {'running' if self.ftp_enabled else 'stopped'} (port=21, root={self._ftp_root()})"
            if sub == "ls" and len(rest_args) >= 1:
                return self._ftp_client_op(rest_args[0], "LIST")
            if sub == "get" and len(rest_args) >= 2:
                return self._ftp_client_op(rest_args[0], "RETR", remote_name=rest_args[1], local_name=rest_args[2] if len(rest_args) >= 3 else rest_args[1])
            if sub == "put" and len(rest_args) >= 2:
                return self._ftp_client_op(rest_args[0], "STOR", remote_name=rest_args[2] if len(rest_args) >= 3 else rest_args[1], local_name=rest_args[1])
            return "Usage: ftp [server start|stop|status|ls <host>|get <host> <file> [local]|put <host> <file> [remote]]"
        if cmd == "ndp":
            lines = ["IPv6 Address                            MAC Address"]
            for ip6, mac in sorted(self.ndp_table.items()):
                lines.append(f"{ip6:<39} {_mac_str(mac)}")
            return "\n".join(lines)
        if cmd in ("tracert", "traceroute") and args:
            return "\n".join(self.tracert(args[0]))
        if cmd == "curl" and args:
            return self.http_get(args[0])
        if cmd in ("http", "httpd"):
            sub = args[0].lower() if args else "status"
            if cmd == "http" and sub == "get" and len(args) >= 2:
                return self.http_get(args[1])
            if cmd == "http" and sub == "server":
                sub = args[1].lower() if len(args) >= 2 else "status"
                rest = args[2:]
            else:
                rest = args[1:]
            if sub == "start":
                if rest:
                    try:
                        port = int(rest[0])
                        if not (1 <= port <= 65535):
                            return "Error: port must be 1..65535"
                    except ValueError:
                        return "Error: invalid port"
                else:
                    port = self.http_port or 80
                with self._lock:
                    self.http_port = port
                    self.http_enabled = True
                return f"HTTP server started on TCP port {self.http_port}"
            if sub == "stop":
                with self._lock:
                    self.http_enabled = False
                    self._tcp_server_conns.clear()
                return "HTTP server stopped"
            if sub == "status":
                st = "running" if self.http_enabled else "stopped"
                return f"HTTP server: {st} (port={self.http_port})"
            return "Usage: http get <url> | http server [start [port]|stop|status]"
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
    """Native Hub (repeater) and Cloud (L2 learning multi-port bridge + optional UDP tunnels)."""

    def __init__(
        self,
        node_id: str,
        node_name: str,
        model: DeviceModel,
        fabric: NetFabric,
        *,
        learn_mac: bool = False,
        udp_bindings: dict[str, dict] | None = None,
        on_state: Callable[[str], None] | None = None,
    ) -> None:
        self.node_id = node_id
        self.node_name = node_name
        self.model = model
        self.fabric = fabric
        self.learn_mac = learn_mac
        self.udp_bindings: dict[str, dict] = dict(udp_bindings or {})
        self.on_state = on_state
        self.console_port = 0
        self.state = "stopped"
        self._running = False
        self._lock = threading.Lock()
        self._mac_port: dict[bytes, str] = {}
        self._udp_socks: dict[str, tuple[socket.socket, tuple[str, int]]] = {}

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
            bind_cfg = self.udp_bindings.get(iface.name)
            if isinstance(bind_cfg, dict) and bind_cfg.get("peer_port"):
                lport = int(bind_cfg.get("local_port", 0) or 0)
                peer = (str(bind_cfg.get("peer_host", "127.0.0.1") or "127.0.0.1"), int(bind_cfg["peer_port"]))
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.bind(("0.0.0.0", lport))
                sock.settimeout(0.25)
                self._udp_socks[iface.name] = (sock, peer)
                threading.Thread(
                    target=self._udp_rx_loop,
                    args=(iface.name, sock),
                    daemon=True,
                    name=f"cloud-udp-{self.node_name}-{iface.name}",
                ).start()
        self.state = "running"
        if self.on_state:
            self.on_state("running")

    def _udp_rx_loop(self, port_name: str, sock: socket.socket) -> None:
        while self._running:
            try:
                frame, _addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(frame) >= 14:
                self._on_frame(port_name, frame)

    def stop(self) -> None:
        self._running = False
        for sock, _peer in self._udp_socks.values():
            try:
                sock.close()
            except OSError:
                pass
        self._udp_socks.clear()
        self.state = "stopped"
        if self.on_state:
            self.on_state("stopped")

    def is_alive(self) -> bool:
        return self._running

    def _emit_port(self, out_port: str, frame: bytes) -> None:
        self.fabric.send_from(self.node_id, out_port, frame)
        tun = self._udp_socks.get(out_port)
        if tun is not None:
            sock, peer = tun
            try:
                sock.sendto(frame, peer)
            except OSError:
                pass

    def _on_frame(self, in_port: str, frame: bytes) -> None:
        if not self._running or len(frame) < 14:
            return
        if not self.learn_mac:
            for iface in self.model.interfaces:
                if iface.name != in_port:
                    self._emit_port(iface.name, frame)
            return

        dst_mac = frame[0:6]
        src_mac = frame[6:12]
        with self._lock:
            self._mac_port[src_mac] = in_port
            out_port = None if (dst_mac[0] & 0x01) else self._mac_port.get(dst_mac)
        if out_port and out_port != in_port:
            self._emit_port(out_port, frame)
        elif out_port is None:
            for iface in self.model.interfaces:
                if iface.name != in_port:
                    self._emit_port(iface.name, frame)
