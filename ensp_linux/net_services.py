"""Pure-Python L3/L4 protocol helpers for NativeHost (IPv6/NDP/ICMPv6, DNS, FTP)."""

import ipaddress
import socket
import struct
from pathlib import Path

DNS_PORT = 53
DNS_TYPE_A = 1
DNS_TYPE_AAAA = 28
DNS_CLASS_IN = 1

ICMPV6_ECHO_REQUEST = 128
ICMPV6_ECHO_REPLY = 129
ICMPV6_TIME_EXCEEDED = 3
ICMPV6_NS = 135
ICMPV6_NA = 136


def _checksum(data: bytes) -> int:
    if len(data) % 2 == 1:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def ipv6_checksum(src_b: bytes, dst_b: bytes, next_hdr: int, payload: bytes) -> int:
    pseudo = src_b + dst_b + struct.pack("!I3xB", len(payload), next_hdr & 0xFF)
    csum = _checksum(pseudo + payload)
    return 0xFFFF if csum == 0 else csum


def ipv6_multicast_mac(ipv6_addr: str) -> bytes:
    raw = ipaddress.IPv6Address(ipv6_addr).packed
    return b"\x33\x33" + raw[12:16]


def solicited_node_multicast(target_ipv6: str) -> tuple[str, bytes]:
    raw = ipaddress.IPv6Address(target_ipv6).packed
    sn_bytes = bytes.fromhex("ff0200000000000000000001ff") + raw[13:16]
    sn_ip = str(ipaddress.IPv6Address(sn_bytes))
    sn_mac = b"\x33\x33\xff" + raw[13:16]
    return sn_ip, sn_mac


def is_solicited_node_for(dst_ipv6: str, my_ipv6: str) -> bool:
    try:
        sn_ip, _ = solicited_node_multicast(my_ipv6)
        return ipaddress.IPv6Address(dst_ipv6) == ipaddress.IPv6Address(sn_ip)
    except ValueError:
        return False


def build_ipv6_packet(src_ip: str, dst_ip: str, next_hdr: int, payload: bytes, hop_limit: int = 64) -> bytes:
    src_b = ipaddress.IPv6Address(src_ip).packed
    dst_b = ipaddress.IPv6Address(dst_ip).packed
    hdr = struct.pack("!IHBB", 0x60000000, len(payload), next_hdr & 0xFF, max(1, min(255, int(hop_limit))))
    return hdr + src_b + dst_b + payload


def parse_ndp_option_mac(opts: bytes, opt_type: int) -> bytes | None:
    i = 0
    n = len(opts)
    while i + 2 <= n:
        otype = opts[i]
        olen = opts[i + 1] * 8
        if olen == 0 or i + olen > n:
            break
        if otype == opt_type and olen >= 8:
            return opts[i + 2 : i + 8]
        i += olen
    return None


def build_icmpv6_echo(src_ip: str, dst_ip: str, icmp_type: int, ident: int, seq: int, data: bytes) -> bytes:
    src_b = ipaddress.IPv6Address(src_ip).packed
    dst_b = ipaddress.IPv6Address(dst_ip).packed
    icmp = bytearray(struct.pack("!BBHHH", icmp_type, 0, 0, ident & 0xFFFF, seq & 0xFFFF) + data)
    icmp[2:4] = struct.pack("!H", ipv6_checksum(src_b, dst_b, 58, bytes(icmp)))
    return build_ipv6_packet(src_ip, dst_ip, 58, bytes(icmp), hop_limit=64)


def build_icmpv6_ns(src_ip: str, target_ip: str, src_mac: bytes) -> tuple[str, bytes, bytes]:
    dst_ip, dst_mac = solicited_node_multicast(target_ip)
    src_b = ipaddress.IPv6Address(src_ip).packed
    dst_b = ipaddress.IPv6Address(dst_ip).packed
    tgt_b = ipaddress.IPv6Address(target_ip).packed
    opt = bytes([1, 1]) + src_mac[:6]  # Source Link-Layer Address option
    icmp = bytearray(struct.pack("!BBHI", ICMPV6_NS, 0, 0, 0) + tgt_b + opt)
    icmp[2:4] = struct.pack("!H", ipv6_checksum(src_b, dst_b, 58, bytes(icmp)))
    return dst_ip, dst_mac, build_ipv6_packet(src_ip, dst_ip, 58, bytes(icmp), hop_limit=255)


def build_icmpv6_na(
    src_ip: str,
    dst_ip: str,
    target_ip: str,
    src_mac: bytes,
    *,
    solicited: bool = True,
) -> bytes:
    src_b = ipaddress.IPv6Address(src_ip).packed
    dst_b = ipaddress.IPv6Address(dst_ip).packed
    tgt_b = ipaddress.IPv6Address(target_ip).packed
    flags = 0x60000000 if solicited else 0x20000000  # Solicited + Override
    opt = bytes([2, 1]) + src_mac[:6]  # Target Link-Layer Address option
    icmp = bytearray(struct.pack("!BBHI", ICMPV6_NA, 0, 0, flags) + tgt_b + opt)
    icmp[2:4] = struct.pack("!H", ipv6_checksum(src_b, dst_b, 58, bytes(icmp)))
    return build_ipv6_packet(src_ip, dst_ip, 58, bytes(icmp), hop_limit=255)


def _encode_dns_name(domain: str) -> bytes:
    out = bytearray()
    for label in domain.strip().strip(".").split("."):
        lb = label.encode("ascii", errors="ignore")[:63]
        if lb:
            out.append(len(lb))
            out.extend(lb)
    out.append(0)
    return bytes(out)


def _decode_dns_name(data: bytes, offset: int) -> tuple[str, int] | None:
    labels: list[str] = []
    pos = offset
    jumped = False
    end_pos = offset
    seen: set[int] = set()
    n = len(data)
    while pos < n:
        if pos in seen:
            return None
        seen.add(pos)
        length = data[pos]
        if length == 0:
            if not jumped:
                end_pos = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= n:
                return None
            ptr = ((length & 0x3F) << 8) | data[pos + 1]
            if not jumped:
                end_pos = pos + 2
                jumped = True
            pos = ptr
            continue
        if length & 0xC0:
            return None
        pos += 1
        if pos + length > n:
            return None
        labels.append(data[pos : pos + length].decode("ascii", errors="replace"))
        pos += length
    else:
        return None
    return ".".join(labels), end_pos


def parse_dns_query(data: bytes) -> dict | None:
    if len(data) < 12:
        return None
    txid, flags, qdcount, _ancount, _nscount, _arcount = struct.unpack("!HHHHHH", data[:12])
    if flags & 0x8000 or qdcount < 1:
        return None
    decoded = _decode_dns_name(data, 12)
    if not decoded:
        return None
    qname, pos = decoded
    if pos + 4 > len(data):
        return None
    qtype, qclass = struct.unpack("!HH", data[pos : pos + 4])
    return {
        "txid": txid,
        "flags": flags,
        "qname": qname.lower().rstrip("."),
        "qtype": qtype,
        "qclass": qclass,
        "question_bytes": data[12 : pos + 4],
    }


def build_dns_query(txid: int, domain: str, qtype: int = DNS_TYPE_A) -> bytes:
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    return header + _encode_dns_name(domain) + struct.pack("!HH", qtype, DNS_CLASS_IN)


def build_dns_response(query: dict, records: list[tuple[int, bytes]], ttl: int = 60) -> bytes:
    rd = query["flags"] & 0x0100
    rcode = 0 if records else 3  # NOERROR or NXDOMAIN
    flags = 0x8400 | rd | rcode  # QR=1, AA=1
    header = struct.pack("!HHHHHH", query["txid"] & 0xFFFF, flags, 1, len(records), 0, 0)
    ans = bytearray()
    for rtype, rdata in records:
        ans.extend(struct.pack("!HHHIH", 0xC00C, rtype, DNS_CLASS_IN, ttl, len(rdata)))
        ans.extend(rdata)
    return header + query["question_bytes"] + bytes(ans)


def parse_dns_response(data: bytes) -> dict | None:
    if len(data) < 12:
        return None
    txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", data[:12])
    if not (flags & 0x8000):
        return None
    rcode = flags & 0x000F
    pos = 12
    for _ in range(qdcount):
        dec = _decode_dns_name(data, pos)
        if not dec:
            return None
        _, pos = dec
        pos += 4
        if pos > len(data):
            return None
    answers: list[tuple[str, int, str]] = []
    for _ in range(ancount):
        dec = _decode_dns_name(data, pos)
        if not dec:
            break
        rname, pos = dec
        if pos + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[pos : pos + 10])
        pos += 10
        if pos + rdlen > len(data):
            break
        rdata = data[pos : pos + rdlen]
        pos += rdlen
        if rtype == DNS_TYPE_A and rdlen == 4:
            answers.append((rname, rtype, socket.inet_ntoa(rdata)))
        elif rtype == DNS_TYPE_AAAA and rdlen == 16:
            answers.append((rname, rtype, str(ipaddress.IPv6Address(rdata))))
    return {"txid": txid, "rcode": rcode, "answers": answers}


def format_ftp_list(ftp_root: Path) -> bytes:
    ftp_root.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    for entry in sorted(ftp_root.iterdir(), key=lambda p: p.name.lower()):
        if entry.is_file():
            sz = entry.stat().st_size
            lines.append(f"-rw-r--r-- 1 ftp ftp {sz:>10} Jan 01 00:00 {entry.name}")
        elif entry.is_dir():
            lines.append(f"drwxr-xr-x 1 ftp ftp {0:>10} Jan 01 00:00 {entry.name}")
    return ("\r\n".join(lines) + ("\r\n" if lines else "")).encode("utf-8")
