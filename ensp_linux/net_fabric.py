import logging
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

log = logging.getLogger(__name__)


_PORT_LOCK = threading.Lock()
_RESERVED_UDP_PORTS: set[int] = set()
_RESERVED_TCP_PORTS: set[int] = set()


def reserve_tcp_port(port: int) -> bool:
    if port <= 0:
        return False
    with _PORT_LOCK:
        if port in _RESERVED_TCP_PORTS:
            return False
        _RESERVED_TCP_PORTS.add(port)
        return True


def release_tcp_port(port: int) -> None:
    if port <= 0:
        return
    with _PORT_LOCK:
        _RESERVED_TCP_PORTS.discard(port)


def release_udp_port(port: int) -> None:
    if port <= 0:
        return
    with _PORT_LOCK:
        _RESERVED_UDP_PORTS.discard(port)


def alloc_free_udp_port() -> int:
    """Allocate a free localhost UDP port reserved across this process until released."""
    held: list[socket.socket] = []
    try:
        for _ in range(128):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(("127.0.0.1", 0))
            port = int(s.getsockname()[1])
            with _PORT_LOCK:
                if port not in _RESERVED_UDP_PORTS:
                    _RESERVED_UDP_PORTS.add(port)
                    s.close()
                    return port
            held.append(s)
        raise RuntimeError("Failed to allocate unique free UDP port")
    finally:
        for s in held:
            try:
                s.close()
            except OSError:
                pass


def alloc_free_tcp_port() -> int:
    """Allocate a free localhost TCP port reserved across this process until released."""
    held: list[socket.socket] = []
    try:
        for _ in range(128):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            port = int(s.getsockname()[1])
            with _PORT_LOCK:
                if port not in _RESERVED_TCP_PORTS:
                    _RESERVED_TCP_PORTS.add(port)
                    s.close()
                    return port
            held.append(s)
        raise RuntimeError("Failed to allocate unique free TCP port")
    finally:
        for s in held:
            try:
                s.close()
            except OSError:
                pass


class PcapWriter:
    """Thread-safe libpcap (.pcap) Ethernet frame capture writer."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._fh = open(self.path, "wb")
        # Global header: magic, v2.4, tz, sigfigs, snaplen=65535, LINKTYPE_ETHERNET=1
        self._fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        self._fh.flush()
        self.packet_count = 0

    def write(self, frame: bytes) -> None:
        now = time.time()
        ts_sec = int(now)
        ts_usec = int((now - ts_sec) * 1_000_000)
        n = len(frame)
        hdr = struct.pack("<IIII", ts_sec, ts_usec, n, n)
        with self._lock:
            if not self._fh.closed:
                self._fh.write(hdr)
                self._fh.write(frame)
                self._fh.flush()
                self.packet_count += 1

    def close(self) -> None:
        with self._lock:
            if not self._fh.closed:
                self._fh.close()


@dataclass
class PortEndpoint:
    node_id: str
    if_name: str
    # Either an in-process callback OR a UDP target (host, port)
    rx_callback: Callable[[bytes], None] | None = None
    udp_rx_sock: socket.socket | None = None
    udp_rx_port: int = 0          # host listens here for frames FROM guest/external process
    udp_tx_port: int = 0          # optional static UDP target port (e.g. Wine/external)
    udp_peer_addr: tuple[str, int] | None = None  # learned SLIRP NAT peer address
    peer: "PortEndpoint | None" = None
    captures: list[PcapWriter] = field(default_factory=list)
    tx_bytes: int = 0
    rx_bytes: int = 0
    tx_frames: int = 0
    rx_frames: int = 0


class NetFabric:
    """Unprivileged virtual patch-panel connecting QEMU VRP UDP tunnels and native Linux engines."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._endpoints: dict[tuple[str, str], PortEndpoint] = {}
        self._udp_send_sock: socket.socket | None = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._running = False
        self._threads: list[threading.Thread] = []
        self._captures: dict[str, PcapWriter] = {}
        self._owned_udp_ports: set[int] = set()

    def start(self) -> None:
        with self._lock:
            if self._udp_send_sock is None or self._udp_send_sock.fileno() < 0:
                self._udp_send_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._running = True

    def stop(self) -> None:
        self._running = False
        with self._lock:
            eps = list(self._endpoints.values())
            caps = list(self._captures.values())
            send_sock = self._udp_send_sock
            owned_udp = list(self._owned_udp_ports)
            self._udp_send_sock = None
            self._endpoints.clear()
            self._captures.clear()
            self._owned_udp_ports.clear()
        for p in owned_udp:
            release_udp_port(p)
        for ep in eps:
            if ep.udp_rx_sock is not None:
                try:
                    ep.udp_rx_sock.close()
                except OSError:
                    pass
        if send_sock is not None:
            try:
                send_sock.close()
            except OSError:
                pass
        for cap in caps:
            cap.close()

    def register_callback_port(
        self,
        node_id: str,
        if_name: str,
        callback: Callable[[bytes], None],
    ) -> PortEndpoint:
        key = (node_id, if_name)
        with self._lock:
            ep = self._endpoints.get(key)
            if ep is None:
                ep = PortEndpoint(node_id=node_id, if_name=if_name, rx_callback=callback)
                self._endpoints[key] = ep
            else:
                ep.rx_callback = callback
            return ep

    def register_udp_port(
        self,
        node_id: str,
        if_name: str,
        *,
        udp_rx_port: int | None = None,
        udp_tx_port: int | None = None,
    ) -> PortEndpoint:
        """Register an external UDP-backed port (e.g. QEMU SLIRP interface tunnel).

        - udp_rx_port: local 127.0.0.1 port where NetFabric receives frames from the VM.
        - udp_tx_port: local 127.0.0.1 port (hostfwd) where NetFabric sends frames to the VM.
        """
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", udp_rx_port or 0))
        sock.settimeout(0.3)
        rx_port = int(sock.getsockname()[1])
        owns_tx = udp_tx_port is None
        tx_port = int(udp_tx_port) if udp_tx_port else alloc_free_udp_port()

        key = (node_id, if_name)
        with self._lock:
            if owns_tx:
                self._owned_udp_ports.add(tx_port)
            ep = self._endpoints.get(key)
            if ep is None:
                ep = PortEndpoint(
                    node_id=node_id,
                    if_name=if_name,
                    udp_rx_sock=sock,
                    udp_rx_port=rx_port,
                    udp_tx_port=tx_port,
                )
                self._endpoints[key] = ep
            else:
                if ep.udp_rx_sock is not None:
                    try:
                        ep.udp_rx_sock.close()
                    except OSError:
                        pass
                ep.udp_rx_sock = sock
                ep.udp_rx_port = rx_port
                ep.udp_tx_port = tx_port

        t = threading.Thread(
            target=self._udp_rx_loop,
            args=(ep,),
            daemon=True,
            name=f"fabric-udp-{node_id[:8]}-{if_name}",
        )
        t.start()
        self._threads.append(t)
        return ep

    def connect(self, node_a: str, if_a: str, node_b: str, if_b: str) -> None:
        with self._lock:
            ep_a = self._endpoints.setdefault((node_a, if_a), PortEndpoint(node_a, if_a))
            ep_b = self._endpoints.setdefault((node_b, if_b), PortEndpoint(node_b, if_b))
            ep_a.peer = ep_b
            ep_b.peer = ep_a

    def disconnect(self, node_a: str, if_a: str, node_b: str, if_b: str) -> None:
        with self._lock:
            ep_a = self._endpoints.get((node_a, if_a))
            ep_b = self._endpoints.get((node_b, if_b))
            if ep_a and ep_a.peer is ep_b:
                ep_a.peer = None
            if ep_b and ep_b.peer is ep_a:
                ep_b.peer = None

    def disconnect_node(self, node_id: str) -> None:
        with self._lock:
            for (nid, _if_name), ep in list(self._endpoints.items()):
                if nid == node_id:
                    peer = ep.peer
                    if peer is not None and peer.peer is ep:
                        peer.peer = None
                    ep.peer = None

    def send_from(self, node_id: str, if_name: str, frame: bytes) -> None:
        """Called by an in-process device (Switch/PC/Hub/FW) to transmit a frame onto the wire."""
        if len(frame) < 14:
            return
        with self._lock:
            ep = self._endpoints.get((node_id, if_name))
            if ep is None:
                return
            ep.tx_frames += 1
            ep.tx_bytes += len(frame)
            caps = list(ep.captures)
            peer = ep.peer
        for cap in caps:
            cap.write(frame)
        if peer is not None:
            self._deliver(peer, frame)

    def _deliver(self, dest: PortEndpoint, frame: bytes) -> None:
        with self._lock:
            dest.rx_frames += 1
            dest.rx_bytes += len(frame)
            caps = list(dest.captures)
            cb = dest.rx_callback
            rx_sock = dest.udp_rx_sock
            peer_addr = dest.udp_peer_addr
            tx_port = dest.udp_tx_port
        for cap in caps:
            cap.write(frame)
        if cb is not None:
            try:
                cb(frame)
            except Exception:
                log.debug("Frame callback error on %s:%s", dest.node_id, dest.if_name, exc_info=True)
        elif rx_sock is not None and peer_addr is not None:
            try:
                rx_sock.sendto(frame, peer_addr)
            except OSError as exc:
                log.debug("UDP send to peer %s failed: %s", peer_addr, exc)
        elif tx_port and self._udp_send_sock is not None:
            try:
                self._udp_send_sock.sendto(frame, ("127.0.0.1", tx_port))
            except OSError as exc:
                log.debug("UDP send to port %d failed: %s", tx_port, exc)

    def _udp_rx_loop(self, ep: PortEndpoint) -> None:
        sock = ep.udp_rx_sock
        if sock is None:
            return
        while self._running:
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            if not data:
                continue
            with self._lock:
                ep.udp_peer_addr = addr
                peer = ep.peer
                if len(data) >= 14:
                    ep.tx_frames += 1
                    ep.tx_bytes += len(data)
                    caps = list(ep.captures)
                else:
                    caps = []
            for cap in caps:
                cap.write(data)
            if peer is not None:
                if len(data) >= 14:
                    self._deliver(peer, data)
                elif len(data) == 4 and data == b"\x00\x00\x00\x01":
                    # eNSP VBoxServer keepalive protocol: reply htonl(2) via same socket & NAT addr
                    try:
                        sock.sendto(b"\x00\x00\x00\x02", addr)
                    except OSError:
                        pass

    def start_capture(self, node_id: str, if_name: str, out_path: str | Path) -> Path:
        key_str = f"{node_id}:{if_name}"
        writer = PcapWriter(out_path)
        with self._lock:
            old = self._captures.pop(key_str, None)
            if old is not None:
                old.close()
            ep = self._endpoints.setdefault((node_id, if_name), PortEndpoint(node_id, if_name))
            ep.captures = [c for c in ep.captures if c is not old]
            ep.captures.append(writer)
            self._captures[key_str] = writer
        return writer.path

    def stop_capture(self, node_id: str, if_name: str) -> bool:
        key_str = f"{node_id}:{if_name}"
        with self._lock:
            writer = self._captures.pop(key_str, None)
            ep = self._endpoints.get((node_id, if_name))
            if ep and writer:
                ep.captures = [c for c in ep.captures if c is not writer]
        if writer is not None:
            writer.close()
            return True
        return False

    def stats(self) -> list[dict]:
        with self._lock:
            return [
                {
                    "node_id": ep.node_id,
                    "if_name": ep.if_name,
                    "tx_frames": ep.tx_frames,
                    "rx_frames": ep.rx_frames,
                    "tx_bytes": ep.tx_bytes,
                    "rx_bytes": ep.rx_bytes,
                    "connected": ep.peer is not None,
                    "capturing": len(ep.captures) > 0,
                }
                for ep in self._endpoints.values()
            ]
