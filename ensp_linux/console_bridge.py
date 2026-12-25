"""Tiny raw-TCP stdio bridge for VTE terminal tabs."""

import os
import select
import socket
import sys
import termios
import threading
import time
import tty
from collections import deque


class TcpConsoleProxy:
    """Host-side TCP console proxy that multiplexes clients onto one upstream VRP socket."""

    def __init__(self, listen_port: int, upstream_port: int, *, name: str = "console") -> None:
        self.listen_port = listen_port
        self.upstream_port = upstream_port
        self.name = name
        self._running = False
        self._srv: socket.socket | None = None
        self._upstream: socket.socket | None = None
        self._clients: list[socket.socket] = []
        self._client_last_cr: set[socket.socket] = set()
        self._tail: deque[bytes] = deque(maxlen=64)
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._allow_reconnect = False

    def start(self) -> None:
        if self._running:
            return
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", self.listen_port))
        srv.listen(8)
        srv.setblocking(False)
        self._srv = srv
        self._tail.clear()
        self._allow_reconnect = False
        self._running = True
        self._thread = threading.Thread(target=self._loop, daemon=True, name=f"con-proxy-{self.name}")
        self._thread.start()

    def attach_upstream(self, sock: socket.socket, initial_data: bytes = b"") -> None:
        sock.setblocking(False)
        with self._lock:
            old = self._upstream
            self._upstream = sock
            self._allow_reconnect = True
        if old is not None and old is not sock:
            try:
                old.close()
            except OSError:
                pass
        if initial_data:
            self._broadcast(initial_data)

    def _drop_client(self, c: socket.socket) -> None:
        if c in self._clients:
            self._clients.remove(c)
        self._client_last_cr.discard(c)
        try:
            c.close()
        except OSError:
            pass

    def _broadcast(self, data: bytes) -> None:
        with self._lock:
            self._tail.append(data)
            clients = list(self._clients)
        dead = []
        for c in clients:
            try:
                c.sendall(data)
            except OSError:
                dead.append(c)
        if dead:
            with self._lock:
                for c in dead:
                    self._drop_client(c)

    def _loop(self) -> None:
        last_reconn = 0.0
        while self._running:
            srv = self._srv
            if srv is None:
                break

            while True:
                try:
                    cli, _ = srv.accept()
                except (BlockingIOError, OSError):
                    break
                cli.setblocking(False)
                with self._lock:
                    self._clients.append(cli)
                    replay = b"".join(self._tail)
                if replay:
                    try:
                        cli.sendall(replay)
                    except OSError:
                        with self._lock:
                            self._drop_client(cli)

            now = time.monotonic()
            with self._lock:
                up = self._upstream
                can_reconn = self._allow_reconnect and up is None
            if can_reconn and now - last_reconn >= 1.0:
                last_reconn = now
                try:
                    nu = socket.create_connection(("127.0.0.1", self.upstream_port), timeout=0.5)
                    nu.setblocking(False)
                    with self._lock:
                        if self._upstream is None and self._running:
                            self._upstream = nu
                            up = nu
                        else:
                            nu.close()
                except OSError:
                    pass

            with self._lock:
                r_socks = list(self._clients)
                if up is not None:
                    r_socks.append(up)
            if not r_socks:
                time.sleep(0.05)
                continue

            try:
                readable, _, _ = select.select(r_socks, [], [], 0.1)
            except (OSError, ValueError):
                time.sleep(0.05)
                continue

            for sock in readable:
                if sock is up:
                    try:
                        chunk = sock.recv(4096)
                    except BlockingIOError:
                        continue
                    except OSError:
                        chunk = b""
                    if not chunk:
                        try:
                            sock.close()
                        except OSError:
                            pass
                        with self._lock:
                            if self._upstream is sock:
                                self._upstream = None
                        up = None
                        continue
                    self._broadcast(chunk)
                else:
                    try:
                        chunk = sock.recv(4096)
                    except BlockingIOError:
                        continue
                    except OSError:
                        chunk = b""
                    if not chunk:
                        with self._lock:
                            self._drop_client(sock)
                        continue
                    # Collapse CRLF -> CR on client->VRP input so scripts sending "cmd\r\n"
                    # do not feed a spurious empty line to VRP prompts.
                    with self._lock:
                        prev_cr = sock in self._client_last_cr
                        norm = bytearray()
                        for b in chunk:
                            if b == 10 and prev_cr:
                                prev_cr = False
                                continue
                            norm.append(b)
                            prev_cr = b == 13
                        if prev_cr:
                            self._client_last_cr.add(sock)
                        else:
                            self._client_last_cr.discard(sock)
                        cur_up = self._upstream
                    if cur_up is not None and norm:
                        try:
                            cur_up.sendall(bytes(norm))
                        except OSError:
                            pass

    def stop(self) -> None:
        self._running = False
        self._allow_reconnect = False
        with self._lock:
            socks = [self._srv, self._upstream, *self._clients]
            self._srv = None
            self._upstream = None
            self._clients.clear()
        for s in socks:
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        self._thread = None


def main() -> int:
    if len(sys.argv) < 3:
        sys.stderr.write("Usage: python3 -m ensp_linux.console_bridge <host> <port> [label]\n")
        return 2
    host = sys.argv[1]
    port = int(sys.argv[2])
    label = sys.argv[3] if len(sys.argv) > 3 else f"{host}:{port}"

    sys.stdout.write(f"\r\n[eNSP Console] Connecting to {label} ({host}:{port})...\r\n")
    sys.stdout.flush()

    sock = None
    for _ in range(30):
        try:
            sock = socket.create_connection((host, port), timeout=2.0)
            break
        except OSError:
            time.sleep(0.5)

    if sock is None:
        sys.stdout.write(f"\r\n[eNSP Console] Could not connect to {host}:{port}.\r\n")
        sys.stdout.flush()
        return 1

    sock.setblocking(False)
    fd = sys.stdin.fileno()
    is_tty = os.isatty(fd)
    old = termios.tcgetattr(fd) if is_tty else None
    try:
        if is_tty:
            tty.setraw(fd)
        sock.sendall(b"\r\n")
        while True:
            rlist, _, _ = select.select([fd, sock], [], [])
            if fd in rlist:
                data = os.read(fd, 1024)
                if not data:
                    break
                # VRP serial/telnet consoles treat BS (0x08) as Backspace and ignore DEL (0x7f).
                sock.sendall(data.replace(b"\x7f", b"\x08"))
            if sock in rlist:
                try:
                    data = sock.recv(4096)
                except BlockingIOError:
                    continue
                if not data:
                    break
                os.write(sys.stdout.fileno(), data)
    finally:
        if is_tty and old is not None:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)
        sock.close()
    sys.stdout.write("\r\n[eNSP Console] Disconnected.\r\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
