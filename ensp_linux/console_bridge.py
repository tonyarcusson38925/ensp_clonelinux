"""Tiny raw-TCP stdio bridge for VTE terminal tabs."""

import os
import select
import socket
import sys
import termios
import time
import tty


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
                sock.sendall(data)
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
