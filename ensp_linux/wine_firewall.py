import os
import selectors
import shutil
import signal
import socket
import struct
import threading
import time
import uuid
from collections import deque
from pathlib import Path
from typing import Callable

from .models import DeviceModel
from .net_fabric import NetFabric
from .wine_switch import (
    _BaseWineVrpRunner,
    _COPY_DIRS,
    _COPY_FILES,
    _KEEPALIVE_PACKETS,
    _LINK_KEEPALIVE_DOWN,
    _LINK_KEEPALIVE_UP,
    _symlink_file,
    alloc_free_tcp_port_range,
    alloc_winsock_offset,
    build_stub_packet_dll,
    ensure_patched_firewall_exe,
    ensure_wine_prefix,
    release_winsock_offset,
    wine_command,
)


def _kill_workdir_processes(work_dir: Path) -> None:
    """Terminate Wine child processes (eNSP_FW_P1.exe, eNSP_FW_P2.exe) reparented under wineserver."""
    target_cwd = str(work_dir.resolve())
    my_pid = os.getpid()
    pids: list[int] = []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return
    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        if pid == my_pid:
            continue
        try:
            cwd = os.readlink(f"/proc/{pid}/cwd")
            if cwd != target_cwd:
                continue
            with open(f"/proc/{pid}/cmdline", "rb") as fh:
                cmd = fh.read()
        except OSError:
            continue
        if b"eNSP_F" in cmd:
            pids.append(pid)

    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    if pids:
        time.sleep(0.2)
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


class WineFirewallRunner(_BaseWineVrpRunner):
    """Runner for Win32 Huawei USG5500 (eNSP_Firewall.exe + P1/P2 vCPUs) under 32-bit Wine."""

    _connect_timeout_fallback: float = 6.5
    _probe_after: float = 6.5
    _ready_prompts: tuple[bytes, ...] = (b"<SRG>", b"<USG", b"<Huawei>")

    def __init__(
        self,
        *,
        node_id: str,
        node_name: str,
        model: DeviceModel,
        exe_path: Path,
        work_dir: Path,
        fabric: NetFabric,
        mac: str = "00:e0:fc:00:03:01",
        console_port: int = 0,
        startup_cfg_path: str = "",
        on_state: Callable[[str], None] | None = None,
    ) -> None:
        super().__init__(
            node_id=node_id,
            node_name=node_name,
            model=model,
            exe_path=exe_path,
            work_dir=work_dir,
            fabric=fabric,
            mac=mac,
            console_port=console_port,
            startup_cfg_path=startup_cfg_path,
            on_state=on_state,
        )
        self._winsock_offset = 0
        self._srv_sock: socket.socket | None = None
        self._ctrl_sock: socket.socket | None = None
        self._ctrl_addr: tuple[str, int] | None = None
        self._bind_after = 0.0
        self._pending_bind: deque[int] = deque()
        # [if_name, fw_udp_port, py_sock, ep, prev_up, bound_ok]
        self._port_entries: list[list] = []

    def _ready_to_connect_console(self, elapsed: float) -> bool:
        return self._ctrl_addr is not None or elapsed > self._connect_timeout_fallback

    def _prepare_workdir(self) -> Path:
        self.work_dir.mkdir(parents=True, exist_ok=True)
        src_dir = self.exe_path.parent
        patched_main = ensure_patched_firewall_exe(self.exe_path, is_main=True)

        for entry in src_dir.iterdir():
            name = entry.name
            dst = self.work_dir / name
            if name in ("eNSP_Firewall.exe", "hardcfg.tcl", "packet.dll", "component1", "component2"):
                continue
            if name in _COPY_FILES and entry.is_file():
                if not dst.exists():
                    shutil.copy2(entry, dst)
                continue
            if name in _COPY_DIRS and entry.is_dir():
                if not dst.exists():
                    shutil.copytree(entry, dst)
                continue
            if dst.is_symlink() or dst.exists():
                continue
            os.symlink(entry.resolve(), dst)

        for comp_name, exe_name in (("component1", "eNSP_FW_P1.exe"), ("component2", "eNSP_FW_P2.exe")):
            src_comp = src_dir / comp_name
            dst_comp = self.work_dir / comp_name
            dst_comp.mkdir(parents=True, exist_ok=True)
            src_cfg = src_comp / "config"
            dst_cfg = dst_comp / "config"
            if src_cfg.is_dir() and not dst_cfg.exists():
                shutil.copytree(src_cfg, dst_cfg)
            src_sub_exe = src_comp / exe_name
            if not src_sub_exe.exists():
                raise FileNotFoundError(f"Missing USG5500 component binary: {src_sub_exe}")
            patched_sub = ensure_patched_firewall_exe(src_sub_exe, is_main=False)
            _symlink_file(dst_comp / exe_name, patched_sub)

        exe_link = self.work_dir / "eNSP_Firewall.exe"
        _symlink_file(exe_link, patched_main)

        pkt_dll = self.work_dir / "packet.dll"
        dll_bytes = build_stub_packet_dll()
        if not pkt_dll.exists() or pkt_dll.read_bytes() != dll_bytes:
            pkt_dll.write_bytes(dll_bytes)

        return exe_link

    def _setup_ports_and_hardcfg(self) -> None:
        self._internal_con_port = alloc_free_tcp_port_range(14000, 19999)
        self._winsock_offset = alloc_winsock_offset()

        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv_sock.bind(("127.0.0.1", 0))
        srv_sock.setblocking(False)
        self._srv_sock = srv_sock
        self._server_port = int(srv_sock.getsockname()[1])

        ctrl_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        ctrl_sock.bind(("127.0.0.1", 0))
        ctrl_sock.setblocking(False)
        self._ctrl_sock = ctrl_sock

        self._tx_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sel = selectors.DefaultSelector()
        self._sel.register(srv_sock, selectors.EVENT_READ, data=-1)
        self._sel.register(ctrl_sock, selectors.EVENT_READ, data=-2)

        self._ctrl_addr = None
        self._bind_after = 0.0
        self._pending_bind.clear()
        self._port_entries.clear()

        for idx, iface in enumerate(self.model.interfaces[:4]):
            py_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            py_sock.bind(("127.0.0.1", 0))
            py_sock.setblocking(False)

            def _make_cb(entry_index: int):
                def _cb(frame: bytes) -> None:
                    sock = self._tx_sock
                    if not (self._running and sock is not None and len(frame) >= 14):
                        return
                    fw_port = self._port_entries[entry_index][1]
                    if fw_port > 0:
                        try:
                            sock.sendto(frame, ("127.0.0.1", fw_port))
                        except OSError:
                            pass
                return _cb

            ep = self.fabric.register_callback_port(self.node_id, iface.name, _make_cb(idx))
            self._port_entries.append([iface.name, 0, py_sock, ep, ep.peer is not None, False])
            self._sel.register(py_sock, selectors.EVENT_READ, data=idx)

        dev_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"ensp-linux:{self.node_id}:{self.node_name}")).upper()
        lines = [
            "AddEthernet -local 127.0.0.1 -lport 0",
            "AddEthernet -local 127.0.0.1 -lport 0",
            "AddEthernet -local 127.0.0.1 -lport 0",
            "set vrp3user 127.0.0.1",
            "set RTA_local $vrp3user",
            "set RTB_local $vrp3user",
            f"SetRouterId {dev_uuid}",
            "SetSelfSlot 0",
            "SetMainSlot 0",
            f"SetConsoleCom {self._internal_con_port}",
            f"SetWinSockOffset {self._winsock_offset}",
            "SetMemorySize 200",
            "SetServerIp 127.0.0.1",
            f"SetServerPort {self._server_port}",
            f"SetDeviceID {dev_uuid}",
            "SetVosReservedMemSize 1",
            "SetVosDopraStaticMemSize 2",
            "SetVosDopraDynamicMemSize 2",
            "SetVosUserStaticMemSize 1",
            "SetVosUserDynamicMemSize 96",
            "SetVosBlockMemSize 8",
            "SetVosSimpleMemSize 10",
            "SetOnLineVcpu 0x05",
            "SetShareMemSize 512",
            "SetShareMemStartAddr 0x0",
        ]
        (self.work_dir / "hardcfg.tcl").write_text("\n".join(lines) + "\n", encoding="utf-8")

    def start(self) -> None:
        if self._running:
            return
        cmd = wine_command()
        if cmd is None:
            raise RuntimeError("Wine is not installed on this system (install wine / wine32).")

        prefix = ensure_wine_prefix()
        exe_link = self._prepare_workdir()
        self._bind_console_server()

        self._running = True
        self._pty_out.clear()
        self._con_tail.clear()
        self._auto_enter_sent = False
        try:
            self._setup_ports_and_hardcfg()
        except Exception:
            self._running = False
            self.stop()
            raise

        self._set_state("booting")
        self._launch_wine([cmd, str(exe_link)], prefix)

        self._threads = [
            threading.Thread(target=self._pty_loop, args=(self._log_fh,), daemon=True, name=f"fw-pty-{self.node_id}"),
            threading.Thread(target=self._udp_loop, daemon=True, name=f"fw-udp-{self.node_id}"),
            threading.Thread(target=self._console_loop, daemon=True, name=f"fw-con-{self.node_id}"),
        ]
        for t in self._threads:
            t.start()

    def _send_bind_cmd(self, idx: int) -> None:
        ctrl = self._ctrl_sock
        addr = self._ctrl_addr
        if ctrl is None or addr is None:
            return
        py_sock = self._port_entries[idx][2]
        py_port = int(py_sock.getsockname()[1])
        msg = struct.pack("!IIII", 0, idx, 0x7F000001, py_port)
        try:
            ctrl.sendto(msg, addr)
            self._pending_bind.append(idx)
        except OSError:
            pass

    def _handle_srv_packet(self, pkt: bytes, addr: tuple[str, int]) -> None:
        if len(pkt) < 0x3E:
            return
        ports = struct.unpack_from("!6H", pkt, 0x32)
        fw_ports = ports[2:6]
        self._ctrl_addr = addr
        tx = self._tx_sock
        for idx, fw_port in enumerate(fw_ports):
            if idx >= len(self._port_entries):
                break
            entry = self._port_entries[idx]
            entry[1] = fw_port
            entry[5] = False
            if tx is not None and fw_port > 0:
                ep = entry[3]
                pkt_ka = _LINK_KEEPALIVE_UP if ep.peer is not None else _LINK_KEEPALIVE_DOWN
                try:
                    tx.sendto(pkt_ka, ("127.0.0.1", fw_port))
                except OSError:
                    pass
        # Allow keepalive packet to clear FW's internal peer-uninitialized flag before bind
        self._bind_after = time.monotonic() + 0.08

    def _handle_ctrl_ack(self, ack: bytes) -> None:
        if len(ack) < 4 or not self._pending_bind:
            return
        idx = self._pending_bind.popleft()
        code = struct.unpack_from("!I", ack, 0)[0]
        if code == 0 and idx < len(self._port_entries):
            self._port_entries[idx][5] = True

    def _udp_loop(self) -> None:
        sel = self._sel
        tx = self._tx_sock
        if sel is None or tx is None:
            return
        last_sync = 0.0
        while self._running:
            try:
                events = sel.select(timeout=0.1)
            except OSError:
                break
            for key, _ in events:
                tag = key.data
                sock = key.fileobj
                while True:
                    try:
                        pkt, addr = sock.recvfrom(65535)
                    except BlockingIOError:
                        break
                    except OSError:
                        pkt = b""
                        break
                    if not pkt:
                        continue
                    if tag == -1:
                        self._handle_srv_packet(pkt, addr)
                    elif tag == -2:
                        self._handle_ctrl_ack(pkt)
                    else:
                        if_name, fw_port, _py_sock, ep, _prev_up, _bound = self._port_entries[tag]
                        if len(pkt) == 4 and pkt in _KEEPALIVE_PACKETS:
                            if fw_port > 0:
                                reply = _LINK_KEEPALIVE_UP if ep.peer is not None else _LINK_KEEPALIVE_DOWN
                                try:
                                    tx.sendto(reply, ("127.0.0.1", fw_port))
                                except OSError:
                                    pass
                        elif len(pkt) >= 14:
                            self.fabric.send_from(self.node_id, if_name, pkt)

            now = time.monotonic()
            # Issue dynamic UDP bind commands once initial keepalive settles, retrying unbound ports
            if self._ctrl_addr is not None and now >= self._bind_after and not self._pending_bind:
                sent_any = False
                for idx, entry in enumerate(self._port_entries):
                    if entry[1] > 0 and not entry[5]:
                        self._send_bind_cmd(idx)
                        sent_any = True
                if sent_any:
                    self._bind_after = now + 0.5

            if now - last_sync >= 1.0:
                last_sync = now
                for entry in self._port_entries:
                    _if_name, fw_port, _py_sock, ep, prev_up, _bound = entry
                    if fw_port <= 0:
                        continue
                    cur_up = ep.peer is not None
                    if cur_up or cur_up != prev_up:
                        entry[4] = cur_up
                        ka = _LINK_KEEPALIVE_UP if cur_up else _LINK_KEEPALIVE_DOWN
                        try:
                            tx.sendto(ka, ("127.0.0.1", fw_port))
                        except OSError:
                            pass

    def stop(self) -> None:
        self._running = False
        self._terminate_proc()
        _kill_workdir_processes(self.work_dir)
        release_winsock_offset(self._winsock_offset)
        self._winsock_offset = 0

        port_socks = [entry[2] for entry in self._port_entries]
        extra = [self._srv_sock, self._ctrl_sock, *port_socks]
        self._srv_sock = None
        self._ctrl_sock = None
        self._port_entries.clear()
        self._cleanup_runtime(extra_socks=extra)
