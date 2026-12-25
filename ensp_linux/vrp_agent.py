import os
import re
import shutil
import socket
import struct
import subprocess
import threading
import time
from pathlib import Path
from typing import Callable

from .console_bridge import TcpConsoleProxy
from .models import DeviceModel, InterfaceDef
from .net_fabric import NetFabric, PortEndpoint, alloc_free_tcp_port, release_tcp_port
from .startup_cfg import apply_startup_cfg_over_console, needs_apply


def _build_static_config_packet(
    key4: bytes,
    media_port: int,
    guest_ip: str,
    guest_mask: str,
    dev_id: str,
) -> bytes:
    """Build the 55-byte (28 + 27) COM2 static config response expected by agentd."""
    if len(key4) != 4:
        raise ValueError(f"Expected 4-byte key, got {len(key4)}")
    dev_bytes = dev_id.encode("ascii", errors="ignore")[:36]
    dev_37 = dev_bytes.ljust(37, b"\x00")
    buf1 = (
        key4
        + struct.pack("!HH", media_port & 0xFFFF, 0)
        + socket.inet_aton(guest_ip)
        + socket.inet_aton(guest_mask)
        + dev_37[:10]
        + b"\x00\x00"
    )
    buf2 = dev_37[10:37]
    assert len(buf1) == 28 and len(buf2) == 27
    return buf1 + buf2


def _build_resource_cfg(
    model: DeviceModel,
    endpoints: list[tuple[InterfaceDef, PortEndpoint]],
    mac: str = "00:e0:fc:00:00:01",
    guest_ip: str = "10.0.2.15",
    host_ip: str = "10.0.2.2",
) -> str:
    mac_ensp = mac.replace(":", "-").lower()
    lines = [
        "#####################################################",
        "##  eNSP Linux Generated EVM Resource Config",
        "#####################################################",
        "",
        "{Begin}",
        "",
        "{Total Resource}",
        "total_core_num = 4",
        "cap_total_size = 0x10000000",
        "lctl_total_size = 0x20000000",
        "",
        f"device_type = {model.device_type_id}",
        f"system_mac = {mac_ensp}",
        "",
    ]
    for idx, (iface, ep) in enumerate(endpoints):
        guest_udp = 10000 + idx
        host_rx = ep.udp_rx_port
        lines.append(
            f"interface[{idx}] = socket[local:{guest_ip}:{guest_udp} dest:{host_ip}:{host_rx} "
            f"role:client protocol:udp][port_phy card_id:0 panel_port:{iface.panel_port} port_name:{iface.port_name} "
            f"cpu_port:{iface.cpu_port} encap_flag:{iface.encap_flag} engine_type:{iface.engine_type} "
            f"port_type:{iface.port_type} mod_id:{iface.mod_id} port_id:{iface.port_id} phy_id:{iface.phy_id}]"
        )
    for slot_idx, card_type in model.slot_info:
        lines.append(f"slotinfo[{slot_idx}] = {card_type}")
    lines.extend([
        "",
        "{CAP Resource}",
        "cap_core_mask = 0xE",
        "cap_mem_size = 0x10000000",
        "",
        "{LCTL Resource}",
        "lctl_core_mask = 0x1",
        "lctl_mem_size = 0x20000000",
        "lctl_inf_mask = 0x3",
        "",
        "{End}",
        "",
    ])
    return "\r\n".join(lines)


def _ftp_active_put(
    ctrl_host: str,
    ctrl_port: int,
    remote_name: str,
    payload: bytes,
    slirp_host_ip: str = "10.0.2.2",
    timeout: float = 10.0,
) -> None:
    """Upload a file to bftpd over QEMU SLIRP using explicit active PORT 10,0,2,2."""
    with socket.create_connection((ctrl_host, ctrl_port), timeout=timeout) as ctrl:
        ctrl.settimeout(timeout)
        f = ctrl.makefile("r", encoding="latin1", newline="\r\n")

        def read_resp() -> tuple[int, str]:
            lines = []
            while True:
                line = f.readline()
                if not line:
                    raise EOFError("FTP control connection closed")
                line = line.rstrip("\r\n")
                lines.append(line)
                if len(line) >= 4 and line[:3].isdigit() and line[3] == " ":
                    return int(line[:3]), "\n".join(lines)

        def cmd(text: str) -> tuple[int, str]:
            ctrl.sendall((text + "\r\n").encode("latin1"))
            return read_resp()

        code, msg = read_resp()
        if code >= 400:
            raise RuntimeError(f"FTP banner error: {code} {msg}")
        code, msg = cmd("USER anonymous")
        if code >= 400:
            raise RuntimeError(f"FTP USER error: {code} {msg}")
        if code == 331:
            code, msg = cmd("PASS ensp@linux")
            if code >= 400:
                raise RuntimeError(f"FTP PASS error: {code} {msg}")
        code, msg = cmd("TYPE I")
        if code >= 400:
            raise RuntimeError(f"FTP TYPE I error: {code} {msg}")

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            srv.settimeout(timeout)
            dport = int(srv.getsockname()[1])
            ip_parts = slirp_host_ip.replace(".", ",")
            code, msg = cmd(f"PORT {ip_parts},{dport >> 8},{dport & 0xFF}")
            if code >= 400:
                raise RuntimeError(f"FTP PORT error: {code} {msg}")
            code, msg = cmd(f"STOR {remote_name}")
            if code not in (125, 150):
                raise RuntimeError(f"FTP STOR error: {code} {msg}")
            conn, _ = srv.accept()
            with conn:
                conn.sendall(payload)
            code, msg = read_resp()
            if code >= 400:
                raise RuntimeError(f"FTP transfer finish error: {code} {msg}")
        try:
            cmd("QUIT")
        except Exception:
            pass


def _ftp_active_get(
    ctrl_host: str,
    ctrl_port: int,
    remote_name: str,
    slirp_host_ip: str = "10.0.2.2",
    timeout: float = 10.0,
) -> bytes | None:
    """Download a file from bftpd over QEMU SLIRP using active PORT."""
    with socket.create_connection((ctrl_host, ctrl_port), timeout=timeout) as ctrl:
        ctrl.settimeout(timeout)
        f = ctrl.makefile("r", encoding="latin1", newline="\r\n")

        def read_resp() -> tuple[int, str]:
            lines = []
            while True:
                line = f.readline()
                if not line:
                    raise EOFError("FTP control connection closed")
                line = line.rstrip("\r\n")
                lines.append(line)
                if len(line) >= 4 and line[:3].isdigit() and line[3] == " ":
                    return int(line[:3]), "\n".join(lines)

        def cmd(text: str) -> tuple[int, str]:
            ctrl.sendall((text + "\r\n").encode("latin1"))
            return read_resp()

        code, _ = read_resp()
        if code >= 400:
            return None
        code, _ = cmd("USER anonymous")
        if code == 331:
            code, _ = cmd("PASS ensp@linux")
        cmd("TYPE I")

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            srv.settimeout(timeout)
            dport = int(srv.getsockname()[1])
            ip_parts = slirp_host_ip.replace(".", ",")
            code, _ = cmd(f"PORT {ip_parts},{dport >> 8},{dport & 0xFF}")
            if code >= 400:
                return None
            code, _ = cmd(f"RETR {remote_name}")
            if code not in (125, 150):
                return None
            conn, _ = srv.accept()
            chunks = []
            with conn:
                while True:
                    chunk = conn.recv(8192)
                    if not chunk:
                        break
                    chunks.append(chunk)
            read_resp()
        try:
            cmd("QUIT")
        except Exception:
            pass
        return b"".join(chunks)


class QemuVrpRunner:
    """Manages a single QEMU/KVM Huawei VRP instance (AR router or WLAN AC/AP/AD)."""

    def __init__(
        self,
        node_id: str,
        node_name: str,
        model: DeviceModel,
        base_qcow2: Path,
        work_dir: Path,
        fabric: NetFabric,
        *,
        mac: str = "00:e0:fc:00:00:01",
        console_port: int = 0,
        control_port: int = 0,
        ftp_port: int = 0,
        startup_cfg_path: str = "",
        on_state: Callable[[str], None] | None = None,
    ) -> None:
        self.node_id = node_id
        self.node_name = node_name
        self.model = model
        self.base_qcow2 = base_qcow2
        self.work_dir = work_dir
        self.fabric = fabric
        self.mac = mac
        self._fixed_console_port = console_port
        self._fixed_control_port = control_port
        self._fixed_ftp_port = ftp_port
        self.console_port = 0
        self._internal_con_port = 0
        self.control_port = 0
        self.ftp_port = 0
        self.com2_port = 0
        self._owned_tcp_ports: set[int] = set()
        self._allocate_ports()
        self.media_port = 56000
        self.startup_cfg_path = startup_cfg_path
        self.on_state = on_state

        self.state = "stopped"
        self.proc: subprocess.Popen | None = None
        self._ctrl_sock: socket.socket | None = None
        self._console_proxy: TcpConsoleProxy | None = None
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._endpoints: list[tuple[InterfaceDef, PortEndpoint]] = []
        self.last_error: str = ""

    def _allocate_ports(self) -> None:
        if self.console_port == 0:
            if self._fixed_console_port:
                self.console_port = self._fixed_console_port
            else:
                self.console_port = alloc_free_tcp_port()
                self._owned_tcp_ports.add(self.console_port)
        if self._internal_con_port == 0:
            self._internal_con_port = alloc_free_tcp_port()
            self._owned_tcp_ports.add(self._internal_con_port)
        if self.control_port == 0:
            if self._fixed_control_port:
                self.control_port = self._fixed_control_port
            else:
                self.control_port = alloc_free_tcp_port()
                self._owned_tcp_ports.add(self.control_port)
        if self.ftp_port == 0:
            if self._fixed_ftp_port:
                self.ftp_port = self._fixed_ftp_port
            else:
                self.ftp_port = alloc_free_tcp_port()
                self._owned_tcp_ports.add(self.ftp_port)
        if self.com2_port == 0:
            self.com2_port = alloc_free_tcp_port()
            self._owned_tcp_ports.add(self.com2_port)

    def _release_ports(self) -> None:
        for p in list(self._owned_tcp_ports):
            release_tcp_port(p)
        self._owned_tcp_ports.clear()
        if not self._fixed_console_port:
            self.console_port = 0
        self._internal_con_port = 0
        if not self._fixed_control_port:
            self.control_port = 0
        if not self._fixed_ftp_port:
            self.ftp_port = 0
        self.com2_port = 0

    def _terminate_proc(self) -> None:
        proc = self.proc
        self.proc = None
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=4.0)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=2.0)
                except Exception:
                    pass

    def _set_state(self, st: str) -> None:
        self.state = st
        if self.on_state:
            try:
                self.on_state(st)
            except Exception:
                pass

    def _ensure_overlay(self) -> Path:
        self.work_dir.mkdir(parents=True, exist_ok=True)
        overlay = self.work_dir / "disk.qcow2"
        if not overlay.exists():
            subprocess.run(
                [
                    "qemu-img",
                    "create",
                    "-f",
                    "qcow2",
                    "-F",
                    "qcow2",
                    "-b",
                    str(self.base_qcow2),
                    str(overlay),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        return overlay

    def start(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            return
        self._stop_event.clear()
        self.last_error = ""
        self._allocate_ports()
        self._set_state("booting")
        self._append_boot_log(f"start model={self.model.model} com2={self.com2_port} ftp={self.ftp_port} ctrl={self.control_port} con={self.console_port}/{self._internal_con_port}")

        overlay = self._ensure_overlay()
        self._endpoints = []
        for iface in self.model.interfaces:
            ep = self.fabric.register_udp_port(self.node_id, iface.name)
            self._endpoints.append((iface, ep))

        hostfwds = [
            f"hostfwd=tcp:127.0.0.1:{self.ftp_port}-:21",
            f"hostfwd=tcp:127.0.0.1:{self.control_port}-:56789",
            f"hostfwd=tcp:127.0.0.1:{self._internal_con_port}-:40000",
        ]
        for idx, (_iface, ep) in enumerate(self._endpoints):
            guest_udp = 10000 + idx
            hostfwds.append(f"hostfwd=udp:127.0.0.1:{ep.udp_tx_port}-:{guest_udp}")

        netdev_arg = "user,id=net0,net=10.0.2.0/24,host=10.0.2.2," + ",".join(hostfwds)
        nic_model = "pcnet" if "AD" in self.model.model or "SAP" in self.model.model else "e1000"
        serial_log = self.work_dir / "com1.log"

        qemu_bin = shutil.which("qemu-system-i386") or "qemu-system-i386"
        cmd = [
            qemu_bin,
            "-name",
            f"eNSP-{self.node_name}",
            "-m",
            str(self.model.ram_mb),
            "-display",
            "none",
            "-no-reboot",
            "-drive",
            f"file={overlay},if=ide,index=0,media=disk",
            "-serial",
            f"file:{serial_log}",
            "-serial",
            f"tcp:127.0.0.1:{self.com2_port},server,nowait",
            "-netdev",
            netdev_arg,
            "-device",
            f"{nic_model},netdev=net0,mac={self.mac}",
        ]
        if os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK):
            cmd.extend(["-enable-kvm", "-cpu", "qemu32"])
        else:
            cmd.extend(["-cpu", "qemu32"])

        proxy = TcpConsoleProxy(self.console_port, self._internal_con_port, name=self.node_name)
        proxy.start()
        self._console_proxy = proxy

        with open(self.work_dir / "qemu.log", "wb") as qemu_log:
            self.proc = subprocess.Popen(
                cmd,
                stdout=qemu_log,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
            )
        self._thread = threading.Thread(
            target=self._bootstrap_sequence,
            daemon=True,
            name=f"vrp-boot-{self.node_name}",
        )
        self._thread.start()

    def _append_boot_log(self, msg: str) -> None:
        try:
            self.work_dir.mkdir(parents=True, exist_ok=True)
            ts = time.strftime("%Y-%m-%d %H:%M:%S")
            with open(self.work_dir / "boot.log", "a", encoding="utf-8") as fh:
                fh.write(f"[{ts}] {msg}\n")
        except OSError:
            pass

    def _ftp_put_with_retry(
        self,
        remote_name: str,
        payload: bytes,
        *,
        retries: int = 3,
        delay: float = 1.0,
    ) -> None:
        last_exc: Exception | None = None
        for attempt in range(1, retries + 1):
            if self._stop_event.is_set():
                return
            try:
                _ftp_active_put("127.0.0.1", self.ftp_port, remote_name, payload, timeout=15.0)
                return
            except Exception as exc:
                last_exc = exc
                self._append_boot_log(f"ftp put {remote_name} attempt {attempt}/{retries} failed: {exc}")
                if attempt < retries:
                    time.sleep(delay)
        if last_exc is not None:
            raise last_exc

    def _bootstrap_sequence(self) -> None:
        try:
            # 1. Wait for COM2 4-byte challenge key from agentd and send 55-byte response
            self._handshake_com2(timeout=75.0)
            if self._stop_event.is_set():
                return

            # 2. Wait for bftpd TCP 21 and upload resource.cfg (and optional vrpcfg.zip)
            res_cfg = _build_resource_cfg(self.model, self._endpoints, mac=self.mac).encode("ascii")
            self._wait_tcp_ready(self.ftp_port, timeout=60.0)
            if self._stop_event.is_set():
                return
            self._ftp_put_with_retry("/upload/resource.cfg", res_cfg)

            # Check for saved startup config (vrpcfg.zip / vrpcfg.cfg)
            local_vrp = self.work_dir / "vrpcfg.zip"
            cfg_src = Path(self.startup_cfg_path) if self.startup_cfg_path else local_vrp
            if cfg_src.exists() and cfg_src.is_file():
                self._ftp_put_with_retry(f"/upload/{cfg_src.name}", cfg_src.read_bytes())

            # 3. Connect to agentd control TCP 56789, exchange entry/start 44-byte messages
            #    and KEEP control socket open (closing it tells agentd to exit!)
            self._handshake_control(timeout=75.0)
            if self._stop_event.is_set():
                return

            # 4. Wait until VRP CLI TCP 40000 actually accepts and stays open inside guest
            self._wait_console_ready(timeout=90.0)
            if self._stop_event.is_set():
                return

            # 5. Apply startup config (.cfg/.zip) via CLI once if present (FTP upload alone
            #    may be skipped by AR_Base for minimal/plain-text vrpcfg files).
            if self.startup_cfg_path and needs_apply(self.work_dir, self.startup_cfg_path):
                self._append_boot_log(f"applying startup cfg: {self.startup_cfg_path}")
                applied = apply_startup_cfg_over_console(
                    self.console_port,
                    self.startup_cfg_path,
                    self.work_dir,
                    node_name=self.node_name,
                    stop_check=self._stop_event.is_set,
                )
                self._append_boot_log(f"startup cfg applied={applied}")

            if not self._stop_event.is_set():
                self._append_boot_log("running (console ready)")
                self._set_state("running")
        except Exception as exc:
            err = str(exc)
            qlog = self.work_dir / "qemu.log"
            if qlog.exists():
                try:
                    tail = qlog.read_text(encoding="utf-8", errors="replace").strip()
                    if tail:
                        err = f"{err} | {tail.splitlines()[-1][:160]}"
                except OSError:
                    pass
            self.last_error = err
            self._append_boot_log(f"ERROR: {err}")
            if not self._stop_event.is_set():
                if self._console_proxy is not None:
                    self._console_proxy.stop()
                    self._console_proxy = None
                if self._ctrl_sock is not None:
                    try:
                        self._ctrl_sock.close()
                    except OSError:
                        pass
                    self._ctrl_sock = None
                self._terminate_proc()
                self._release_ports()
                self._set_state("error")

    def _handshake_com2(self, timeout: float) -> bytes:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and not self._stop_event.is_set():
            if self.proc and self.proc.poll() is not None:
                raise RuntimeError(f"QEMU exited prematurely (code {self.proc.returncode})")
            try:
                with socket.create_connection(("127.0.0.1", self.com2_port), timeout=2.0) as s:
                    s.settimeout(2.0)
                    buf = b""
                    while time.monotonic() < deadline and not self._stop_event.is_set():
                        try:
                            chunk = s.recv(64)
                        except socket.timeout:
                            continue
                        if not chunk:
                            break
                        buf += chunk
                        if len(buf) >= 4:
                            key4 = buf[:4]
                            pkt = _build_static_config_packet(
                                key4,
                                self.media_port,
                                "10.0.2.15",
                                "255.255.255.0",
                                self.node_id,
                            )
                            self._send_com2_framed(s, pkt)
                            return key4
            except OSError:
                time.sleep(0.2)
        raise TimeoutError("Timed out waiting for COM2 handshake key from agentd")

    def _send_com2_framed(self, sock: socket.socket, pkt: bytes) -> None:
        """Send 55-byte COM2 static config as 28-byte + 27-byte frames.

        agentd's first serial read loop omits subtracting already-read bytes from
        the 28-byte length argument; sending all 55 bytes at once lets a partial
        UART read over-consume into the 27-byte second frame and corrupt config.
        """
        assert len(pkt) == 55
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        com1_log = self.work_dir / "com1.log"
        start_off = com1_log.stat().st_size if com1_log.exists() else 0
        sock.sendall(pkt[:28])

        deadline = time.monotonic() + 5.0
        read1_total = 0
        while time.monotonic() < deadline and not self._stop_event.is_set():
            if com1_log.exists():
                try:
                    with open(com1_log, "r", encoding="utf-8", errors="replace") as fh:
                        fh.seek(start_off)
                        chunk = fh.read()
                    read1_total = sum(int(m) for m in re.findall(r"Read data buf (\d+)\.", chunk))
                    if read1_total >= 28:
                        break
                except OSError:
                    pass
            time.sleep(0.05)

        if read1_total < 28:
            self._append_boot_log(f"com2 frame1 wait fallback (read1_total={read1_total})")
        sock.sendall(pkt[28:])

    def _wait_tcp_ready(self, port: int, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and not self._stop_event.is_set():
            if self.proc and self.proc.poll() is not None:
                raise RuntimeError(f"QEMU exited prematurely (code {self.proc.returncode})")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1.0) as s:
                    # Wait for banner or EOF check: for SLIRP hostfwd, wait until guest accepts
                    s.settimeout(0.6)
                    if port == self.ftp_port:
                        data = s.recv(64)
                        if data:
                            return
                    elif port == self.console_port:
                        # VRP prints initial prompt or accepts silently; short probe
                        return
                    else:
                        return
            except (OSError, socket.timeout):
                time.sleep(0.35)
        raise TimeoutError(f"Timed out waiting for TCP port {port}")

    def _wait_console_ready(self, timeout: float = 75.0) -> None:
        """Probe SLIRP-forwarded TCP 40000 until VRP keeps the connection open, then hand to proxy."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and not self._stop_event.is_set():
            if self.proc and self.proc.poll() is not None:
                raise RuntimeError(f"QEMU exited prematurely (code {self.proc.returncode})")
            s: socket.socket | None = None
            try:
                s = socket.create_connection(("127.0.0.1", self._internal_con_port), timeout=2.0)
                s.settimeout(0.8)
                initial = b""
                try:
                    s.sendall(b"\r\n")
                    data = s.recv(512)
                    if data:
                        initial = data
                    else:
                        # Empty recv (EOF) means SLIRP got ECONNREFUSED from guest
                        s.close()
                        time.sleep(0.5)
                        continue
                except socket.timeout:
                    # Socket stayed open without EOF -> VRP is listening!
                    pass
                proxy = self._console_proxy
                if proxy is not None:
                    proxy.attach_upstream(s, initial_data=initial)
                else:
                    s.close()
                return
            except OSError:
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
            time.sleep(0.5)
        raise TimeoutError(f"Timed out waiting for VRP console port {self._internal_con_port}")

    def _handshake_control(self, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        dev_37 = self.node_id.encode("ascii", errors="ignore")[:36].ljust(37, b"\x00")
        start_msg = struct.pack("!I", 1) + dev_37 + b"\x00\x00\x00"
        assert len(start_msg) == 44

        while time.monotonic() < deadline and not self._stop_event.is_set():
            s: socket.socket | None = None
            try:
                s = socket.create_connection(("127.0.0.1", self.control_port), timeout=5.0)
                s.settimeout(5.0)
                msg = self._recv_exact(s, 44)
                if not msg:
                    s.close()
                    time.sleep(0.3)
                    continue
                state_code = struct.unpack("!I", msg[:4])[0]
                if state_code == 0:
                    s.sendall(start_msg)
                    # Keep this socket open for the lifetime of the VM!
                    self._ctrl_sock = s
                    # Wait for dev0/1/2 startup reports (codes 2,4,6,8; 8 = dev2 started)
                    boot_deadline = time.monotonic() + 45.0
                    while time.monotonic() < boot_deadline and not self._stop_event.is_set():
                        try:
                            upd = self._recv_exact(s, 44)
                        except socket.timeout:
                            continue
                        if not upd:
                            raise RuntimeError("agentd control socket closed during boot")
                        code = struct.unpack("!I", upd[:4])[0]
                        if code >= 8:
                            threading.Thread(
                                target=self._control_keepalive_loop,
                                args=(s,),
                                daemon=True,
                                name=f"vrp-ctrl-{self.node_name}",
                            ).start()
                            return
                    threading.Thread(
                        target=self._control_keepalive_loop,
                        args=(s,),
                        daemon=True,
                        name=f"vrp-ctrl-{self.node_name}",
                    ).start()
                    return
                s.close()
            except (OSError, socket.timeout):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
                time.sleep(0.4)
        raise TimeoutError("Timed out during TCP 56789 agentd control handshake")

    def _control_keepalive_loop(self, sock: socket.socket) -> None:
        sock.settimeout(1.0)
        try:
            while not self._stop_event.is_set():
                try:
                    data = sock.recv(44)
                    if not data:
                        break
                except socket.timeout:
                    continue
                except OSError:
                    break
        finally:
            try:
                sock.close()
            except OSError:
                pass

    @staticmethod
    def _recv_exact(sock: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                return b""
            buf.extend(chunk)
        return bytes(buf)

    def pull_saved_config(self) -> Path | None:
        """Download vrpcfg.zip from the running VM if present."""
        if self.state != "running":
            return None
        try:
            data = _ftp_active_get("127.0.0.1", self.ftp_port, "/download/vrpcfg.zip", timeout=5.0)
            if not data:
                data = _ftp_active_get("127.0.0.1", self.ftp_port, "/upload/vrpcfg.zip", timeout=5.0)
            if data:
                out = self.work_dir / "vrpcfg.zip"
                out.write_bytes(data)
                return out
        except Exception:
            pass
        return None

    def stop(self) -> None:
        self._stop_event.set()
        if self._console_proxy is not None:
            self._console_proxy.stop()
            self._console_proxy = None
        if self._ctrl_sock is not None:
            try:
                self._ctrl_sock.close()
            except OSError:
                pass
            self._ctrl_sock = None
        self._terminate_proc()
        self._release_ports()
        self._set_state("stopped")

    def is_alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None
