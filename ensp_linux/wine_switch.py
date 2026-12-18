import hashlib
import os
import pty
import selectors
import shutil
import signal
import socket
import struct
import subprocess
import threading
import time
from collections import deque
from pathlib import Path
from typing import Callable

from .models import DeviceModel
from .net_fabric import NetFabric, PortEndpoint, alloc_free_tcp_port, alloc_free_udp_port

_WINPCAP_EXPORTS = (
    "PacketCloseAdapter",
    "PacketGetAdapterNames",
    "PacketGetDriverVersion",
    "PacketGetNetInfoEx",
    "PacketGetNetType",
    "PacketGetReadEvent",
    "PacketGetStats",
    "PacketGetVersion",
    "PacketOpenAdapter",
    "PacketReceivePacket",
    "PacketSendPacket",
    "PacketSetBuff",
    "PacketSetHwFilter",
    "PacketSetMinToCopy",
    "PacketSetReadTimeout",
)

_COPY_FILES = ("flash.dat", "lowmem.dat", "ifdbg.txt", "paf_vrp_53hi.txt")
_COPY_DIRS = ("config",)
_PATCH_SCHEMA_VERSION = "v2"
_PREFIX_LOCK = threading.Lock()
_PATCH_LOCK = threading.Lock()

_LINK_KEEPALIVE_POLL = b"\x00\x00\x00\x01"
_LINK_KEEPALIVE_UP = b"\x00\x00\x00\x02"
_LINK_KEEPALIVE_DOWN = b"\x00\x00\x00\x03"
_KEEPALIVE_PACKETS = (_LINK_KEEPALIVE_POLL, _LINK_KEEPALIVE_UP, _LINK_KEEPALIVE_DOWN)


def wine_command() -> str | None:
    """Return path to 32-bit Wine launcher if installed."""
    return shutil.which("wine32") or shutil.which("wine")


def wine_available() -> bool:
    return wine_command() is not None


def wine_prefix_dir() -> Path:
    env_p = os.environ.get("ENSP_WINEPREFIX")
    if env_p:
        return Path(env_p)
    return Path.home() / ".local" / "share" / "ensp-linux" / "wineprefix"


def wine_cache_dir() -> Path:
    env_c = os.environ.get("ENSP_WINE_CACHE")
    if env_c:
        return Path(env_c)
    return Path.home() / ".local" / "share" / "ensp-linux" / "wine_cache"


def wine_env(prefix: Path | None = None) -> dict[str, str]:
    env = os.environ.copy()
    env["WINEPREFIX"] = str(prefix or wine_prefix_dir())
    env["WINEARCH"] = "win32"
    env["WINEDEBUG"] = "-all"
    env["WINEDLLOVERRIDES"] = "mscoree,mshtml,pdh="
    env["DISPLAY"] = ""
    return env


def ensure_wine_prefix(prefix: Path | None = None, timeout: float = 25.0) -> Path:
    """Ensure a 32-bit Wine prefix exists and is initialized without blocking forever on setupapi."""
    cmd = wine_command()
    if cmd is None:
        raise RuntimeError("Wine is not installed on this system (install wine / wine32).")
    pfx = prefix or wine_prefix_dir()
    reg = pfx / "system.reg"
    k32 = pfx / "drive_c" / "windows" / "system32" / "kernel32.dll"
    with _PREFIX_LOCK:
        if reg.exists() and k32.exists():
            return pfx
        pfx.mkdir(parents=True, exist_ok=True)
        proc = subprocess.Popen(
            [cmd, "wineboot", "--init"],
            env=wine_env(pfx),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        deadline = time.monotonic() + timeout
        settled = False
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                settled = True
                break
            if reg.exists() and k32.exists():
                time.sleep(1.0)
                settled = True
                break
            time.sleep(0.25)
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass
        if not (settled and reg.exists() and k32.exists()):
            raise RuntimeError(f"Failed to initialize 32-bit Wine prefix at {pfx}")
    return pfx


def build_stub_packet_dll() -> bytes:
    """Generate a minimal valid 32-bit PE DLL exporting stubbed WinPcap Packet* __cdecl symbols.

    Every export returns 0 (`xor eax, eax; ret`), allowing Win32 eNSP_Switch.exe to resolve its
    packet.dll import table cleanly under Wine without WinPcap kernel drivers.
    """
    image_base = 0x10000000
    sec_align = 0x1000
    file_align = 0x200
    text_rva = 0x1000
    rdata_rva = 0x2000
    image_size = 0x3000

    # 3-byte stub (`xor eax, eax; ret`) per export, packed tightly in .text
    stub = b"\x31\xc0\xc3"
    n_exp = len(_WINPCAP_EXPORTS)
    text_raw = (stub * n_exp).ljust(file_align, b"\x00")

    # Build .rdata Export Directory
    dll_name_bytes = b"packet.dll\x00"
    eat_size = 4 * n_exp
    ept_size = 4 * n_exp
    eot_size = 2 * n_exp
    exp_dir_size = 40

    eat_off = exp_dir_size
    ept_off = eat_off + eat_size
    eot_off = ept_off + ept_size
    strings_off = eot_off + eot_size

    eat = b"".join(struct.pack("<I", text_rva + i * len(stub)) for i in range(n_exp))
    eot = b"".join(struct.pack("<H", i) for i in range(n_exp))

    cur = strings_off
    dll_name_rva = rdata_rva + cur
    name_blobs = [dll_name_bytes]
    cur += len(dll_name_bytes)

    ept_entries = []
    for sym in _WINPCAP_EXPORTS:
        ept_entries.append(struct.pack("<I", rdata_rva + cur))
        blob = sym.encode("ascii") + b"\x00"
        name_blobs.append(blob)
        cur += len(blob)
    ept = b"".join(ept_entries)

    exp_dir = struct.pack(
        "<IIHHIIIIIII",
        0,                  # Characteristics
        0,                  # TimeDateStamp
        0, 0,               # MajorVersion, MinorVersion
        dll_name_rva,       # Name RVA
        1,                  # Base
        n_exp,              # NumberOfFunctions
        n_exp,              # NumberOfNames
        rdata_rva + eat_off,
        rdata_rva + ept_off,
        rdata_rva + eot_off,
    )
    rdata_payload = exp_dir + eat + ept + eot + b"".join(name_blobs)
    rdata_vsize = len(rdata_payload)
    rdata_raw = rdata_payload.ljust(file_align, b"\x00")

    # DOS Header + PE Headers
    e_lfanew = 0x80
    dos = bytearray(e_lfanew)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, e_lfanew)

    pe_sig = b"PE\x00\x00"
    coff = struct.pack(
        "<HHIIIHH",
        0x014C,     # IMAGE_FILE_MACHINE_I386
        2,          # NumberOfSections
        0,          # TimeDateStamp
        0, 0,       # PointerToSymbolTable, NumberOfSymbols
        0xE0,       # SizeOfOptionalHeader
        0x2102,     # EXECUTABLE_IMAGE | 32BIT_MACHINE | DLL
    )

    data_dirs = bytearray(16 * 8)
    struct.pack_into("<II", data_dirs, 0, rdata_rva, rdata_vsize)  # Export Directory

    opt = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x010B,             # PE32 Magic
        14, 0,              # Linker version
        len(text_raw),      # SizeOfCode
        len(rdata_raw),     # SizeOfInitializedData
        0,                  # SizeOfUninitializedData
        0,                  # AddressOfEntryPoint (0 -> no DllMain needed)
        text_rva,           # BaseOfCode
        rdata_rva,          # BaseOfData
        image_base,         # ImageBase
        sec_align,          # SectionAlignment
        file_align,         # FileAlignment
        4, 0,               # OS version
        0, 0,               # Image version
        4, 0,               # Subsystem version
        0,                  # Win32VersionValue
        image_size,         # SizeOfImage
        file_align,         # SizeOfHeaders
        0,                  # CheckSum
        3,                  # IMAGE_SUBSYSTEM_WINDOWS_CUI
        0x0100,             # NX_COMPAT (no DYNAMIC_BASE)
        0x100000, 0x1000,   # Stack Reserve / Commit
        0x100000, 0x1000,   # Heap Reserve / Commit
        0,                  # LoaderFlags
        16,                 # NumberOfRvaAndSizes
    ) + bytes(data_dirs)

    text_ptr = file_align
    rdata_ptr = text_ptr + len(text_raw)
    sec_text = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        n_exp * len(stub),
        text_rva,
        len(text_raw),
        text_ptr,
        0, 0, 0, 0,
        0x60000020,  # CODE | EXECUTE | READ
    )
    sec_rdata = struct.pack(
        "<8sIIIIIIHHI",
        b".rdata\x00\x00",
        rdata_vsize,
        rdata_rva,
        len(rdata_raw),
        rdata_ptr,
        0, 0, 0, 0,
        0x40000040,  # INITIALIZED_DATA | READ
    )

    headers = (bytes(dos) + pe_sig + coff + opt + sec_text + sec_rdata).ljust(file_align, b"\x00")
    return headers + text_raw + rdata_raw


def patch_switch_exe_bytes(raw: bytes) -> bytes:
    """Apply deterministic Wine compatibility patches to Win32 eNSP_Switch.exe (S3700 / S5700).

    1. Clear IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE (0x0040) so Wine maps image at 0x00400000
       where lowmem.dat recovers fixed absolute globals.
    2. Disable the pdf_vrp_53hi.dat watchdog integrity timer initializer (`xor eax, eax; ret`).
    3. Disable the OpenProcess(0x410) parent/anti-tamper check (`xor eax, eax; ret`).
    """
    data = bytearray(raw)
    if data[:2] != b"MZ":
        raise ValueError("Invalid PE header in eNSP_Switch.exe")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe : pe + 4] != b"PE\x00\x00":
        raise ValueError("Missing PE signature in eNSP_Switch.exe")

    dll_off = pe + 24 + 70
    dll_char = struct.unpack_from("<H", data, dll_off)[0]
    if dll_char & 0x0040:
        struct.pack_into("<H", data, dll_off, dll_char & ~0x0040)

    ib = struct.unpack_from("<I", data, pe + 24 + 28)[0]
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    opt_sz = struct.unpack_from("<H", data, pe + 20)[0]
    secs = []
    for i in range(nsec):
        o = pe + 24 + opt_sz + i * 40
        vsz, va, rsz, rptr = struct.unpack_from("<IIII", data, o + 8)
        secs.append((va, vsz, rptr, rsz))

    idx_pdf = data.find(b"pdf_vrp_53hi.dat\x00")
    if idx_pdf < 0:
        raise ValueError("Cannot locate pdf_vrp_53hi.dat signature in eNSP_Switch.exe")
    va_pdf = None
    for va, _vsz, rptr, rsz in secs:
        if rptr <= idx_pdf < rptr + rsz:
            va_pdf = ib + va + (idx_pdf - rptr)
            break
    if va_pdf is None:
        raise ValueError("Cannot resolve VA of pdf_vrp_53hi.dat")

    pat1 = b"\x55\x8b\xec\x83\xec\x20\x68" + struct.pack("<I", va_pdf)
    off1 = data.find(pat1)
    if off1 < 0:
        raise ValueError("Cannot locate integrity timer initializer in eNSP_Switch.exe")
    data[off1 : off1 + 3] = b"\x31\xc0\xc3"

    pat2 = b"\x8b\x95\xf0\xf7\xff\xff\x52\x6a\x00\x68\x10\x04\x00\x00\xff\x15"
    idx2 = data.find(pat2)
    if idx2 < 0:
        raise ValueError("Cannot locate anti-tamper OpenProcess check in eNSP_Switch.exe")
    pro = data.rfind(b"\xcc\x55\x8b\xec", max(0, idx2 - 256), idx2)
    if pro < 0:
        raise ValueError("Cannot locate prologue for anti-tamper OpenProcess check")
    off2 = pro + 1
    data[off2 : off2 + 3] = b"\x31\xc0\xc3"

    return bytes(data)


def ensure_patched_switch_exe(src_exe: Path) -> Path:
    """Return cached Wine-patched copy of eNSP_Switch.exe outside the repo tree."""
    st = src_exe.stat()
    with open(src_exe, "rb") as fh:
        head = fh.read(65536)
    digest = hashlib.sha256(
        f"{_PATCH_SCHEMA_VERSION}:{st.st_size}:{st.st_mtime_ns}".encode() + head
    ).hexdigest()[:16]
    cache_dir = wine_cache_dir()
    dst = cache_dir / f"eNSP_Switch_{digest}.exe"
    with _PATCH_LOCK:
        if dst.exists() and dst.stat().st_size == st.st_size:
            return dst
        cache_dir.mkdir(parents=True, exist_ok=True)
        patched = patch_switch_exe_bytes(src_exe.read_bytes())
        tmp = cache_dir / f".tmp_{digest}_{os.getpid()}.exe"
        tmp.write_bytes(patched)
        os.replace(tmp, dst)
    return dst


def _sanitize_ident(name: str, fallback: str = "LSW1") -> str:
    clean = "".join(c if (c.isalnum() or c == "_") else "_" for c in name).strip("_")
    return clean or fallback


def _wine_slot_ifaces(model: DeviceModel) -> list[str]:
    """Return the exact 24 interface names mapped to AddEthernet indices 0..23."""
    if model.model == "S3700":
        return [f"Ethernet0/0/{i + 1}" for i in range(22)] + ["GE0/0/1", "GE0/0/2"]
    return [i.name for i in model.interfaces[:24]]


class WineSwitchRunner:
    """Runner for original Win32 Huawei eNSP switches (S5700 / S3700) under 32-bit Wine."""

    def __init__(
        self,
        *,
        node_id: str,
        node_name: str,
        model: DeviceModel,
        exe_path: Path,
        work_dir: Path,
        fabric: NetFabric,
        mac: str = "00:e0:fc:00:02:01",
        console_port: int = 0,
        on_state: Callable[[str], None] | None = None,
    ) -> None:
        self.node_id = node_id
        self.node_name = node_name
        self.model = model
        self.exe_path = exe_path
        self.work_dir = work_dir
        self.fabric = fabric
        self.mac = mac
        self.console_port = console_port or alloc_free_tcp_port()
        self.on_state = on_state
        self.state = "stopped"

        self.proc: subprocess.Popen | None = None
        self._running = False
        self._pty_master: int | None = None
        self._pty_out = bytearray()
        self._lock = threading.Lock()
        self._internal_con_port = 0
        self._server_port = 0

        self._tx_sock: socket.socket | None = None
        self._sel: selectors.BaseSelector | None = None
        self._port_entries: list[tuple[str, int, socket.socket, PortEndpoint, bool]] = []

        self._con_srv: socket.socket | None = None
        self._con_upstream: socket.socket | None = None
        self._con_clients: list[socket.socket] = []
        self._con_tail = deque(maxlen=64)
        self._auto_enter_sent = False

        self._threads: list[threading.Thread] = []

    def _set_state(self, st: str) -> None:
        self.state = st
        if self.on_state:
            self.on_state(st)

    def _prepare_workdir(self) -> Path:
        self.work_dir.mkdir(parents=True, exist_ok=True)
        src_dir = self.exe_path.parent
        patched_exe = ensure_patched_switch_exe(self.exe_path)

        for entry in src_dir.iterdir():
            name = entry.name
            dst = self.work_dir / name
            if name in ("eNSP_Switch.exe", "hardcfg.tcl", "packet.dll"):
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

        exe_link = self.work_dir / "eNSP_Switch.exe"
        if exe_link.is_symlink():
            if exe_link.resolve() != patched_exe.resolve():
                exe_link.unlink()
                os.symlink(patched_exe, exe_link)
        elif exe_link.exists():
            exe_link.unlink()
            os.symlink(patched_exe, exe_link)
        else:
            os.symlink(patched_exe, exe_link)

        pkt_dll = self.work_dir / "packet.dll"
        dll_bytes = build_stub_packet_dll()
        if not pkt_dll.exists() or pkt_dll.stat().st_size != len(dll_bytes):
            pkt_dll.write_bytes(dll_bytes)

        # Remove stale runtime flash/lowmem only if size differs? No, preserve flash.dat across restarts
        # so saved configs work, while ensuring initial lowmem.dat/flash.dat exist from src_dir above.
        return exe_link

    def _setup_ports_and_hardcfg(self) -> None:
        self._internal_con_port = alloc_free_tcp_port()
        self._server_port = alloc_free_udp_port()
        self._tx_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sel = selectors.DefaultSelector()
        self._port_entries.clear()

        dev_id = _sanitize_ident(self.node_name)
        lines = [
            f"SetWVRPInstanceName {dev_id}:slot17",
            f"SetDeviceID {dev_id}",
            "SetLocalIp 127.0.0.1",
            "SetServerIp 127.0.0.1",
            f"SetServerPort {self._server_port}",
            f"SetConsoleCom {self._internal_con_port}",
        ]

        for if_name in _wine_slot_ifaces(self.model):
            sw_lport = alloc_free_udp_port()
            py_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            py_sock.bind(("127.0.0.1", 0))
            py_sock.setblocking(False)
            py_port = int(py_sock.getsockname()[1])

            def _make_cb(target_port: int):
                def _cb(frame: bytes) -> None:
                    sock = self._tx_sock
                    if self._running and sock is not None and len(frame) >= 14:
                        try:
                            sock.sendto(frame, ("127.0.0.1", target_port))
                        except OSError:
                            pass
                return _cb

            ep = self.fabric.register_callback_port(self.node_id, if_name, _make_cb(sw_lport))
            entry_idx = len(self._port_entries)
            self._port_entries.append((if_name, sw_lport, py_sock, ep, ep.peer is not None))
            self._sel.register(py_sock, selectors.EVENT_READ, data=entry_idx)
            lines.append(
                f"AddEthernet -local 127.0.0.1 -lport {sw_lport} -dest 127.0.0.1 -dport {py_port}"
            )

        lines.extend([
            "SetMemorySize 128",
            "SetWinSockOffset 800",
            "SetSelfSlot 17 -ChassisId 1 -ChassisType center -SysType S3300",
        ])
        (self.work_dir / "hardcfg.tcl").write_text("\n".join(lines) + "\n", encoding="utf-8")

    def start(self) -> None:
        if self._running:
            return
        cmd = wine_command()
        if cmd is None:
            raise RuntimeError(
                "Wine is not installed on this system (install wine / wine32 or use --backend native)."
            )

        prefix = ensure_wine_prefix()
        exe_link = self._prepare_workdir()

        # Bind console proxy server first so clients connecting early don't get ECONNREFUSED
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", self.console_port))
        srv.listen(8)
        srv.setblocking(False)
        self._con_srv = srv

        self._running = True
        self._pty_out.clear()
        self._con_tail.clear()
        self._auto_enter_sent = False
        self._setup_ports_and_hardcfg()
        self._set_state("booting")

        mac_dash = self.mac.lower().replace(":", "-")
        master, slave = pty.openpty()
        os.set_blocking(master, False)
        self._pty_master = master
        log_fh = open(self.work_dir / "wine.log", "wb")

        try:
            self.proc = subprocess.Popen(
                [cmd, str(exe_link), "sim", f"system_mac={mac_dash}"],
                cwd=str(self.work_dir),
                env=wine_env(prefix),
                stdin=subprocess.DEVNULL,
                stdout=slave,
                stderr=slave,
                start_new_session=True,
            )
        finally:
            os.close(slave)

        self._threads = [
            threading.Thread(target=self._pty_loop, args=(log_fh,), daemon=True, name=f"wine-pty-{self.node_id}"),
            threading.Thread(target=self._udp_loop, daemon=True, name=f"wine-udp-{self.node_id}"),
            threading.Thread(target=self._console_loop, daemon=True, name=f"wine-con-{self.node_id}"),
        ]
        for t in self._threads:
            t.start()

    def _pty_loop(self, log_fh) -> None:
        master = self._pty_master
        try:
            while self._running and master is not None:
                if self.proc is not None and self.proc.poll() is not None:
                    if self._running:
                        self._set_state("error" if self.proc.returncode else "stopped")
                        self._running = False
                    break
                try:
                    data = os.read(master, 4096)
                except BlockingIOError:
                    time.sleep(0.05)
                    continue
                except OSError:
                    break
                if not data:
                    break
                with self._lock:
                    self._pty_out.extend(data)
                    if len(self._pty_out) > 65536:
                        del self._pty_out[:32768]
                try:
                    log_fh.write(data)
                    log_fh.flush()
                except OSError:
                    pass
        finally:
            try:
                log_fh.close()
            except OSError:
                pass

    def _udp_loop(self) -> None:
        sel = self._sel
        tx = self._tx_sock
        if sel is None or tx is None:
            return
        last_sync = 0.0
        while self._running:
            try:
                events = sel.select(timeout=0.3)
            except OSError:
                break
            for key, _ in events:
                idx = key.data
                _if_name, sw_lport, py_sock, ep, _ = self._port_entries[idx]
                while True:
                    try:
                        pkt, _addr = py_sock.recvfrom(65535)
                    except BlockingIOError:
                        break
                    except OSError:
                        pkt = b""
                        break
                    if not pkt:
                        continue
                    if len(pkt) == 4 and pkt in _KEEPALIVE_PACKETS:
                        reply = _LINK_KEEPALIVE_UP if ep.peer is not None else _LINK_KEEPALIVE_DOWN
                        try:
                            tx.sendto(reply, ("127.0.0.1", sw_lport))
                        except OSError:
                            pass
                    elif len(pkt) >= 14:
                        self.fabric.send_from(self.node_id, _if_name, pkt)

            now = time.monotonic()
            if now - last_sync >= 1.0:
                last_sync = now
                for i, (if_name, sw_lport, py_sock, ep, prev_up) in enumerate(self._port_entries):
                    cur_up = ep.peer is not None
                    if cur_up or cur_up != prev_up:
                        self._port_entries[i] = (if_name, sw_lport, py_sock, ep, cur_up)
                        pkt = _LINK_KEEPALIVE_UP if cur_up else _LINK_KEEPALIVE_DOWN
                        try:
                            tx.sendto(pkt, ("127.0.0.1", sw_lport))
                        except OSError:
                            pass

    def _broadcast_console(self, data: bytes) -> None:
        self._con_tail.append(data)
        dead = []
        for c in list(self._con_clients):
            try:
                c.sendall(data)
            except OSError:
                dead.append(c)
        for c in dead:
            self._drop_client(c)

    def _drop_client(self, c: socket.socket) -> None:
        if c in self._con_clients:
            self._con_clients.remove(c)
        try:
            c.close()
        except OSError:
            pass

    def _console_loop(self) -> None:
        boot_t0 = time.monotonic()
        last_up_try = 0.0
        last_probe = 0.0
        while self._running:
            srv = self._con_srv
            if srv is None:
                break

            # Accept external console clients immediately
            while True:
                try:
                    cli, _ = srv.accept()
                except BlockingIOError:
                    break
                except OSError:
                    break
                cli.setblocking(False)
                self._con_clients.append(cli)
                # Replay recent console buffer if VRP already printed prompt/banner
                if self._con_tail:
                    try:
                        cli.sendall(b"".join(self._con_tail))
                    except OSError:
                        self._drop_client(cli)

            # Connect upstream once eNSP_Switch.exe finishes interface socket setup
            now = time.monotonic()
            if self._con_upstream is None and now - last_up_try >= 0.5:
                with self._lock:
                    ready_to_connect = b"receive thread" in self._pty_out or (now - boot_t0 > 9.0)
                if ready_to_connect:
                    last_up_try = now
                    try:
                        up = socket.create_connection(("127.0.0.1", self._internal_con_port), timeout=0.5)
                        up.setblocking(False)
                        self._con_upstream = up
                    except OSError:
                        pass

            # Send initial Enter after VRP finishes IOS/VRP startup (~12.5s) to reach <Huawei> prompt
            if (
                self._con_upstream is not None
                and self.state == "booting"
                and now - boot_t0 > 12.5
                and now - last_probe > 1.2
            ):
                last_probe = now
                try:
                    self._con_upstream.sendall(b"\r\n")
                except OSError:
                    try:
                        self._con_upstream.close()
                    except OSError:
                        pass
                    self._con_upstream = None

            # Poll upstream & client sockets
            r_socks = list(self._con_clients)
            if self._con_upstream is not None:
                r_socks.append(self._con_upstream)
            if not r_socks:
                time.sleep(0.05)
                continue

            import select as _select
            try:
                readable, _, _ = _select.select(r_socks, [], [], 0.1)
            except (OSError, ValueError):
                time.sleep(0.05)
                continue

            for sock in readable:
                if sock is self._con_upstream:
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
                        self._con_upstream = None
                        continue
                    self._broadcast_console(chunk)
                    tail = b"".join(self._con_tail)[-512:]
                    if b"Press ENTER" in tail and not self._auto_enter_sent:
                        self._auto_enter_sent = True
                        try:
                            sock.sendall(b"\r\n")
                        except OSError:
                            pass
                    if self.state == "booting" and b"<Huawei>" in tail:
                        self._set_state("running")
                else:
                    try:
                        chunk = sock.recv(4096)
                    except BlockingIOError:
                        continue
                    except OSError:
                        chunk = b""
                    if not chunk:
                        self._drop_client(sock)
                        continue
                    if self._con_upstream is not None:
                        try:
                            self._con_upstream.sendall(chunk)
                        except OSError:
                            pass

    def stop(self) -> None:
        self._running = False
        if self.proc is not None and self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGTERM)
                self.proc.wait(timeout=0.3)
            except (OSError, subprocess.TimeoutExpired):
                try:
                    os.killpg(self.proc.pid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    self.proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass
        self.proc = None

        if self._pty_master is not None:
            try:
                os.close(self._pty_master)
            except OSError:
                pass
            self._pty_master = None

        for sock in [self._con_srv, self._con_upstream, self._tx_sock, *self._con_clients]:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        self._con_srv = None
        self._con_upstream = None
        self._tx_sock = None
        self._con_clients.clear()

        if self._sel is not None:
            try:
                self._sel.close()
            except OSError:
                pass
            self._sel = None

        for _, _, py_sock, _, _ in self._port_entries:
            try:
                py_sock.close()
            except OSError:
                pass
        self._port_entries.clear()

        for t in self._threads:
            if t.is_alive():
                t.join(timeout=1.5)
        self._threads.clear()

        self._set_state("stopped")
