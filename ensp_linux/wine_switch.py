import hashlib
import os
import pty
import re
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
from .net_fabric import (
    NetFabric,
    PortEndpoint,
    alloc_free_tcp_port,
    alloc_free_udp_port,
    release_tcp_port,
    release_udp_port,
    reserve_tcp_port,
)
from .startup_cfg import apply_startup_cfg_over_console, needs_apply

_VRP_PROMPT_RE = re.compile(
    rb"(?:^|[\r\n])\s*(?:<[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}>|\[(?![Vv]\d+[Rr]\d+)[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}\])[ \t]*$"
)


def _is_vrp_ready_prompt(tail: bytes, ready_prompts: tuple[bytes, ...] = ()) -> bool:
    """Return True if a VRP CLI prompt (default or custom sysname) is present."""
    clean = tail.replace(b"\x00", b"")
    if any(p in clean for p in ready_prompts):
        return True
    return _VRP_PROMPT_RE.search(clean) is not None


_WINPCAP_EXPORTS = (
    "PacketAllocatePacket",
    "PacketCloseAdapter",
    "PacketFreePacket",
    "PacketGetAdapterNames",
    "PacketGetDriverVersion",
    "PacketGetNetInfoEx",
    "PacketGetNetType",
    "PacketGetReadEvent",
    "PacketGetStats",
    "PacketGetVersion",
    "PacketInitPacket",
    "PacketOpenAdapter",
    "PacketReceivePacket",
    "PacketSendPacket",
    "PacketSetBpf",
    "PacketSetBuff",
    "PacketSetHwFilter",
    "PacketSetMinToCopy",
    "PacketSetNumWrites",
    "PacketSetReadTimeout",
)

_COPY_FILES = ("flash.dat", "lowmem.dat", "ifdbg.txt", "paf_vrp_53hi.txt")
_COPY_DIRS = ("config",)
_PATCH_SCHEMA_VERSION = "v3"
_FW_PATCH_SCHEMA_VERSION = "fw_v1"
_PREFIX_LOCK = threading.Lock()
_PATCH_LOCK = threading.Lock()

# Relative UDP ports bound by Win32 eNSP binaries as (base + SetWinSockOffset).
# Stepping offsets by 200 guarantees non-overlapping port ranges across all Wine instances.
_WINE_RELATIVE_UDP_PORTS = (
    2753,
    *range(2768, 2775),
    2865,
    2866,
    4000,
    10000,
    *range(10101, 10105),
    10198,
    10199,
)
_WINSOCK_OFFSET_LOCK = threading.Lock()
_RESERVED_WINSOCK_OFFSETS: set[int] = set()

_LINK_KEEPALIVE_POLL = b"\x00\x00\x00\x01"
_LINK_KEEPALIVE_UP = b"\x00\x00\x00\x02"
_LINK_KEEPALIVE_DOWN = b"\x00\x00\x00\x03"
_KEEPALIVE_PACKETS = (_LINK_KEEPALIVE_POLL, _LINK_KEEPALIVE_UP, _LINK_KEEPALIVE_DOWN)


def _udp_port_free(port: int) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def alloc_winsock_offset() -> int:
    """Allocate a non-overlapping SetWinSockOffset (step 200) whose UDP ports are currently free."""
    with _WINSOCK_OFFSET_LOCK:
        for off in range(200, 3800, 200):
            if off in _RESERVED_WINSOCK_OFFSETS:
                continue
            if all(_udp_port_free(base + off) for base in _WINE_RELATIVE_UDP_PORTS):
                _RESERVED_WINSOCK_OFFSETS.add(off)
                return off
    raise RuntimeError("No free SetWinSockOffset range available for Wine VRP instance")


def release_winsock_offset(off: int) -> None:
    """Release a previously reserved SetWinSockOffset."""
    if off <= 0:
        return
    with _WINSOCK_OFFSET_LOCK:
        _RESERVED_WINSOCK_OFFSETS.discard(off)


def alloc_free_tcp_port_range(low: int, high: int) -> int:
    """Allocate a free TCP port inside [low, high], reserved across this process until released."""
    span = high - low + 1
    start = int.from_bytes(os.urandom(2), "little") % span
    for i in range(span):
        port = low + ((start + i) % span)
        if not reserve_tcp_port(port):
            continue
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind(("127.0.0.1", port))
            return port
        except OSError:
            release_tcp_port(port)
        finally:
            sock.close()
    raise RuntimeError(f"No free TCP port in range [{low}, {high}]")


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

    PacketGetVersion returns a pointer to ASCII version string \"4.1.0.2980\" (eNSP_Firewall.exe
    dereferences the returned pointer directly); all other exports return 0 (`xor eax, eax; ret`).
    """
    image_base = 0x10000000
    sec_align = 0x1000
    file_align = 0x200
    text_rva = 0x1000
    rdata_rva = 0x2000
    image_size = 0x3000

    # Build .rdata Export Directory + version string first so PacketGetVersion knows its VA
    dll_name_bytes = b"packet.dll\x00"
    ver_str_bytes = b"4.1.0.2980\x00"
    n_exp = len(_WINPCAP_EXPORTS)
    eat_size = 4 * n_exp
    ept_size = 4 * n_exp
    eot_size = 2 * n_exp
    exp_dir_size = 40

    eat_off = exp_dir_size
    ept_off = eat_off + eat_size
    eot_off = ept_off + ept_size
    strings_off = eot_off + eot_size

    cur = strings_off
    dll_name_rva = rdata_rva + cur
    name_blobs = [dll_name_bytes]
    cur += len(dll_name_bytes)

    ver_str_va = image_base + rdata_rva + cur
    name_blobs.append(ver_str_bytes)
    cur += len(ver_str_bytes)

    ept_entries = []
    for sym in _WINPCAP_EXPORTS:
        ept_entries.append(struct.pack("<I", rdata_rva + cur))
        blob = sym.encode("ascii") + b"\x00"
        name_blobs.append(blob)
        cur += len(blob)
    ept = b"".join(ept_entries)
    eot = b"".join(struct.pack("<H", i) for i in range(n_exp))

    # Build .text stubs per export (PacketGetVersion returns ver_str_va; others return 0)
    ret0_stub = b"\x31\xc0\xc3"
    ret_ver_stub = b"\xb8" + struct.pack("<I", ver_str_va) + b"\xc3"
    text_chunks = []
    eat_entries = []
    text_cur = 0
    for sym in _WINPCAP_EXPORTS:
        eat_entries.append(struct.pack("<I", text_rva + text_cur))
        stub = ret_ver_stub if sym == "PacketGetVersion" else ret0_stub
        text_chunks.append(stub)
        text_cur += len(stub)
    eat = b"".join(eat_entries)
    text_vsize = text_cur
    text_raw = b"".join(text_chunks).ljust(file_align, b"\x00")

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
        text_vsize,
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


def patch_firewall_exe_bytes(raw: bytes, *, is_main: bool = True) -> bytes:
    """Apply Wine compatibility patches to Win32 USG5500 binaries.

    Extends `patch_switch_exe_bytes` with:
    1. Stub out the DWARF SymInitialize wrapper (`xor eax, eax; ret`) so Wine dbghelp does not
       abort on Fedora/Linux ntdll.so DWZ debug info.
    2. On `eNSP_Firewall.exe` (`is_main=True`), fix the `setsockopt(SO_RCVBUF)` `optlen` bug
       that passes `&optlen` (`lea edx`) instead of `optlen` (`mov edx`).
    """
    data = bytearray(patch_switch_exe_bytes(raw))

    sym_pat = b"\xc7\x85\x78\xf9\xff\xff\x80\x06\x00\x00\x68\x78\x06\x00\x00"
    sym_idx = data.find(sym_pat)
    if sym_idx < 0:
        raise ValueError("Cannot locate SymInitialize wrapper in firewall binary")
    pro_pat = b"\x55\x8b\xec\x81\xec\x98\x06\x00\x00"
    pro = data.rfind(pro_pat, max(0, sym_idx - 64), sym_idx)
    if pro < 0:
        raise ValueError("Cannot locate SymInitialize wrapper prologue in firewall binary")
    data[pro : pro + 3] = b"\x31\xc0\xc3"

    if is_main:
        sock_pat = b"\xc7\x85\x48\xfe\xff\xff\x00\x00\x01\x00\xc7\x85\x4c\xfe\xff\xff\x04\x00\x00\x00"
        sock_idx = data.find(sock_pat)
        if sock_idx < 0:
            raise ValueError("Cannot locate setsockopt SO_RCVBUF setup in eNSP_Firewall.exe")
        lea_pat = b"\x8d\x95\x4c\xfe\xff\xff\x52"
        win_end = min(len(data), sock_idx + len(sock_pat) + 64)
        fixed = 0
        pos = sock_idx + len(sock_pat)
        while pos < win_end:
            hit = data.find(lea_pat, pos, win_end)
            if hit < 0:
                break
            data[hit] = 0x8B  # lea edx -> mov edx
            fixed += 1
            pos = hit + len(lea_pat)
        if fixed != 2:
            raise ValueError(f"Expected 2 setsockopt optlen instructions, patched {fixed}")

    return bytes(data)


def ensure_patched_exe(
    src_exe: Path,
    patch_fn: Callable[[bytes], bytes],
    *,
    cache_prefix: str,
    schema: str,
) -> Path:
    """Return a cached Wine-patched copy of a Win32 executable outside the repo tree."""
    st = src_exe.stat()
    with open(src_exe, "rb") as fh:
        head = fh.read(65536)
    digest = hashlib.sha256(
        f"{schema}:{st.st_size}:{st.st_mtime_ns}".encode() + head
    ).hexdigest()[:16]
    cache_dir = wine_cache_dir()
    dst = cache_dir / f"{cache_prefix}_{digest}.exe"
    with _PATCH_LOCK:
        if dst.exists() and dst.stat().st_size == st.st_size:
            return dst
        cache_dir.mkdir(parents=True, exist_ok=True)
        patched = patch_fn(src_exe.read_bytes())
        tmp = cache_dir / f".tmp_{cache_prefix}_{digest}_{os.getpid()}.exe"
        tmp.write_bytes(patched)
        os.replace(tmp, dst)
    return dst


def ensure_patched_switch_exe(src_exe: Path) -> Path:
    """Return cached Wine-patched copy of eNSP_Switch.exe outside the repo tree."""
    return ensure_patched_exe(
        src_exe,
        patch_switch_exe_bytes,
        cache_prefix="eNSP_Switch",
        schema=_PATCH_SCHEMA_VERSION,
    )


def ensure_patched_firewall_exe(src_exe: Path, *, is_main: bool = True) -> Path:
    """Return cached Wine-patched copy of a USG5500 firewall binary outside the repo tree."""
    return ensure_patched_exe(
        src_exe,
        lambda raw: patch_firewall_exe_bytes(raw, is_main=is_main),
        cache_prefix=src_exe.stem,
        schema=_FW_PATCH_SCHEMA_VERSION,
    )


def _sanitize_ident(name: str, fallback: str = "LSW1") -> str:
    clean = "".join(c if (c.isalnum() or c == "_") else "_" for c in name).strip("_")
    return clean or fallback


def _wine_slot_ifaces(model: DeviceModel) -> list[str]:
    """Return the exact 24 interface names mapped to AddEthernet indices 0..23."""
    if model.model == "S3700":
        return [f"Ethernet0/0/{i + 1}" for i in range(22)] + ["GE0/0/1", "GE0/0/2"]
    return [i.name for i in model.interfaces[:24]]


def _symlink_file(link_path: Path, target_path: Path) -> None:
    """Create or update a symlink pointing at `target_path`."""
    resolved = target_path.resolve()
    if link_path.is_symlink():
        if link_path.resolve() != resolved:
            link_path.unlink()
            os.symlink(resolved, link_path)
    elif link_path.exists():
        link_path.unlink()
        os.symlink(resolved, link_path)
    else:
        os.symlink(resolved, link_path)


class _BaseWineVrpRunner:
    """Shared Wine PTY, console TCP proxy, and lifecycle base for Win32 VRP runners."""

    _connect_timeout_fallback: float = 9.0
    _probe_after: float = 12.5
    _ready_prompts: tuple[bytes, ...] = (b"<Huawei>",)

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
        startup_cfg_path: str = "",
        on_state: Callable[[str], None] | None = None,
    ) -> None:
        self.node_id = node_id
        self.node_name = node_name
        self.model = model
        self.exe_path = exe_path
        self.work_dir = work_dir
        self.fabric = fabric
        self.mac = mac
        self._owns_console_port = console_port == 0
        self.console_port = console_port or alloc_free_tcp_port()
        self.startup_cfg_path = startup_cfg_path
        self.on_state = on_state
        self.state = "stopped"
        self._cfg_applying = False

        self.proc: subprocess.Popen | None = None
        self._running = False
        self._pty_master: int | None = None
        self._pty_out = bytearray()
        self._lock = threading.Lock()
        self._internal_con_port = 0
        self._server_port = 0
        self._winsock_offset = 0

        self._tx_sock: socket.socket | None = None
        self._sel: selectors.BaseSelector | None = None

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

    def _bind_console_server(self) -> None:
        """Bind external console proxy socket before process launch so clients do not hit ECONNREFUSED."""
        if self.console_port == 0:
            self.console_port = alloc_free_tcp_port()
            self._owns_console_port = True
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", self.console_port))
        srv.listen(8)
        srv.setblocking(False)
        self._con_srv = srv

    def _launch_wine(self, argv: list[str], prefix: Path) -> subprocess.Popen:
        """Spawn Wine process attached to a PTY master and log stdout/stderr to work_dir/wine.log."""
        master, slave = pty.openpty()
        os.set_blocking(master, False)
        self._pty_master = master
        log_fh = open(self.work_dir / "wine.log", "wb")
        try:
            proc = subprocess.Popen(
                argv,
                cwd=str(self.work_dir),
                env=wine_env(prefix),
                stdin=subprocess.DEVNULL,
                stdout=slave,
                stderr=slave,
                start_new_session=True,
            )
        except Exception:
            log_fh.close()
            os.close(master)
            self._pty_master = None
            raise
        finally:
            os.close(slave)
        self.proc = proc
        self._log_fh = log_fh
        return proc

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

    def _ready_to_connect_console(self, elapsed: float) -> bool:
        with self._lock:
            return b"receive thread" in self._pty_out or (elapsed > self._connect_timeout_fallback)

    def _console_loop(self) -> None:
        import select as _select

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
                except (BlockingIOError, OSError):
                    break
                cli.setblocking(False)
                self._con_clients.append(cli)
                # Replay recent console buffer if VRP already printed prompt/banner
                if self._con_tail:
                    try:
                        cli.sendall(b"".join(self._con_tail))
                    except OSError:
                        self._drop_client(cli)

            # Connect upstream once the Win32 VRP binary finishes console listener setup
            now = time.monotonic()
            if self._con_upstream is None and now - last_up_try >= 0.5:
                if self._ready_to_connect_console(now - boot_t0):
                    last_up_try = now
                    try:
                        up = socket.create_connection(("127.0.0.1", self._internal_con_port), timeout=0.5)
                        up.setblocking(False)
                        self._con_upstream = up
                    except OSError:
                        pass

            # Send initial Enter after VRP finishes startup to reach CLI prompt
            if (
                self._con_upstream is not None
                and self.state == "booting"
                and not self._cfg_applying
                and now - boot_t0 > self._probe_after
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
                    if (
                        self.state == "booting"
                        and not self._cfg_applying
                        and _is_vrp_ready_prompt(tail, self._ready_prompts)
                    ):
                        if self.startup_cfg_path and needs_apply(self.work_dir, self.startup_cfg_path):
                            self._cfg_applying = True

                            def _apply_cfg() -> None:
                                try:
                                    apply_startup_cfg_over_console(
                                        self.console_port,
                                        self.startup_cfg_path,
                                        self.work_dir,
                                        node_name=self.node_name,
                                        stop_check=lambda: not self._running,
                                    )
                                finally:
                                    self._cfg_applying = False
                                    if self._running:
                                        self._set_state("running")

                            threading.Thread(target=_apply_cfg, daemon=True, name=f"wine-cfg-{self.node_id}").start()
                        else:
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

    def _terminate_proc(self) -> None:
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

    def _cleanup_runtime(self, extra_socks: list[socket.socket | None] = ()) -> None:
        if self._pty_master is not None:
            try:
                os.close(self._pty_master)
            except OSError:
                pass
            self._pty_master = None

        for sock in [self._con_srv, self._con_upstream, self._tx_sock, *self._con_clients, *extra_socks]:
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

        for t in self._threads:
            if t.is_alive():
                t.join(timeout=1.5)
        self._threads.clear()
        if self._internal_con_port:
            release_tcp_port(self._internal_con_port)
            self._internal_con_port = 0
        if self._owns_console_port and self.console_port:
            release_tcp_port(self.console_port)
            self.console_port = 0
        if self._server_port:
            release_udp_port(self._server_port)
            self._server_port = 0
        self._set_state("stopped")


class WineSwitchRunner(_BaseWineVrpRunner):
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
        self._port_entries: list[tuple[str, int, socket.socket, PortEndpoint, bool]] = []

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
        _symlink_file(exe_link, patched_exe)

        pkt_dll = self.work_dir / "packet.dll"
        dll_bytes = build_stub_packet_dll()
        if not pkt_dll.exists() or pkt_dll.read_bytes() != dll_bytes:
            pkt_dll.write_bytes(dll_bytes)

        # Preserve flash.dat across restarts so saved configs survive, while keeping initial copy above
        return exe_link

    def _setup_ports_and_hardcfg(self) -> None:
        self._internal_con_port = alloc_free_tcp_port_range(14000, 19999)
        self._winsock_offset = alloc_winsock_offset()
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
            f"SetWinSockOffset {self._winsock_offset}",
            "SetSelfSlot 17 -ChassisId 1 -ChassisType center -SysType S3300",
        ])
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

        mac_dash = self.mac.lower().replace(":", "-")
        self._launch_wine([cmd, str(exe_link), "sim", f"system_mac={mac_dash}"], prefix)

        self._threads = [
            threading.Thread(target=self._pty_loop, args=(self._log_fh,), daemon=True, name=f"wine-pty-{self.node_id}"),
            threading.Thread(target=self._udp_loop, daemon=True, name=f"wine-udp-{self.node_id}"),
            threading.Thread(target=self._console_loop, daemon=True, name=f"wine-con-{self.node_id}"),
        ]
        for t in self._threads:
            t.start()

    def _udp_loop(self) -> None:
        sel = self._sel
        tx = self._tx_sock
        if sel is None or tx is None:
            return
        last_sync = 0.0
        running_since = 0.0
        post_boot_resynced = False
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
            # One-time post-boot DOWN->UP edge pulse on connected ports so ports that missed
            # initial keepalives during concurrent eNSP_Switch.exe startup never stay stuck DOWN.
            if not post_boot_resynced and self.state == "running" and not self._cfg_applying:
                if running_since == 0.0:
                    running_since = now
                elif now - running_since >= 2.0:
                    post_boot_resynced = True
                    connected = [sw_lport for _n, sw_lport, _s, ep, _p in self._port_entries if ep.peer is not None]
                    for sw_lport in connected:
                        try:
                            tx.sendto(_LINK_KEEPALIVE_DOWN, ("127.0.0.1", sw_lport))
                        except OSError:
                            pass
                    if connected:
                        time.sleep(0.25)
                        for sw_lport in connected:
                            try:
                                tx.sendto(_LINK_KEEPALIVE_UP, ("127.0.0.1", sw_lport))
                            except OSError:
                                pass
                    last_sync = time.monotonic()
                    continue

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

    def stop(self) -> None:
        self._running = False
        self._terminate_proc()
        release_winsock_offset(self._winsock_offset)
        self._winsock_offset = 0
        for _, sw_lport, _, _, _ in self._port_entries:
            release_udp_port(sw_lport)
        port_socks = [py_sock for _, _, py_sock, _, _ in self._port_entries]
        self._port_entries.clear()
        self._cleanup_runtime(extra_socks=port_socks)
