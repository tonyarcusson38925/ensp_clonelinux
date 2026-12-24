"""Startup configuration (.cfg / .zip) loader and VRP CLI applier."""

import hashlib
import logging
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path

log = logging.getLogger(__name__)

_MARKER_FILE = ".startup_cfg_applied.sha256"


def load_startup_cfg_bytes(cfg_path: str | Path) -> bytes:
    """Read raw bytes from a startup config file (.cfg or .zip)."""
    return Path(cfg_path).read_bytes()


def load_startup_cfg_text(cfg_path: str | Path) -> str:
    """Read VRP configuration text from a .cfg file or a .zip archive containing vrpcfg.cfg."""
    p = Path(cfg_path)
    if p.suffix.lower() == ".zip":
        with zipfile.ZipFile(p, "r") as zf:
            names = zf.namelist()
            target = next((n for n in names if Path(n).name.lower() == "vrpcfg.cfg"), None)
            if target is None:
                target = next((n for n in names if n.lower().endswith(".cfg")), None)
            if target is None:
                raise ValueError(f"No .cfg file found inside {p}")
            raw = zf.read(target)
    else:
        raw = p.read_bytes()
    return raw.decode("utf-8", errors="replace")


def extract_vrp_commands(cfg_text: str) -> list[str]:
    """Convert Huawei VRP .cfg text into an ordered CLI command sequence.

    Inserts ``return`` + ``system-view`` when returning from an indented sub-view
    (such as ``interface`` or ``ospf``/``area``) back to a top-level command so
    commands never execute in the wrong view or accidentally drop to user view.
    """
    cmds: list[str] = ["system-view"]
    in_subview = False
    for raw_line in cfg_text.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("!"):
            continue
        lower = stripped.lower()
        if lower in ("return", "end"):
            if in_subview or len(cmds) > 1:
                cmds.append("return")
                in_subview = False
            continue
        if lower == "system-view":
            continue
        indented = raw_line[:1] in (" ", "\t")
        if not indented and in_subview:
            cmds.append("return")
            cmds.append("system-view")
            in_subview = False
        cmds.append(stripped)
        if indented:
            in_subview = True
    if cmds[-1] != "return":
        cmds.append("return")
    return cmds


def cfg_sha256(cfg_path: str | Path) -> str:
    return hashlib.sha256(load_startup_cfg_bytes(cfg_path)).hexdigest()


def needs_apply(work_dir: Path, cfg_path: str | Path) -> bool:
    p = Path(cfg_path)
    if not p.is_file():
        return False
    digest = cfg_sha256(p)
    marker = work_dir / _MARKER_FILE
    if marker.exists():
        try:
            if marker.read_text(encoding="utf-8").strip() == digest:
                return False
        except OSError:
            pass
    return True


def mark_applied(work_dir: Path, cfg_path: str | Path) -> None:
    work_dir.mkdir(parents=True, exist_ok=True)
    (work_dir / _MARKER_FILE).write_text(cfg_sha256(cfg_path) + "\n", encoding="utf-8")


def apply_startup_cfg_over_console(
    console_port: int,
    cfg_path: str | Path,
    work_dir: Path,
    *,
    node_name: str = "",
    stop_check=None,
    cmd_delay: float = 0.28,
    timeout: float = 25.0,
) -> bool:
    """Connect to a running VRP console and replay startup config commands once."""
    if not needs_apply(work_dir, cfg_path):
        return False
    p = Path(cfg_path)
    if p.suffix.lower() not in (".cfg", ".zip"):
        return False
    try:
        cfg_text = load_startup_cfg_text(p)
    except (ValueError, zipfile.BadZipFile) as exc:
        log.warning("Skipping unsupported startup config %s: %s", p, exc)
        return False
    cmds = extract_vrp_commands(cfg_text)
    if len(cmds) <= 2:  # only system-view + return
        mark_applied(work_dir, cfg_path)
        return False

    deadline = time.monotonic() + timeout
    sock: socket.socket | None = None
    while time.monotonic() < deadline:
        if stop_check and stop_check():
            return False
        try:
            cand = socket.create_connection(("127.0.0.1", console_port), timeout=3.0)
            cand.settimeout(0.3)
            cand.sendall(b"\r\n")
            time.sleep(0.4)
            buf = bytearray()
            while True:
                try:
                    d = cand.recv(4096)
                    if not d:
                        break
                    buf.extend(d)
                except socket.timeout:
                    break
            txt = buf.decode("utf-8", errors="replace")
            if ">" in txt or "]" in txt:
                sock = cand
                break
            cand.close()
        except OSError:
            pass
        time.sleep(0.5)

    if sock is None:
        log.warning("Timed out waiting for VRP prompt on %s:%d to apply %s", node_name, console_port, cfg_path)
        return False

    try:
        # Ensure we start cleanly from user view before sending system-view
        sock.sendall(b"return\r\n")
        time.sleep(0.25)
        for cmd in cmds:
            if stop_check and stop_check():
                return False
            sock.sendall((cmd + "\r\n").encode("utf-8"))
            time.sleep(cmd_delay)
            while True:
                try:
                    if not sock.recv(4096):
                        break
                except socket.timeout:
                    break
        mark_applied(work_dir, cfg_path)
        log.info("Applied %d startup config commands to %s from %s", len(cmds), node_name, cfg_path)
        return True
    finally:
        try:
            sock.close()
        except OSError:
            pass


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Write bytes atomically via a sibling temporary file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    try:
        tmp.write_bytes(data)
        os.replace(tmp, path)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def encode_flash_efz(raw_bytes: bytes) -> bytes:
    """Encode a raw Win32 eNSP switch/firewall flash.dat into Windows eNSP flash.efz format.

    Format verified byte-exact against official Windows eNSP flash.efz files:
    b"eNSP" followed by 16-byte-aligned non-0xFF chunks separated by 0xFFFFFFFF sentinels
    and skip counts, ending with the trailing count of 0xFF bytes.
    """
    n = len(raw_bytes)
    if n == 0 or n % 16 != 0:
        raise ValueError(f"flash.dat length must be a positive multiple of 16, got {n}")
    ff4k = b"\xff" * 4096
    ff16 = b"\xff" * 16
    out = bytearray(b"eNSP")
    pos = 0
    first_chunk = True
    while pos < n:
        skip_start = pos
        while pos + 4096 <= n and raw_bytes[pos : pos + 4096] == ff4k:
            pos += 4096
        while pos < n and raw_bytes[pos : pos + 16] == ff16:
            pos += 16
        skip = pos - skip_start
        if pos >= n:
            out.extend(struct.pack("<I", skip))
            break
        data_start = pos
        while pos < n and raw_bytes[pos : pos + 16] != ff16:
            pos += 16
        chunk = raw_bytes[data_start:pos]
        if first_chunk:
            out.extend(struct.pack("<II", skip, len(chunk)))
            first_chunk = False
        else:
            out.extend(struct.pack("<III", skip, 0, len(chunk)))
        out.extend(chunk)
        out.extend(struct.pack("<I", 0xFFFFFFFF))
    return bytes(out)


def decode_flash_efz(data: bytes) -> bytes:
    """Decode a Windows eNSP flash.efz sparse image back into raw flash.dat bytes."""
    if len(data) < 8 or data[:4] != b"eNSP":
        raise ValueError("Invalid flash.efz header (expected 'eNSP')")
    pos = 4
    out = bytearray()
    first = True
    while pos + 4 < len(data):
        if first:
            (skip,) = struct.unpack_from("<I", data, pos)
            pos += 4
            first = False
        else:
            skip, zero = struct.unpack_from("<II", data, pos)
            pos += 8
            if zero != 0:
                raise ValueError(f"Unexpected non-zero field in flash.efz at {pos - 4:#x}: {zero:#x}")
        (dlen,) = struct.unpack_from("<I", data, pos)
        pos += 4
        if pos + dlen + 4 > len(data):
            raise ValueError(f"Truncated flash.efz chunk at {pos:#x}")
        out.extend(b"\xff" * skip)
        out.extend(data[pos : pos + dlen])
        pos += dlen
        (sentinel,) = struct.unpack_from("<I", data, pos)
        pos += 4
        if sentinel != 0xFFFFFFFF:
            raise ValueError(f"Missing 0xFFFFFFFF sentinel in flash.efz at {pos - 4:#x}: {sentinel:#x}")
    if pos + 4 != len(data):
        raise ValueError(f"Unexpected trailing bytes in flash.efz: {len(data) - pos}")
    (rem,) = struct.unpack_from("<I", data, pos)
    out.extend(b"\xff" * rem)
    return bytes(out)


def extract_vrpcfg_from_qcow2(qcow2_path: Path) -> bytes | None:
    """Extract saved vrpcfg.zip from an offline QEMU VRP disk.qcow2 using qemu-img and 7z."""
    if not qcow2_path.is_file():
        return None
    qemu_img = shutil.which("qemu-img")
    seven_z = shutil.which("7z")
    if not qemu_img or not seven_z:
        return None
    try:
        with tempfile.TemporaryDirectory(prefix="ensp_vrpcfg_") as tmp:
            tmp_dir = Path(tmp)
            raw_img = tmp_dir / "disk.raw"
            p0_img = tmp_dir / "p0.img"
            subprocess.run(
                [qemu_img, "convert", "-f", "qcow2", "-O", "raw", str(qcow2_path), str(raw_img)],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            with open(p0_img, "wb") as fh:
                subprocess.run(
                    [seven_z, "e", "-so", str(raw_img), "0.img"],
                    stdout=fh,
                    stderr=subprocess.DEVNULL,
                    check=True,
                )
            raw_img.unlink(missing_ok=True)
            listing = subprocess.check_output(
                [seven_z, "l", str(p0_img)],
                stderr=subprocess.DEVNULL,
            ).decode("utf-8", errors="replace")
            target = None
            for cand in ("dev/download/vrpcfg.zip", "dev/upload/vrpcfg.zip"):
                if cand in listing:
                    target = cand
                    break
            if target is None:
                return None
            data = subprocess.check_output(
                [seven_z, "e", "-so", str(p0_img), target],
                stderr=subprocess.DEVNULL,
            )
            if not data:
                return None
            # Sanity-check zip integrity before returning
            tmp_zip = tmp_dir / "vrpcfg.zip"
            tmp_zip.write_bytes(data)
            with zipfile.ZipFile(tmp_zip, "r"):
                pass
            return data
    except Exception as exc:
        log.warning("Failed to extract vrpcfg.zip from %s: %s", qcow2_path, exc)
        return None
