import os
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path
from typing import Callable

from .config import (
    ASSETS_DIR,
    DEFAULT_INSTALLER_CANDIDATES,
    EXAMPLES_DIR,
    ICONS_DIR,
    IMAGES_DIR,
    META_DIR,
    TEMPLATES_DIR,
)

VDI_IMAGES = {
    "AR_Base": "app/vboxserver/AR_Base/AR_Base.vdi",
    "WLAN_AC_Base": "app/vboxserver/WLAN_AC_Base/WLAN_AC_Base.vdi",
    "WLAN_AP_Base": "app/vboxserver/WLAN_AP_Base/WLAN_AP_Base.vdi",
    "WLAN_AD_Base": "app/vboxserver/WLAN_AD_Base/WLAN_AD_Base.vdi",
    "WLAN_SAP_Base": "app/vboxserver/WLAN_SAP_Base/WLAN_SAP_Base.vdi",
}

BUILTIN_SVGS: dict[str, str] = {
    "pc.svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <rect x="8" y="10" width="48" height="34" rx="4" fill="#2d4a6e" stroke="#6ea8fe" stroke-width="2.5"/>
  <rect x="13" y="15" width="38" height="24" rx="2" fill="#0f172a"/>
  <rect x="26" y="44" width="12" height="6" fill="#64748b"/>
  <rect x="18" y="50" width="28" height="4" rx="2" fill="#94a3b8"/>
</svg>""",
    "server.svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <rect x="12" y="8" width="40" height="48" rx="4" fill="#1e293b" stroke="#38bdf8" stroke-width="2.5"/>
  <rect x="17" y="14" width="30" height="8" rx="2" fill="#334155"/>
  <circle cx="22" cy="18" r="2" fill="#22c55e"/>
  <rect x="17" y="27" width="30" height="8" rx="2" fill="#334155"/>
  <circle cx="22" cy="31" r="2" fill="#22c55e"/>
  <rect x="17" y="40" width="30" height="8" rx="2" fill="#334155"/>
  <circle cx="22" cy="44" r="2" fill="#38bdf8"/>
</svg>""",
    "hub.svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <rect x="8" y="20" width="48" height="24" rx="4" fill="#334155" stroke="#94a3b8" stroke-width="2.5"/>
  <path d="M18 32 H46 M38 26 L46 32 L38 38 M26 26 L18 32 L26 38" fill="none" stroke="#e2e8f0" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>
</svg>""",
    "cloud.svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <path d="M20 46 H46 A10 10 0 0 0 48 26.5 A14 14 0 0 0 21 22 A11 11 0 0 0 20 46 Z" fill="#1e3a5f" stroke="#60a5fa" stroke-width="2.5" stroke-linejoin="round"/>
</svg>""",
}


def find_installer(explicit: str | Path | None = None) -> Path | None:
    if explicit is not None:
        p = Path(explicit).expanduser()
        return p if p.exists() else None
    for cand in DEFAULT_INSTALLER_CANDIDATES:
        if cand.exists():
            return cand
    return None


def assets_ready() -> bool:
    return (IMAGES_DIR / "AR_Base.qcow2").exists()


def _write_builtin_svgs() -> None:
    ICONS_DIR.mkdir(parents=True, exist_ok=True)
    for fname, body in BUILTIN_SVGS.items():
        (ICONS_DIR / fname).write_text(body, encoding="utf-8")


def _extract_exe_from_zip(zip_path: Path, dest_dir: Path) -> Path:
    with zipfile.ZipFile(zip_path, "r") as zf:
        exe_members = [m for m in zf.namelist() if m.lower().endswith(".exe")]
        if not exe_members:
            raise RuntimeError(f"No .exe installer found inside {zip_path}")
        member = exe_members[0]
        target = dest_dir / Path(member).name
        with zf.open(member) as src, open(target, "wb") as dst:
            shutil.copyfileobj(src, dst)
        return target


def init_assets(
    installer_path: str | Path | None = None,
    *,
    force: bool = False,
    log: Callable[[str], None] = print,
) -> dict[str, str]:
    """Extract eNSP base VDI images, convert to qcow2, and copy icons/templates/examples."""
    for tool in ("innoextract", "qemu-img"):
        if not shutil.which(tool):
            raise RuntimeError(f"Missing required host tool: {tool}")

    src = find_installer(installer_path)
    if src is None:
        searched = ", ".join(str(p) for p in DEFAULT_INSTALLER_CANDIDATES)
        raise FileNotFoundError(
            f"eNSP installer not found. Checked: {searched}. Pass --installer <path>."
        )

    for d in (ASSETS_DIR, IMAGES_DIR, ICONS_DIR, TEMPLATES_DIR, EXAMPLES_DIR, META_DIR):
        d.mkdir(parents=True, exist_ok=True)

    _write_builtin_svgs()

    with tempfile.TemporaryDirectory(prefix="ensp_extract_") as tmp_str:
        tmp = Path(tmp_str)
        if src.suffix.lower() == ".zip":
            log(f"Extracting Setup.exe from {src.name}...")
            exe_path = _extract_exe_from_zip(src, tmp)
        else:
            exe_path = src

        extract_dir = tmp / "inno"
        extract_dir.mkdir(parents=True, exist_ok=True)

        log("Running innoextract for base VDI images, templates, icons, and examples...")
        cmd = [
            "innoextract",
            "--silent",
            "--exclude-temp",
            "-I", "app/vboxserver/AR_Base/AR_Base.vdi",
            "-I", "app/vboxserver/WLAN_AC_Base/WLAN_AC_Base.vdi",
            "-I", "app/vboxserver/WLAN_AP_Base/WLAN_AP_Base.vdi",
            "-I", "app/vboxserver/WLAN_AD_Base/WLAN_AD_Base.vdi",
            "-I", "app/vboxserver/WLAN_SAP_Base/WLAN_SAP_Base.vdi",
            "-I", "app/consoleserver/resource",
            "-I", "app/res/Device",
            "-I", "app/examples",
            "-I", "app/cfg",
            "-I", "app/vboxserver/devices/LSW/s3700",
            "-I", "app/vboxserver/devices/LSW/s5700",
            "-I", "app/vboxserver/devices/FW/USG5500",
            "-d", str(extract_dir),
            str(exe_path),
        ]
        subprocess.run(cmd, check=True)

        converted: dict[str, str] = {}
        for name, rel_vdi in VDI_IMAGES.items():
            qcow_path = IMAGES_DIR / f"{name}.qcow2"
            if qcow_path.exists() and not force:
                converted[name] = str(qcow_path)
                continue
            vdi_path = extract_dir / rel_vdi
            if not vdi_path.exists():
                # Some archives place it under backup folders
                matches = list(extract_dir.rglob(f"{name}.vdi"))
                if not matches:
                    log(f"Warning: {name}.vdi not found in installer, skipping.")
                    continue
                vdi_path = matches[0]
            log(f"Converting {name}.vdi -> {qcow_path.name}...")
            subprocess.run(
                ["qemu-img", "convert", "-f", "vdi", "-O", "qcow2", str(vdi_path), str(qcow_path)],
                check=True,
            )
            converted[name] = str(qcow_path)

        res_src = extract_dir / "app" / "consoleserver" / "resource"
        if res_src.exists():
            for cfg in res_src.glob("*.cfg"):
                shutil.copy2(cfg, TEMPLATES_DIR / cfg.name)

        dev_icons = extract_dir / "app" / "res" / "Device"
        if dev_icons.exists():
            for img in dev_icons.iterdir():
                if img.is_file() and img.suffix.lower() in (".png", ".ico"):
                    shutil.copy2(img, ICONS_DIR / img.name)

        ex_src = extract_dir / "app" / "examples"
        if ex_src.exists():
            if EXAMPLES_DIR.exists():
                shutil.rmtree(EXAMPLES_DIR)
            shutil.copytree(ex_src, EXAMPLES_DIR)

        devices_src = extract_dir / "app" / "vboxserver" / "devices"
        wine_specs = (
            ("LSW/s3700", "eNSP_Switch.exe"),
            ("LSW/s5700", "eNSP_Switch.exe"),
            ("FW/USG5500", "eNSP_Firewall.exe"),
        )
        for rel_dir, exe_name in wine_specs:
            src_dev = devices_src / rel_dir
            dst_dev = ASSETS_DIR / "wine_bins" / rel_dir
            if src_dev.exists() and (force or not (dst_dev / exe_name).exists()):
                if dst_dev.exists():
                    shutil.rmtree(dst_dev)
                dst_dev.parent.mkdir(parents=True, exist_ok=True)
                shutil.copytree(src_dev, dst_dev)
                log(f"Synced Win32 Wine assets: {rel_dir}")

        (META_DIR / "manifest.txt").write_text(
            f"source={src}\nimages={','.join(sorted(converted.keys()))}\n",
            encoding="utf-8",
        )
        log("Asset initialization complete.")
        return converted
