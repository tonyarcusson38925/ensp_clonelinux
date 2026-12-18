import os
import shutil
import subprocess
from pathlib import Path

APP_ID = "com.ensp.linux"

APP_ICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0f294a"/>
      <stop offset="100%" stop-color="#1e4d8c"/>
    </linearGradient>
    <linearGradient id="accent" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#ef4444"/>
      <stop offset="100%" stop-color="#f97316"/>
    </linearGradient>
  </defs>
  <rect x="6" y="6" width="116" height="116" rx="26" fill="url(#bg)" stroke="#38bdf8" stroke-width="3"/>
  <circle cx="64" cy="40" r="14" fill="url(#accent)" stroke="#ffffff" stroke-width="3"/>
  <circle cx="34" cy="88" r="12" fill="#22c55e" stroke="#ffffff" stroke-width="3"/>
  <circle cx="94" cy="88" r="12" fill="#38bdf8" stroke="#ffffff" stroke-width="3"/>
  <path d="M55 51 L41 78 M73 51 L87 78 M46 88 H82" stroke="#e2e8f0" stroke-width="4" stroke-linecap="round"/>
  <text x="64" y="114" text-anchor="middle" font-family="sans-serif" font-weight="bold" font-size="14" fill="#e2e8f0">eNSP</text>
</svg>
"""


def _find_user_desktop_dir() -> Path | None:
    xdg = shutil.which("xdg-user-dir")
    if xdg:
        try:
            out = subprocess.check_output([xdg, "DESKTOP"], text=True, timeout=2.0).strip()
            if out and Path(out).is_dir() and Path(out) != Path.home():
                return Path(out)
        except Exception:
            pass
    for name in ("Desktop", "桌面"):
        cand = Path.home() / name
        if cand.is_dir():
            return cand
    return None


def install_desktop_integration(project_root: Path) -> Path:
    root = project_root.resolve()
    icon_dir = Path.home() / ".local" / "share" / "icons" / "hicolor" / "scalable" / "apps"
    icon_dir.mkdir(parents=True, exist_ok=True)
    icon_path = icon_dir / f"{APP_ID}.svg"
    icon_path.write_text(APP_ICON_SVG, encoding="utf-8")

    local_bin = Path.home() / ".local" / "bin"
    local_bin.mkdir(parents=True, exist_ok=True)
    bin_link = local_bin / "ensp"
    exec_bin = root / "ensp"
    if bin_link.is_symlink() or bin_link.exists():
        if bin_link.resolve() != exec_bin:
            bin_link.unlink()
            os.symlink(exec_bin, bin_link)
    else:
        os.symlink(exec_bin, bin_link)

    entry = f"""[Desktop Entry]
Type=Application
Name=eNSP Linux
Name[zh_CN]=eNSP Linux 网络仿真平台
Comment=Native Linux workbench for Huawei eNSP
Exec="{exec_bin}" gui %f
Path={root}
Icon={APP_ID}
Terminal=false
Categories=Network;Education;Development;
StartupWMClass={APP_ID}
"""

    apps_dir = Path.home() / ".local" / "share" / "applications"
    apps_dir.mkdir(parents=True, exist_ok=True)
    desktop_path = apps_dir / f"{APP_ID}.desktop"
    desktop_path.write_text(entry, encoding="utf-8")
    os.chmod(desktop_path, 0o755)

    desk_dir = _find_user_desktop_dir()
    if desk_dir is not None:
        desk_file = desk_dir / f"{APP_ID}.desktop"
        desk_file.write_text(entry, encoding="utf-8")
        os.chmod(desk_file, 0o755)
        gio = shutil.which("gio")
        if gio:
            subprocess.run(
                [gio, "set", str(desk_file), "metadata::trusted", "true"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )

    udd = shutil.which("update-desktop-database")
    if udd:
        subprocess.run([udd, str(apps_dir)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    gtk_ic = shutil.which("gtk-update-icon-cache")
    if gtk_ic:
        subprocess.run(
            [gtk_ic, "-f", "-t", str(Path.home() / ".local" / "share" / "icons" / "hicolor")],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )

    return desktop_path
