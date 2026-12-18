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


def install_desktop_integration(project_root: Path) -> Path:
    icon_dir = Path.home() / ".local" / "share" / "icons" / "hicolor" / "scalable" / "apps"
    icon_dir.mkdir(parents=True, exist_ok=True)
    icon_path = icon_dir / f"{APP_ID}.svg"
    icon_path.write_text(APP_ICON_SVG, encoding="utf-8")

    apps_dir = Path.home() / ".local" / "share" / "applications"
    apps_dir.mkdir(parents=True, exist_ok=True)
    desktop_path = apps_dir / f"{APP_ID}.desktop"
    exec_bin = project_root / "ensp"
    desktop_path.write_text(
        f"""[Desktop Entry]
Type=Application
Name=eNSP Linux
Name[zh_CN]=eNSP Linux 网络仿真平台
Comment=Native Linux workbench for Huawei eNSP
Exec={exec_bin} gui %f
Icon={APP_ID}
Terminal=false
Categories=Network;Education;Development;
StartupWMClass={APP_ID}
""",
        encoding="utf-8",
    )
    return desktop_path
