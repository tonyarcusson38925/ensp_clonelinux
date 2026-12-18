import json
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
ASSETS_DIR = Path(os.environ.get("ENSP_ASSETS_DIR", str(BASE_DIR / "assets")))
IMAGES_DIR = ASSETS_DIR / "images"
ICONS_DIR = ASSETS_DIR / "icons"
TEMPLATES_DIR = ASSETS_DIR / "templates"
EXAMPLES_DIR = ASSETS_DIR / "examples"
META_DIR = ASSETS_DIR / "meta"

PROJECTS_DIR = Path(os.environ.get("ENSP_PROJECTS_DIR", str(BASE_DIR / "projects")))
RUNTIME_DIR = Path(os.environ.get("ENSP_RUNTIME_DIR", str(BASE_DIR / "runtime")))

USER_CONFIG_DIR = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "ensp-linux"
USER_SETTINGS_PATH = USER_CONFIG_DIR / "settings.json"

DEFAULT_UDP_BASE = 32000
DEFAULT_CONSOLE_BASE = 41000
DEFAULT_CONTROL_BASE = 43000
DEFAULT_FTP_BASE = 45000

DEFAULT_INSTALLER_CANDIDATES = [
    BASE_DIR / "eNSP_V1_emuapps.com.zip",
    BASE_DIR / "eNSP V100R003C00SPC200T Setup.exe",
    Path.home() / "下载" / "eNSP_V1_emuapps.com.zip",
    Path.home() / "Downloads" / "eNSP_V1_emuapps.com.zip",
    Path.home() / "下载" / "eNSP V100R003C00SPC200T Setup.exe",
    Path.home() / "Downloads" / "eNSP V100R003C00SPC200T Setup.exe",
]


def load_settings() -> dict:
    try:
        if USER_SETTINGS_PATH.exists():
            data = json.loads(USER_SETTINGS_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {}


def save_settings(updates: dict) -> dict:
    data = load_settings()
    data.update(updates)
    USER_CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    USER_SETTINGS_PATH.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    return data
