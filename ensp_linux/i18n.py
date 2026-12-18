from .config import load_settings, save_settings

SUPPORTED_LANGS = ("zh", "en")

STRINGS = {
    "zh": {
        "app_title": "eNSP Linux — 华为网络仿真平台",
        "ready": "就绪",
        "assets_missing": "尚未初始化资源，请点击“初始化资源”或运行 ./ensp init-assets",
        "assets_ready": "资源已就绪",
        "open": "打开拓扑",
        "save": "保存",
        "save_as": "另存为",
        "import_topo": "导入 .topo",
        "export_topo": "导出 .topo",
        "init_assets": "初始化资源",
        "start_all": "全部启动",
        "stop_all": "全部停止",
        "wire_mode": "连线模式",
        "delete_sel": "删除选中",
        "capture": "抓包",
        "devices_palette": "设备面板",
        "routers": "路由器 (QEMU VRP)",
        "switches": "交换机 (原生 VRP)",
        "wlan": "WLAN (QEMU VRP)",
        "security": "防火墙",
        "hosts": "终端与云",
        "topology_nodes": "设备列表",
        "links": "链路列表",
        "console_tabs": "设备控制台",
        "no_console": "双击画布上的设备或在左侧点击“打开控制台”",
        "open_console": "控制台",
        "start_node": "启动",
        "stop_node": "停止",
        "status_running": "运行中",
        "status_booting": "启动中",
        "status_stopped": "已停止",
        "choose_iface": "选择接口",
        "cancel": "取消",
        "connect": "连接",
        "capture_start": "开始抓包",
        "capture_stop": "停止抓包",
        "lang_label": "语言",
        "zoom_reset": "重置视图",
        "examples": "官方示例拓扑",
        "new_lab": "新建拓扑",
    },
    "en": {
        "app_title": "eNSP Linux — Huawei Network Simulation Workbench",
        "ready": "Ready",
        "assets_missing": "Assets not initialized. Click 'Init Assets' or run ./ensp init-assets",
        "assets_ready": "Assets ready",
        "open": "Open",
        "save": "Save",
        "save_as": "Save As",
        "import_topo": "Import .topo",
        "export_topo": "Export .topo",
        "init_assets": "Init Assets",
        "start_all": "Start All",
        "stop_all": "Stop All",
        "wire_mode": "Wire Mode",
        "delete_sel": "Delete",
        "capture": "Capture",
        "devices_palette": "Devices",
        "routers": "Routers (QEMU VRP)",
        "switches": "Switches (Native VRP)",
        "wlan": "WLAN (QEMU VRP)",
        "security": "Firewalls",
        "hosts": "Hosts & Cloud",
        "topology_nodes": "Nodes",
        "links": "Links",
        "console_tabs": "Device Consoles",
        "no_console": "Double-click a node on canvas or click Console to open CLI",
        "open_console": "Console",
        "start_node": "Start",
        "stop_node": "Stop",
        "status_running": "Running",
        "status_booting": "Booting",
        "status_stopped": "Stopped",
        "choose_iface": "Select Interface",
        "cancel": "Cancel",
        "connect": "Connect",
        "capture_start": "Start Capture",
        "capture_stop": "Stop Capture",
        "lang_label": "Lang",
        "zoom_reset": "Reset View",
        "examples": "Example Labs",
        "new_lab": "New Lab",
    },
}


def get_lang() -> str:
    settings = load_settings()
    lang = settings.get("lang", "zh")
    return lang if lang in SUPPORTED_LANGS else "zh"


def set_lang(lang: str) -> str:
    if lang not in SUPPORTED_LANGS:
        raise ValueError(f"Unsupported language: {lang}")
    save_settings({"lang": lang})
    return lang


def tr(key: str, lang: str | None = None) -> str:
    active = lang if lang in SUPPORTED_LANGS else get_lang()
    return STRINGS[active].get(key, STRINGS["en"].get(key, key))
