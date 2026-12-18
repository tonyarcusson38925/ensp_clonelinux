from .config import load_settings, save_settings

SUPPORTED_LANGS = ("zh", "en")

STRINGS = {
    "zh": {
        "app_title": "eNSP Linux — 非官方 Linux 兼容仿真工作台",
        "ready": "就绪",
        "assets_missing": "尚未初始化资源，请点击“初始化资源”或运行 ./ensp init-assets",
        "assets_ready": "资源已就绪",
        "open": "打开拓扑",
        "save": "保存",
        "save_as": "另存为",
        "import_topo": "导入 .topo",
        "export_topo": "导出 .topo",
        "init_assets": "重新初始化资源",
        "init_assets_tip": "从本地 eNSP 安装包提取基础镜像、图标和示例",
        "start_all": "全部启动",
        "stop_all": "全部停止",
        "delete_sel": "删除选中",
        "delete_node": "删除设备",
        "delete_link": "删除链路",
        "capture": "抓包",
        "devices_palette": "设备面板",
        "connections": "连线",
        "tool_pointer": "指针",
        "tool_copper": "网线",
        "tool_note": "注释",
        "wire_from": "连线",
        "add_note": "添加注释",
        "edit_note": "编辑注释",
        "delete_note": "删除注释",
        "note_dialog_title": "文字注释",
        "tools_menu": "更多",
        "routers": "路由器",
        "switches": "交换机",
        "wlan": "无线 WLAN",
        "security": "防火墙",
        "hosts": "终端与云",
        "open_console": "打开 CLI 终端",
        "start_node": "启动",
        "stop_node": "停止",
        "status_running": "运行中",
        "status_booting": "启动中",
        "status_stopped": "已停止",
        "status_error": "异常",
        "choose_iface": "选择接口",
        "cancel": "取消",
        "connect": "连接",
        "capture_start": "开始抓包",
        "capture_stop": "停止抓包",
        "lang_label": "语言",
        "zoom_reset": "重置视图",
        "examples": "示例拓扑",
        "new_lab": "新建拓扑",
        "hint_wire_pick_src": "网线工具：点击源设备选择接口（右键画布或按 Esc 退出）",
        "hint_wire_pick_dst": "正在连线：{node}:{iface} → 请点击目标设备（右键或按 Esc 取消）",
        "hint_note_tool": "注释工具：点击画布添加文字注释（右键或按 Esc 返回指针）",
        "hint_default": "双击设备打开独立 TTY 窗口 · 右键设备/注释/画布可操作",
    },
    "en": {
        "app_title": "eNSP Linux — Unofficial Network Simulation Workbench",
        "ready": "Ready",
        "assets_missing": "Assets not initialized. Click 'Init Assets' or run ./ensp init-assets",
        "assets_ready": "Assets ready",
        "open": "Open",
        "save": "Save",
        "save_as": "Save As",
        "import_topo": "Import .topo",
        "export_topo": "Export .topo",
        "init_assets": "Re-init Assets",
        "init_assets_tip": "Extract base images, icons, and examples from local eNSP installer",
        "start_all": "Start All",
        "stop_all": "Stop All",
        "delete_sel": "Delete",
        "delete_node": "Delete Device",
        "delete_link": "Delete Link",
        "capture": "Capture",
        "devices_palette": "Devices",
        "connections": "Cables",
        "tool_pointer": "Select",
        "tool_copper": "Copper",
        "tool_note": "Note",
        "wire_from": "Connect Cable",
        "add_note": "Add Note",
        "edit_note": "Edit Note",
        "delete_note": "Delete Note",
        "note_dialog_title": "Text Annotation",
        "tools_menu": "More",
        "routers": "Routers",
        "switches": "Switches",
        "wlan": "WLAN",
        "security": "Firewall",
        "hosts": "Hosts",
        "open_console": "Open CLI Terminal",
        "start_node": "Start",
        "stop_node": "Stop",
        "status_running": "Running",
        "status_booting": "Booting",
        "status_stopped": "Stopped",
        "status_error": "Error",
        "choose_iface": "Select Interface",
        "cancel": "Cancel",
        "connect": "Connect",
        "capture_start": "Start Capture",
        "capture_stop": "Stop Capture",
        "lang_label": "Lang",
        "zoom_reset": "Reset View",
        "examples": "Example Labs",
        "new_lab": "New Lab",
        "hint_wire_pick_src": "Copper cable: click source device to pick a port (Right-click or Esc to exit)",
        "hint_wire_pick_dst": "Wiring: {node}:{iface} → click target device (Right-click or Esc to cancel)",
        "hint_note_tool": "Note tool: click canvas to place annotation (Right-click or Esc to exit)",
        "hint_default": "Double-click device for standalone TTY · Right-click device/note/canvas for actions",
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
