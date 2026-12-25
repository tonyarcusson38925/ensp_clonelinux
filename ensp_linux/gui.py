"""GTK4 + Cairo + Vte 3.91 visual topology workbench for eNSP Linux."""

import logging
import math
import sys
import threading
import time
from pathlib import Path

log = logging.getLogger(__name__)

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("PangoCairo", "1.0")
gi.require_version("Rsvg", "2.0")
gi.require_version("Vte", "3.91")

from gi.repository import Gdk, GdkPixbuf, Gio, GLib, GObject, Gtk, Pango, PangoCairo, Rsvg, Vte  # noqa: E402

from .app_icon import APP_ID
from .assets import assets_ready, init_assets
from .config import BASE_DIR, EXAMPLES_DIR, ICONS_DIR, PROJECTS_DIR
from .hosts import NativeHost
from .i18n import get_lang, set_lang, tr
from .models import DEVICE_MODELS, resolve_interface
from .topology import LinkConfig, NodeConfig, TextNote, Topology
from .vm import LabManager


PALETTE_GROUPS = [
    ("routers", ["AR1220", "AR2220", "AR2240", "AR3260"]),
    ("switches", ["S3700", "S5700"]),
    ("wlan", ["AC6005", "AC6605", "AP2030DN", "AP6050DN", "AP7050DE", "AD9430DN"]),
    ("security", ["USG5500"]),
    ("hosts", ["PC", "Server", "Hub", "Cloud"]),
]

_TILE_CSS = """
button.device-tile {
    border-radius: 8px;
    padding: 4px 2px;
    min-width: 58px;
    min-height: 56px;
}
.device-tile-label {
    font-size: 10px;
}
togglebutton.tool-tile {
    border-radius: 8px;
    padding: 5px 2px;
    min-width: 60px;
    min-height: 46px;
}
.menu-header {
    font-weight: bold;
    opacity: 0.8;
    padding: 4px 8px;
}
button.example-item {
    border-radius: 6px;
    padding: 5px 8px;
}
.cfg-error {
    color: #f87171;
}
.cfg-ok {
    color: #4ade80;
}
.cfg-muted {
    opacity: 0.72;
    font-size: 12px;
}
textview.cfg-console,
textview.cfg-console text {
    background-color: #0b1220;
    color: #e2e8f0;
    font-family: monospace;
    font-size: 12px;
}
"""


class IconCache:
    """Loads extracted PNG / SVG device icons into Cairo-renderable objects."""

    def __init__(self) -> None:
        self._pixbufs: dict[tuple[str, int], GdkPixbuf.Pixbuf] = {}
        self._svgs: dict[str, Rsvg.Handle] = {}

    def make_image(self, icon_file: str, size: int = 30) -> Gtk.Image:
        path = ICONS_DIR / icon_file
        if path.exists():
            img = Gtk.Image.new_from_file(str(path))
            img.set_pixel_size(size)
            return img
        img = Gtk.Image.new_from_icon_name("network-workgroup-symbolic")
        img.set_pixel_size(size)
        return img

    def draw_icon(self, cr, icon_file: str, cx: float, cy: float, size: float = 48.0) -> bool:
        path = ICONS_DIR / icon_file
        if not path.exists():
            return False
        if path.suffix.lower() == ".svg":
            handle = self._svgs.get(icon_file)
            if handle is None:
                try:
                    handle = Rsvg.Handle.new_from_file(str(path))
                    self._svgs[icon_file] = handle
                except Exception:
                    return False
            vp = Rsvg.Rectangle()
            vp.x = cx - size / 2
            vp.y = cy - size / 2
            vp.width = size
            vp.height = size
            handle.render_document(cr, vp)
            return True

        key = (icon_file, int(size))
        pb = self._pixbufs.get(key)
        if pb is None:
            try:
                pb = GdkPixbuf.Pixbuf.new_from_file_at_scale(str(path), int(size), int(size), True)
                self._pixbufs[key] = pb
            except Exception:
                return False
        w = pb.get_width()
        h = pb.get_height()
        Gdk.cairo_set_source_pixbuf(cr, pb, cx - w / 2, cy - h / 2)
        cr.paint()
        return True


class ConsoleTab(Gtk.Box):
    """VTE 3.91 terminal connected to a node's TCP console port."""

    def __init__(self, node_id: str, node_name: str, port: int) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.node_id = node_id
        self.node_name = node_name
        self.port = port

        self.term = Vte.Terminal.new()
        self.term.set_hexpand(True)
        self.term.set_vexpand(True)
        self.term.set_scrollback_lines(5000)
        # VRP serial/telnet consoles expect ASCII BS (0x08), whereas Linux VTE defaults to DEL (0x7f).
        self.term.set_backspace_binding(Vte.EraseBinding.ASCII_BACKSPACE)
        self.term.set_delete_binding(Vte.EraseBinding.ASCII_DELETE)
        font = Pango.FontDescription.from_string("Monospace 10")
        self.term.set_font(font)

        bg = Gdk.RGBA()
        bg.parse("#0b1220")
        fg = Gdk.RGBA()
        fg.parse("#e2e8f0")
        self.term.set_colors(fg, bg, None)

        self.append(self.term)
        self.connect_port(port)

    def connect_port(self, port: int) -> None:
        self.port = port
        argv = [
            sys.executable,
            "-m",
            "ensp_linux.console_bridge",
            "127.0.0.1",
            str(port),
            self.node_name,
        ]
        self.term.spawn_async(
            Vte.PtyFlags.DEFAULT,
            str(BASE_DIR),
            argv,
            None,
            GLib.SpawnFlags.DEFAULT,
            None,
            None,
            -1,
            None,
            None,
        )


class ConsoleWindow(Gtk.Window):
    """Independent TTY terminal window for a single simulated device."""

    def __init__(self, parent: Gtk.Window, node_id: str, node_name: str, model_name: str, port: int) -> None:
        super().__init__(
            title=f"{node_name} ({model_name}) - CLI",
            application=parent.get_application(),
        )
        self.set_default_size(800, 500)
        self.node_id = node_id
        self.console = ConsoleTab(node_id, node_name, port)
        self.set_child(self.console)


class HostConfigDialog(Gtk.Window):
    """Graphical IPv4, MAC, hostname, and diagnostic configuration dialog for PC / Server nodes."""

    def __init__(self, parent: "EnspWindow", node_id: str) -> None:
        self.win = parent
        self.node_id = node_id
        self._closed = False
        self._ping_busy = False
        node = parent.topo.resolve_node(node_id)
        super().__init__(
            title=parent._tr("host_cfg_title").format(name=node.name, model=node.model),
            application=parent.get_application(),
        )
        self.set_default_size(640, 560)
        self.connect("close-request", self._on_close)

        key_ctrl = Gtk.EventControllerKey.new()
        key_ctrl.connect("key-pressed", self._on_key_pressed)
        self.add_controller(key_ctrl)

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        root.set_margin_top(12)
        root.set_margin_bottom(12)
        root.set_margin_start(14)
        root.set_margin_end(14)
        self.set_child(root)

        # Header summary (icon + name/model + link info + start/stop toggle)
        hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        hdr.append(parent.icons.make_image(node.model_def().icon_file, size=34))
        info_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2, hexpand=True)
        self.lbl_title = Gtk.Label(label=f"{node.name} ({node.model})", xalign=0.0)
        self.lbl_title.add_css_class("title-4")
        self.lbl_meta = Gtk.Label(xalign=0.0)
        self.lbl_meta.add_css_class("cfg-muted")
        info_col.append(self.lbl_title)
        info_col.append(self.lbl_meta)
        hdr.append(info_col)

        self.btn_power = Gtk.Button()
        self.btn_power.connect("clicked", lambda _b: self._toggle_power())
        hdr.append(self.btn_power)
        root.append(hdr)

        notebook = Gtk.Notebook()
        notebook.set_vexpand(True)
        root.append(notebook)

        # Tab 1: Basic Config
        basic_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        basic_box.set_margin_top(12)
        basic_box.set_margin_bottom(8)
        basic_box.set_margin_start(10)
        basic_box.set_margin_end(10)

        grid = Gtk.Grid(column_spacing=12, row_spacing=10)
        grid.set_hexpand(True)

        cfg = parent.manager.get_host_config(node_id)
        self._form_labels: list[tuple[str, Gtk.Label]] = []

        def _row(row_idx: int, label_key: str, value: str, placeholder: str = "") -> Gtk.Entry:
            lbl = Gtk.Label(label=parent._tr(label_key), xalign=1.0)
            lbl.set_size_request(110, -1)
            self._form_labels.append((label_key, lbl))
            entry = Gtk.Entry()
            entry.set_hexpand(True)
            entry.set_text(value)
            if placeholder:
                entry.set_placeholder_text(placeholder)
            entry.connect("activate", lambda _e: self.apply_changes())
            grid.attach(lbl, 0, row_idx, 1, 1)
            grid.attach(entry, 1, row_idx, 1, 1)
            return entry

        self.entry_name = _row(0, "host_name", cfg["name"], "PC1")

        # IPv4 mode selector (Static / DHCP)
        self._lbl_ip_mode = Gtk.Label(label=parent._tr("ip_mode"), xalign=1.0)
        self._lbl_ip_mode.set_size_request(110, -1)
        self._form_labels.append(("ip_mode", self._lbl_ip_mode))
        mode_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        self.radio_static = Gtk.CheckButton(label=parent._tr("mode_static"))
        self.radio_dhcp = Gtk.CheckButton(label=parent._tr("mode_dhcp"))
        self.radio_dhcp.set_group(self.radio_static)
        is_dhcp = cfg.get("ip_mode", "static") == "dhcp"
        self.radio_dhcp.set_active(is_dhcp)
        self.radio_static.set_active(not is_dhcp)
        self.radio_static.connect("toggled", lambda _b: self._sync_mode_sensitivity())
        self.radio_dhcp.connect("toggled", lambda _b: self._sync_mode_sensitivity())
        self.btn_dhcp_renew = Gtk.Button(label=parent._tr("dhcp_renew"))
        self.btn_dhcp_renew.connect("clicked", lambda _b: self._run_dhcp_action("renew"))
        self.btn_dhcp_release = Gtk.Button(label=parent._tr("dhcp_release"))
        self.btn_dhcp_release.connect("clicked", lambda _b: self._run_dhcp_action("release"))
        mode_box.append(self.radio_static)
        mode_box.append(self.radio_dhcp)
        mode_box.append(Gtk.Box(hexpand=True))
        mode_box.append(self.btn_dhcp_renew)
        mode_box.append(self.btn_dhcp_release)
        grid.attach(self._lbl_ip_mode, 0, 1, 1, 1)
        grid.attach(mode_box, 1, 1, 1, 1)

        self.entry_ip = _row(2, "ip_address", cfg["ip"], "192.168.1.10")
        self.entry_mask = _row(3, "subnet_mask", cfg["mask"] or "255.255.255.0", "255.255.255.0")
        self.entry_gw = _row(4, "default_gateway", cfg["gateway"], "192.168.1.1")
        self.entry_dns = _row(5, "dns_server", cfg.get("dns", ""), "8.8.8.8")
        self.entry_ipv6 = _row(6, "ipv6_address", cfg.get("ipv6", ""), "2001:db8::10")
        self.entry_ipv6_pfx = _row(7, "ipv6_prefix", str(cfg.get("ipv6_prefix", 64) or 64), "64")
        self.entry_ipv6_gw = _row(8, "ipv6_gateway", cfg.get("ipv6_gateway", ""), "2001:db8::1")
        self.entry_mac = _row(9, "mac_address", cfg["mac"], "00:e0:fc:aa:00:01")
        basic_box.append(grid)

        self.lbl_dhcp_info = Gtk.Label(xalign=0.0)
        self.lbl_dhcp_info.add_css_class("cfg-muted")
        self.lbl_dhcp_info.set_wrap(True)
        basic_box.append(self.lbl_dhcp_info)
        self._dhcp_busy = False
        self._refresh_dhcp_info(cfg)

        self.feedback_label = Gtk.Label(xalign=0.0)
        self.feedback_label.set_wrap(True)
        basic_box.append(self.feedback_label)

        spacer = Gtk.Box(vexpand=True)
        basic_box.append(spacer)

        actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.btn_cli = Gtk.Button(label=parent._tr("open_console"))
        self.btn_cli.connect("clicked", lambda _b: self.win._open_console_for(self.node_id))
        self.btn_clear = Gtk.Button(label=parent._tr("clear_ip"))
        self.btn_clear.connect("clicked", lambda _b: self._clear_ip_fields())

        self.btn_cancel = Gtk.Button(label=parent._tr("cancel"))
        self.btn_cancel.connect("clicked", lambda _b: self.close())
        self.btn_apply = Gtk.Button(label=parent._tr("apply"))
        self.btn_apply.add_css_class("suggested-action")
        self.btn_apply.connect("clicked", lambda _b: self.apply_changes())

        actions.append(self.btn_cli)
        actions.append(self.btn_clear)
        actions.append(Gtk.Box(hexpand=True))
        actions.append(self.btn_cancel)
        actions.append(self.btn_apply)
        basic_box.append(actions)
        self._sync_mode_sensitivity()

        self._lbl_tab_basic = Gtk.Label(label=parent._tr("tab_basic_cfg"))
        notebook.append_page(basic_box, self._lbl_tab_basic)

        # Tab 2: Tools & Ping
        tools_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        tools_box.set_margin_top(10)
        tools_box.set_margin_bottom(8)
        tools_box.set_margin_start(10)
        tools_box.set_margin_end(10)

        ping_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        self._lbl_ping_target = Gtk.Label(label=parent._tr("ping_target"))
        ping_row.append(self._lbl_ping_target)
        self.entry_ping_ip = Gtk.Entry()
        self.entry_ping_ip.set_hexpand(True)
        self.entry_ping_ip.set_placeholder_text("192.168.1.1")
        if cfg["gateway"]:
            self.entry_ping_ip.set_text(cfg["gateway"])
        self.entry_ping_ip.connect("activate", lambda _e: self._run_ping())
        ping_row.append(self.entry_ping_ip)

        self._lbl_ping_count = Gtk.Label(label=parent._tr("ping_count"))
        ping_row.append(self._lbl_ping_count)
        self.spin_ping_count = Gtk.SpinButton.new_with_range(1, 10, 1)
        self.spin_ping_count.set_value(4)
        ping_row.append(self.spin_ping_count)

        self.btn_ping = Gtk.Button(label=parent._tr("ping_btn"))
        self.btn_ping.add_css_class("suggested-action")
        self.btn_ping.connect("clicked", lambda _b: self._run_ping())
        ping_row.append(self.btn_ping)

        self.btn_tracert = Gtk.Button(label=parent._tr("tracert_btn"))
        self.btn_tracert.connect("clicked", lambda _b: self._run_tracert())
        ping_row.append(self.btn_tracert)
        tools_box.append(ping_row)

        quick_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        b_ipcfg = Gtk.Button(label="ipconfig")
        b_ipcfg.connect("clicked", lambda _b: self._run_quick_cmd("ipconfig"))
        b_renew = Gtk.Button(label="ipconfig /renew")
        b_renew.connect("clicked", lambda _b: self._run_dhcp_action("renew", to_console=True))
        b_rel = Gtk.Button(label="ipconfig /release")
        b_rel.connect("clicked", lambda _b: self._run_dhcp_action("release", to_console=True))
        b_arp = Gtk.Button(label="arp")
        b_arp.connect("clicked", lambda _b: self._run_quick_cmd("arp"))
        self.btn_tty = Gtk.Button(label=parent._tr("open_console"))
        self.btn_tty.connect("clicked", lambda _b: self.win._open_console_for(self.node_id))
        quick_row.append(b_ipcfg)
        quick_row.append(b_renew)
        quick_row.append(b_rel)
        quick_row.append(b_arp)
        quick_row.append(Gtk.Box(hexpand=True))
        quick_row.append(self.btn_tty)
        tools_box.append(quick_row)

        self.output_view = Gtk.TextView()
        self.output_view.set_editable(False)
        self.output_view.set_cursor_visible(False)
        self.output_view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        self.output_view.set_left_margin(8)
        self.output_view.set_right_margin(8)
        self.output_view.set_top_margin(6)
        self.output_view.set_bottom_margin(6)
        self.output_view.add_css_class("cfg-console")
        self.output_buf = self.output_view.get_buffer()

        out_scroll = Gtk.ScrolledWindow()
        out_scroll.set_vexpand(True)
        out_scroll.set_child(self.output_view)
        tools_box.append(out_scroll)

        self._lbl_tab_tools = Gtk.Label(label=parent._tr("tab_cli_tools"))
        notebook.append_page(tools_box, self._lbl_tab_tools)

        self._is_server = node.model_def().backend == "native_server"
        self._svc_tab_labels: list[tuple[str, Gtk.Label]] = []
        if self._is_server:
            self._build_server_service_tabs(notebook)
        else:
            self._build_client_service_tabs(notebook)
        self.refresh_status()

    def _host_ftp_dir(self) -> Path:
        d = self.win.lab_dir / "nodes" / self.node_id / "ftp"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _build_client_service_tabs(self, notebook: Gtk.Notebook) -> None:
        p = self.win
        # Tab 3: HttpClient (matches Windows eNSP eNSP_PCClient HttpClient tab)
        hc_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        for m in ("top", "bottom", "start", "end"):
            getattr(hc_box, f"set_margin_{m}")(10)
        url_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        lbl_url = Gtk.Label(label=p._tr("lbl_url"))
        self._form_labels.append(("lbl_url", lbl_url))
        self.entry_http_url = Gtk.Entry()
        self.entry_http_url.set_hexpand(True)
        self.entry_http_url.set_placeholder_text("http://192.168.50.100/")
        self.btn_http_fetch = Gtk.Button(label=p._tr("btn_fetch"))
        self.btn_http_fetch.add_css_class("suggested-action")
        self.btn_http_save = Gtk.Button(label=p._tr("save"))
        self.btn_http_fetch.connect("clicked", lambda _b: self._on_http_fetch())
        self.entry_http_url.connect("activate", lambda _e: self._on_http_fetch())
        self.btn_http_save.connect("clicked", lambda _b: self._on_http_save())
        url_row.append(lbl_url)
        url_row.append(self.entry_http_url)
        url_row.append(self.btn_http_fetch)
        url_row.append(self.btn_http_save)
        hc_box.append(url_row)

        self.http_view = Gtk.TextView()
        self.http_view.set_editable(False)
        self.http_view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        self.http_view.add_css_class("cfg-console")
        self.http_buf = self.http_view.get_buffer()
        hc_scroll = Gtk.ScrolledWindow(vexpand=True)
        hc_scroll.set_child(self.http_view)
        hc_box.append(hc_scroll)
        lbl_hc = Gtk.Label(label=p._tr("tab_httpclient"))
        self._svc_tab_labels.append(("tab_httpclient", lbl_hc))
        notebook.append_page(hc_box, lbl_hc)

        # Tab 4: FtpClient (matches Windows eNSP eNSP_PCClient FtpClient tab)
        fc_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        for m in ("top", "bottom", "start", "end"):
            getattr(fc_box, f"set_margin_{m}")(10)
        cfg_grid = Gtk.Grid(column_spacing=8, row_spacing=6)
        self.entry_ftp_host = Gtk.Entry(placeholder_text="192.168.50.100", hexpand=True)
        self.entry_ftp_port = Gtk.Entry(text="21")
        self.entry_ftp_port.set_width_chars(6)
        self.entry_ftp_user = Gtk.Entry(text="anonymous", hexpand=True)
        self.entry_ftp_pass = Gtk.Entry(text="ensp@", visibility=False, hexpand=True)
        for col, (k, w) in enumerate((
            ("lbl_server_addr", self.entry_ftp_host),
            ("lbl_port", self.entry_ftp_port),
        )):
            lb = Gtk.Label(label=p._tr(k), xalign=1.0)
            self._form_labels.append((k, lb))
            cfg_grid.attach(lb, col * 2, 0, 1, 1)
            cfg_grid.attach(w, col * 2 + 1, 0, 1, 1)
        for col, (k, w) in enumerate((
            ("lbl_user", self.entry_ftp_user),
            ("lbl_pass", self.entry_ftp_pass),
        )):
            lb = Gtk.Label(label=p._tr(k), xalign=1.0)
            self._form_labels.append((k, lb))
            cfg_grid.attach(lb, col * 2, 1, 1, 1)
            cfg_grid.attach(w, col * 2 + 1, 1, 1, 1)
        self.btn_ftp_login = Gtk.Button(label=p._tr("btn_login_list"))
        self.btn_ftp_login.add_css_class("suggested-action")
        self.btn_ftp_login.connect("clicked", lambda _b: self._on_ftp_list())
        cfg_grid.attach(self.btn_ftp_login, 4, 0, 1, 2)
        fc_box.append(cfg_grid)

        panes = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8, vexpand=True)
        # Local files
        loc_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4, hexpand=True)
        lbl_loc = Gtk.Label(label=p._tr("local_files"), xalign=0.0)
        self._form_labels.append(("local_files", lbl_loc))
        self.ftp_local_list = Gtk.ListBox()
        self.ftp_local_list.set_selection_mode(Gtk.SelectionMode.SINGLE)
        loc_scr = Gtk.ScrolledWindow(vexpand=True)
        loc_scr.set_child(self.ftp_local_list)
        self.btn_ftp_upload = Gtk.Button(label=p._tr("btn_upload"))
        self.btn_ftp_upload.connect("clicked", lambda _b: self._on_ftp_transfer("put"))
        loc_col.append(lbl_loc)
        loc_col.append(loc_scr)
        loc_col.append(self.btn_ftp_upload)
        # Server files
        srv_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4, hexpand=True)
        lbl_srv = Gtk.Label(label=p._tr("server_files"), xalign=0.0)
        self._form_labels.append(("server_files", lbl_srv))
        self.ftp_remote_list = Gtk.ListBox()
        self.ftp_remote_list.set_selection_mode(Gtk.SelectionMode.SINGLE)
        srv_scr = Gtk.ScrolledWindow(vexpand=True)
        srv_scr.set_child(self.ftp_remote_list)
        self.btn_ftp_download = Gtk.Button(label=p._tr("btn_download"))
        self.btn_ftp_download.connect("clicked", lambda _b: self._on_ftp_transfer("get"))
        srv_col.append(lbl_srv)
        srv_col.append(srv_scr)
        srv_col.append(self.btn_ftp_download)
        panes.append(loc_col)
        panes.append(srv_col)
        fc_box.append(panes)

        self.lbl_ftp_status = Gtk.Label(xalign=0.0, wrap=True)
        self.lbl_ftp_status.add_css_class("cfg-muted")
        fc_box.append(self.lbl_ftp_status)
        self._refresh_ftp_local_list()

        lbl_fc = Gtk.Label(label=p._tr("tab_ftpclient"))
        self._svc_tab_labels.append(("tab_ftpclient", lbl_fc))
        notebook.append_page(fc_box, lbl_fc)

    def _build_server_service_tabs(self, notebook: Gtk.Notebook) -> None:
        p = self.win
        runner = p.manager.runners.get(self.node_id)
        fdir = str(self._host_ftp_dir())

        # Tab 3: HttpServer
        hs_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        for m in ("top", "bottom", "start", "end"):
            getattr(hs_box, f"set_margin_{m}")(12)
        hg = Gtk.Grid(column_spacing=10, row_spacing=8)
        lb_hp = Gtk.Label(label=p._tr("lbl_port"), xalign=1.0)
        self._form_labels.append(("lbl_port", lb_hp))
        self.entry_hs_port = Gtk.Entry(text=str(getattr(runner, "http_port", 80)))
        self.entry_hs_port.set_width_chars(8)
        lb_hr = Gtk.Label(label=p._tr("lbl_root_dir"), xalign=1.0)
        self._form_labels.append(("lbl_root_dir", lb_hr))
        lbl_hr_val = Gtk.Label(label=fdir, xalign=0.0, selectable=True, wrap=True)
        hg.attach(lb_hp, 0, 0, 1, 1)
        hg.attach(self.entry_hs_port, 1, 0, 1, 1)
        hg.attach(lb_hr, 0, 1, 1, 1)
        hg.attach(lbl_hr_val, 1, 1, 2, 1)
        hs_box.append(hg)
        h_btns = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        b_hs_start = Gtk.Button(label=p._tr("start_node"))
        b_hs_start.add_css_class("suggested-action")
        b_hs_stop = Gtk.Button(label=p._tr("stop_node"))
        self.lbl_hs_status = Gtk.Label(xalign=0.0, hexpand=True)
        b_hs_start.connect("clicked", lambda _b: self._on_server_svc_toggle("http", True))
        b_hs_stop.connect("clicked", lambda _b: self._on_server_svc_toggle("http", False))
        h_btns.append(b_hs_start)
        h_btns.append(b_hs_stop)
        h_btns.append(self.lbl_hs_status)
        hs_box.append(h_btns)
        lbl_hs = Gtk.Label(label=p._tr("tab_httpserver"))
        self._svc_tab_labels.append(("tab_httpserver", lbl_hs))
        notebook.append_page(hs_box, lbl_hs)

        # Tab 4: FtpServer
        fs_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        for m in ("top", "bottom", "start", "end"):
            getattr(fs_box, f"set_margin_{m}")(12)
        fg = Gtk.Grid(column_spacing=10, row_spacing=8)
        lb_fp = Gtk.Label(label=p._tr("lbl_port"), xalign=1.0)
        self._form_labels.append(("lbl_port", lb_fp))
        self.entry_fs_port = Gtk.Entry(text=str(getattr(runner, "ftp_port", 21)))
        self.entry_fs_port.set_width_chars(8)
        lb_fr = Gtk.Label(label=p._tr("lbl_root_dir"), xalign=1.0)
        self._form_labels.append(("lbl_root_dir", lb_fr))
        lbl_fr_val = Gtk.Label(label=fdir, xalign=0.0, selectable=True, wrap=True)
        fg.attach(lb_fp, 0, 0, 1, 1)
        fg.attach(self.entry_fs_port, 1, 0, 1, 1)
        fg.attach(lb_fr, 0, 1, 1, 1)
        fg.attach(lbl_fr_val, 1, 1, 2, 1)
        fs_box.append(fg)
        f_btns = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        b_fs_start = Gtk.Button(label=p._tr("start_node"))
        b_fs_start.add_css_class("suggested-action")
        b_fs_stop = Gtk.Button(label=p._tr("stop_node"))
        self.lbl_fs_status = Gtk.Label(xalign=0.0, hexpand=True)
        b_fs_start.connect("clicked", lambda _b: self._on_server_svc_toggle("ftp", True))
        b_fs_stop.connect("clicked", lambda _b: self._on_server_svc_toggle("ftp", False))
        f_btns.append(b_fs_start)
        f_btns.append(b_fs_stop)
        f_btns.append(self.lbl_fs_status)
        fs_box.append(f_btns)
        lbl_fs = Gtk.Label(label=p._tr("tab_ftpserver"))
        self._svc_tab_labels.append(("tab_ftpserver", lbl_fs))
        notebook.append_page(fs_box, lbl_fs)

        # Tab 5: DNSServer
        ds_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        for m in ("top", "bottom", "start", "end"):
            getattr(ds_box, f"set_margin_{m}")(10)
        d_top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        b_ds_start = Gtk.Button(label=p._tr("start_node"))
        b_ds_start.add_css_class("suggested-action")
        b_ds_stop = Gtk.Button(label=p._tr("stop_node"))
        self.lbl_ds_status = Gtk.Label(xalign=0.0, hexpand=True)
        b_ds_start.connect("clicked", lambda _b: self._on_server_svc_toggle("dns", True))
        b_ds_stop.connect("clicked", lambda _b: self._on_server_svc_toggle("dns", False))
        d_top.append(b_ds_start)
        d_top.append(b_ds_stop)
        d_top.append(self.lbl_ds_status)
        ds_box.append(d_top)

        d_form = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        self.entry_dns_dom = Gtk.Entry(placeholder_text="www.lab.local", hexpand=True)
        self.entry_dns_ip = Gtk.Entry(placeholder_text="192.168.50.100", hexpand=True)
        b_d_add = Gtk.Button(label=p._tr("btn_add"))
        b_d_del = Gtk.Button(label=p._tr("btn_del"))
        b_d_add.connect("clicked", lambda _b: self._on_dns_record_change("add"))
        b_d_del.connect("clicked", lambda _b: self._on_dns_record_change("del"))
        d_form.append(self.entry_dns_dom)
        d_form.append(self.entry_dns_ip)
        d_form.append(b_d_add)
        d_form.append(b_d_del)
        ds_box.append(d_form)

        self.dns_list = Gtk.ListBox()
        self.dns_list.connect("row-selected", self._on_dns_row_selected)
        ds_scr = Gtk.ScrolledWindow(vexpand=True)
        ds_scr.set_child(self.dns_list)
        ds_box.append(ds_scr)
        self._refresh_server_svc_views()

        lbl_ds = Gtk.Label(label=p._tr("tab_dnsserver"))
        self._svc_tab_labels.append(("tab_dnsserver", lbl_ds))
        notebook.append_page(ds_box, lbl_ds)

    def _clear_listbox(self, lb: Gtk.ListBox) -> None:
        while True:
            row = lb.get_row_at_index(0)
            if row is None:
                break
            lb.remove(row)

    def _refresh_ftp_local_list(self) -> None:
        if not hasattr(self, "ftp_local_list"):
            return
        self._clear_listbox(self.ftp_local_list)
        for entry in sorted(self._host_ftp_dir().iterdir(), key=lambda x: x.name.lower()):
            if entry.is_file():
                lbl = Gtk.Label(label=f"{entry.name} ({entry.stat().st_size} B)", xalign=0.0)
                lbl.set_margin_start(6)
                lbl.set_margin_end(6)
                lbl.set_margin_top(3)
                lbl.set_margin_bottom(3)
                row = Gtk.ListBoxRow()
                row.set_child(lbl)
                row._fname = entry.name  # type: ignore[attr-defined]
                self.ftp_local_list.append(row)

    def _on_http_fetch(self) -> None:
        runner = self.win.manager.runners.get(self.node_id)
        if not isinstance(runner, NativeHost) or not runner.is_alive():
            self.http_buf.set_text(self.win._tr("host_not_running"))
            return
        url = self.entry_http_url.get_text().strip()
        if not url:
            return
        self.btn_http_fetch.set_sensitive(False)
        self.http_buf.set_text(self.win._tr("pinging"))

        def _work() -> None:
            res = runner.http_get(url)
            GLib.idle_add(lambda: (None if self._closed else (self.http_buf.set_text(res), self.btn_http_fetch.set_sensitive(True)), False)[1])

        threading.Thread(target=_work, daemon=True).start()

    def _on_http_save(self) -> None:
        start, end = self.http_buf.get_bounds()
        txt = self.http_buf.get_text(start, end, True)
        if not txt:
            return
        body = txt.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in txt else (txt.split("\n\n", 1)[1] if "\n\n" in txt else txt)
        out = self._host_ftp_dir() / "index.html"
        out.write_text(body, encoding="utf-8")
        self._refresh_ftp_local_list()
        self.http_buf.set_text(txt + f"\n\n[Saved body to {out}]")

    def _on_ftp_list(self) -> None:
        runner = self.win.manager.runners.get(self.node_id)
        if not isinstance(runner, NativeHost) or not runner.is_alive():
            self.lbl_ftp_status.set_text(self.win._tr("host_not_running"))
            return
        host = self.entry_ftp_host.get_text().strip()
        if not host:
            return
        try:
            port = int(self.entry_ftp_port.get_text().strip() or "21")
        except ValueError:
            self.lbl_ftp_status.set_text("Invalid FTP port")
            return
        self.btn_ftp_login.set_sensitive(False)
        self.lbl_ftp_status.set_text("Connecting...")

        def _work() -> None:
            out = runner._ftp_client_op(host, "LIST", port=port)

            def _done() -> bool:
                if self._closed:
                    return False
                self.btn_ftp_login.set_sensitive(True)
                self._clear_listbox(self.ftp_remote_list)
                for ln in out.splitlines():
                    parts = ln.split()
                    if not parts:
                        continue
                    fname = parts[-1]
                    if ln.startswith(("FTP ", "Error:", "(empty")):
                        continue
                    lbl = Gtk.Label(label=ln, xalign=0.0)
                    lbl.set_margin_start(6)
                    lbl.set_margin_top(3)
                    lbl.set_margin_bottom(3)
                    row = Gtk.ListBoxRow()
                    row.set_child(lbl)
                    row._fname = fname  # type: ignore[attr-defined]
                    self.ftp_remote_list.append(row)
                self.lbl_ftp_status.set_text("OK" if not out.startswith(("FTP ", "Error:")) else out)
                return False

            GLib.idle_add(_done)

        threading.Thread(target=_work, daemon=True).start()

    def _on_ftp_transfer(self, op: str) -> None:
        runner = self.win.manager.runners.get(self.node_id)
        if not isinstance(runner, NativeHost) or not runner.is_alive():
            self.lbl_ftp_status.set_text(self.win._tr("host_not_running"))
            return
        host = self.entry_ftp_host.get_text().strip()
        if not host:
            return
        try:
            port = int(self.entry_ftp_port.get_text().strip() or "21")
        except ValueError:
            self.lbl_ftp_status.set_text("Invalid FTP port")
            return
        lb = self.ftp_local_list if op == "put" else self.ftp_remote_list
        sel = lb.get_selected_row()
        if sel is None or not hasattr(sel, "_fname"):
            self.lbl_ftp_status.set_text("Select a file first")
            return
        fname = sel._fname  # type: ignore[attr-defined]
        self.lbl_ftp_status.set_text(f"{op.upper()} {fname}...")

        def _work() -> None:
            if op == "put":
                res = runner._ftp_client_op(host, "STOR", remote_name=fname, local_name=fname, port=port)
            else:
                res = runner._ftp_client_op(host, "RETR", remote_name=fname, local_name=fname, port=port)

            def _done() -> bool:
                if self._closed:
                    return False
                self.lbl_ftp_status.set_text(res)
                self._refresh_ftp_local_list()
                if op == "put":
                    self._on_ftp_list()
                return False

            GLib.idle_add(_done)

        threading.Thread(target=_work, daemon=True).start()

    def _on_server_svc_toggle(self, svc: str, start: bool) -> None:
        runner = self.win.manager.runners.get(self.node_id)
        if not isinstance(runner, NativeHost) or not runner.is_alive():
            msg = self.win._tr("host_not_running")
            {"http": self.lbl_hs_status, "ftp": self.lbl_fs_status, "dns": self.lbl_ds_status}[svc].set_text(msg)
            return
        if svc == "http":
            if start:
                runner.exec_line(f"http server start {self.entry_hs_port.get_text().strip() or '80'}")
            else:
                runner.exec_line("http server stop")
        elif svc == "ftp":
            if start:
                runner.exec_line(f"ftp server start {self.entry_fs_port.get_text().strip() or '21'}")
            else:
                runner.exec_line("ftp server stop")
        elif svc == "dns":
            runner.exec_line("dns server start" if start else "dns server stop")
        self._refresh_server_svc_views()

    def _on_dns_row_selected(self, _lb, row) -> None:
        if row is not None and hasattr(row, "_dns_pair"):
            dom, ip_s = row._dns_pair  # type: ignore[attr-defined]
            self.entry_dns_dom.set_text(dom)
            self.entry_dns_ip.set_text(ip_s)

    def _on_dns_record_change(self, action: str) -> None:
        runner = self.win.manager.runners.get(self.node_id)
        dom = self.entry_dns_dom.get_text().strip()
        ip_s = self.entry_dns_ip.get_text().strip()
        if not dom:
            return
        if isinstance(runner, NativeHost):
            if action == "add" and ip_s:
                msg = runner.exec_line(f"dns add {dom} {ip_s}")
            else:
                msg = runner.exec_line(f"dns del {dom}")
            self.lbl_ds_status.set_text(msg)
            self.win.manager.sync_host_settings()
            self.win._mark_dirty()
        else:
            node = self.win.topo.resolve_node(self.node_id)
            recs = dict(node.settings.get("dns_records") or {})
            if action == "add" and ip_s:
                recs[dom.lower().rstrip(".")] = ip_s
            else:
                recs.pop(dom.lower().rstrip("."), None)
            node.settings = {**node.settings, "dns_records": recs}
            self.win._mark_dirty()
        self._refresh_server_svc_views()

    def _refresh_server_svc_views(self) -> None:
        if not self._is_server:
            return
        runner = self.win.manager.runners.get(self.node_id)
        if isinstance(runner, NativeHost):
            self.lbl_hs_status.set_text(runner.exec_line("http server status"))
            self.lbl_fs_status.set_text(runner.exec_line("ftp server status"))
            self.lbl_ds_status.set_text(runner.exec_line("dns server status"))
            recs = dict(runner.dns_records)
        else:
            self.lbl_hs_status.set_text(self.win._tr("status_stopped"))
            self.lbl_fs_status.set_text(self.win._tr("status_stopped"))
            self.lbl_ds_status.set_text(self.win._tr("status_stopped"))
            recs = dict(self.win.manager.get_host_config(self.node_id).get("dns_records") or {})
        self._clear_listbox(self.dns_list)
        for dom, ip_s in sorted(recs.items()):
            lbl = Gtk.Label(label=f"{dom:<28} {ip_s}", xalign=0.0)
            lbl.set_margin_start(6)
            lbl.set_margin_top(3)
            lbl.set_margin_bottom(3)
            row = Gtk.ListBoxRow()
            row.set_child(lbl)
            row._dns_pair = (dom, ip_s)  # type: ignore[attr-defined]
            self.dns_list.append(row)

    def refresh_lang(self) -> None:
        if self._closed:
            return
        for key, lbl in self._form_labels:
            lbl.set_text(self.win._tr(key))
        self._lbl_tab_basic.set_text(self.win._tr("tab_basic_cfg"))
        self._lbl_tab_tools.set_text(self.win._tr("tab_cli_tools"))
        for key, lbl in self._svc_tab_labels:
            lbl.set_text(self.win._tr(key))
        self._lbl_ping_target.set_text(self.win._tr("ping_target"))
        self._lbl_ping_count.set_text(self.win._tr("ping_count"))
        self.radio_static.set_label(self.win._tr("mode_static"))
        self.radio_dhcp.set_label(self.win._tr("mode_dhcp"))
        self.btn_dhcp_renew.set_label(self.win._tr("dhcp_renew"))
        self.btn_dhcp_release.set_label(self.win._tr("dhcp_release"))
        self.btn_cli.set_label(self.win._tr("open_console"))
        self.btn_tty.set_label(self.win._tr("open_console"))
        self.btn_clear.set_label(self.win._tr("clear_ip"))
        self.btn_cancel.set_label(self.win._tr("cancel"))
        self.btn_apply.set_label(self.win._tr("apply"))
        if not self._ping_busy:
            self.btn_ping.set_label(self.win._tr("ping_btn"))
            self.btn_tracert.set_label(self.win._tr("tracert_btn"))
        self.refresh_status()

    def _on_close(self, _w) -> bool:
        self._closed = True
        self.win._config_dialogs.pop(self.node_id, None)
        return False

    def _on_key_pressed(self, _ctrl, keyval: int, _keycode: int, _state: Gdk.ModifierType) -> bool:
        if keyval == Gdk.KEY_Escape:
            self.close()
            return True
        return False

    def _peer_summary(self, node: NodeConfig) -> str:
        iface = node.model_def().interfaces[0].name
        nmap = {n.id: n for n in self.win.topo.nodes}
        for link in self.win.topo.links:
            if link.a_node == node.id and link.a_if == iface:
                peer = nmap.get(link.b_node)
                if peer:
                    return f"{iface} ↔ {peer.name}:{link.b_if}"
            elif link.b_node == node.id and link.b_if == iface:
                peer = nmap.get(link.a_node)
                if peer:
                    return f"{iface} ↔ {peer.name}:{link.a_if}"
        return f"{iface} ({self.win._tr('peer_none')})"

    def refresh_status(self) -> None:
        if self._closed:
            return
        try:
            node = self.win.topo.resolve_node(self.node_id)
        except KeyError:
            self.close()
            return
        st = self.win.manager.node_state(node.id)
        st_key = {
            "running": "status_running",
            "booting": "status_booting",
            "error": "status_error",
        }.get(st, "status_stopped")
        self.set_title(self.win._tr("host_cfg_title").format(name=node.name, model=node.model))
        self.lbl_title.set_text(f"{node.name} ({node.model})")
        self.lbl_meta.set_text(
            f"{self.win._tr(st_key)} · {self.win._tr('interface_info')}: {self._peer_summary(node)}"
        )
        if st in ("running", "booting"):
            self.btn_power.set_label(self.win._tr("stop_node"))
            self.btn_power.remove_css_class("suggested-action")
            self.btn_power.add_css_class("destructive-action")
        else:
            self.btn_power.set_label(self.win._tr("start_node"))
            self.btn_power.remove_css_class("destructive-action")
            self.btn_power.add_css_class("suggested-action")
        if hasattr(self, "_is_server") and self._is_server:
            self._refresh_server_svc_views()

    def _toggle_power(self) -> None:
        st = self.win.manager.node_state(self.node_id)
        if st in ("running", "booting"):
            self.win._stop_node(self.node_id)
        else:
            self.win._start_node(self.node_id)
        self.refresh_status()

    def _set_feedback(self, msg: str, *, is_error: bool) -> None:
        self.feedback_label.set_text(msg)
        self.feedback_label.remove_css_class("cfg-error")
        self.feedback_label.remove_css_class("cfg-ok")
        self.feedback_label.add_css_class("cfg-error" if is_error else "cfg-ok")

    def _sync_mode_sensitivity(self) -> None:
        is_dhcp = self.radio_dhcp.get_active()
        for entry in (self.entry_ip, self.entry_mask, self.entry_gw, self.entry_dns):
            entry.set_sensitive(not is_dhcp)
        self.btn_dhcp_renew.set_visible(is_dhcp)
        self.btn_dhcp_release.set_visible(is_dhcp)
        self.btn_clear.set_sensitive(not is_dhcp)

    def _refresh_dhcp_info(self, cfg: dict | None = None) -> None:
        if cfg is None:
            cfg = self.win.manager.get_host_config(self.node_id)
        if cfg.get("ip_mode") == "dhcp" and (cfg.get("dhcp_server") or cfg.get("dhcp_status")):
            parts = []
            if cfg.get("dhcp_status"):
                parts.append(f"DHCP: {cfg['dhcp_status']}")
            if cfg.get("dhcp_server"):
                parts.append(f"Server: {cfg['dhcp_server']}")
            if cfg.get("dhcp_lease"):
                parts.append(f"Lease: {cfg['dhcp_lease']}s")
            self.lbl_dhcp_info.set_text(" · ".join(parts))
        else:
            self.lbl_dhcp_info.set_text("")

    def _clear_ip_fields(self) -> None:
        self.radio_static.set_active(True)
        self.entry_ip.set_text("")
        self.entry_gw.set_text("")
        self.entry_dns.set_text("")
        self.entry_ipv6.set_text("")
        self.entry_ipv6_pfx.set_text("64")
        self.entry_ipv6_gw.set_text("")
        self.feedback_label.set_text("")

    def _run_dhcp_action(self, action: str, *, to_console: bool = False) -> None:
        if self._dhcp_busy:
            return
        runner = self.win.manager.runners.get(self.node_id)
        if not isinstance(runner, NativeHost) or not runner.is_alive():
            msg = self.win._tr("host_not_running")
            if to_console:
                self._set_output(msg)
            else:
                self._set_feedback(msg, is_error=True)
            return
        if action == "release":
            msg = runner.dhcp_release()
            cfg = self.win.manager.get_host_config(self.node_id)
            self.radio_dhcp.set_active(True)
            self.entry_ip.set_text("")
            self.entry_mask.set_text("255.255.255.0")
            self.entry_gw.set_text("")
            self.entry_dns.set_text("")
            self._refresh_dhcp_info(cfg)
            if to_console:
                self._set_output(msg)
            else:
                self._set_feedback(msg, is_error=False)
            self.win.manager.sync_host_settings()
            self.win._mark_dirty()
            self.win._refresh_all()
            return

        self._dhcp_busy = True
        self.btn_dhcp_renew.set_sensitive(False)
        self.btn_dhcp_release.set_sensitive(False)
        acq_msg = self.win._tr("dhcp_acquiring")
        if to_console:
            self._set_output(acq_msg)
        else:
            self._set_feedback(acq_msg, is_error=False)

        def _worker() -> None:
            ok, msg = runner.dhcp_renew()

            def _finish() -> bool:
                self._dhcp_busy = False
                if self._closed:
                    return False
                self.btn_dhcp_renew.set_sensitive(True)
                self.btn_dhcp_release.set_sensitive(True)
                cfg = self.win.manager.get_host_config(self.node_id)
                self.radio_dhcp.set_active(True)
                self.entry_ip.set_text(cfg["ip"])
                self.entry_mask.set_text(cfg["mask"] or "255.255.255.0")
                self.entry_gw.set_text(cfg["gateway"])
                self.entry_dns.set_text(cfg.get("dns", ""))
                if cfg["gateway"] and not self.entry_ping_ip.get_text().strip():
                    self.entry_ping_ip.set_text(cfg["gateway"])
                self._refresh_dhcp_info(cfg)
                if to_console:
                    self._set_output(msg)
                else:
                    self._set_feedback(msg, is_error=not ok)
                self.win.manager.sync_host_settings()
                self.win._mark_dirty()
                self.win._refresh_all()
                return False

            GLib.idle_add(_finish)

        threading.Thread(target=_worker, daemon=True).start()

    def apply_changes(self) -> bool:
        mode = "dhcp" if self.radio_dhcp.get_active() else "static"
        try:
            cfg = self.win.manager.apply_host_config(
                self.node_id,
                name=self.entry_name.get_text(),
                ip=self.entry_ip.get_text(),
                mask=self.entry_mask.get_text(),
                gateway=self.entry_gw.get_text(),
                mac=self.entry_mac.get_text(),
                ip_mode=mode,
                dns=self.entry_dns.get_text(),
                ipv6=self.entry_ipv6.get_text(),
                ipv6_prefix=self.entry_ipv6_pfx.get_text(),
                ipv6_gateway=self.entry_ipv6_gw.get_text(),
            )
        except Exception as exc:
            self._set_feedback(str(exc), is_error=True)
            return False

        self.entry_name.set_text(cfg["name"])
        self.entry_ip.set_text(cfg["ip"])
        self.entry_mask.set_text(cfg["mask"] or "255.255.255.0")
        self.entry_gw.set_text(cfg["gateway"])
        self.entry_dns.set_text(cfg.get("dns", ""))
        self.entry_ipv6.set_text(cfg.get("ipv6", ""))
        self.entry_ipv6_pfx.set_text(str(cfg.get("ipv6_prefix", 64) or 64))
        self.entry_ipv6_gw.set_text(cfg.get("ipv6_gateway", ""))
        self.entry_mac.set_text(cfg["mac"])
        self._refresh_dhcp_info(cfg)

        # Keep open standalone CLI window title synced when renamed
        cwin = self.win._console_windows.get(self.node_id)
        if cwin is not None:
            node = self.win.topo.resolve_node(self.node_id)
            cwin.set_title(f"{node.name} ({node.model}) - CLI")
            cwin.console.node_name = node.name

        if mode == "dhcp":
            runner = self.win.manager.runners.get(self.node_id)
            if isinstance(runner, NativeHost) and runner.is_alive():
                self._run_dhcp_action("renew")
            else:
                self._set_feedback(self.win._tr("dhcp_saved_stopped"), is_error=False)
        else:
            self._set_feedback(self.win._tr("saved_applied"), is_error=False)
        self.win._mark_dirty()
        self.win._refresh_all()
        return True

    def _set_output(self, text: str) -> None:
        if self._closed:
            return
        self.output_buf.set_text(text)

    def _run_quick_cmd(self, cmd: str) -> None:
        runner = self.win.manager.runners.get(self.node_id)
        if isinstance(runner, NativeHost) and runner.is_alive():
            self._set_output(runner.exec_line(cmd))
            return
        if cmd == "ipconfig":
            cfg = self.win.manager.get_host_config(self.node_id)
            node = self.win.topo.resolve_node(self.node_id)
            self._set_output(
                f"Host: {node.name} ({node.model})\n"
                f"MAC : {cfg['mac']}\n"
                f"IP  : {cfg['ip'] or 'unassigned'}\n"
                f"Mask: {cfg['mask'] or '-'}\n"
                f"GW  : {cfg['gateway'] or '-'}"
            )
            return
        self._set_output(self.win._tr("host_not_running"))

    def _run_diag(self, kind: str) -> None:
        if self._ping_busy:
            return
        target = self.entry_ping_ip.get_text().strip()
        if not target:
            return
        runner = self.win.manager.runners.get(self.node_id)
        if not isinstance(runner, NativeHost) or not runner.is_alive():
            self._set_output(self.win._tr("host_not_running"))
            return
        count = int(self.spin_ping_count.get_value_as_int())
        self._ping_busy = True
        self.btn_ping.set_sensitive(False)
        self.btn_tracert.set_sensitive(False)
        if kind == "ping":
            self.btn_ping.set_label(self.win._tr("pinging"))
            self._set_output(f"Ping {target} ...")
        else:
            self.btn_tracert.set_label(self.win._tr("tracing"))
            self._set_output(f"Tracert {target} ...")

        def _worker() -> None:
            try:
                lines = runner.ping(target, count=count) if kind == "ping" else runner.tracert(target)
                out = "\n".join(lines)
            except Exception as exc:
                out = f"Error: {exc}"

            def _finish() -> bool:
                self._ping_busy = False
                if not self._closed:
                    self.btn_ping.set_sensitive(True)
                    self.btn_tracert.set_sensitive(True)
                    self.btn_ping.set_label(self.win._tr("ping_btn"))
                    self.btn_tracert.set_label(self.win._tr("tracert_btn"))
                    self._set_output(out)
                return False

            GLib.idle_add(_finish)

        threading.Thread(target=_worker, daemon=True).start()

    def _run_ping(self) -> None:
        self._run_diag("ping")

    def _run_tracert(self) -> None:
        self._run_diag("tracert")


class EnspWindow(Gtk.ApplicationWindow):
    """Main GTK4 visual workbench window."""

    def __init__(self, app: Gtk.Application, initial_file: str | None = None) -> None:
        super().__init__(application=app)
        self.set_default_size(1280, 800)

        self.lang = get_lang()
        self.topo_path: Path | None = Path(initial_file) if initial_file else None
        self.topo: Topology = (
            Topology.load(self.topo_path) if self.topo_path and self.topo_path.exists() else Topology(name="lab1")
        )
        self.lab_dir = PROJECTS_DIR / self.topo.name
        self.manager = LabManager(self.topo, lab_dir=self.lab_dir, on_node_state=self._on_node_state_bg)
        self.icons = IconCache()

        self.selected_node_id: str | None = None
        self.selected_link_id: str | None = None
        self.selected_note_idx: int | None = None
        self.tool_mode: str = "select"  # select | cable | note
        self._wire_src: tuple[str, str] | None = None  # (node_id, if_name)
        self._hover_wx: float = 0.0
        self._hover_wy: float = 0.0
        self._cursor_sx: float = 0.0
        self._cursor_sy: float = 0.0
        self._dirty: bool = False
        self._starting_all: bool = False

        self.zoom: float = 1.0
        self.pan_x: float = 0.0
        self.pan_y: float = 0.0
        self._drag_node_id: str | None = None
        self._drag_note_idx: int | None = None
        self._drag_start_x: float = 0.0
        self._drag_start_y: float = 0.0
        self._drop_hover: tuple[float, float] | None = None
        self._note_rects: list[tuple[float, float, float, float]] = []
        self._console_windows: dict[str, ConsoleWindow] = {}
        self._config_dialogs: dict[str, HostConfigDialog] = {}
        self._capturing_links: set[str] = set()
        self._tool_updating = False

        self._install_css()
        self._build_ui()
        self._refresh_all()

    def _install_css(self) -> None:
        disp = Gdk.Display.get_default()
        if disp is None:
            return
        provider = Gtk.CssProvider()
        provider.load_from_string(_TILE_CSS)
        Gtk.StyleContext.add_provider_for_display(
            disp, provider, Gtk.STYLE_PROVIDER_PRIORITY_USER + 1
        )

    def _tr(self, key: str) -> str:
        return tr(key, self.lang)

    def _build_ui(self) -> None:
        self._update_window_title()

        # Clean top toolbar matching eNSP workflow
        hb = Gtk.HeaderBar()
        self.set_titlebar(hb)

        self.btn_new = Gtk.Button(label=self._tr("new_lab"))
        self.btn_new.connect("clicked", lambda _b: self._on_new_lab())
        hb.pack_start(self.btn_new)

        self.btn_open = Gtk.Button(label=self._tr("open"))
        self.btn_open.connect("clicked", lambda _b: self._on_open_dialog())
        hb.pack_start(self.btn_open)

        self.btn_save = Gtk.Button(label=self._tr("save"))
        self.btn_save.connect("clicked", lambda _b: self._on_save())
        hb.pack_start(self.btn_save)

        self.btn_examples = Gtk.MenuButton(label=self._tr("examples"))
        self._build_examples_popover()
        hb.pack_start(self.btn_examples)

        self.btn_more = Gtk.MenuButton(label="⚙")
        self._build_tools_popover()
        hb.pack_end(self.btn_more)

        self.btn_lang = Gtk.Button(label="中文 / EN")
        self.btn_lang.connect("clicked", lambda _b: self._toggle_lang())
        hb.pack_end(self.btn_lang)

        self.btn_delete = Gtk.Button(label=self._tr("delete_sel"))
        self.btn_delete.connect("clicked", lambda _b: self._on_delete_selected())
        hb.pack_end(self.btn_delete)

        self.btn_stop_all = Gtk.Button(label=self._tr("stop_all"))
        self.btn_stop_all.add_css_class("destructive-action")
        self.btn_stop_all.connect("clicked", lambda _b: self._on_stop_all())
        hb.pack_end(self.btn_stop_all)

        self.btn_start_all = Gtk.Button(label=self._tr("start_all"))
        self.btn_start_all.add_css_class("suggested-action")
        self.btn_start_all.connect("clicked", lambda _b: self._on_start_all())
        hb.pack_end(self.btn_start_all)

        # Workspace: compact left device palette + full canvas
        main_hpaned = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL)
        main_hpaned.set_position(242)
        self.set_child(main_hpaned)

        sidebar_scroll = Gtk.ScrolledWindow()
        sidebar_scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        sidebar_scroll.set_size_request(238, -1)

        sidebar_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        sidebar_box.set_margin_top(6)
        sidebar_box.set_margin_bottom(8)
        sidebar_box.set_margin_start(6)
        sidebar_box.set_margin_end(6)
        sidebar_scroll.set_child(sidebar_box)
        main_hpaned.set_start_child(sidebar_scroll)

        # Connection tools row (Pointer + Copper cable, like original eNSP)
        self._lbl_conn = Gtk.Label(label=self._tr("connections"), xalign=0.0)
        self._lbl_conn.add_css_class("heading")
        sidebar_box.append(self._lbl_conn)

        tools_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4, homogeneous=True)
        self.btn_tool_select = self._make_tool_tile("input-mouse-symbolic", self._tr("tool_pointer"))
        self.btn_tool_select.set_active(True)
        self.btn_tool_select.connect("toggled", lambda b: self._on_tool_toggled("select", b))

        self.btn_tool_cable = self._make_tool_tile("network-wired-symbolic", self._tr("tool_copper"))
        self.btn_tool_cable.connect("toggled", lambda b: self._on_tool_toggled("cable", b))

        self.btn_tool_note = self._make_tool_tile("document-edit-symbolic", self._tr("tool_note"))
        self.btn_tool_note.connect("toggled", lambda b: self._on_tool_toggled("note", b))

        tools_row.append(self.btn_tool_select)
        tools_row.append(self.btn_tool_cable)
        tools_row.append(self.btn_tool_note)
        sidebar_box.append(tools_row)
        sidebar_box.append(Gtk.Separator())

        # Compact square device tiles grouped by category
        self._group_expanders: list[tuple[str, Gtk.Expander]] = []
        for grp_key, model_names in PALETTE_GROUPS:
            exp = Gtk.Expander(label=self._tr(grp_key))
            exp.set_expanded(True)
            self._group_expanders.append((grp_key, exp))

            flow = Gtk.FlowBox()
            flow.set_selection_mode(Gtk.SelectionMode.NONE)
            flow.set_homogeneous(True)
            flow.set_halign(Gtk.Align.START)
            flow.set_max_children_per_line(3)
            flow.set_min_children_per_line(3)
            flow.set_column_spacing(4)
            flow.set_row_spacing(4)

            for m_name in model_names:
                tile = self._make_device_tile(m_name)
                flow.insert(tile, -1)

            exp.set_child(flow)
            sidebar_box.append(exp)

        # Full-height canvas + bottom status bar
        canvas_wrap = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.canvas = Gtk.DrawingArea()
        self.canvas.set_hexpand(True)
        self.canvas.set_vexpand(True)
        self.canvas.set_focusable(True)
        self.canvas.set_draw_func(self._draw_canvas)
        self._install_canvas_gestures()
        canvas_wrap.append(self.canvas)

        self.status_label = Gtk.Label(xalign=0.0)
        self.status_label.set_ellipsize(Pango.EllipsizeMode.END)
        self.status_label.set_margin_start(8)
        self.status_label.set_margin_end(8)
        self.status_label.set_margin_top(4)
        self.status_label.set_margin_bottom(4)
        canvas_wrap.append(self.status_label)
        main_hpaned.set_end_child(canvas_wrap)

        key_ctrl = Gtk.EventControllerKey.new()
        key_ctrl.connect("key-pressed", self._on_window_key_pressed)
        self.add_controller(key_ctrl)

    def _make_tool_tile(self, icon_name: str, label_text: str) -> Gtk.ToggleButton:
        btn = Gtk.ToggleButton()
        btn.add_css_class("tool-tile")
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2, halign=Gtk.Align.CENTER, valign=Gtk.Align.CENTER)
        img = Gtk.Image.new_from_icon_name(icon_name)
        img.set_pixel_size(22)
        lbl = Gtk.Label(label=label_text)
        lbl.add_css_class("device-tile-label")
        box.append(img)
        box.append(lbl)
        btn.set_child(box)
        btn._tile_label = lbl  # type: ignore[attr-defined]
        return btn

    def _make_device_tile(self, model_name: str) -> Gtk.Button:
        m = DEVICE_MODELS[model_name]
        btn = Gtk.Button()
        btn.add_css_class("device-tile")
        btn.set_size_request(58, 56)
        btn.set_tooltip_text(m.description)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2, halign=Gtk.Align.CENTER, valign=Gtk.Align.CENTER)

        img = self.icons.make_image(m.icon_file, size=26)

        lbl = Gtk.Label(label=model_name)
        lbl.add_css_class("device-tile-label")
        lbl.set_ellipsize(Pango.EllipsizeMode.END)
        lbl.set_max_width_chars(7)
        box.append(img)
        box.append(lbl)
        btn.set_child(box)
        btn.connect("clicked", lambda _b, mn=model_name: self._add_node_from_palette(mn))

        drag_src = Gtk.DragSource.new()
        drag_src.set_actions(Gdk.DragAction.COPY)
        drag_src.connect(
            "prepare",
            lambda _s, _x, _y, mn=model_name: Gdk.ContentProvider.new_for_value(mn),
        )

        def _on_drag_begin(src: Gtk.DragSource, _drag, icon_file: str = m.icon_file) -> None:
            drag_img = self.icons.make_image(icon_file, size=40)
            paintable = drag_img.get_paintable()
            if paintable is not None:
                src.set_icon(paintable, 20, 20)

        drag_src.connect("drag-begin", _on_drag_begin)
        btn.add_controller(drag_src)
        return btn

    def _build_tools_popover(self) -> None:
        pop = Gtk.Popover()
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        box.set_margin_top(6)
        box.set_margin_bottom(6)
        box.set_margin_start(6)
        box.set_margin_end(6)

        self._btn_save_as = Gtk.Button(label=self._tr("save_as"))
        self._btn_save_as.add_css_class("flat")
        self._btn_save_as.connect("clicked", lambda _b, pp=pop: (pp.popdown(), self._on_save_as()))
        box.append(self._btn_save_as)

        self._btn_export_topo = Gtk.Button(label=self._tr("export_topo"))
        self._btn_export_topo.add_css_class("flat")
        self._btn_export_topo.connect("clicked", lambda _b, pp=pop: (pp.popdown(), self._on_export_topo()))
        box.append(self._btn_export_topo)

        box.append(Gtk.Separator())

        self._btn_reset_view = Gtk.Button(label=self._tr("zoom_reset"))
        self._btn_reset_view.add_css_class("flat")
        self._btn_reset_view.connect("clicked", lambda _b, pp=pop: (pp.popdown(), self._reset_view()))
        box.append(self._btn_reset_view)

        self.btn_init_assets = Gtk.Button(label=self._tr("init_assets"))
        self.btn_init_assets.add_css_class("flat")
        self.btn_init_assets.set_tooltip_text(self._tr("init_assets_tip"))
        self.btn_init_assets.connect("clicked", lambda _b, pp=pop: (pp.popdown(), self._on_init_assets()))
        box.append(self.btn_init_assets)

        pop.set_child(box)
        self.btn_more.set_popover(pop)

    def _build_examples_popover(self) -> None:
        pop = Gtk.Popover()
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        box.set_margin_top(6)
        box.set_margin_bottom(6)
        box.set_margin_start(6)
        box.set_margin_end(6)
        box.set_size_request(340, -1)

        if EXAMPLES_DIR.exists():
            topos = sorted(EXAMPLES_DIR.rglob("*.topo"))
            for tp in topos:
                rel = tp.relative_to(EXAMPLES_DIR)
                title = f"{rel.parent.name} / {tp.stem}" if rel.parent != Path(".") and rel.parent.name != tp.stem else tp.stem
                btn = Gtk.Button()
                btn.add_css_class("flat")
                btn.add_css_class("example-item")
                btn.set_hexpand(True)
                btn.set_tooltip_text(str(rel))
                lbl = Gtk.Label(label=title, xalign=0.0)
                lbl.set_hexpand(True)
                lbl.set_wrap(True)
                lbl.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
                btn.set_child(lbl)
                btn.connect("clicked", lambda _b, p=tp, pp=pop: (pp.popdown(), self._load_path(p)))
                box.append(btn)

        if not box.get_first_child():
            box.append(Gtk.Label(label=self._tr("assets_missing")))

        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroll.set_min_content_width(350)
        scroll.set_max_content_width(380)
        scroll.set_propagate_natural_width(False)
        scroll.set_max_content_height(440)
        scroll.set_propagate_natural_height(True)
        scroll.set_child(box)
        pop.set_child(scroll)
        self.btn_examples.set_popover(pop)

    def _install_canvas_gestures(self) -> None:
        click = Gtk.GestureClick.new()
        click.set_button(0)
        click.connect("pressed", self._on_canvas_pressed)
        self.canvas.add_controller(click)

        drag = Gtk.GestureDrag.new()
        drag.connect("drag-begin", self._on_drag_begin)
        drag.connect("drag-update", self._on_drag_update)
        drag.connect("drag-end", self._on_drag_end)
        self.canvas.add_controller(drag)

        motion = Gtk.EventControllerMotion.new()
        motion.connect("motion", self._on_canvas_motion)
        self.canvas.add_controller(motion)

        scroll = Gtk.EventControllerScroll.new(Gtk.EventControllerScrollFlags.VERTICAL)
        scroll.connect("scroll", self._on_canvas_scroll)
        self.canvas.add_controller(scroll)

        drop = Gtk.DropTarget.new(GObject.TYPE_STRING, Gdk.DragAction.COPY)
        drop.connect("enter", self._on_canvas_drop_motion)
        drop.connect("motion", self._on_canvas_drop_motion)
        drop.connect("leave", self._on_canvas_drop_leave)
        drop.connect("drop", self._on_canvas_drop)
        self.canvas.add_controller(drop)

    def _on_canvas_drop_motion(self, _dt: Gtk.DropTarget, x: float, y: float) -> Gdk.DragAction:
        wx, wy = self._screen_to_world(x, y)
        self._drop_hover = (max(40.0, wx), max(40.0, wy))
        self.canvas.queue_draw()
        return Gdk.DragAction.COPY

    def _on_canvas_drop_leave(self, _dt: Gtk.DropTarget) -> None:
        self._drop_hover = None
        self.canvas.queue_draw()

    def _on_canvas_drop(self, _dt: Gtk.DropTarget, value, x: float, y: float) -> bool:
        self._drop_hover = None
        if not isinstance(value, str) or value not in DEVICE_MODELS:
            self.canvas.queue_draw()
            return False
        wx, wy = self._screen_to_world(x, y)
        self._add_node_from_palette(value, x=max(40.0, wx), y=max(40.0, wy))
        return True

    @property
    def cable_active(self) -> bool:
        return self.tool_mode == "cable"

    def _on_tool_toggled(self, mode: str, btn: Gtk.ToggleButton) -> None:
        if self._tool_updating:
            return
        if btn.get_active():
            self._set_tool_mode(mode)
        elif self.tool_mode == mode:
            self._set_tool_mode("select")

    def _set_tool_mode(self, mode: str) -> None:
        self.tool_mode = mode
        if mode != "cable":
            self._wire_src = None
        cursor = "crosshair" if mode == "cable" else ("text" if mode == "note" else "default")
        self.canvas.set_cursor_from_name(cursor)
        self._tool_updating = True
        try:
            self.btn_tool_select.set_active(mode == "select")
            self.btn_tool_cable.set_active(mode == "cable")
            self.btn_tool_note.set_active(mode == "note")
        finally:
            self._tool_updating = False
        self._refresh_all()

    def _update_window_title(self) -> None:
        mark = "* " if self._dirty else ""
        self.set_title(f"{mark}{self.topo.name} — {self._tr('app_title')}")

    def _mark_dirty(self, dirty: bool = True) -> None:
        self._dirty = dirty
        self._update_window_title()

    def _confirm_discard(self, on_proceed) -> None:
        if not self._dirty:
            on_proceed()
            return
        dlg = Gtk.Window(title=self._tr("unsaved_title"), transient_for=self, modal=True)
        dlg.set_default_size(380, 140)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.set_margin_top(16)
        box.set_margin_bottom(14)
        box.set_margin_start(16)
        box.set_margin_end(16)
        lbl = Gtk.Label(label=self._tr("unsaved_prompt"), xalign=0.0)
        lbl.set_wrap(True)
        box.append(lbl)
        btns = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8, halign=Gtk.Align.END)
        b_cancel = Gtk.Button(label=self._tr("cancel"))
        b_discard = Gtk.Button(label=self._tr("discard"))
        b_discard.add_css_class("destructive-action")
        b_cancel.connect("clicked", lambda _b: dlg.close())
        b_discard.connect("clicked", lambda _b: (dlg.close(), on_proceed()))
        btns.append(b_cancel)
        btns.append(b_discard)
        box.append(btns)
        dlg.set_child(box)
        dlg.present()

    def _on_window_key_pressed(self, _ctrl, keyval: int, _keycode: int, state: Gdk.ModifierType) -> bool:
        ctrl = bool(state & Gdk.ModifierType.CONTROL_MASK)
        shift = bool(state & Gdk.ModifierType.SHIFT_MASK)
        if ctrl:
            if keyval in (Gdk.KEY_s, Gdk.KEY_S):
                if shift:
                    self._on_save_as()
                else:
                    self._on_save()
                return True
            if keyval in (Gdk.KEY_o, Gdk.KEY_O):
                self._on_open_dialog()
                return True
            if keyval in (Gdk.KEY_n, Gdk.KEY_N):
                self._on_new_lab()
                return True
        if keyval == Gdk.KEY_Escape:
            if self._wire_src is not None:
                self._wire_src = None
                self._refresh_all()
                return True
            if self.tool_mode != "select":
                self._set_tool_mode("select")
                return True
        elif keyval in (Gdk.KEY_Delete, Gdk.KEY_BackSpace):
            if self.selected_node_id or self.selected_link_id or self.selected_note_idx is not None:
                self._on_delete_selected()
                return True
        return False

    def _screen_to_world(self, sx: float, sy: float) -> tuple[float, float]:
        return (sx - self.pan_x) / self.zoom, (sy - self.pan_y) / self.zoom

    def _hit_node(self, wx: float, wy: float) -> NodeConfig | None:
        for n in reversed(self.topo.nodes):
            if abs(wx - n.x) <= 32 and abs(wy - n.y) <= 32:
                return n
        return None

    def _hit_note(self, wx: float, wy: float) -> int | None:
        for idx in range(len(self.topo.notes) - 1, -1, -1):
            if idx < len(self._note_rects):
                rx, ry, rw, rh = self._note_rects[idx]
            else:
                note = self.topo.notes[idx]
                lines = note.text.splitlines() or [""]
                max_len = max(len(l) for l in lines)
                rx, ry, rw, rh = note.x - 4, note.y - 2, max(36.0, max_len * 7.5 + 8), len(lines) * 15.0 + 6
            if rx <= wx <= rx + rw and ry <= wy <= ry + rh:
                return idx
        return None

    def _hit_link(self, wx: float, wy: float) -> LinkConfig | None:
        node_map = {n.id: n for n in self.topo.nodes}
        for link in reversed(self.topo.links):
            na = node_map.get(link.a_node)
            nb = node_map.get(link.b_node)
            if not na or not nb:
                continue
            vx, vy = nb.x - na.x, nb.y - na.y
            seg_len2 = vx * vx + vy * vy
            if seg_len2 < 1.0:
                continue
            t = max(0.0, min(1.0, ((wx - na.x) * vx + (wy - na.y) * vy) / seg_len2))
            px = na.x + t * vx
            py = na.y + t * vy
            if math.hypot(wx - px, wy - py) <= 9.0:
                return link
        return None

    def _on_canvas_motion(self, _ctrl: Gtk.EventControllerMotion, x: float, y: float) -> None:
        self._cursor_sx = x
        self._cursor_sy = y
        if self._wire_src is None:
            return
        self._hover_wx, self._hover_wy = self._screen_to_world(x, y)
        self.canvas.queue_draw()

    def _on_canvas_pressed(self, gesture: Gtk.GestureClick, n_press: int, x: float, y: float) -> None:
        self.canvas.grab_focus()
        wx, wy = self._screen_to_world(x, y)
        self._hover_wx, self._hover_wy = wx, wy
        hit_node = self._hit_node(wx, wy)
        btn = gesture.get_current_button()

        if self.tool_mode == "note":
            if btn == 3:
                self._set_tool_mode("select")
            elif btn == 1:
                self._prompt_note_dialog(wx, wy)
            return

        if self.cable_active:
            if btn == 3:
                if self._wire_src is not None:
                    self._wire_src = None
                    self._refresh_all()
                else:
                    self._set_tool_mode("select")
                return
            if btn == 1:
                if hit_node is None:
                    return
                if self._wire_src is None:
                    self._pick_port_popover(
                        hit_node,
                        x,
                        y,
                        lambda iface, nid=hit_node.id: self._begin_wire_from(nid, iface),
                    )
                elif self._wire_src[0] != hit_node.id:
                    src_id, src_if = self._wire_src
                    self._pick_port_popover(
                        hit_node,
                        x,
                        y,
                        lambda dst_if, sid=src_id, sif=src_if, did=hit_node.id: self._finish_wire(sid, sif, did, dst_if),
                    )
                return

        if btn == 3:
            if hit_node is not None:
                self.selected_node_id = hit_node.id
                self.selected_link_id = None
                self.selected_note_idx = None
                self.canvas.queue_draw()
                self._show_node_context_menu(hit_node, x, y)
                return
            hit_note = self._hit_note(wx, wy)
            if hit_note is not None:
                self.selected_note_idx = hit_note
                self.selected_node_id = None
                self.selected_link_id = None
                self.canvas.queue_draw()
                self._show_note_context_menu(hit_note, x, y)
                return
            hit_link = self._hit_link(wx, wy)
            if hit_link is not None:
                self.selected_link_id = hit_link.id
                self.selected_node_id = None
                self.selected_note_idx = None
                self.canvas.queue_draw()
                self._show_link_context_menu(hit_link, x, y)
                return
            self.selected_node_id = None
            self.selected_link_id = None
            self.selected_note_idx = None
            self.canvas.queue_draw()
            self._show_canvas_context_menu(wx, wy, x, y)
            return

        if hit_node is not None:
            self.selected_node_id = hit_node.id
            self.selected_link_id = None
            self.selected_note_idx = None
            if n_press == 2 and btn == 1:
                if self._is_host_node(hit_node):
                    self._open_host_config_dialog(hit_node.id)
                else:
                    self._open_console_for(hit_node.id)
        else:
            hit_note = self._hit_note(wx, wy)
            if hit_note is not None:
                self.selected_note_idx = hit_note
                self.selected_node_id = None
                self.selected_link_id = None
                if n_press == 2 and btn == 1:
                    note = self.topo.notes[hit_note]
                    self._prompt_note_dialog(note.x, note.y, existing_idx=hit_note)
            else:
                hit_link = self._hit_link(wx, wy)
                self.selected_node_id = None
                self.selected_note_idx = None
                self.selected_link_id = hit_link.id if hit_link else None
        self.canvas.queue_draw()

    def _begin_wire_from(self, node_id: str, if_name: str) -> None:
        self._set_tool_mode("cable")
        self._wire_src = (node_id, if_name)
        node = self.topo.resolve_node(node_id)
        self._hover_wx, self._hover_wy = node.x, node.y
        self._refresh_all()

    def _finish_wire(self, src_id: str, src_if: str, dst_id: str, dst_if: str) -> None:
        self.topo.add_link(src_id, src_if, dst_id, dst_if)
        self.manager.sync_links()
        self._wire_src = None
        self._mark_dirty()
        self._refresh_all()

    def _popup_menu_at(self, pop: Gtk.Popover, x: float, y: float) -> None:
        pop.set_parent(self.canvas)
        rect = Gdk.Rectangle()
        rect.x = int(x)
        rect.y = int(y)
        rect.width = 1
        rect.height = 1
        pop.set_pointing_to(rect)

        def _cleanup(p: Gtk.Popover) -> None:
            def _do() -> bool:
                if p.get_parent() is not None:
                    p.unparent()
                return False

            GLib.idle_add(_do)

        pop.connect("closed", _cleanup)
        pop.popup()

    def _pick_port_popover(self, node: NodeConfig, x: float, y: float, on_picked) -> None:
        used = self.topo.used_interfaces(node.id)
        all_ifaces = [i.name for i in node.model_def().interfaces]
        free = [i for i in all_ifaces if i not in used]
        if not free:
            self._set_status(f"{node.name}: no free interfaces available.")
            return

        pop = Gtk.Popover()
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        box.set_margin_top(4)
        box.set_margin_bottom(4)
        box.set_margin_start(4)
        box.set_margin_end(4)

        hdr = Gtk.Label(label=f"{node.name} — {self._tr('choose_iface')}", xalign=0.0)
        hdr.add_css_class("menu-header")
        box.append(hdr)

        for if_name in all_ifaces:
            btn = Gtk.Button()
            btn.add_css_class("flat")
            in_use = if_name in used
            lbl = Gtk.Label(label=f"{if_name} (used)" if in_use else if_name, xalign=0.0)
            btn.set_child(lbl)
            btn.set_sensitive(not in_use)
            if not in_use:
                btn.connect("clicked", lambda _b, name=if_name, pp=pop: (pp.popdown(), on_picked(name)))
            box.append(btn)

        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroll.set_min_content_width(180)
        scroll.set_max_content_height(320)
        scroll.set_propagate_natural_height(True)
        scroll.set_child(box)
        pop.set_child(scroll)
        self._popup_menu_at(pop, x, y)

    def _show_node_context_menu(self, node: NodeConfig, x: float, y: float) -> None:
        pop = Gtk.Popover()
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        box.set_margin_top(4)
        box.set_margin_bottom(4)
        box.set_margin_start(4)
        box.set_margin_end(4)

        st = self.manager.node_state(node.id)
        st_key = {
            "running": "status_running",
            "booting": "status_booting",
            "error": "status_error",
        }.get(st, "status_stopped")
        hdr = Gtk.Label(label=f"{node.name} ({node.model}) · {self._tr(st_key)}", xalign=0.0)
        hdr.add_css_class("menu-header")
        box.append(hdr)
        if st == "error":
            runner = self.manager.runners.get(node.id)
            err_txt = getattr(runner, "last_error", "") if runner else ""
            if err_txt:
                err_lbl = Gtk.Label(label=err_txt, xalign=0.0)
                err_lbl.set_wrap(True)
                err_lbl.set_max_width_chars(38)
                err_lbl.add_css_class("cfg-error")
                err_lbl.set_margin_start(8)
                err_lbl.set_margin_end(8)
                box.append(err_lbl)
        box.append(Gtk.Separator())

        def _add_item(label_txt: str, cb) -> Gtk.Button:
            btn = Gtk.Button()
            btn.add_css_class("flat")
            btn.set_child(Gtk.Label(label=label_txt, xalign=0.0))
            btn.connect("clicked", lambda _b, pp=pop: (pp.popdown(), cb()))
            box.append(btn)
            return btn

        if self._is_host_node(node):
            _add_item(self._tr("configure_host"), lambda nid=node.id: self._open_host_config_dialog(nid))
        _add_item(self._tr("open_console"), lambda nid=node.id: self._open_console_for(nid))
        if st in ("running", "booting"):
            _add_item(self._tr("stop_node"), lambda nid=node.id: self._stop_node(nid))
        else:
            _add_item(self._tr("start_node"), lambda nid=node.id: self._start_node(nid))

        _add_item(
            self._tr("wire_from"),
            lambda n=node, px=x, py=y: self._pick_port_popover(
                n, px, py, lambda iface, nid=n.id: self._begin_wire_from(nid, iface)
            ),
        )
        box.append(Gtk.Separator())
        b_del = _add_item(self._tr("delete_node"), lambda nid=node.id: self._delete_node(nid))
        b_del.add_css_class("destructive-action")

        pop.set_child(box)
        self._popup_menu_at(pop, x, y)

    def _show_link_context_menu(self, link: LinkConfig, x: float, y: float) -> None:
        nmap = {n.id: n for n in self.topo.nodes}
        na = nmap.get(link.a_node)
        nb = nmap.get(link.b_node)
        if not na or not nb:
            return

        pop = Gtk.Popover()
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        box.set_margin_top(4)
        box.set_margin_bottom(4)
        box.set_margin_start(4)
        box.set_margin_end(4)

        hdr = Gtk.Label(label=f"{na.name}:{link.a_if} ↔ {nb.name}:{link.b_if}", xalign=0.0)
        hdr.add_css_class("menu-header")
        box.append(hdr)
        box.append(Gtk.Separator())

        capturing = link.id in self._capturing_links
        b_cap = Gtk.Button()
        b_cap.add_css_class("flat")
        b_cap.set_child(Gtk.Label(label=self._tr("capture_stop" if capturing else "capture_start"), xalign=0.0))
        b_cap.connect("clicked", lambda _b, l=link, na_=na, pp=pop: (pp.popdown(), self._toggle_link_capture(l, na_)))
        box.append(b_cap)

        b_del = Gtk.Button()
        b_del.add_css_class("flat")
        b_del.add_css_class("destructive-action")
        b_del.set_child(Gtk.Label(label=self._tr("delete_link"), xalign=0.0))
        b_del.connect("clicked", lambda _b, lid=link.id, pp=pop: (pp.popdown(), self._delete_link(lid)))
        box.append(b_del)

        pop.set_child(box)
        self._popup_menu_at(pop, x, y)

    def _toggle_link_capture(self, link: LinkConfig, na: NodeConfig) -> None:
        if link.id in self._capturing_links:
            self.manager.fabric.stop_capture(link.a_node, link.a_if)
            self._capturing_links.discard(link.id)
            self._refresh_all()
            return
        cap_dir = self.lab_dir / "captures"
        cap_dir.mkdir(parents=True, exist_ok=True)
        out = cap_dir / f"{na.name}_{link.a_if.replace('/', '_')}.pcap"
        path = self.manager.fabric.start_capture(link.a_node, link.a_if, out)
        self._capturing_links.add(link.id)
        self._refresh_all()
        self._set_status(f"Capturing -> {path}")

    def _show_note_context_menu(self, note_idx: int, x: float, y: float) -> None:
        if not (0 <= note_idx < len(self.topo.notes)):
            return
        note = self.topo.notes[note_idx]
        pop = Gtk.Popover()
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        box.set_margin_top(4)
        box.set_margin_bottom(4)
        box.set_margin_start(4)
        box.set_margin_end(4)

        b_edit = Gtk.Button()
        b_edit.add_css_class("flat")
        b_edit.set_child(Gtk.Label(label=self._tr("edit_note"), xalign=0.0))
        b_edit.connect(
            "clicked",
            lambda _b, pp=pop, n=note, idx=note_idx: (pp.popdown(), self._prompt_note_dialog(n.x, n.y, existing_idx=idx)),
        )
        box.append(b_edit)

        b_del = Gtk.Button()
        b_del.add_css_class("flat")
        b_del.add_css_class("destructive-action")
        b_del.set_child(Gtk.Label(label=self._tr("delete_note"), xalign=0.0))
        b_del.connect("clicked", lambda _b, pp=pop, idx=note_idx: (pp.popdown(), self._delete_note(idx)))
        box.append(b_del)

        pop.set_child(box)
        self._popup_menu_at(pop, x, y)

    def _show_canvas_context_menu(self, wx: float, wy: float, x: float, y: float) -> None:
        pop = Gtk.Popover()
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        box.set_margin_top(4)
        box.set_margin_bottom(4)
        box.set_margin_start(4)
        box.set_margin_end(4)

        b_add = Gtk.Button()
        b_add.add_css_class("flat")
        b_add.set_child(Gtk.Label(label=self._tr("add_note"), xalign=0.0))
        b_add.connect("clicked", lambda _b, pp=pop: (pp.popdown(), self._prompt_note_dialog(wx, wy)))
        box.append(b_add)

        b_rst = Gtk.Button()
        b_rst.add_css_class("flat")
        b_rst.set_child(Gtk.Label(label=self._tr("zoom_reset"), xalign=0.0))
        b_rst.connect("clicked", lambda _b, pp=pop: (pp.popdown(), self._reset_view()))
        box.append(b_rst)

        pop.set_child(box)
        self._popup_menu_at(pop, x, y)

    def _prompt_note_dialog(self, wx: float, wy: float, existing_idx: int | None = None) -> None:
        dlg = Gtk.Window(title=self._tr("note_dialog_title"), transient_for=self, modal=True)
        dlg.set_default_size(400, 220)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        box.set_margin_top(12)
        box.set_margin_bottom(12)
        box.set_margin_start(12)
        box.set_margin_end(12)
        dlg.set_child(box)

        tv = Gtk.TextView()
        tv.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        buf = tv.get_buffer()
        if existing_idx is not None and 0 <= existing_idx < len(self.topo.notes):
            buf.set_text(self.topo.notes[existing_idx].text)
        scroll = Gtk.ScrolledWindow()
        scroll.set_vexpand(True)
        scroll.set_child(tv)
        box.append(scroll)

        btns = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8, halign=Gtk.Align.END)
        b_cancel = Gtk.Button(label=self._tr("cancel"))
        b_ok = Gtk.Button(label=self._tr("save"))
        b_ok.add_css_class("suggested-action")
        b_cancel.connect("clicked", lambda _b: dlg.close())

        def _commit(_b=None) -> None:
            start, end = buf.get_bounds()
            txt = buf.get_text(start, end, False).strip()
            if existing_idx is not None and 0 <= existing_idx < len(self.topo.notes):
                if txt:
                    self.topo.notes[existing_idx].text = txt
                    self.selected_note_idx = existing_idx
                    self._mark_dirty()
                else:
                    self._delete_note(existing_idx)
            elif txt:
                self.topo.notes.append(TextNote(x=float(wx), y=float(wy), text=txt))
                self.selected_note_idx = len(self.topo.notes) - 1
                self.selected_node_id = None
                self.selected_link_id = None
                self._mark_dirty()
            dlg.close()
            if self.tool_mode == "note":
                self._set_tool_mode("select")
            else:
                self._refresh_all()

        b_ok.connect("clicked", _commit)
        btns.append(b_cancel)
        btns.append(b_ok)
        box.append(btns)
        dlg.present()
        tv.grab_focus()

    def _on_drag_begin(self, _g: Gtk.GestureDrag, x: float, y: float) -> None:
        if self.tool_mode != "select":
            return
        wx, wy = self._screen_to_world(x, y)
        hit = self._hit_node(wx, wy)
        if hit is not None:
            self._drag_node_id = hit.id
            self._drag_note_idx = None
            self._drag_start_x = hit.x
            self._drag_start_y = hit.y
            return
        hit_note = self._hit_note(wx, wy)
        if hit_note is not None:
            note = self.topo.notes[hit_note]
            self._drag_note_idx = hit_note
            self._drag_node_id = None
            self._drag_start_x = note.x
            self._drag_start_y = note.y
            return
        self._drag_node_id = None
        self._drag_note_idx = None
        self._drag_start_x = self.pan_x
        self._drag_start_y = self.pan_y

    def _on_drag_update(self, _g: Gtk.GestureDrag, dx: float, dy: float) -> None:
        if self.tool_mode != "select":
            return
        if self._drag_node_id:
            try:
                node = self.topo.resolve_node(self._drag_node_id)
                node.x = max(40.0, self._drag_start_x + dx / self.zoom)
                node.y = max(40.0, self._drag_start_y + dy / self.zoom)
            except KeyError:
                pass
        elif self._drag_note_idx is not None and 0 <= self._drag_note_idx < len(self.topo.notes):
            note = self.topo.notes[self._drag_note_idx]
            note.x = max(10.0, self._drag_start_x + dx / self.zoom)
            note.y = max(10.0, self._drag_start_y + dy / self.zoom)
        else:
            self.pan_x = self._drag_start_x + dx
            self.pan_y = self._drag_start_y + dy
        self.canvas.queue_draw()

    def _on_drag_end(self, _g: Gtk.GestureDrag, dx: float, dy: float) -> None:
        if (self._drag_node_id or self._drag_note_idx is not None) and (abs(dx) > 1.0 or abs(dy) > 1.0):
            self._mark_dirty()
        self._drag_node_id = None
        self._drag_note_idx = None

    def _zoom_at(self, sx: float, sy: float, factor: float) -> None:
        old_zoom = self.zoom
        new_zoom = max(0.4, min(2.2, old_zoom * factor))
        if abs(new_zoom - old_zoom) < 1e-6:
            return
        wx = (sx - self.pan_x) / old_zoom
        wy = (sy - self.pan_y) / old_zoom
        self.zoom = new_zoom
        self.pan_x = sx - wx * new_zoom
        self.pan_y = sy - wy * new_zoom
        self.canvas.queue_draw()

    def _on_canvas_scroll(self, _c: Gtk.EventControllerScroll, _dx: float, dy: float) -> bool:
        factor = 0.9 if dy > 0 else 1.1
        anchor_x = self._cursor_sx if self._cursor_sx > 0 else self.canvas.get_width() / 2
        anchor_y = self._cursor_sy if self._cursor_sy > 0 else self.canvas.get_height() / 2
        self._zoom_at(anchor_x, anchor_y, factor)
        return True

    def _reset_view(self) -> None:
        self.zoom = 1.0
        self.pan_x = 0.0
        self.pan_y = 0.0
        self.canvas.queue_draw()

    def _make_pango_layout(self, cr, text: str, font_size: float, *, line_spacing: float = 0.0) -> Pango.Layout:
        """Create a PangoCairo layout with fontconfig fallback (supports CJK glyphs)."""
        layout = PangoCairo.create_layout(cr)
        desc = Pango.FontDescription()
        desc.set_family("Sans")
        desc.set_absolute_size(font_size * Pango.SCALE)
        layout.set_font_description(desc)
        if line_spacing:
            layout.set_spacing(int(line_spacing * Pango.SCALE))
        layout.set_text(text, -1)
        return layout

    def _draw_shapes(self, cr) -> None:
        """Render eNSP .topo zone shapes (lines, rectangles, ellipses) behind topology elements."""
        dash_map = {
            1: [6.0, 4.0],
            2: [2.0, 3.0],
            3: [6.0, 3.0, 2.0, 3.0],
            4: [6.0, 3.0, 2.0, 3.0, 2.0, 3.0],
        }
        for shape in self.topo.shapes:
            # Windows COLORREF is 0x00BBGGRR
            r = (shape.color & 0xFF) / 255.0
            g = ((shape.color >> 8) & 0xFF) / 255.0
            b = ((shape.color >> 16) & 0xFF) / 255.0
            lw = max(1.0, shape.border_width)

            cr.save()
            dashes = dash_map.get(shape.border_style)
            if dashes:
                cr.set_dash(dashes, 0)
            cr.set_line_width(lw)

            if shape.shape_type == 0:
                if shape.color == 0:
                    cr.set_source_rgba(0.62, 0.70, 0.80, 0.65)
                else:
                    cr.set_source_rgba(r, g, b, 0.72)
                cr.move_to(shape.start_x, shape.start_y)
                cr.line_to(shape.end_x, shape.end_y)
                cr.stroke()
                cr.restore()
                continue

            if shape.width <= 0.0 or shape.height <= 0.0:
                cr.restore()
                continue

            if shape.shape_type == 2:
                cr.save()
                cr.translate(shape.x + shape.width / 2.0, shape.y + shape.height / 2.0)
                cr.scale(shape.width / 2.0, shape.height / 2.0)
                cr.arc(0.0, 0.0, 1.0, 0.0, math.tau)
                cr.restore()
            else:
                cr.rectangle(shape.x, shape.y, shape.width, shape.height)

            if shape.fill_option != 0:
                cr.set_source_rgba(r, g, b, 0.14)
                cr.fill_preserve()
            cr.set_source_rgba(r, g, b, 0.58)
            cr.stroke()
            cr.restore()

    def _draw_canvas(self, _area, cr, width: int, height: int) -> None:
        cr.set_source_rgb(0.08, 0.11, 0.16)
        cr.rectangle(0, 0, width, height)
        cr.fill()

        cr.save()
        cr.translate(self.pan_x, self.pan_y)
        cr.scale(self.zoom, self.zoom)

        # Subtle viewport-clipped grid
        cr.set_source_rgba(0.25, 0.33, 0.45, 0.25)
        cr.set_line_width(1.0)
        step = 40
        min_x = int(math.floor((-self.pan_x / self.zoom) / step)) * step
        max_x = int(math.ceil(((width - self.pan_x) / self.zoom) / step)) * step
        min_y = int(math.floor((-self.pan_y / self.zoom) / step)) * step
        max_y = int(math.ceil(((height - self.pan_y) / self.zoom) / step)) * step
        for gx in range(min_x, max_x + step, step):
            cr.move_to(gx, min_y)
            cr.line_to(gx, max_y)
        for gy in range(min_y, max_y + step, step):
            cr.move_to(min_x, gy)
            cr.line_to(max_x, gy)
        cr.stroke()

        # Draw zone/region shapes behind links, notes, and nodes
        self._draw_shapes(cr)

        node_map = {n.id: n for n in self.topo.nodes}
        # Draw links
        for link in self.topo.links:
            na = node_map.get(link.a_node)
            nb = node_map.get(link.b_node)
            if not na or not nb:
                continue
            is_sel = link.id == self.selected_link_id
            up = (
                self.manager.node_state(na.id) == "running"
                and self.manager.node_state(nb.id) == "running"
            )
            if is_sel:
                cr.set_source_rgb(0.22, 0.74, 0.97)
                cr.set_line_width(3.4)
            else:
                cr.set_source_rgb(0.2, 0.85, 0.45) if up else cr.set_source_rgb(0.55, 0.62, 0.72)
                cr.set_line_width(2.4)
            cr.move_to(na.x, na.y)
            cr.line_to(nb.x, nb.y)
            cr.stroke()

            # Short interface labels positioned safely outside node radius without crowding link midpoint
            dx, dy = nb.x - na.x, nb.y - na.y
            dist = math.hypot(dx, dy)
            if dist >= 40.0:
                ux, uy = dx / dist, dy / dist
                d_off = min(dist * 0.28, 48.0)
                try:
                    a_short = resolve_interface(na.model_def(), link.a_if).short
                except ValueError:
                    a_short = link.a_if
                try:
                    b_short = resolve_interface(nb.model_def(), link.b_if).short
                except ValueError:
                    b_short = link.b_if
                for lx, ly, if_txt in (
                    (na.x + ux * d_off, na.y + uy * d_off, a_short),
                    (nb.x - ux * d_off, nb.y - uy * d_off, b_short),
                ):
                    layout = self._make_pango_layout(cr, if_txt, 10.0)
                    _, logical = layout.get_pixel_extents()
                    pad_x, pad_y = 3.5, 1.5
                    rx = lx - logical.width / 2 - pad_x
                    ry = ly - logical.height / 2 - pad_y
                    rw = logical.width + pad_x * 2
                    rh = logical.height + pad_y * 2
                    cr.set_source_rgba(0.06, 0.09, 0.14, 0.88)
                    cr.rectangle(rx, ry, rw, rh)
                    cr.fill()
                    cr.set_source_rgb(0.86, 0.91, 0.97)
                    cr.move_to(lx - logical.width / 2, ly - logical.height / 2)
                    PangoCairo.show_layout(cr, layout)

            if link.id in self._capturing_links:
                mx = (na.x + nb.x) / 2
                my = (na.y + nb.y) / 2
                cr.set_source_rgb(0.98, 0.75, 0.14)
                cr.arc(mx, my, 4.5, 0, math.tau)
                cr.fill()

        # Rubber-band cable preview
        if self._wire_src is not None:
            src_node = node_map.get(self._wire_src[0])
            if src_node is not None:
                cr.save()
                cr.set_source_rgb(0.22, 0.74, 0.97)
                cr.set_line_width(2.2)
                cr.set_dash([6.0, 4.0], 0)
                cr.move_to(src_node.x, src_node.y)
                cr.line_to(self._hover_wx, self._hover_wy)
                cr.stroke()
                cr.restore()

        # Draw text notes (top-left anchored to match .topo txttip left/top)
        self._note_rects = []
        for idx, note in enumerate(self.topo.notes):
            note_text = "\n".join(note.text.splitlines()) if note.text else ""
            layout = self._make_pango_layout(cr, note_text, 11.5, line_spacing=2.5)
            _, logical = layout.get_pixel_extents()
            rx, ry = note.x - 4.0, note.y - 2.0
            rw, rh = max(24.0, logical.width + 8.0), max(16.0, logical.height + 4.0)
            self._note_rects.append((rx, ry, rw, rh))

            if idx == self.selected_note_idx:
                cr.save()
                cr.set_source_rgba(0.22, 0.74, 0.97, 0.14)
                cr.rectangle(rx, ry, rw, rh)
                cr.fill()
                cr.set_source_rgb(0.22, 0.74, 0.97)
                cr.set_line_width(1.2)
                cr.set_dash([4.0, 3.0], 0)
                cr.rectangle(rx, ry, rw, rh)
                cr.stroke()
                cr.restore()

            cr.set_source_rgba(0.95, 0.88, 0.55, 0.95)
            cr.move_to(note.x, note.y)
            PangoCairo.show_layout(cr, layout)

        # Draw nodes
        wire_src_id = self._wire_src[0] if self._wire_src else None
        for node in self.topo.nodes:
            m = node.model_def()
            st = self.manager.node_state(node.id)
            is_sel = node.id == self.selected_node_id or node.id == wire_src_id

            if is_sel:
                cr.set_source_rgba(0.22, 0.74, 0.97, 0.25)
                cr.arc(node.x, node.y, 34, 0, math.tau)
                cr.fill()
                cr.set_source_rgb(0.22, 0.74, 0.97)
                cr.set_line_width(2.0)
                cr.arc(node.x, node.y, 34, 0, math.tau)
                cr.stroke()

            if not self.icons.draw_icon(cr, m.icon_file, node.x, node.y, 48.0):
                cr.set_source_rgb(0.2, 0.35, 0.58)
                cr.rectangle(node.x - 22, node.y - 22, 44, 44)
                cr.fill()

            # Status dot
            if st == "running":
                cr.set_source_rgb(0.18, 0.86, 0.44)
            elif st == "booting":
                cr.set_source_rgb(0.96, 0.65, 0.14)
            elif st == "error":
                cr.set_source_rgb(0.94, 0.27, 0.27)
            else:
                cr.set_source_rgb(0.55, 0.60, 0.68)
            cr.arc(node.x + 22, node.y - 22, 5.5, 0, math.tau)
            cr.fill()

            # Name label placed cleanly below selection ring
            name_layout = self._make_pango_layout(cr, node.name, 12.5)
            _, n_logical = name_layout.get_pixel_extents()
            cr.set_source_rgb(0.95, 0.97, 1.0)
            cr.move_to(node.x - n_logical.width / 2, node.y + 34)
            PangoCairo.show_layout(cr, name_layout)

            # Subtle IPv4 badge for configured PC / Server hosts
            if m.backend in ("native_pc", "native_server"):
                runner = self.manager.runners.get(node.id)
                if isinstance(runner, NativeHost):
                    hip, hpre, hmode = runner.ip_addr, runner.prefix, runner.ip_mode
                else:
                    hip = str(node.settings.get("ip", "") or "")
                    hpre = int(node.settings.get("prefix", 24) or 24)
                    hmode = str(node.settings.get("ip_mode", "static") or "static")
                ip_txt = f"{hip}/{hpre}" if hip else ("DHCP" if hmode == "dhcp" else "")
                if ip_txt:
                    ip_layout = self._make_pango_layout(cr, ip_txt, 9.5)
                    _, i_logical = ip_layout.get_pixel_extents()
                    cr.set_source_rgba(0.64, 0.80, 0.96, 0.9)
                    cr.move_to(node.x - i_logical.width / 2, node.y + 49)
                    PangoCairo.show_layout(cr, ip_layout)

        if self._drop_hover is not None:
            hx, hy = self._drop_hover
            cr.save()
            cr.set_source_rgba(0.22, 0.74, 0.97, 0.25)
            cr.arc(hx, hy, 30, 0, math.tau)
            cr.fill()
            cr.set_source_rgb(0.22, 0.74, 0.97)
            cr.set_line_width(2.0)
            cr.set_dash([5.0, 4.0], 0)
            cr.arc(hx, hy, 30, 0, math.tau)
            cr.stroke()
            cr.restore()

        cr.restore()

    def _set_status(self, msg: str) -> None:
        self.status_label.set_text(msg)

    def _refresh_all(self) -> None:
        self.canvas.queue_draw()
        for dlg in list(self._config_dialogs.values()):
            dlg.refresh_status()
        if self._wire_src is not None:
            src_node = self.topo.resolve_node(self._wire_src[0])
            self._set_status(
                self._tr("hint_wire_pick_dst").format(node=src_node.name, iface=self._wire_src[1])
            )
            return
        if self.cable_active:
            self._set_status(self._tr("hint_wire_pick_src"))
            return
        if self.tool_mode == "note":
            self._set_status(self._tr("hint_note_tool"))
            return
        err_notes = []
        for n in self.topo.nodes:
            r = self.manager.runners.get(n.id)
            if r is not None and getattr(r, "state", "") == "error":
                detail = getattr(r, "last_error", "") or "failed"
                err_notes.append(f"{n.name}: {detail}")
        if err_notes:
            self._set_status(f"{self.topo.name} | Error — " + "; ".join(err_notes))
            return
        ready_txt = self._tr("assets_ready") if assets_ready() else self._tr("assets_missing")
        self._set_status(f"{self.topo.name} | {ready_txt} | {self._tr('hint_default')}")

    def _on_node_state_bg(self, _node_id: str, _state: str) -> None:
        GLib.idle_add(self._refresh_all)

    def _add_node_from_palette(self, model_name: str, x: float | None = None, y: float | None = None) -> None:
        idx = len(self.topo.nodes)
        nx = float(x) if x is not None else (140.0 + (idx % 4) * 160.0)
        ny = float(y) if y is not None else (120.0 + (idx // 4) * 140.0)
        node = self.topo.add_node(model_name, x=nx, y=ny)
        self.selected_node_id = node.id
        self.selected_link_id = None
        self.selected_note_idx = None
        self._mark_dirty()
        self._refresh_all()

    def _start_node(self, node_id: str, *, async_run: bool = True) -> None:
        node = self.topo.resolve_node(node_id)
        if not async_run or node.model_def().backend.startswith("native_"):
            try:
                self.manager.start_node(node_id)
            except Exception as exc:
                self._set_status(f"Error: {exc}")
            self._refresh_all()
            return

        self._set_status(self._tr("starting_node").format(name=node.name))

        def _worker() -> None:
            err = ""
            try:
                self.manager.start_node(node_id)
            except Exception as exc:
                err = str(exc)

            def _done() -> bool:
                self._refresh_all()
                if err:
                    self._set_status(f"Error: {err}")
                return False

            GLib.idle_add(_done)

        threading.Thread(target=_worker, daemon=True).start()

    def _stop_node(self, node_id: str) -> None:
        self._close_console_window(node_id)
        self.manager.stop_node(node_id)
        self._refresh_all()

    def _delete_node(self, node_id: str) -> None:
        self._close_console_window(node_id)
        self._close_config_dialog(node_id)
        self.manager.fabric.disconnect_node(node_id)
        self.manager.stop_node(node_id)
        self.topo.remove_node(node_id)
        if self.selected_node_id == node_id:
            self.selected_node_id = None
        if self._wire_src and self._wire_src[0] == node_id:
            self._wire_src = None
        self._mark_dirty()
        self._refresh_all()

    def _delete_link(self, link_id: str) -> None:
        for l in self.topo.links:
            if l.id == link_id:
                if link_id in self._capturing_links:
                    self.manager.fabric.stop_capture(l.a_node, l.a_if)
                    self._capturing_links.discard(link_id)
                self.manager.fabric.disconnect(l.a_node, l.a_if, l.b_node, l.b_if)
                break
        self.topo.remove_link(link_id)
        if self.selected_link_id == link_id:
            self.selected_link_id = None
        self._mark_dirty()
        self._refresh_all()

    def _delete_note(self, note_idx: int) -> None:
        if 0 <= note_idx < len(self.topo.notes):
            del self.topo.notes[note_idx]
            self._mark_dirty()
        if self.selected_note_idx == note_idx:
            self.selected_note_idx = None
        elif self.selected_note_idx is not None and self.selected_note_idx > note_idx:
            self.selected_note_idx -= 1
        self._refresh_all()

    def _on_start_all(self) -> None:
        if self._starting_all:
            return
        self._starting_all = True
        self.btn_start_all.set_sensitive(False)
        self._set_status(self._tr("starting_all"))

        def _worker() -> None:
            errors: list[str] = []
            try:
                self.manager.fabric.start()
                for n in list(self.topo.nodes):
                    try:
                        self.manager.start_node(n.id)
                        if not n.model_def().backend.startswith("native_"):
                            time.sleep(0.35)
                    except Exception as exc:
                        errors.append(f"{n.name}: {exc}")
                self.manager.sync_links()
            except Exception as exc:
                errors.append(str(exc))

            def _done() -> bool:
                self._starting_all = False
                self.btn_start_all.set_sensitive(True)
                self._refresh_all()
                if errors:
                    self._set_status("Error: " + "; ".join(errors))
                return False

            GLib.idle_add(_done)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_stop_all(self) -> None:
        self._close_all_consoles()
        self.manager.stop_all()
        self._refresh_all()

    def _on_delete_selected(self) -> None:
        if self.selected_node_id:
            self._delete_node(self.selected_node_id)
        elif self.selected_link_id:
            self._delete_link(self.selected_link_id)
        elif self.selected_note_idx is not None:
            self._delete_note(self.selected_note_idx)

    def _is_host_node(self, node: NodeConfig) -> bool:
        return node.model_def().backend in ("native_pc", "native_server")

    def _close_config_dialog(self, node_id: str) -> None:
        dlg = self._config_dialogs.pop(node_id, None)
        if dlg is not None:
            dlg.close()

    def _close_all_config_dialogs(self) -> None:
        for nid in list(self._config_dialogs):
            self._close_config_dialog(nid)

    def _open_host_config_dialog(self, node_id: str) -> HostConfigDialog:
        existing = self._config_dialogs.get(node_id)
        if existing is not None:
            existing.refresh_status()
            existing.present()
            return existing
        dlg = HostConfigDialog(self, node_id)
        self._config_dialogs[node_id] = dlg
        dlg.present()
        return dlg

    def _close_console_window(self, node_id: str) -> None:
        win = self._console_windows.pop(node_id, None)
        if win is not None:
            win.close()

    def _close_all_consoles(self) -> None:
        for nid in list(self._console_windows):
            self._close_console_window(nid)

    def _open_console_for(self, node_id: str) -> None:
        node = self.topo.resolve_node(node_id)
        port = self.manager.console_port(node_id)
        if not port:
            self._start_node(node_id, async_run=False)
            port = self.manager.console_port(node_id)
        if not port:
            self._set_status(f"{node.name} has no console.")
            return

        existing = self._console_windows.get(node_id)
        if existing is not None:
            existing.present()
            existing.console.term.grab_focus()
            return

        win = ConsoleWindow(self, node_id, node.name, node.model, port)
        self._console_windows[node_id] = win

        def _on_close(_w):
            self._console_windows.pop(node_id, None)
            return False

        win.connect("close-request", _on_close)
        win.present()
        win.console.term.grab_focus()

    def _on_new_lab(self) -> None:
        def _do() -> None:
            self._close_all_consoles()
            self._close_all_config_dialogs()
            self.manager.stop_all()
            self.topo = Topology(name=f"lab_{len(self.topo.nodes) + 1}")
            self.topo_path = None
            self.lab_dir = PROJECTS_DIR / self.topo.name
            self.manager = LabManager(self.topo, lab_dir=self.lab_dir, on_node_state=self._on_node_state_bg)
            self.selected_node_id = None
            self.selected_link_id = None
            self.selected_note_idx = None
            self._wire_src = None
            self._note_rects = []
            self._mark_dirty(False)
            self._refresh_all()

        self._confirm_discard(_do)

    def _load_path(self, path: Path) -> None:
        def _do() -> None:
            self._close_all_consoles()
            self._close_all_config_dialogs()
            self.manager.stop_all()
            self.topo = Topology.load(path)
            self.topo_path = path
            self.lab_dir = PROJECTS_DIR / self.topo.name
            self.manager = LabManager(self.topo, lab_dir=self.lab_dir, on_node_state=self._on_node_state_bg)
            self.selected_node_id = None
            self.selected_link_id = None
            self.selected_note_idx = None
            self._wire_src = None
            self._note_rects = []
            self._mark_dirty(False)
            self._reset_view()
            self._refresh_all()

        self._confirm_discard(_do)

    def _on_open_dialog(self) -> None:
        dlg = Gtk.FileDialog(title=self._tr("open"))
        flt = Gtk.FileFilter()
        flt.set_name("eNSP Topology (*.topo)")
        flt.add_pattern("*.topo")
        store = Gio.ListStore.new(Gtk.FileFilter)
        store.append(flt)
        dlg.set_filters(store)

        def _done(d, res):
            try:
                f = d.open_finish(res)
                if f:
                    self._load_path(Path(f.get_path()))
            except GLib.Error:
                pass
            except Exception as exc:
                log.warning("Failed to open topology: %s", exc)
                self._set_status(f"Open error: {exc}")

        dlg.open(self, None, _done)

    def _on_save(self) -> None:
        self.manager.sync_host_settings()
        if self.topo_path is not None:
            try:
                exported = self.manager.export_device_configs(self.topo_path.parent)
                self.topo.save(self.topo_path)
                self._mark_dirty(False)
                suffix = f" ({len(exported)} device configs synced)" if exported else ""
                self._set_status(f"Saved {self.topo_path}{suffix}")
            except Exception as exc:
                self._set_status(f"Save error: {exc}")
            return
        self._on_save_as()

    def _on_save_as(self) -> None:
        self.manager.sync_host_settings()
        dlg = Gtk.FileDialog(title=self._tr("save_as"))
        dlg.set_initial_name(f"{self.topo.name}.topo")

        def _done(d, res):
            try:
                f = d.save_finish(res)
                if f:
                    target = Path(f.get_path())
                    if target.suffix.lower() != ".topo":
                        target = target.with_suffix(".topo")
                    self.topo_path = target
                    exported = self.manager.export_device_configs(self.topo_path.parent)
                    self.topo.save(self.topo_path)
                    self._mark_dirty(False)
                    suffix = f" ({len(exported)} device configs synced)" if exported else ""
                    self._set_status(f"Saved {self.topo_path}{suffix}")
            except GLib.Error:
                pass
            except Exception as exc:
                log.warning("Failed to save topology: %s", exc)
                self._set_status(f"Save error: {exc}")

        dlg.save(self, None, _done)

    def _on_export_topo(self) -> None:
        self.manager.sync_host_settings()
        dlg = Gtk.FileDialog(title=self._tr("export_topo"))
        dlg.set_initial_name(f"{self.topo.name}.topo")

        def _done(d, res):
            try:
                f = d.save_finish(res)
                if f:
                    dst_path = Path(f.get_path())
                    exported = self.manager.export_device_configs(dst_path.parent, update_startup_cfg=False)
                    out = self.topo.export_topo(dst_path, skip_cfg_nodes=set(exported))
                    suffix = f" ({len(exported)} device configs synced)" if exported else ""
                    self._set_status(f"Exported {out}{suffix}")
            except GLib.Error:
                pass
            except Exception as exc:
                log.warning("Failed to export .topo: %s", exc)
                self._set_status(f"Export error: {exc}")

        dlg.save(self, None, _done)

    def _on_init_assets(self) -> None:
        self._set_status("Initializing assets in background...")

        def _worker():
            try:
                init_assets(log=lambda m: GLib.idle_add(self._set_status, m))
                GLib.idle_add(self._build_examples_popover)
                GLib.idle_add(self._refresh_all)
            except Exception as exc:
                GLib.idle_add(self._set_status, f"Init assets error: {exc}")

        threading.Thread(target=_worker, daemon=True).start()

    def _toggle_lang(self) -> None:
        self.lang = "en" if self.lang == "zh" else "zh"
        set_lang(self.lang)
        self._update_window_title()
        self.btn_new.set_label(self._tr("new_lab"))
        self.btn_open.set_label(self._tr("open"))
        self.btn_save.set_label(self._tr("save"))
        self.btn_examples.set_label(self._tr("examples"))
        self.btn_start_all.set_label(self._tr("start_all"))
        self.btn_stop_all.set_label(self._tr("stop_all"))
        self.btn_delete.set_label(self._tr("delete_sel"))
        self._btn_save_as.set_label(self._tr("save_as"))
        self._btn_export_topo.set_label(self._tr("export_topo"))
        self._btn_reset_view.set_label(self._tr("zoom_reset"))
        self.btn_init_assets.set_label(self._tr("init_assets"))
        self.btn_init_assets.set_tooltip_text(self._tr("init_assets_tip"))
        self._lbl_conn.set_label(self._tr("connections"))
        self.btn_tool_select._tile_label.set_label(self._tr("tool_pointer"))  # type: ignore[attr-defined]
        self.btn_tool_cable._tile_label.set_label(self._tr("tool_copper"))  # type: ignore[attr-defined]
        self.btn_tool_note._tile_label.set_label(self._tr("tool_note"))  # type: ignore[attr-defined]
        for grp_key, exp in self._group_expanders:
            exp.set_label(self._tr(grp_key))
        for dlg in list(self._config_dialogs.values()):
            dlg.refresh_lang()
        self._refresh_all()


class EnspApp(Gtk.Application):
    def __init__(self, initial_file: str | None = None) -> None:
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.NON_UNIQUE)
        self.initial_file = initial_file
        self.win: EnspWindow | None = None

    def do_activate(self) -> None:
        if self.win is None:
            self.win = EnspWindow(self, initial_file=self.initial_file)

            def _on_close_req(_w):
                def _shutdown() -> None:
                    self.win._dirty = False
                    self.win._close_all_consoles()
                    self.win._close_all_config_dialogs()
                    self.win.manager.stop_all()
                    self.win.close()

                if self.win._dirty:
                    self.win._confirm_discard(_shutdown)
                    return True
                self.win._close_all_consoles()
                self.win._close_all_config_dialogs()
                self.win.manager.stop_all()
                return False

            self.win.connect("close-request", _on_close_req)
        self.win.present()


def launch_gui(initial_file: str | None = None) -> int:
    import signal

    app = EnspApp(initial_file=initial_file)

    def _on_term() -> bool:
        if app.win is not None:
            app.win._dirty = False
            app.win._close_all_consoles()
            app.win._close_all_config_dialogs()
            app.win.manager.stop_all()
        app.quit()
        return GLib.SOURCE_REMOVE

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, sig, _on_term)
        except Exception:
            pass
    return int(app.run([]))
