"""GTK4 + Cairo + Vte 3.91 visual topology workbench for eNSP Linux."""

import math
import sys
import threading
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Rsvg", "2.0")
gi.require_version("Vte", "3.91")

from gi.repository import Gdk, GdkPixbuf, Gio, GLib, GObject, Gtk, Pango, Rsvg, Vte  # noqa: E402

from .app_icon import APP_ID
from .assets import assets_ready, init_assets
from .config import BASE_DIR, EXAMPLES_DIR, ICONS_DIR, PROJECTS_DIR
from .i18n import get_lang, set_lang, tr
from .models import DEVICE_MODELS, resolve_interface
from .topology import LinkConfig, NodeConfig, TextNote, Topology
from .vm import LabManager


PALETTE_GROUPS = [
    ("routers", ["AR1220", "AR2220", "AR2240", "AR3260"]),
    ("switches", ["S3700", "S5700"]),
    ("wlan", ["AC6005", "AC6605", "AP2030DN", "AP6050DN", "AD9430DN"]),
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
        super().__init__(title=f"{node_name} ({model_name}) - CLI")
        self.set_default_size(800, 500)
        self.set_transient_for(parent)
        self.set_destroy_with_parent(True)
        self.node_id = node_id
        self.console = ConsoleTab(node_id, node_name, port)
        self.set_child(self.console)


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
        self.set_title(self._tr("app_title"))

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

    def _on_window_key_pressed(self, _ctrl, keyval: int, _keycode: int, _state: Gdk.ModifierType) -> bool:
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
        box.append(Gtk.Separator())

        def _add_item(label_txt: str, cb) -> Gtk.Button:
            btn = Gtk.Button()
            btn.add_css_class("flat")
            btn.set_child(Gtk.Label(label=label_txt, xalign=0.0))
            btn.connect("clicked", lambda _b, pp=pop: (pp.popdown(), cb()))
            box.append(btn)
            return btn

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
                else:
                    self._delete_note(existing_idx)
            elif txt:
                self.topo.notes.append(TextNote(x=float(wx), y=float(wy), text=txt))
                self.selected_note_idx = len(self.topo.notes) - 1
                self.selected_node_id = None
                self.selected_link_id = None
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

    def _on_drag_end(self, _g: Gtk.GestureDrag, _dx: float, _dy: float) -> None:
        self._drag_node_id = None
        self._drag_note_idx = None

    def _on_canvas_scroll(self, _c: Gtk.EventControllerScroll, _dx: float, dy: float) -> bool:
        factor = 0.9 if dy > 0 else 1.1
        self.zoom = max(0.4, min(2.2, self.zoom * factor))
        self.canvas.queue_draw()
        return True

    def _reset_view(self) -> None:
        self.zoom = 1.0
        self.pan_x = 0.0
        self.pan_y = 0.0
        self.canvas.queue_draw()

    def _draw_canvas(self, _area, cr, width: int, height: int) -> None:
        cr.set_source_rgb(0.08, 0.11, 0.16)
        cr.rectangle(0, 0, width, height)
        cr.fill()

        cr.save()
        cr.translate(self.pan_x, self.pan_y)
        cr.scale(self.zoom, self.zoom)

        # Subtle grid
        cr.set_source_rgba(0.25, 0.33, 0.45, 0.25)
        cr.set_line_width(1.0)
        step = 40
        max_w = int((width - self.pan_x) / self.zoom) + step
        max_h = int((height - self.pan_y) / self.zoom) + step
        for gx in range(0, max(2000, max_w), step):
            cr.move_to(gx, 0)
            cr.line_to(gx, max(1600, max_h))
        for gy in range(0, max(1600, max_h), step):
            cr.move_to(0, gy)
            cr.line_to(max(2000, max_w), gy)
        cr.stroke()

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
                cr.set_font_size(10.0)
                for lx, ly, if_txt in (
                    (na.x + ux * d_off, na.y + uy * d_off, a_short),
                    (nb.x - ux * d_off, nb.y - uy * d_off, b_short),
                ):
                    ext = cr.text_extents(if_txt)
                    pad_x, pad_y = 3.5, 2.0
                    rx = lx - ext.width / 2 - pad_x
                    ry = ly - ext.height / 2 - pad_y
                    rw = ext.width + pad_x * 2
                    rh = ext.height + pad_y * 2
                    cr.set_source_rgba(0.06, 0.09, 0.14, 0.88)
                    cr.rectangle(rx, ry, rw, rh)
                    cr.fill()
                    cr.set_source_rgb(0.86, 0.91, 0.97)
                    cr.move_to(lx - ext.width / 2, ly + ext.height / 2 - 1)
                    cr.show_text(if_txt)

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
        cr.set_font_size(11.5)
        self._note_rects = []
        for idx, note in enumerate(self.topo.notes):
            lines = note.text.splitlines() or [""]
            max_w = max((cr.text_extents(line).width for line in lines), default=20.0)
            line_h = 15.0
            rx, ry = note.x - 4.0, note.y - 2.0
            rw, rh = max(24.0, max_w + 8.0), len(lines) * line_h + 4.0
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
            for lidx, line in enumerate(lines):
                cr.move_to(note.x, note.y + 11.5 + lidx * line_h)
                cr.show_text(line)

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
            cr.set_font_size(12.5)
            ext = cr.text_extents(node.name)
            cr.set_source_rgb(0.95, 0.97, 1.0)
            cr.move_to(node.x - ext.width / 2, node.y + 45)
            cr.show_text(node.name)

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
        self._refresh_all()

    def _start_node(self, node_id: str) -> None:
        try:
            self.manager.start_node(node_id)
        except Exception as exc:
            self._set_status(f"Error: {exc}")
        self._refresh_all()

    def _stop_node(self, node_id: str) -> None:
        self._close_console_window(node_id)
        self.manager.stop_node(node_id)
        self._refresh_all()

    def _delete_node(self, node_id: str) -> None:
        self._close_console_window(node_id)
        self.manager.stop_node(node_id)
        self.topo.remove_node(node_id)
        if self.selected_node_id == node_id:
            self.selected_node_id = None
        if self._wire_src and self._wire_src[0] == node_id:
            self._wire_src = None
        self._refresh_all()

    def _delete_link(self, link_id: str) -> None:
        if link_id in self._capturing_links:
            for l in self.topo.links:
                if l.id == link_id:
                    self.manager.fabric.stop_capture(l.a_node, l.a_if)
                    break
            self._capturing_links.discard(link_id)
        self.topo.remove_link(link_id)
        if self.selected_link_id == link_id:
            self.selected_link_id = None
        self._refresh_all()

    def _delete_note(self, note_idx: int) -> None:
        if 0 <= note_idx < len(self.topo.notes):
            del self.topo.notes[note_idx]
        if self.selected_note_idx == note_idx:
            self.selected_note_idx = None
        elif self.selected_note_idx is not None and self.selected_note_idx > note_idx:
            self.selected_note_idx -= 1
        self._refresh_all()

    def _on_start_all(self) -> None:
        try:
            self.manager.start_all()
        except Exception as exc:
            self._set_status(f"Error: {exc}")
        self._refresh_all()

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
            self._start_node(node_id)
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
        self._close_all_consoles()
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
        self._refresh_all()

    def _load_path(self, path: Path) -> None:
        self._close_all_consoles()
        self.manager.stop_all()
        self.topo = Topology.load(path)
        self.topo_path = path if path.suffix.lower() != ".topo" else None
        self.lab_dir = PROJECTS_DIR / self.topo.name
        self.manager = LabManager(self.topo, lab_dir=self.lab_dir, on_node_state=self._on_node_state_bg)
        self.selected_node_id = None
        self.selected_link_id = None
        self.selected_note_idx = None
        self._wire_src = None
        self._note_rects = []
        self._reset_view()
        self._refresh_all()

    def _on_open_dialog(self) -> None:
        dlg = Gtk.FileDialog(title=self._tr("open"))
        flt = Gtk.FileFilter()
        flt.set_name("eNSP Topology (*.ensp.json, *.topo)")
        flt.add_pattern("*.ensp.json")
        flt.add_pattern("*.json")
        flt.add_pattern("*.topo")
        store = Gio.ListStore.new(Gtk.FileFilter)
        store.append(flt)
        dlg.set_filters(store)

        def _done(d, res):
            try:
                f = d.open_finish(res)
                if f:
                    self._load_path(Path(f.get_path()))
            except Exception:
                pass

        dlg.open(self, None, _done)

    def _on_save(self) -> None:
        if self.topo_path is not None:
            self.topo.save(self.topo_path)
            self._set_status(f"Saved {self.topo_path}")
            return
        dlg = Gtk.FileDialog(title=self._tr("save_as"))
        dlg.set_initial_name(f"{self.topo.name}.ensp.json")

        def _done(d, res):
            try:
                f = d.save_finish(res)
                if f:
                    self.topo_path = Path(f.get_path())
                    self.topo.save(self.topo_path)
                    self._set_status(f"Saved {self.topo_path}")
            except Exception:
                pass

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
        self.set_title(self._tr("app_title"))
        self.btn_new.set_label(self._tr("new_lab"))
        self.btn_open.set_label(self._tr("open"))
        self.btn_save.set_label(self._tr("save"))
        self.btn_examples.set_label(self._tr("examples"))
        self.btn_start_all.set_label(self._tr("start_all"))
        self.btn_stop_all.set_label(self._tr("stop_all"))
        self.btn_delete.set_label(self._tr("delete_sel"))
        self._btn_reset_view.set_label(self._tr("zoom_reset"))
        self.btn_init_assets.set_label(self._tr("init_assets"))
        self.btn_init_assets.set_tooltip_text(self._tr("init_assets_tip"))
        self._lbl_conn.set_label(self._tr("connections"))
        self.btn_tool_select._tile_label.set_label(self._tr("tool_pointer"))  # type: ignore[attr-defined]
        self.btn_tool_cable._tile_label.set_label(self._tr("tool_copper"))  # type: ignore[attr-defined]
        self.btn_tool_note._tile_label.set_label(self._tr("tool_note"))  # type: ignore[attr-defined]
        for grp_key, exp in self._group_expanders:
            exp.set_label(self._tr(grp_key))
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
                self.win._close_all_consoles()
                self.win.manager.stop_all()
                return False

            self.win.connect("close-request", _on_close_req)
        self.win.present()


def launch_gui(initial_file: str | None = None) -> int:
    app = EnspApp(initial_file=initial_file)
    return int(app.run([]))
