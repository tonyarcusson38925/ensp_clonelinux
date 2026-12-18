"""GTK4 + Cairo + Vte 3.91 visual topology workbench for eNSP Linux."""

import math
import sys
import threading
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Rsvg", "2.0")
gi.require_version("Vte", "3.91")

from gi.repository import Gdk, GdkPixbuf, Gio, GLib, Gtk, Pango, Rsvg, Vte  # noqa: E402

from .app_icon import APP_ID
from .assets import assets_ready, init_assets
from .config import BASE_DIR, EXAMPLES_DIR, ICONS_DIR, PROJECTS_DIR
from .i18n import get_lang, set_lang, tr
from .models import DEVICE_MODELS, DeviceModel
from .topology import LinkConfig, NodeConfig, Topology
from .vm import LabManager


PALETTE_GROUPS = [
    ("routers", ["AR1220", "AR2220", "AR2240", "AR3260"]),
    ("switches", ["S3700", "S5700"]),
    ("wlan", ["AC6005", "AC6605", "AP2030DN", "AP6050DN", "AD9430DN"]),
    ("security", ["USG5500"]),
    ("hosts", ["PC", "Server", "Hub", "Cloud"]),
]


class IconCache:
    """Loads extracted PNG / SVG device icons into Cairo-renderable objects."""

    def __init__(self) -> None:
        self._pixbufs: dict[str, GdkPixbuf.Pixbuf] = {}
        self._svgs: dict[str, Rsvg.Handle] = {}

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

        pb = self._pixbufs.get(icon_file)
        if pb is None:
            try:
                pb = GdkPixbuf.Pixbuf.new_from_file_at_scale(str(path), int(size), int(size), True)
                self._pixbufs[icon_file] = pb
            except Exception:
                return False
        w = pb.get_width()
        h = pb.get_height()
        Gdk.cairo_set_source_pixbuf(cr, pb, cx - w / 2, cy - h / 2)
        cr.paint()
        return True


class ConsoleTab(Gtk.Box):
    """Embedded VTE 3.91 terminal connected to a node's TCP console port."""

    def __init__(self, node_id: str, node_name: str, port: int) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.node_id = node_id
        self.node_name = node_name
        self.port = port

        self.term = Vte.Terminal.new()
        self.term.set_hexpand(True)
        self.term.set_vexpand(True)
        self.term.set_scrollback_lines(4000)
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


class EnspWindow(Gtk.ApplicationWindow):
    """Main GTK4 visual workbench window."""

    def __init__(self, app: Gtk.Application, initial_file: str | None = None) -> None:
        super().__init__(application=app)
        self.set_default_size(1340, 840)

        self.lang = get_lang()
        self.topo_path: Path | None = Path(initial_file) if initial_file else None
        self.topo: Topology = (
            Topology.load(self.topo_path) if self.topo_path and self.topo_path.exists() else Topology(name="lab1")
        )
        self.lab_dir = PROJECTS_DIR / self.topo.name
        self.manager = LabManager(self.topo, lab_dir=self.lab_dir, on_node_state=self._on_node_state_bg)
        self.icons = IconCache()

        self.selected_node_id: str | None = None
        self.wire_mode: bool = False
        self.wire_src_node_id: str | None = None
        self.zoom: float = 1.0
        self.pan_x: float = 0.0
        self.pan_y: float = 0.0
        self._drag_node_id: str | None = None
        self._drag_start_x: float = 0.0
        self._drag_start_y: float = 0.0
        self._console_tabs: dict[str, ConsoleTab] = {}
        self._capturing_links: set[str] = set()

        self._build_ui()
        self._refresh_all()

    def _tr(self, key: str) -> str:
        return tr(key, self.lang)

    def _build_ui(self) -> None:
        self.set_title(self._tr("app_title"))

        # Header bar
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

        self.btn_start_all = Gtk.Button(label=self._tr("start_all"))
        self.btn_start_all.add_css_class("suggested-action")
        self.btn_start_all.connect("clicked", lambda _b: self._on_start_all())
        hb.pack_end(self.btn_start_all)

        self.btn_stop_all = Gtk.Button(label=self._tr("stop_all"))
        self.btn_stop_all.add_css_class("destructive-action")
        self.btn_stop_all.connect("clicked", lambda _b: self._on_stop_all())
        hb.pack_end(self.btn_stop_all)

        self.btn_wire = Gtk.ToggleButton(label=self._tr("wire_mode"))
        self.btn_wire.connect("toggled", self._on_wire_toggled)
        hb.pack_end(self.btn_wire)

        self.btn_delete = Gtk.Button(label=self._tr("delete_sel"))
        self.btn_delete.connect("clicked", lambda _b: self._on_delete_selected())
        hb.pack_end(self.btn_delete)

        self.btn_init_assets = Gtk.Button(label=self._tr("init_assets"))
        self.btn_init_assets.connect("clicked", lambda _b: self._on_init_assets())
        hb.pack_end(self.btn_init_assets)

        self.btn_lang = Gtk.Button(label="中文 / EN")
        self.btn_lang.connect("clicked", lambda _b: self._toggle_lang())
        hb.pack_end(self.btn_lang)

        # Outer vertical split: main workspace + console notebook
        outer_vpaned = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL)
        outer_vpaned.set_position(560)
        self.set_child(outer_vpaned)

        # Top horizontal split: left palette/lists + center canvas
        main_hpaned = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL)
        main_hpaned.set_position(270)
        outer_vpaned.set_start_child(main_hpaned)

        # Left sidebar
        sidebar_scroll = Gtk.ScrolledWindow()
        sidebar_scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        sidebar_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        sidebar_box.set_margin_top(8)
        sidebar_box.set_margin_bottom(8)
        sidebar_box.set_margin_start(8)
        sidebar_box.set_margin_end(8)
        sidebar_scroll.set_child(sidebar_box)
        main_hpaned.set_start_child(sidebar_scroll)

        lbl_pal = Gtk.Label(label=self._tr("devices_palette"), xalign=0.0)
        lbl_pal.add_css_class("heading")
        sidebar_box.append(lbl_pal)

        for grp_key, model_names in PALETTE_GROUPS:
            exp = Gtk.Expander(label=self._tr(grp_key))
            exp.set_expanded(grp_key in ("routers", "switches", "hosts"))
            flow = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
            for m_name in model_names:
                btn = Gtk.Button(label=f"+ {m_name}")
                btn.connect("clicked", lambda _b, mn=m_name: self._add_node_from_palette(mn))
                flow.append(btn)
            exp.set_child(flow)
            sidebar_box.append(exp)

        sidebar_box.append(Gtk.Separator())
        lbl_nodes = Gtk.Label(label=self._tr("topology_nodes"), xalign=0.0)
        lbl_nodes.add_css_class("heading")
        sidebar_box.append(lbl_nodes)

        self.nodes_list_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        sidebar_box.append(self.nodes_list_box)

        sidebar_box.append(Gtk.Separator())
        lbl_links = Gtk.Label(label=self._tr("links"), xalign=0.0)
        lbl_links.add_css_class("heading")
        sidebar_box.append(lbl_links)

        self.links_list_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        sidebar_box.append(self.links_list_box)

        # Center canvas + status bar
        canvas_wrap = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.canvas = Gtk.DrawingArea()
        self.canvas.set_hexpand(True)
        self.canvas.set_vexpand(True)
        self.canvas.set_draw_func(self._draw_canvas)
        self._install_canvas_gestures()
        canvas_wrap.append(self.canvas)

        self.status_label = Gtk.Label(xalign=0.0)
        self.status_label.set_margin_start(8)
        self.status_label.set_margin_end(8)
        self.status_label.set_margin_top(4)
        self.status_label.set_margin_bottom(4)
        canvas_wrap.append(self.status_label)
        main_hpaned.set_end_child(canvas_wrap)

        # Bottom VTE console notebook
        self.console_book = Gtk.Notebook()
        self.console_book.set_scrollable(True)
        placeholder = Gtk.Label(label=self._tr("no_console"))
        self.console_book.append_page(placeholder, Gtk.Label(label=self._tr("console_tabs")))
        outer_vpaned.set_end_child(self.console_book)

    def _build_examples_popover(self) -> None:
        pop = Gtk.Popover()
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        box.set_margin_top(6)
        box.set_margin_bottom(6)
        box.set_margin_start(6)
        box.set_margin_end(6)
        if EXAMPLES_DIR.exists():
            topos = sorted(EXAMPLES_DIR.rglob("*.topo"))[:20]
            for tp in topos:
                btn = Gtk.Button(label=tp.stem)
                btn.connect("clicked", lambda _b, p=tp, pp=pop: (pp.popdown(), self._load_path(p)))
                box.append(btn)
        if not box.get_first_child():
            box.append(Gtk.Label(label=self._tr("assets_missing")))
        scroll = Gtk.ScrolledWindow()
        scroll.set_min_content_width(240)
        scroll.set_min_content_height(260)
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

        scroll = Gtk.EventControllerScroll.new(Gtk.EventControllerScrollFlags.VERTICAL)
        scroll.connect("scroll", self._on_canvas_scroll)
        self.canvas.add_controller(scroll)

    def _screen_to_world(self, sx: float, sy: float) -> tuple[float, float]:
        return (sx - self.pan_x) / self.zoom, (sy - self.pan_y) / self.zoom

    def _hit_node(self, wx: float, wy: float) -> NodeConfig | None:
        for n in reversed(self.topo.nodes):
            if abs(wx - n.x) <= 32 and abs(wy - n.y) <= 32:
                return n
        return None

    def _on_canvas_pressed(self, gesture: Gtk.GestureClick, n_press: int, x: float, y: float) -> None:
        wx, wy = self._screen_to_world(x, y)
        hit = self._hit_node(wx, wy)
        btn = gesture.get_current_button()

        if self.wire_mode and btn == 1:
            if hit is None:
                self.wire_src_node_id = None
            elif self.wire_src_node_id is None:
                self.wire_src_node_id = hit.id
                self._set_status(f"Wire source: {hit.name} -> click destination node")
            elif self.wire_src_node_id != hit.id:
                src_id = self.wire_src_node_id
                self.wire_src_node_id = None
                self._prompt_wire_dialog(src_id, hit.id)
            self.canvas.queue_draw()
            return

        self.selected_node_id = hit.id if hit else None
        if hit and n_press == 2 and btn == 1:
            self._open_console_for(hit.id)
        self.canvas.queue_draw()

    def _on_drag_begin(self, _g: Gtk.GestureDrag, x: float, y: float) -> None:
        if self.wire_mode:
            return
        wx, wy = self._screen_to_world(x, y)
        hit = self._hit_node(wx, wy)
        if hit is not None:
            self._drag_node_id = hit.id
            self._drag_start_x = hit.x
            self._drag_start_y = hit.y
        else:
            self._drag_node_id = None
            self._drag_start_x = self.pan_x
            self._drag_start_y = self.pan_y

    def _on_drag_update(self, _g: Gtk.GestureDrag, dx: float, dy: float) -> None:
        if self.wire_mode:
            return
        if self._drag_node_id:
            try:
                node = self.topo.resolve_node(self._drag_node_id)
                node.x = max(40.0, self._drag_start_x + dx / self.zoom)
                node.y = max(40.0, self._drag_start_y + dy / self.zoom)
            except KeyError:
                pass
        else:
            self.pan_x = self._drag_start_x + dx
            self.pan_y = self._drag_start_y + dy
        self.canvas.queue_draw()

    def _on_drag_end(self, _g: Gtk.GestureDrag, _dx: float, _dy: float) -> None:
        self._drag_node_id = None

    def _on_canvas_scroll(self, _c: Gtk.EventControllerScroll, _dx: float, dy: float) -> bool:
        factor = 0.9 if dy > 0 else 1.1
        self.zoom = max(0.4, min(2.2, self.zoom * factor))
        self.canvas.queue_draw()
        return True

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
            up = (
                self.manager.node_state(na.id) == "running"
                and self.manager.node_state(nb.id) == "running"
            )
            cr.set_source_rgb(0.2, 0.85, 0.45) if up else cr.set_source_rgb(0.55, 0.62, 0.72)
            cr.set_line_width(2.4)
            cr.move_to(na.x, na.y)
            cr.line_to(nb.x, nb.y)
            cr.stroke()

            # Interface labels near endpoints
            cr.set_font_size(10.5)
            cr.set_source_rgb(0.85, 0.90, 0.96)
            lx1 = na.x + (nb.x - na.x) * 0.22
            ly1 = na.y + (nb.y - na.y) * 0.22
            lx2 = na.x + (nb.x - na.x) * 0.78
            ly2 = na.y + (nb.y - na.y) * 0.78
            cr.move_to(lx1 + 4, ly1 - 4)
            cr.show_text(link.a_if)
            cr.move_to(lx2 + 4, ly2 - 4)
            cr.show_text(link.b_if)

        # Draw text notes
        cr.set_font_size(11.5)
        for note in self.topo.notes:
            cr.set_source_rgba(0.95, 0.88, 0.55, 0.9)
            for idx, line in enumerate(note.text.splitlines()):
                cr.move_to(note.x, note.y + idx * 14)
                cr.show_text(line)

        # Draw nodes
        for node in self.topo.nodes:
            m = node.model_def()
            st = self.manager.node_state(node.id)
            is_sel = node.id == self.selected_node_id or node.id == self.wire_src_node_id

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

            # Name label
            cr.set_font_size(12.5)
            ext = cr.text_extents(node.name)
            cr.set_source_rgb(0.95, 0.97, 1.0)
            cr.move_to(node.x - ext.width / 2, node.y + 38)
            cr.show_text(node.name)

        cr.restore()

    def _set_status(self, msg: str) -> None:
        self.status_label.set_text(msg)

    def _refresh_all(self) -> None:
        self._refresh_sidebar()
        self.canvas.queue_draw()
        ready_txt = self._tr("assets_ready") if assets_ready() else self._tr("assets_missing")
        self._set_status(f"{self.topo.name} | {ready_txt}")

    def _refresh_sidebar(self) -> None:
        for box in (self.nodes_list_box, self.links_list_box):
            while child := box.get_first_child():
                box.remove(child)

        for n in self.topo.nodes:
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
            st = self.manager.node_state(n.id)
            lbl = Gtk.Label(label=f"{n.name} ({n.model}) [{st}]", xalign=0.0)
            lbl.set_hexpand(True)
            row.append(lbl)

            if st in ("running", "booting"):
                b_stop = Gtk.Button(label="■")
                b_stop.connect("clicked", lambda _b, nid=n.id: self._stop_node(nid))
                row.append(b_stop)
            else:
                b_start = Gtk.Button(label="▶")
                b_start.connect("clicked", lambda _b, nid=n.id: self._start_node(nid))
                row.append(b_start)

            b_con = Gtk.Button(label="CLI")
            b_con.connect("clicked", lambda _b, nid=n.id: self._open_console_for(nid))
            row.append(b_con)
            self.nodes_list_box.append(row)

        nmap = {n.id: n for n in self.topo.nodes}
        for l in self.topo.links:
            na = nmap.get(l.a_node)
            nb = nmap.get(l.b_node)
            if not na or not nb:
                continue
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
            lbl = Gtk.Label(label=f"{na.name}:{l.a_if} ↔ {nb.name}:{l.b_if}", xalign=0.0)
            lbl.set_hexpand(True)
            row.append(lbl)
            b_del = Gtk.Button(label="×")
            b_del.connect("clicked", lambda _b, lid=l.id: (self.topo.remove_link(lid), self._refresh_all()))
            row.append(b_del)
            self.links_list_box.append(row)

    def _on_node_state_bg(self, _node_id: str, _state: str) -> None:
        GLib.idle_add(self._refresh_all)

    def _add_node_from_palette(self, model_name: str) -> None:
        idx = len(self.topo.nodes)
        x = 140.0 + (idx % 4) * 160.0
        y = 120.0 + (idx // 4) * 140.0
        node = self.topo.add_node(model_name, x=x, y=y)
        self.selected_node_id = node.id
        self._refresh_all()

    def _on_wire_toggled(self, btn: Gtk.ToggleButton) -> None:
        self.wire_mode = btn.get_active()
        self.wire_src_node_id = None
        if self.wire_mode:
            self._set_status("Wire mode: click source node, then target node.")
        else:
            self._refresh_all()

    def _prompt_wire_dialog(self, src_id: str, dst_id: str) -> None:
        na = self.topo.resolve_node(src_id)
        nb = self.topo.resolve_node(dst_id)
        used_a = self.topo.used_interfaces(na.id)
        used_b = self.topo.used_interfaces(nb.id)
        free_a = [i.name for i in na.model_def().interfaces if i.name not in used_a]
        free_b = [i.name for i in nb.model_def().interfaces if i.name not in used_b]
        if not free_a or not free_b:
            self._set_status("No free interfaces available.")
            return

        dlg = Gtk.Window(title=self._tr("choose_iface"), transient_for=self, modal=True)
        dlg.set_default_size(360, 180)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        box.set_margin_top(12)
        box.set_margin_bottom(12)
        box.set_margin_start(12)
        box.set_margin_end(12)
        dlg.set_child(box)

        dd_a = Gtk.DropDown.new_from_strings(free_a)
        dd_b = Gtk.DropDown.new_from_strings(free_b)
        box.append(Gtk.Label(label=f"{na.name}:", xalign=0.0))
        box.append(dd_a)
        box.append(Gtk.Label(label=f"{nb.name}:", xalign=0.0))
        box.append(dd_b)

        btns = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8, halign=Gtk.Align.END)
        b_cancel = Gtk.Button(label=self._tr("cancel"))
        b_ok = Gtk.Button(label=self._tr("connect"))
        b_ok.add_css_class("suggested-action")
        b_cancel.connect("clicked", lambda _b: dlg.close())

        def _do_connect(_b):
            ia = free_a[dd_a.get_selected()]
            ib = free_b[dd_b.get_selected()]
            self.topo.add_link(na.id, ia, nb.id, ib)
            self.manager.sync_links()
            dlg.close()
            self._refresh_all()

        b_ok.connect("clicked", _do_connect)
        btns.append(b_cancel)
        btns.append(b_ok)
        box.append(btns)
        dlg.present()

    def _start_node(self, node_id: str) -> None:
        try:
            self.manager.start_node(node_id)
        except Exception as exc:
            self._set_status(f"Error: {exc}")
        self._refresh_all()

    def _stop_node(self, node_id: str) -> None:
        self.manager.stop_node(node_id)
        self._refresh_all()

    def _on_start_all(self) -> None:
        try:
            self.manager.start_all()
        except Exception as exc:
            self._set_status(f"Error: {exc}")
        self._refresh_all()

    def _on_stop_all(self) -> None:
        self.manager.stop_all()
        self._refresh_all()

    def _on_delete_selected(self) -> None:
        if self.selected_node_id:
            self.manager.stop_node(self.selected_node_id)
            self.topo.remove_node(self.selected_node_id)
            self.selected_node_id = None
            self._refresh_all()

    def _open_console_for(self, node_id: str) -> None:
        node = self.topo.resolve_node(node_id)
        port = self.manager.console_port(node_id)
        if not port:
            self._start_node(node_id)
            port = self.manager.console_port(node_id)
        if not port:
            self._set_status(f"{node.name} has no console.")
            return

        # Remove placeholder page if present
        if self.console_book.get_n_pages() == 1 and not self._console_tabs:
            self.console_book.remove_page(0)

        existing = self._console_tabs.get(node_id)
        if existing is not None:
            idx = self.console_book.page_num(existing)
            if idx >= 0:
                self.console_book.set_current_page(idx)
                return

        tab = ConsoleTab(node_id, node.name, port)
        self._console_tabs[node_id] = tab

        hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        hdr.append(Gtk.Label(label=node.name))
        b_x = Gtk.Button(label="×")
        b_x.add_css_class("flat")

        def _close(_b):
            idx = self.console_book.page_num(tab)
            if idx >= 0:
                self.console_book.remove_page(idx)
            self._console_tabs.pop(node_id, None)

        b_x.connect("clicked", _close)
        hdr.append(b_x)

        page_idx = self.console_book.append_page(tab, hdr)
        self.console_book.set_current_page(page_idx)

    def _on_new_lab(self) -> None:
        self.manager.stop_all()
        self.topo = Topology(name=f"lab_{len(self.topo.nodes) + 1}")
        self.topo_path = None
        self.lab_dir = PROJECTS_DIR / self.topo.name
        self.manager = LabManager(self.topo, lab_dir=self.lab_dir, on_node_state=self._on_node_state_bg)
        self._refresh_all()

    def _load_path(self, path: Path) -> None:
        self.manager.stop_all()
        self.topo = Topology.load(path)
        self.topo_path = path if path.suffix.lower() != ".topo" else None
        self.lab_dir = PROJECTS_DIR / self.topo.name
        self.manager = LabManager(self.topo, lab_dir=self.lab_dir, on_node_state=self._on_node_state_bg)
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
        self.btn_wire.set_label(self._tr("wire_mode"))
        self.btn_delete.set_label(self._tr("delete_sel"))
        self.btn_init_assets.set_label(self._tr("init_assets"))
        self._refresh_all()


class EnspApp(Gtk.Application):
    def __init__(self, initial_file: str | None = None) -> None:
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.NON_UNIQUE)
        self.initial_file = initial_file
        self.win: EnspWindow | None = None

    def do_activate(self) -> None:
        if self.win is None:
            self.win = EnspWindow(self, initial_file=self.initial_file)
            self.win.connect("close-request", lambda _w: (self.win.manager.stop_all(), False)[1])
        self.win.present()


def launch_gui(initial_file: str | None = None) -> int:
    app = EnspApp(initial_file=initial_file)
    return int(app.run([]))
