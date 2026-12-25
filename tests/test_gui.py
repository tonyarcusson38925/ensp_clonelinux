import os
import unittest

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Vte", "3.91")
from gi.repository import Vte  # noqa: E402

from ensp_linux.gui import ConsoleWindow, EnspApp, EnspWindow, HostConfigDialog
from ensp_linux.topology import TextNote


class TestGui(unittest.TestCase):
    _shared_app: EnspApp | None = None

    @classmethod
    def _get_app(cls) -> EnspApp:
        if cls._shared_app is None:
            app = EnspApp()
            app.register()
            cls._shared_app = app
        return cls._shared_app

    def test_window_instantiation_and_node_wiring(self) -> None:
        if not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"):
            self.skipTest("No graphical display available")
        win = EnspWindow(self._get_app())
        try:
            self.assertFalse(hasattr(win, "btn_wire"))
            self.assertFalse(hasattr(win, "console_book"))

            win._add_node_from_palette("AR1220")
            win._add_node_from_palette("S5700")
            self.assertEqual(len(win.topo.nodes), 2)
            n1, n2 = win.topo.nodes[0], win.topo.nodes[1]

            win._begin_wire_from(n1.id, "GE0/0/0")
            self.assertTrue(win.cable_active)
            win._finish_wire(n1.id, "GE0/0/0", n2.id, "GE0/0/1")
            self.assertIsNone(win._wire_src)
            self.assertEqual(len(win.topo.links), 1)

            mid_x = (n1.x + n2.x) / 2
            mid_y = (n1.y + n2.y) / 2
            hit = win._hit_link(mid_x, mid_y)
            self.assertIsNotNone(hit)
            self.assertIsNone(win._hit_link(mid_x, mid_y + 80))

            win._delete_link(hit.id)
            self.assertEqual(len(win.topo.links), 0)

            win._set_tool_mode("note")
            self.assertEqual(win.tool_mode, "note")
            win._set_tool_mode("select")
            win.topo.notes.append(TextNote(x=120.0, y=140.0, text="10.0.12.0/24"))
            note_idx = win._hit_note(135.0, 148.0)
            self.assertEqual(note_idx, 0)
            win.topo.notes[0].text = "10.0.99.0/24"
            win._delete_note(0)
            self.assertEqual(len(win.topo.notes), 0)

            self.assertTrue(win._on_canvas_drop(None, "USG5500", 320.0, 240.0))
            fw = win.topo.nodes[-1]
            self.assertEqual(fw.model, "USG5500")
            self.assertAlmostEqual(fw.x, 320.0)
            self.assertAlmostEqual(fw.y, 240.0)
            self.assertFalse(win._on_canvas_drop(None, "NONEXISTENT", 100.0, 100.0))

            win._toggle_lang()
            win._toggle_lang()
        finally:
            win._close_all_consoles()
            win.manager.stop_all()
            win.destroy()

    def test_standalone_console_window_backspace_binding(self) -> None:
        if not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"):
            self.skipTest("No graphical display available")
        win = EnspWindow(self._get_app())
        try:
            win._add_node_from_palette("PC")
            pc = win.topo.nodes[0]
            win._open_console_for(pc.id)
            self.assertIn(pc.id, win._console_windows)
            cwin = win._console_windows[pc.id]
            self.assertIsInstance(cwin, ConsoleWindow)
            self.assertIsNone(cwin.get_transient_for())
            self.assertEqual(
                cwin.console.term.get_property("backspace-binding"),
                Vte.EraseBinding.ASCII_BACKSPACE,
            )
        finally:
            win._close_all_consoles()
            win.manager.stop_all()
            win.destroy()

    def test_pc_graphical_config_dialog(self) -> None:
        if not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"):
            self.skipTest("No graphical display available")
        win = EnspWindow(self._get_app())
        try:
            win._add_node_from_palette("PC")
            pc = win.topo.nodes[0]
            self.assertTrue(win._is_host_node(pc))

            dlg = win._open_host_config_dialog(pc.id)
            self.assertIsInstance(dlg, HostConfigDialog)
            self.assertIsNone(dlg.get_transient_for())
            self.assertIs(win._open_host_config_dialog(pc.id), dlg)

            # Invalid IP should fail cleanly without mutating node config
            dlg.entry_ip.set_text("999.1.1.1")
            self.assertFalse(dlg.apply_changes())
            self.assertTrue(dlg.feedback_label.get_text())
            self.assertEqual(pc.settings.get("ip", ""), "")

            # Valid config applies and persists
            dlg.entry_name.set_text("OfficePC")
            dlg.entry_ip.set_text("192.168.50.10")
            dlg.entry_mask.set_text("255.255.255.0")
            dlg.entry_gw.set_text("192.168.50.1")
            dlg.entry_mac.set_text("00:e0:fc:50:00:10")
            self.assertTrue(dlg.apply_changes())
            self.assertEqual(pc.name, "OfficePC")
            self.assertEqual(pc.settings["ip"], "192.168.50.10")
            self.assertEqual(pc.settings["prefix"], 24)
            self.assertEqual(pc.settings["gateway"], "192.168.50.1")
            self.assertEqual(pc.mac, "00:e0:fc:50:00:10")

            # Live sync when host starts
            win._start_node(pc.id)
            host = win.manager.runners[pc.id]
            self.assertEqual(host.ip_addr, "192.168.50.10")
            dlg._run_quick_cmd("ipconfig")
            start, end = dlg.output_buf.get_bounds()
            self.assertIn("192.168.50.10", dlg.output_buf.get_text(start, end, False))

            # Clear IP
            dlg._clear_ip_fields()
            self.assertTrue(dlg.apply_changes())
            self.assertEqual(host.ip_addr, "")
            self.assertEqual(pc.settings["ip"], "")

            # DHCP mode toggle updates sensitivity and persists mode
            dlg.radio_dhcp.set_active(True)
            self.assertFalse(dlg.entry_ip.get_sensitive())
            self.assertTrue(dlg.btn_dhcp_renew.get_visible())
            self.assertTrue(dlg.apply_changes())
            self.assertEqual(host.ip_mode, "dhcp")
            self.assertEqual(pc.settings["ip_mode"], "dhcp")
            dlg.radio_static.set_active(True)
            self.assertTrue(dlg.entry_ip.get_sensitive())

            # Dirty flag & live language refresh on open HostConfigDialog
            self.assertTrue(win._dirty)
            self.assertTrue(win.get_title().startswith("* "))
            win._toggle_lang()
            win._toggle_lang()

            # Deleting link disconnects NetFabric endpoints immediately
            win._add_node_from_palette("PC")
            pc2 = win.topo.nodes[-1]
            win._finish_wire(pc.id, "Ethernet0/0/1", pc2.id, "Ethernet0/0/1")
            link = win.topo.links[0]
            self.assertIsNotNone(win.manager.fabric._endpoints[(pc.id, "Ethernet0/0/1")].peer)
            win._delete_link(link.id)
            self.assertIsNone(win.manager.fabric._endpoints[(pc.id, "Ethernet0/0/1")].peer)

            # Mouse-anchored zoom keeps world point under cursor fixed
            wx_before, wy_before = win._screen_to_world(400.0, 300.0)
            win._zoom_at(400.0, 300.0, 1.25)
            wx_after, wy_after = win._screen_to_world(400.0, 300.0)
            self.assertAlmostEqual(wx_before, wx_after, places=5)
            self.assertAlmostEqual(wy_before, wy_after, places=5)

            # Async runner error is surfaced in status bar
            host.state = "error"
            host.last_error = "simulated boot timeout"
            win._refresh_all()
            self.assertIn("simulated boot timeout", win.status_label.get_text())
            host.state = "running"
            host.last_error = ""

            # Client dialog exposes HttpClient & FtpClient tabs; Server exposes HttpServer/FtpServer/DNSServer
            self.assertTrue(hasattr(dlg, "entry_http_url"))
            self.assertTrue(hasattr(dlg, "entry_ftp_host"))
            self.assertTrue(hasattr(dlg, "ftp_local_list"))
            self.assertTrue(hasattr(dlg, "ftp_remote_list"))
            win._add_node_from_palette("Server")
            srv = win.topo.nodes[-1]
            win._open_host_config_dialog(srv.id)
            sdlg = win._config_dialogs[srv.id]
            self.assertTrue(hasattr(sdlg, "entry_hs_port"))
            self.assertTrue(hasattr(sdlg, "entry_fs_port"))
            self.assertTrue(hasattr(sdlg, "dns_list"))
            sdlg.entry_dns_dom.set_text("web.lab.local")
            sdlg.entry_dns_ip.set_text("192.168.50.100")
            sdlg._on_dns_record_change("add")
            self.assertEqual(srv.settings["dns_records"]["web.lab.local"], "192.168.50.100")
            sdlg.close()

            win._delete_node(pc.id)
            self.assertNotIn(pc.id, win._config_dialogs)
        finally:
            win._close_all_config_dialogs()
            win._close_all_consoles()
            win.manager.stop_all()
            win.destroy()

    def test_canvas_renders_cjk_notes_with_pango(self) -> None:
        import cairo

        if not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"):
            self.skipTest("No graphical display available")
        win = EnspWindow(self._get_app())
        try:
            win._add_node_from_palette("S5700", x=180.0, y=180.0)
            win.topo.notes.append(TextNote(x=20.0, y=20.0, text="校园网\r\n任务要求：VLAN 10"))
            surface = cairo.ImageSurface(cairo.FORMAT_ARGB32, 640, 480)
            cr = cairo.Context(surface)
            win._draw_canvas(win.canvas, cr, 640, 480)
            self.assertEqual(len(win._note_rects), 1)
            rx, ry, rw, rh = win._note_rects[0]
            self.assertGreater(rw, 60.0)
            self.assertGreater(rh, 20.0)
            self.assertEqual(win._hit_note(rx + 10.0, ry + 10.0), 0)
        finally:
            win._close_all_config_dialogs()
            win._close_all_consoles()
            win.manager.stop_all()
            win.destroy()
