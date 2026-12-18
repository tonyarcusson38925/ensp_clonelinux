import os
import unittest

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Vte", "3.91")
from gi.repository import Gtk, Vte  # noqa: E402

from ensp_linux.gui import ConsoleWindow, EnspApp, EnspWindow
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

            win._begin_wire_from(n1.id, "Ethernet0/0/8")
            self.assertTrue(win.cable_active)
            win._finish_wire(n1.id, "Ethernet0/0/8", n2.id, "GE0/0/1")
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
            self.assertEqual(
                cwin.console.term.get_property("backspace-binding"),
                Vte.EraseBinding.ASCII_BACKSPACE,
            )
        finally:
            win._close_all_consoles()
            win.manager.stop_all()
            win.destroy()
