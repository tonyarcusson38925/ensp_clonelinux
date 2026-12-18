import os
import unittest

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import Gtk  # noqa: E402

from ensp_linux.gui import EnspApp, EnspWindow


class TestGui(unittest.TestCase):
    def test_window_instantiation_and_node_wiring(self) -> None:
        if not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"):
            self.skipTest("No graphical display available")
        app = EnspApp()
        app.register()
        win = EnspWindow(app)
        try:
            win._add_node_from_palette("AR1220")
            win._add_node_from_palette("S5700")
            self.assertEqual(len(win.topo.nodes), 2)
            n1, n2 = win.topo.nodes[0], win.topo.nodes[1]
            win.topo.add_link(n1.id, "GE0/0/0", n2.id, "GE0/0/1")
            win._refresh_all()
            self.assertEqual(len(win.topo.links), 1)
        finally:
            win.manager.stop_all()
            win.destroy()
