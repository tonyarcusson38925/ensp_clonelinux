import json
import tempfile
import unittest
from pathlib import Path

from ensp_linux.assets import assets_ready
from ensp_linux.config import EXAMPLES_DIR
from ensp_linux.hosts import NativeHost, NativeHubBridge
from ensp_linux.models import resolve_interface, resolve_model
from ensp_linux.net_fabric import NetFabric
from ensp_linux.switch_vrp import NativeSwitchVrp
from ensp_linux.topology import Topology
from ensp_linux.vrp_agent import _build_static_config_packet


class TestModelsAndTopology(unittest.TestCase):
    def test_model_and_interface_resolution(self) -> None:
        ar = resolve_model("AR1220")
        self.assertEqual(ar.backend, "qemu_vrp")
        self.assertEqual(resolve_interface(ar, "g0/0/0").name, "Ethernet0/0/8")
        self.assertEqual(resolve_interface(ar, "e0/0/8").name, "Ethernet0/0/8")
        self.assertEqual(resolve_interface(ar, "e0/0/0").name, "Ethernet0/0/0")

        sw = resolve_model("S5700-28C-HI")
        self.assertEqual(sw.model, "S5700")
        self.assertEqual(resolve_interface(sw, "g0/0/24").name, "GE0/0/24")

    def test_topology_crud_and_roundtrip(self) -> None:
        topo = Topology(name="unit_lab")
        r1 = topo.add_node("AR1220", name="R1", x=100, y=100)
        sw1 = topo.add_node("S5700", name="LSW1", x=300, y=100)
        link = topo.add_link("R1", "GE0/0/0", "LSW1", "GE0/0/1")
        self.assertEqual(len(topo.links), 1)
        self.assertEqual(link.a_node, r1.id)
        self.assertEqual(link.b_node, sw1.id)

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "lab.ensp.json"
            topo.save(p)
            loaded = Topology.load(p)
            self.assertEqual(loaded.name, "unit_lab")
            self.assertEqual(len(loaded.nodes), 2)
            self.assertEqual(len(loaded.links), 1)

            xml_p = Path(tmp) / "lab.topo"
            loaded.export_topo(xml_p)
            imported = Topology.import_topo(xml_p)
            self.assertEqual(len(imported.nodes), 2)
            self.assertEqual(len(imported.links), 1)

    def test_import_official_example_topo(self) -> None:
        import xml.etree.ElementTree as ET

        if not EXAMPLES_DIR.exists():
            self.skipTest("examples not extracted")
        topos = sorted(EXAMPLES_DIR.rglob("*.topo"))
        self.assertTrue(len(topos) > 0)
        for p in topos:
            raw = p.read_bytes()
            txt = raw.decode("utf-16") if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else raw.decode("utf-8", errors="replace")
            if txt.lstrip().startswith("<?xml"):
                txt = txt[txt.find("?>") + 2 :]
            root = ET.fromstring(txt)
            xml_devs = len(root.findall("./devices/dev"))
            xml_pairs = len(root.findall("./lines/line/interfacePair"))
            topo = Topology.import_topo(p)
            self.assertEqual(len(topo.nodes), xml_devs, f"Node count mismatch in {p.name}")
            self.assertEqual(len(topo.links), xml_pairs, f"Link count mismatch in {p.name}")

        ospf = next((t for t in topos if "Lab 4-4" in t.name), topos[0])
        topo = Topology.import_topo(ospf)
        if "Lab 4-4" in ospf.name:
            r1 = topo.resolve_node("R1")
            self.assertEqual((r1.x, r1.y), (225.0, 518.0))
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "roundtrip.topo"
            topo.export_topo(out)
            reimp = Topology.import_topo(out)
            self.assertEqual((reimp.nodes[0].x, reimp.nodes[0].y), (topo.nodes[0].x, topo.nodes[0].y))

    def test_com2_static_config_packet_layout(self) -> None:
        pkt = _build_static_config_packet(
            b"\x11\x22\x33\x44",
            56000,
            "10.0.2.15",
            "255.255.255.0",
            "12345678-1234-1234-1234-1234567890AB",
        )
        self.assertEqual(len(pkt), 55)
        self.assertEqual(pkt[0:4], b"\x11\x22\x33\x44")
        self.assertEqual(pkt[4:6], (56000).to_bytes(2, "big"))
        self.assertEqual(pkt[8:12], bytes([10, 0, 2, 15]))
        self.assertEqual(pkt[12:16], bytes([255, 255, 255, 0]))
        dev_reconstructed = pkt[16:26] + pkt[28:55]
        self.assertTrue(dev_reconstructed.startswith(b"12345678-1234-1234-1234-1234567890AB\x00"))


class TestNativeSwitchAndHosts(unittest.TestCase):
    def test_switch_vlan_isolation_and_intervlan_routing_and_pcap(self) -> None:
        fabric = NetFabric()
        fabric.start()
        with tempfile.TemporaryDirectory() as tmp:
            sw = NativeSwitchVrp(
                node_id="sw1",
                node_name="LSW1",
                model=resolve_model("S5700"),
                work_dir=Path(tmp) / "sw1",
                fabric=fabric,
                mac="00:e0:fc:10:00:01",
            )
            pc1 = NativeHost(
                node_id="pc1",
                node_name="PC1",
                model=resolve_model("PC"),
                work_dir=Path(tmp) / "pc1",
                fabric=fabric,
                mac="00:e0:fc:aa:00:01",
            )
            pc2 = NativeHost(
                node_id="pc2",
                node_name="PC2",
                model=resolve_model("PC"),
                work_dir=Path(tmp) / "pc2",
                fabric=fabric,
                mac="00:e0:fc:aa:00:02",
            )
            pc3 = NativeHost(
                node_id="pc3",
                node_name="PC3",
                model=resolve_model("PC"),
                work_dir=Path(tmp) / "pc3",
                fabric=fabric,
                mac="00:e0:fc:aa:00:03",
            )
            try:
                sw.start()
                pc1.start()
                pc2.start()
                pc3.start()
                fabric.connect("pc1", "Ethernet0/0/1", "sw1", "GE0/0/1")
                fabric.connect("pc2", "Ethernet0/0/1", "sw1", "GE0/0/2")
                fabric.connect("pc3", "Ethernet0/0/1", "sw1", "GE0/0/3")

                pcap_path = Path(tmp) / "sw_g1.pcap"
                fabric.start_capture("sw1", "GE0/0/1", pcap_path)

                ctx = {"mode": "user", "if_name": "", "vlan_id": 1, "vlanif": 1}
                for cmd in [
                    "system-view",
                    "vlan batch 10 20",
                    "interface GigabitEthernet0/0/1",
                    "port link-type access",
                    "port default vlan 10",
                    "quit",
                    "interface GigabitEthernet0/0/2",
                    "port link-type access",
                    "port default vlan 10",
                    "quit",
                    "interface GigabitEthernet0/0/3",
                    "port link-type access",
                    "port default vlan 20",
                    "quit",
                    "interface Vlanif10",
                    "ip address 192.168.10.254 24",
                    "quit",
                    "interface Vlanif20",
                    "ip address 192.168.20.254 24",
                    "save",
                ]:
                    sw.exec_line(cmd, ctx)

                pc1.configure_ip("192.168.10.1", "24", "192.168.10.254")
                pc2.configure_ip("192.168.10.2", "24", "192.168.10.254")
                pc3.configure_ip("192.168.20.1", "24", "192.168.20.254")

                # Same VLAN L2 ping
                out_same = "\n".join(pc1.ping("192.168.10.2", count=2))
                self.assertIn("2 received", out_same)

                # Inter-VLAN L3 routing via switch Vlanif10/Vlanif20
                # First prime ARP from PC3 -> GW or let LSW1 learn PC3
                pc3.ping("192.168.20.254", count=1)
                out_routed = "\n".join(pc1.ping("192.168.20.1", count=2))
                self.assertIn("2 received", out_routed)

                # Switch CLI ping & MAC table check
                out_sw_ping = "\n".join(sw.ping("192.168.10.1", count=2))
                self.assertIn("2 packet(s) received", out_sw_ping)
                mac_disp = sw.exec_line("display mac-address", ctx)
                self.assertIn("GE0/0/1", mac_disp)

                fabric.stop_capture("sw1", "GE0/0/1")
                self.assertTrue(pcap_path.exists())
                self.assertGreater(pcap_path.stat().st_size, 24)
            finally:
                pc1.stop()
                pc2.stop()
                pc3.stop()
                sw.stop()
                fabric.stop()

    def test_hub_repeater(self) -> None:
        fabric = NetFabric()
        fabric.start()
        with tempfile.TemporaryDirectory() as tmp:
            hub = NativeHubBridge("hub1", "Hub1", resolve_model("Hub"), fabric)
            pc1 = NativeHost("pc1", "PC1", resolve_model("PC"), Path(tmp) / "pc1", fabric, mac="00:e0:fc:bb:00:01")
            pc2 = NativeHost("pc2", "PC2", resolve_model("PC"), Path(tmp) / "pc2", fabric, mac="00:e0:fc:bb:00:02")
            try:
                hub.start()
                pc1.start()
                pc2.start()
                fabric.connect("pc1", "Ethernet0/0/1", "hub1", "Ethernet0/0/1")
                fabric.connect("pc2", "Ethernet0/0/1", "hub1", "Ethernet0/0/2")
                pc1.configure_ip("10.1.1.1", "24")
                pc2.configure_ip("10.1.1.2", "24")
                out = "\n".join(pc1.ping("10.1.1.2", count=2))
                self.assertIn("2 received", out)
            finally:
                pc1.stop()
                pc2.stop()
                hub.stop()
                fabric.stop()


class TestCliWorkflow(unittest.TestCase):
    def test_cli_init_add_up_status_down(self) -> None:
        import os
        import subprocess
        root = Path(__file__).resolve().parent.parent
        ensp_bin = str(root / "ensp")
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ)
            env["ENSP_PROJECTS_DIR"] = str(Path(tmp) / "projects")
            lab = str(Path(tmp) / "cli_lab.ensp.json")
            subprocess.run([ensp_bin, "init", lab, "--name", "cli_lab"], check=True, env=env, stdout=subprocess.DEVNULL)
            subprocess.run([ensp_bin, "add-node", lab, "S5700", "--name", "LSW1"], check=True, env=env, stdout=subprocess.DEVNULL)
            subprocess.run([ensp_bin, "add-node", lab, "PC", "--name", "PC1"], check=True, env=env, stdout=subprocess.DEVNULL)
            subprocess.run([ensp_bin, "add-link", lab, "LSW1:GE0/0/1", "PC1:Ethernet0/0/1"], check=True, env=env, stdout=subprocess.DEVNULL)
            subprocess.run([ensp_bin, "up", "-d", lab], check=True, env=env, stdout=subprocess.DEVNULL)
            try:
                st = subprocess.run([ensp_bin, "status", lab], check=True, env=env, capture_output=True, text=True)
                self.assertIn("LSW1", st.stdout)
                self.assertIn("running", st.stdout)
            finally:
                subprocess.run([ensp_bin, "down", lab], check=True, env=env, stdout=subprocess.DEVNULL)


class TestWineSwitchHelpers(unittest.TestCase):
    def test_stub_packet_dll_pe_exports(self) -> None:
        import struct
        from ensp_linux.wine_switch import _WINPCAP_EXPORTS, build_stub_packet_dll

        raw = build_stub_packet_dll()
        self.assertEqual(raw[:2], b"MZ")
        pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
        self.assertEqual(raw[pe_off : pe_off + 4], b"PE\x00\x00")
        machine = struct.unpack_from("<H", raw, pe_off + 4)[0]
        self.assertEqual(machine, 0x014C)
        for sym in _WINPCAP_EXPORTS:
            self.assertIn(sym.encode("ascii") + b"\x00", raw)
        self.assertIn(b"4.1.0.2980\x00", raw)

    def test_switch_backend_selection(self) -> None:
        import os
        from unittest import mock
        from ensp_linux.switch_vrp import NativeSwitchVrp
        from ensp_linux.vm import LabManager
        from ensp_linux.wine_firewall import WineFirewallRunner
        from ensp_linux.wine_switch import WineSwitchRunner

        with tempfile.TemporaryDirectory() as tmp:
            topo = Topology("be_test")
            n_nat = topo.add_node("S5700", name="SW_NAT")
            n_nat.settings["backend"] = "native"
            n_wine = topo.add_node("S5700", name="SW_WINE")
            n_wine.settings["backend"] = "wine"
            n_auto = topo.add_node("S5700", name="SW_AUTO")

            fw_nat = topo.add_node("USG5500", name="FW_NAT")
            fw_nat.settings["backend"] = "native"
            fw_wine = topo.add_node("USG5500", name="FW_WINE")
            fw_wine.settings["backend"] = "wine"
            fw_auto = topo.add_node("USG5500", name="FW_AUTO")

            mgr = LabManager(topo, lab_dir=Path(tmp) / "lab")
            try:
                self.assertIsInstance(mgr._create_runner(n_nat), NativeSwitchVrp)
                self.assertIsInstance(mgr._create_runner(fw_nat), NativeSwitchVrp)

                with mock.patch("ensp_linux.vm.wine_available", return_value=False):
                    with self.assertRaises(RuntimeError):
                        mgr._create_runner(n_wine)
                    with self.assertRaises(RuntimeError):
                        mgr._create_runner(fw_wine)
                    self.assertIsInstance(mgr._create_runner(n_auto), NativeSwitchVrp)
                    self.assertIsInstance(mgr._create_runner(fw_auto), NativeSwitchVrp)

                exe = Path("assets/wine_bins/LSW/s5700/eNSP_Switch.exe")
                if exe.exists():
                    with mock.patch("ensp_linux.vm.wine_available", return_value=True):
                        self.assertIsInstance(mgr._create_runner(n_auto), WineSwitchRunner)
                        with mock.patch.dict(os.environ, {"ENSP_SWITCH_BACKEND": "native"}):
                            self.assertIsInstance(mgr._create_runner(n_auto), NativeSwitchVrp)

                fw_exe = Path("assets/wine_bins/FW/USG5500/eNSP_Firewall.exe")
                if fw_exe.exists():
                    with mock.patch("ensp_linux.vm.wine_available", return_value=True):
                        self.assertIsInstance(mgr._create_runner(fw_auto), WineFirewallRunner)
                        with mock.patch.dict(os.environ, {"ENSP_SWITCH_BACKEND": "native"}):
                            self.assertIsInstance(mgr._create_runner(fw_auto), NativeSwitchVrp)
            finally:
                mgr.stop_all()

    def test_firewall_exe_patch_helpers(self) -> None:
        from ensp_linux.wine_switch import patch_firewall_exe_bytes

        base = Path("assets/wine_bins/FW/USG5500")
        main_exe = base / "eNSP_Firewall.exe"
        if not main_exe.exists():
            self.skipTest("USG5500 assets not present")

        patched_main = patch_firewall_exe_bytes(main_exe.read_bytes(), is_main=True)
        self.assertEqual(len(patched_main), main_exe.stat().st_size)

        for rel in ("component1/eNSP_FW_P1.exe", "component2/eNSP_FW_P2.exe"):
            sub_exe = base / rel
            patched_sub = patch_firewall_exe_bytes(sub_exe.read_bytes(), is_main=False)
            self.assertEqual(len(patched_sub), sub_exe.stat().st_size)

    def test_winsock_offset_allocation_unique(self) -> None:
        from ensp_linux.wine_switch import alloc_winsock_offset, release_winsock_offset

        o1 = alloc_winsock_offset()
        o2 = alloc_winsock_offset()
        try:
            self.assertNotEqual(o1, o2)
        finally:
            release_winsock_offset(o1)
            release_winsock_offset(o2)

    def test_runtime_state_updates_on_callback(self) -> None:
        import json
        from ensp_linux.vm import LabManager

        with tempfile.TemporaryDirectory() as tmp:
            topo = Topology("rt_cb_test")
            n = topo.add_node("S5700", name="SW1")
            n.settings["backend"] = "native"
            mgr = LabManager(topo, lab_dir=Path(tmp) / "lab")
            try:
                runner = mgr.start_node(n.id)
                runner._set_state("custom_state")
                rt = json.loads(mgr.runtime_state_path().read_text(encoding="utf-8"))
                self.assertEqual(rt["nodes"][0]["state"], "custom_state")
            finally:
                mgr.stop_all()
            self.assertFalse(mgr.runtime_state_path().exists())

