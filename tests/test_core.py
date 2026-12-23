import json
import tempfile
import unittest
from pathlib import Path

from ensp_linux.config import EXAMPLES_DIR
from ensp_linux.hosts import NativeHost, NativeHubBridge
from ensp_linux.models import resolve_interface, resolve_model
from ensp_linux.net_fabric import NetFabric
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
            if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
                txt = raw.decode("utf-16")
            else:
                try:
                    txt = raw.decode("utf-8")
                except UnicodeDecodeError:
                    txt = raw.decode("gb18030")
            if txt.lstrip().startswith("<?xml"):
                txt = txt[txt.find("?>") + 2 :]
            root = ET.fromstring(txt)
            xml_devs = len(root.findall("./devices/dev"))
            xml_pairs = len(root.findall("./lines/line/interfacePair"))
            xml_shapes = len(root.findall("./shapes/shape"))
            topo = Topology.import_topo(p)
            self.assertEqual(len(topo.nodes), xml_devs, f"Node count mismatch in {p.name}")
            self.assertEqual(len(topo.links), xml_pairs, f"Link count mismatch in {p.name}")
            self.assertEqual(len(topo.shapes), xml_shapes, f"Shape count mismatch in {p.name}")
            for note in topo.notes:
                self.assertNotIn("\ufffd", note.text, f"Replacement char in note of {p.name}")

        sec = next((t for t in topos if "Security Authentication" in t.name), None)
        if sec is not None:
            sec_topo = Topology.import_topo(sec)
            self.assertTrue(any("核心交换机" in n.text for n in sec_topo.notes))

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
            self.assertEqual(len(reimp.shapes), len(topo.shapes))

    def test_import_and_roundtrip_topo_shapes(self) -> None:
        xml_text = (
            '<?xml version="1.0" encoding="utf-8" ?>\n'
            '<topo version="1.3.00.100"><devices/><lines/>'
            '<shapes>'
            '<shape type="1" filloption="1" color="16776960" upleftcorner="15,73" width="483" height="401" startpt="0,0" endpt="0,0" borderStyle="0" borderWidth="1" />'
            '<shape type="2" filloption="0" color="16744448" upleftcorner="100,120" width="200" height="100" startpt="0,0" endpt="0,0" borderStyle="1" borderWidth="2" />'
            '<shape type="0" filloption="0" color="255" upleftcorner="0,0" width="0" height="0" startpt="10,20" endpt="30,40" borderStyle="5" borderWidth="1" />'
            '</shapes><txttips/></topo>'
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "shapes.topo"
            p.write_text(xml_text, encoding="utf-8")
            topo = Topology.import_topo(p)
            self.assertEqual(len(topo.shapes), 3)
            rect, ellipse, line = topo.shapes
            self.assertEqual((rect.shape_type, rect.x, rect.y, rect.width, rect.height, rect.color), (1, 15.0, 73.0, 483.0, 401.0, 16776960))
            self.assertEqual((ellipse.shape_type, ellipse.fill_option, ellipse.border_style), (2, 0, 1))
            self.assertEqual((line.shape_type, line.start_x, line.start_y, line.end_x, line.end_y), (0, 10.0, 20.0, 30.0, 40.0))
            out = Path(tmp) / "shapes_out.topo"
            topo.export_topo(out)
            reimp = Topology.import_topo(out)
            self.assertEqual(reimp.shapes, topo.shapes)

    def test_import_gb18030_topo_notes(self) -> None:
        xml_text = (
            '<?xml version="1.0" encoding="UNICODE" ?>\r\n'
            '<topo version="1.3.00.100">'
            '<devices>'
            '<dev id="11111111-1111-1111-1111-111111111111" name="核心SW" model="S5700" cx="100" cy="100" />'
            '</devices>'
            '<lines/>'
            '<txttips>'
            '<txttip left="20" top="40" content="校园网&#x0D;&#x0A;任务要求：配置VLAN" />'
            '</txttips>'
            '</topo>'
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "gbk_lab.topo"
            p.write_bytes(xml_text.encode("gb18030"))
            topo = Topology.import_topo(p)
            self.assertEqual(topo.nodes[0].name, "核心SW")
            self.assertEqual(topo.notes[0].text, "校园网\r\n任务要求：配置VLAN")
            self.assertNotIn("\ufffd", topo.notes[0].text)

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


class TestNativeHostsAndFabric(unittest.TestCase):
    def test_hub_repeater_and_pcap_capture(self) -> None:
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
                pcap_path = Path(tmp) / "pc1.pcap"
                fabric.start_capture("pc1", "Ethernet0/0/1", pcap_path)
                pc1.configure_ip("10.1.1.1", "24")
                pc2.configure_ip("10.1.1.2", "24")
                out = "\n".join(pc1.ping("10.1.1.2", count=2))
                self.assertIn("2 received", out)
                fabric.stop_capture("pc1", "Ethernet0/0/1")
                self.assertTrue(pcap_path.exists())
                self.assertGreater(pcap_path.stat().st_size, 24)
            finally:
                pc1.stop()
                pc2.stop()
                hub.stop()
                fabric.stop()

    def test_host_config_validation_and_live_update(self) -> None:
        from ensp_linux.hosts import normalize_mac
        from ensp_linux.vm import LabManager

        self.assertEqual(normalize_mac("00-E0-FC-AA-00-11"), "00:e0:fc:aa:00:11")
        with self.assertRaises(ValueError):
            normalize_mac("01:00:5e:00:00:01")  # multicast
        with self.assertRaises(ValueError):
            normalize_mac("not-a-mac")

        with tempfile.TemporaryDirectory() as tmp:
            topo = Topology("pc_cfg_test")
            pc1 = topo.add_node("PC", name="PC1")
            topo.add_node("PC", name="PC2")
            r1 = topo.add_node("AR1220", name="R1")
            mgr = LabManager(topo, lab_dir=Path(tmp) / "lab")
            try:
                # Configure while stopped
                cfg = mgr.apply_host_config(
                    pc1.id,
                    name="Client1",
                    ip="192.168.10.20",
                    mask="255.255.255.0",
                    gateway="192.168.10.1",
                    mac="00-E0-FC-12-34-56",
                )
                self.assertEqual(cfg["name"], "Client1")
                self.assertEqual(cfg["ip"], "192.168.10.20")
                self.assertEqual(cfg["prefix"], 24)
                self.assertEqual(cfg["mask"], "255.255.255.0")
                self.assertEqual(cfg["gateway"], "192.168.10.1")
                self.assertEqual(cfg["mac"], "00:e0:fc:12:34:56")

                # Persistence in topology JSON
                topo_path = Path(tmp) / "lab.ensp.json"
                topo.save(topo_path)
                reloaded = Topology.load(topo_path)
                r_pc = reloaded.resolve_node("Client1")
                self.assertEqual(r_pc.settings["ip"], "192.168.10.20")
                self.assertEqual(r_pc.mac, "00:e0:fc:12:34:56")

                # Start and verify live config loaded & updated
                runner = mgr.start_node(pc1.id)
                self.assertEqual(runner.ip_addr, "192.168.10.20")
                self.assertEqual(runner.mac, "00:e0:fc:12:34:56")

                mgr.apply_host_config(pc1.id, ip="10.0.0.5", mask="16", gateway="10.0.0.1")
                self.assertEqual(runner.ip_addr, "10.0.0.5")
                self.assertEqual(runner.prefix, 16)
                self.assertEqual(runner.gateway, "10.0.0.1")

                # Clear IP
                mgr.apply_host_config(pc1.id, ip="", gateway="")
                self.assertEqual(runner.ip_addr, "")
                self.assertEqual(runner.gateway, "")

                # Validation errors
                with self.assertRaises(ValueError):
                    mgr.apply_host_config(pc1.id, name="PC2")  # duplicate
                with self.assertRaises(ValueError):
                    mgr.apply_host_config(pc1.id, name="   ")  # empty
                with self.assertRaises(ValueError):
                    mgr.apply_host_config(pc1.id, ip="", gateway="10.0.0.1")
                with self.assertRaises(ValueError):
                    mgr.apply_host_config(pc1.id, ip="999.0.0.1", mask="24")
                with self.assertRaises(ValueError):
                    mgr.apply_host_config(r1.id, ip="10.0.0.1")  # not a host

                # CLI ipconfig change synced back to Topology on sync_host_settings()
                runner.exec_line("ipconfig 172.16.1.9 24 172.16.1.1")
                mgr.sync_host_settings()
                self.assertEqual(pc1.settings["ip"], "172.16.1.9")
                self.assertEqual(pc1.settings["gateway"], "172.16.1.1")

                # .topo XML export/import preserves PC settings
                xml_path = Path(tmp) / "pc_lab.topo"
                topo.export_topo(xml_path)
                reimp = Topology.import_topo(xml_path)
                r_pc = reimp.resolve_node(pc1.name)
                self.assertEqual(r_pc.settings["ip"], "172.16.1.9")
                self.assertEqual(r_pc.settings["gateway"], "172.16.1.1")
            finally:
                mgr.stop_all()

    def test_mac_uniqueness_fabric_restart_and_tracert(self) -> None:
        import struct

        topo = Topology("mac_test")
        n1 = topo.add_node("PC", name="PC1")
        n2 = topo.add_node("PC", name="PC2")
        topo.remove_node(n1.id)
        n3 = topo.add_node("PC", name="PC3")
        self.assertNotEqual(n2.mac, n3.mac)

        fabric = NetFabric()
        fabric.start()
        fabric.stop()
        fabric.start()
        self.assertIsNotNone(fabric._udp_send_sock)
        self.assertGreaterEqual(fabric._udp_send_sock.fileno(), 0)

        with tempfile.TemporaryDirectory() as tmp:
            pc1 = NativeHost("pc1", "PC1", resolve_model("PC"), Path(tmp) / "pc1", fabric, mac="00:e0:fc:cc:00:01")
            pc2 = NativeHost("pc2", "PC2", resolve_model("PC"), Path(tmp) / "pc2", fabric, mac="00:e0:fc:cc:00:02")
            try:
                pc1.start()
                pc2.start()
                pc1.configure_ip("10.2.2.1", "24")
                pc2.configure_ip("10.2.2.2", "24")
                fabric.connect("pc1", "Ethernet0/0/1", "pc2", "Ethernet0/0/1")

                # Off-subnet without gateway gives clear hint
                off = "\n".join(pc1.ping("10.99.99.1", count=1))
                self.assertIn("default gateway is not set", off)

                # Direct tracert reaches pc2
                tr_out = "\n".join(pc1.tracert("10.2.2.2", max_hops=3))
                self.assertIn("10.2.2.2", tr_out)
                self.assertIn("Trace complete.", tr_out)

                # Foreign ICMP ident reply must be ignored
                wrong_icmp = struct.pack("!BBHHH", 0, 0, 0, 0x9999, 1) + b"x" * 32
                ip_hdr = struct.pack(
                    "!BBHHHBBH4s4s",
                    0x45, 0, 20 + len(wrong_icmp), 1, 0, 64, 1, 0,
                    b"\x0a\x02\x02\x02", b"\x0a\x02\x02\x01",
                )
                import threading
                ev = threading.Event()
                pc1._ping_events[1] = ev
                pc1.on_frame(pc1.mac_bytes + pc2.mac_bytes + struct.pack("!H", 0x0800) + ip_hdr + wrong_icmp)
                self.assertFalse(ev.is_set())
                pc1._ping_events.pop(1, None)

                # disconnect_node severs link immediately
                fabric.disconnect_node("pc1")
                self.assertIsNone(fabric._endpoints[("pc1", "Ethernet0/0/1")].peer)
                self.assertIsNone(fabric._endpoints[("pc2", "Ethernet0/0/1")].peer)
            finally:
                pc1.stop()
                pc2.stop()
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
            subprocess.run([ensp_bin, "add-node", lab, "Hub", "--name", "HUB1"], check=True, env=env, stdout=subprocess.DEVNULL)
            subprocess.run([ensp_bin, "add-node", lab, "PC", "--name", "PC1"], check=True, env=env, stdout=subprocess.DEVNULL)
            subprocess.run([ensp_bin, "add-link", lab, "HUB1:Ethernet0/0/1", "PC1:Ethernet0/0/1"], check=True, env=env, stdout=subprocess.DEVNULL)
            subprocess.run([ensp_bin, "up", "-d", lab], check=True, env=env, stdout=subprocess.DEVNULL)
            try:
                st = subprocess.run([ensp_bin, "status", lab], check=True, env=env, capture_output=True, text=True)
                self.assertIn("HUB1", st.stdout)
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
        from unittest import mock
        from ensp_linux.vm import LabManager
        from ensp_linux.wine_firewall import WineFirewallRunner
        from ensp_linux.wine_switch import WineSwitchRunner

        with tempfile.TemporaryDirectory() as tmp:
            topo = Topology("be_test")
            sw = topo.add_node("S5700", name="SW1")
            fw = topo.add_node("USG5500", name="FW1")

            mgr = LabManager(topo, lab_dir=Path(tmp) / "lab")
            try:
                with mock.patch("ensp_linux.vm.wine_available", return_value=False):
                    with self.assertRaises(RuntimeError):
                        mgr._create_runner(sw)
                    with self.assertRaises(RuntimeError):
                        mgr._create_runner(fw)

                exe = Path("assets/wine_bins/LSW/s5700/eNSP_Switch.exe")
                if exe.exists():
                    with mock.patch("ensp_linux.vm.wine_available", return_value=True):
                        self.assertIsInstance(mgr._create_runner(sw), WineSwitchRunner)

                fw_exe = Path("assets/wine_bins/FW/USG5500/eNSP_Firewall.exe")
                if fw_exe.exists():
                    with mock.patch("ensp_linux.vm.wine_available", return_value=True):
                        self.assertIsInstance(mgr._create_runner(fw), WineFirewallRunner)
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

    def test_concurrent_port_reservation_no_collision(self) -> None:
        from ensp_linux.net_fabric import (
            alloc_free_tcp_port,
            alloc_free_udp_port,
            release_tcp_port,
            release_udp_port,
        )
        from ensp_linux.vrp_agent import QemuVrpRunner
        from ensp_linux.wine_switch import alloc_free_tcp_port_range

        tcp_ports: list[int] = []
        udp_ports: list[int] = []
        try:
            for _ in range(32):
                tcp_ports.append(alloc_free_tcp_port())
                udp_ports.append(alloc_free_udp_port())
            ranged = alloc_free_tcp_port_range(14000, 19999)
            tcp_ports.append(ranged)
            self.assertEqual(len(tcp_ports), len(set(tcp_ports)))
            self.assertEqual(len(udp_ports), len(set(udp_ports)))

            # Multiple QEMU runners created concurrently get strictly distinct ports
            fabric = NetFabric()
            try:
                m = resolve_model("AP2030DN")
                runners = [
                    QemuVrpRunner(f"id-{i}", f"AP{i}", m, Path("dummy.qcow2"), Path("/tmp/unused"), fabric)
                    for i in range(4)
                ]
                all_r_ports = []
                for r in runners:
                    all_r_ports.extend([r.console_port, r._internal_con_port, r.control_port, r.ftp_port, r.com2_port])
                self.assertEqual(len(all_r_ports), len(set(all_r_ports)))
                for r in runners:
                    r.stop()
                    self.assertEqual(len(r._owned_tcp_ports), 0)
            finally:
                fabric.stop()
        finally:
            for p in tcp_ports:
                release_tcp_port(p)
            for p in udp_ports:
                release_udp_port(p)

    def test_qemu_boot_log_and_ftp_retry(self) -> None:
        from unittest import mock
        from ensp_linux.vrp_agent import QemuVrpRunner

        with tempfile.TemporaryDirectory() as tmp:
            fabric = NetFabric()
            try:
                r = QemuVrpRunner(
                    "ad-id",
                    "AD1",
                    resolve_model("AD9430DN"),
                    Path("dummy.qcow2"),
                    Path(tmp) / "ad1",
                    fabric,
                )
                try:
                    calls = {"n": 0}

                    def _flaky(*_a, **_kw):
                        calls["n"] += 1
                        if calls["n"] < 2:
                            raise TimeoutError("transient ftp timeout")

                    with mock.patch("ensp_linux.vrp_agent._ftp_active_put", side_effect=_flaky):
                        r._ftp_put_with_retry("/upload/resource.cfg", b"cfg", retries=3, delay=0.01)
                    self.assertEqual(calls["n"], 2)
                    blog = (Path(tmp) / "ad1" / "boot.log").read_text(encoding="utf-8")
                    self.assertIn("attempt 1/3 failed", blog)
                finally:
                    r.stop()
            finally:
                fabric.stop()

    def test_com2_framed_send_splits_28_and_27(self) -> None:
        import threading
        import time
        from unittest import mock
        from ensp_linux.vrp_agent import QemuVrpRunner, _build_static_config_packet

        with tempfile.TemporaryDirectory() as tmp:
            fabric = NetFabric()
            try:
                wdir = Path(tmp) / "r2"
                wdir.mkdir(parents=True)
                com1 = wdir / "com1.log"
                com1.write_text("", encoding="utf-8")
                r = QemuVrpRunner("id-r2", "R2", resolve_model("AR2220"), Path("dummy.qcow2"), wdir, fabric)
                try:
                    pkt = _build_static_config_packet(b"\x01\x02\x03\x04", 56000, "10.0.2.15", "255.255.255.0", "id-r2")
                    sent: list[bytes] = []
                    fake_sock = mock.MagicMock()

                    def _record(chunk: bytes) -> None:
                        sent.append(chunk)
                        if len(sent) == 1:
                            def _writer() -> None:
                                time.sleep(0.05)
                                com1.write_text("2026-12-21 - Read data buf 12.\r\n", encoding="utf-8")
                                time.sleep(0.05)
                                with open(com1, "a", encoding="utf-8") as fh:
                                    fh.write("2026-12-21 - Read data buf 16.\r\n")
                            threading.Thread(target=_writer, daemon=True).start()

                    fake_sock.sendall.side_effect = _record
                    r._send_com2_framed(fake_sock, pkt)
                    self.assertEqual(len(sent), 2)
                    self.assertEqual(sent[0], pkt[:28])
                    self.assertEqual(sent[1], pkt[28:])
                finally:
                    r.stop()
            finally:
                fabric.stop()

    def test_startup_cfg_command_extraction_and_marker(self) -> None:
        import zipfile
        from ensp_linux.startup_cfg import (
            extract_vrp_commands,
            load_startup_cfg_text,
            mark_applied,
            needs_apply,
        )

        cfg = """#
sysname Demo-R1
#
interface Ethernet0/0/8
 ip address 10.88.10.1 255.255.255.0
#
ospf 1 router-id 1.1.1.1
 area 0.0.0.0
  network 10.88.10.0 0.0.0.255
#
interface Vlanif12
 ip address 10.88.12.1 255.255.255.0
return
"""
        cmds = extract_vrp_commands(cfg)
        self.assertEqual(cmds[0], "system-view")
        self.assertIn("sysname Demo-R1", cmds)
        self.assertIn("network 10.88.10.0 0.0.0.255", cmds)
        # Transitioning from indented sub-view back to top-level emits return + system-view
        idx_v12 = cmds.index("interface Vlanif12")
        self.assertEqual(cmds[idx_v12 - 2 : idx_v12], ["return", "system-view"])
        self.assertEqual(cmds[-1], "return")

        with tempfile.TemporaryDirectory() as tmp:
            p_zip = Path(tmp) / "vrpcfg.zip"
            with zipfile.ZipFile(p_zip, "w") as zf:
                zf.writestr("vrpcfg.cfg", cfg.encode("utf-8"))
            self.assertIn("sysname Demo-R1", load_startup_cfg_text(p_zip))
            wdir = Path(tmp) / "node"
            self.assertTrue(needs_apply(wdir, p_zip))
            mark_applied(wdir, p_zip)
            self.assertFalse(needs_apply(wdir, p_zip))

    def test_runtime_state_updates_on_callback(self) -> None:
        import json
        from ensp_linux.vm import LabManager

        with tempfile.TemporaryDirectory() as tmp:
            topo = Topology("rt_cb_test")
            n = topo.add_node("PC", name="PC1")
            mgr = LabManager(topo, lab_dir=Path(tmp) / "lab")
            try:
                runner = mgr.start_node(n.id)
                runner._set_state("custom_state")
                rt = json.loads(mgr.runtime_state_path().read_text(encoding="utf-8"))
                self.assertEqual(rt["nodes"][0]["state"], "custom_state")
            finally:
                mgr.stop_all()
            self.assertFalse(mgr.runtime_state_path().exists())

