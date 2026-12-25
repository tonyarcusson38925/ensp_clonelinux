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
        self.assertEqual(ar.device_type_id, 8)
        self.assertEqual(resolve_interface(ar, "g0/0/0").name, "GE0/0/0")
        self.assertEqual(resolve_interface(ar, "g0/0/1").name, "GE0/0/1")
        self.assertEqual(resolve_interface(ar, "e0/0/0").name, "Ethernet0/0/0")
        self.assertEqual(resolve_interface(ar, "e0/0/7").name, "Ethernet0/0/7")

        ar201 = resolve_model("AR201")
        self.assertEqual(ar201.model, "AR201")
        self.assertEqual(ar201.device_type_id, 33)
        self.assertEqual(resolve_interface(ar201, "g0/0/0").name, "Ethernet0/0/8")
        self.assertEqual(resolve_interface(ar201, "e0/0/8").name, "Ethernet0/0/8")

        for name, expected_dt in (("AR2220", 3), ("AR2240", 4), ("AR3260", 5)):
            m = resolve_model(name)
            self.assertEqual(m.device_type_id, expected_dt)
            self.assertEqual(
                [i.name for i in m.interfaces],
                ["GE0/0/0", "GE0/0/1", "GE0/0/2", "GE4/0/0", "GE4/0/1", "GE4/0/2", "GE4/0/3"],
            )
            self.assertEqual(m.slot_info, ((3, 9),))
            self.assertEqual(resolve_interface(m, "GigabitEthernet0/0/1").name, "GE0/0/1")
            self.assertEqual(resolve_interface(m, "g4/0/0").name, "GE4/0/0")
            self.assertEqual(m.interfaces[0].port_name, "GigabitEthernet")
            self.assertEqual(m.interfaces[0].encap_flag, 5)
            self.assertEqual(m.interfaces[0].engine_type, 1)

        from ensp_linux.net_fabric import PortEndpoint
        from ensp_linux.vrp_agent import _build_resource_cfg

        ar2220 = resolve_model("AR2220")
        eps = [(iface, PortEndpoint(ar2220.model, iface.name, None, None, 30000 + i, 31000 + i)) for i, iface in enumerate(ar2220.interfaces)]
        rcfg = _build_resource_cfg(ar2220, eps)
        self.assertIn("device_type = 3", rcfg)
        self.assertIn("slotinfo[3] = 9", rcfg)

        self.assertEqual(resolve_model("AC6005").device_type_id, 33)
        self.assertEqual(resolve_model("AC6605").device_type_id, 22)
        self.assertEqual(resolve_model("AP2030DN").device_type_id, 111)
        self.assertEqual(len(resolve_model("AP2030DN").interfaces), 7)
        self.assertEqual(resolve_model("AP6050").model, "AP6050DN")
        self.assertEqual(resolve_model("AP6050DN").device_type_id, 258)
        self.assertEqual(len(resolve_model("AP6050DN").interfaces), 4)
        self.assertEqual(resolve_model("AP7050").model, "AP7050DE")
        self.assertEqual(resolve_model("AP7050DE").device_type_id, 261)
        self.assertEqual(len(resolve_model("AP7050DE").interfaces), 4)
        self.assertEqual(resolve_model("AD9430DN").device_type_id, 245)
        self.assertEqual(len(resolve_model("AD9430DN").interfaces), 28)
        self.assertEqual(resolve_model("FRSW").backend, "unsupported")
        self.assertEqual(len(resolve_model("FRSW").interfaces), 16)

        # Prefix matching keeps real AR device_type_id
        self.assertEqual(resolve_model("AR2220-S").device_type_id, 3)
        self.assertEqual(resolve_model("AR2240C").device_type_id, 4)
        self.assertEqual(resolve_model("AR3260-X").device_type_id, 5)
        self.assertEqual(resolve_model("AR201-S").device_type_id, 33)

        # Verify 100% parity against ALL 22 official WLAN resource_*.cfg templates
        import re
        from ensp_linux.config import ASSETS_DIR
        tpl_dir = ASSETS_DIR / "templates"
        if tpl_dir.is_dir():
            tpls = sorted(tpl_dir.glob("resource_*.cfg"))
            self.assertGreaterEqual(len(tpls), 22)
            for p in tpls:
                stem = p.stem.replace("resource_", "")
                alias = stem.replace("ac_", "AC").replace("_AGN_US", "").replace("_E", "")
                mdef = resolve_model(alias)
                txt = p.read_text(encoding="utf-8", errors="replace")
                dt = int(re.search(r"device_type\s*=\s*(\d+)", txt).group(1))
                rows = re.findall(r"interface\[(\d+)\]\s*=\s*socket\[[^\]]+\]\[port_phy ([^\]]+)\]", txt)
                self.assertEqual(mdef.device_type_id, dt, f"dt mismatch for {p.name} ({mdef.model})")
                self.assertEqual(len(mdef.interfaces), len(rows), f"if count mismatch for {p.name} ({mdef.model})")
                for idx_s, body in rows:
                    kv = dict(re.findall(r"(\w+):(\S+)", body))
                    mi = mdef.interfaces[int(idx_s)]
                    for k in ("panel_port", "port_name", "cpu_port", "encap_flag", "engine_type", "port_type", "mod_id", "port_id", "phy_id"):
                        self.assertEqual(str(getattr(mi, k)), kv[k], f"{p.name} if[{idx_s}].{k}")

        sw = resolve_model("S5700-28C-HI")
        self.assertEqual(sw.model, "S5700")
        self.assertEqual(resolve_interface(sw, "g0/0/24").name, "GE0/0/24")

        s37 = resolve_model("S3700-26C-HI")
        self.assertEqual(s37.model, "S3700")
        self.assertEqual(len(s37.interfaces), 24)
        self.assertEqual([i.name for i in s37.interfaces[:22]], [f"Ethernet0/0/{i + 1}" for i in range(22)])
        self.assertEqual([i.name for i in s37.interfaces[22:]], ["GE0/0/1", "GE0/0/2"])
        self.assertEqual(s37.interfaces[22].slot_index, 22)
        self.assertEqual(s37.interfaces[23].slot_index, 23)

        self.assertEqual(resolve_model("Client").model, "PC")

    def test_topology_crud_and_roundtrip(self) -> None:
        topo = Topology(name="unit_lab")
        r1 = topo.add_node("AR1220", name="R1", x=100, y=100)
        sw1 = topo.add_node("S5700", name="LSW1", x=300, y=100)
        link = topo.add_link("R1", "GE0/0/0", "LSW1", "GE0/0/1")
        self.assertEqual(len(topo.links), 1)
        self.assertEqual(link.a_node, r1.id)
        self.assertEqual(link.b_node, sw1.id)

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "unit_lab.topo"
            topo.save(p)
            loaded = Topology.load(p)
            self.assertEqual(loaded.name, "unit_lab")
            self.assertEqual(len(loaded.nodes), 2)
            self.assertEqual(len(loaded.links), 1)

            with self.assertRaises(ValueError):
                topo.save(Path(tmp) / "legacy.ensp.json")
            with self.assertRaises(ValueError):
                Topology.load(Path(tmp) / "legacy.ensp.json")

            xml_p = Path(tmp) / "lab.topo"
            loaded.export_topo(xml_p)
            imported = Topology.import_topo(xml_p)
            self.assertEqual(len(imported.nodes), 2)
            self.assertEqual(len(imported.links), 1)

            # AR2220 non-sequential expansion port (GE4/0/2), pure Windows slot tag,
            # external startup_cfg copied into sibling <node_id>/ folder, and PC/Server settings round-trip
            t2 = Topology(name="ar2220_exp_rt")
            ext_cfg = Path(tmp) / "src_cfg" / "vrpcfg.zip"
            ext_cfg.parent.mkdir(parents=True)
            ext_cfg.write_bytes(b"dummy-cfg")
            edge = t2.add_node("AR2220", name="Edge1")
            edge.startup_cfg = str(ext_cfg)
            pc_n = t2.add_node("PC", name="PC1")
            pc_n.settings = {"ip_mode": "dhcp", "ip": "192.168.10.20", "prefix": 24, "gateway": "192.168.10.1", "dns": "223.5.5.5"}
            pc_n.raw_settings = " -simpc_ip 0.0.0.0  -simpc_mask 0.0.0.0  -simpc_gateway 0.0.0.0  -simpc_ipv6 2001:db8::1  -simpc_prefix 64  -simpc_dhcp_state 0 "
            srv_n = t2.add_node("Server", name="Srv1")
            srv_n.settings = {"ip": "10.1.30.1", "prefix": 24, "gateway": "10.1.30.254", "dns": "8.8.8.8"}
            srv_n.raw_settings = "-domain 0 -eth 00-E0-FC-00-00-01 -ipaddr 0.0.0.0 -ipmask 255.255.255.0 -gateway 0.0.0.0 -ipv6addr 2001:db8::2 -ipv4dns 0.0.0.0 -dnslist custom.local"
            lnk = t2.add_link("Edge1", "GE4/0/2", "PC1", "Ethernet0/0/1")
            lnk.extra_attrs = {"srcBoundRectIsMoved": "1", "srcOffset_X": "-12.0"}
            xml_p2 = Path(tmp) / "out_topo" / "exp.topo"
            t2.save(xml_p2)
            xml_txt = xml_p2.read_bytes().decode("gb18030")
            # Zero non-standard attributes in exported Windows .topo XML
            self.assertNotIn("srcIfName", xml_txt)
            self.assertNotIn("tarIfName", xml_txt)
            self.assertNotIn("startup_cfg=", xml_txt)
            self.assertIn('<slot isMainBoard="0" id="3" type="9" />', xml_txt)
            self.assertIn("-simpc_dhcp_state 1", xml_txt)
            self.assertIn("-simpc_ip 192.168.10.20", xml_txt)
            self.assertIn("-simpc_ipv6 2001:db8::1", xml_txt)
            self.assertIn("-ipaddr 10.1.30.1", xml_txt)
            self.assertIn("-ipv6addr 2001:db8::2", xml_txt)
            self.assertIn("-dnslist custom.local", xml_txt)
            self.assertIn('srcOffset_X="-12.0"', xml_txt)
            self.assertTrue((xml_p2.parent / edge.id / "vrpcfg.zip").exists())
            imp2 = Topology.load(xml_p2)
            self.assertEqual(imp2.links[0].a_if, "GE4/0/2")
            self.assertEqual(imp2.links[0].extra_attrs["srcOffset_X"], "-12.0")
            self.assertEqual(imp2.resolve_node("Edge1").startup_cfg, str(xml_p2.parent / edge.id / "vrpcfg.zip"))
            self.assertEqual(imp2.resolve_node("PC1").settings["ip_mode"], "dhcp")
            self.assertEqual(imp2.resolve_node("PC1").settings["ip"], "192.168.10.20")
            self.assertEqual(imp2.resolve_node("PC1").settings["dns"], "223.5.5.5")
            self.assertEqual(imp2.resolve_node("Srv1").settings["ip"], "10.1.30.1")
            self.assertEqual(imp2.resolve_node("Srv1").settings["gateway"], "10.1.30.254")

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

                # Persistence in topology .topo XML
                topo_path = Path(tmp) / "lab.topo"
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

    def test_dhcp_client_dora_release_and_topo_import(self) -> None:
        import socket
        import struct
        from ensp_linux.hosts import (
            DHCP_ACK,
            DHCP_DISCOVER,
            DHCP_MAGIC_COOKIE,
            DHCP_OFFER,
            DHCP_RELEASE,
            DHCP_REQUEST,
            _checksum,
        )

        seen_types: list[int] = []

        def _parse_req(frame: bytes) -> tuple[int, int, bytes, str] | None:
            if len(frame) < 14 + 20 + 8 + 240:
                return None
            ethertype = struct.unpack("!H", frame[12:14])[0]
            if ethertype != 0x0800:
                return None
            ip = frame[14:]
            if ip[9] != 17:
                return None
            sport, dport = struct.unpack("!HH", ip[20:24])
            if sport != 68 or dport != 67:
                return None
            bootp = ip[28:]
            if bootp[236:240] != DHCP_MAGIC_COOKIE:
                return None
            xid = struct.unpack("!I", bootp[4:8])[0]
            chaddr = bootp[28:34]
            ciaddr = socket.inet_ntoa(bootp[12:16])
            mtype = 0
            i = 240
            while i < len(bootp):
                c = bootp[i]
                if c == 0:
                    i += 1
                    continue
                if c == 255:
                    break
                ln = bootp[i + 1]
                if c == 53 and ln >= 1:
                    mtype = bootp[i + 2]
                i += 2 + ln
            return mtype, xid, chaddr, ciaddr

        def _build_reply(msg_type: int, xid: int, chaddr: bytes, dst_mac: bytes) -> bytes:
            hdr = struct.pack(
                "!BBBBIHH4s4s4s4s16s64s128s",
                2, 1, 6, 0, xid, 0, 0x8000,
                b"\x00" * 4,
                socket.inet_aton("192.168.77.50"),
                socket.inet_aton("192.168.77.1"),
                b"\x00" * 4,
                chaddr.ljust(16, b"\x00"),
                b"\x00" * 64,
                b"\x00" * 128,
            )
            opts = (
                DHCP_MAGIC_COOKIE
                + bytes([53, 1, msg_type])
                + bytes([54, 4]) + socket.inet_aton("192.168.77.1")
                + bytes([1, 4]) + socket.inet_aton("255.255.255.0")
                + bytes([3, 4]) + socket.inet_aton("192.168.77.1")
                + bytes([6, 8]) + socket.inet_aton("223.5.5.5") + socket.inet_aton("8.8.8.8")
                + bytes([51, 4]) + struct.pack("!I", 3600)
                + b"\xff"
            )
            dhcp = hdr + opts
            udp = struct.pack("!HHHH", 67, 68, 8 + len(dhcp), 0) + dhcp
            ip_hdr = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0,
                                           socket.inet_aton("192.168.77.1"), socket.inet_aton("255.255.255.255")))
            ip_hdr[10:12] = struct.pack("!H", _checksum(bytes(ip_hdr)))
            return dst_mac + b"\x00\xe0\xfc\x77\x00\x01" + struct.pack("!H", 0x0800) + bytes(ip_hdr) + udp

        fabric = NetFabric()
        fabric.start()
        with tempfile.TemporaryDirectory() as tmp:
            pc = NativeHost("pc1", "PC1", resolve_model("PC"), Path(tmp) / "pc1", fabric, mac="00:e0:fc:77:00:10")
            try:
                def _fake_srv(frame: bytes) -> None:
                    res = _parse_req(frame)
                    if not res:
                        return
                    mtype, xid, chaddr, _ciaddr = res
                    seen_types.append(mtype)
                    if mtype == DHCP_DISCOVER:
                        fabric.send_from("srv", "GE0/0/0", _build_reply(DHCP_OFFER, xid, chaddr, b"\xff" * 6))
                    elif mtype == DHCP_REQUEST:
                        fabric.send_from("srv", "GE0/0/0", _build_reply(DHCP_ACK, xid, chaddr, b"\xff" * 6))

                fabric.register_callback_port("srv", "GE0/0/0", _fake_srv)
                pc.start()
                fabric.connect("pc1", "Ethernet0/0/1", "srv", "GE0/0/0")

                out = pc.exec_line("ipconfig /renew")
                self.assertIn("DHCP bound: 192.168.77.50/24", out)
                self.assertEqual(pc.ip_addr, "192.168.77.50")
                self.assertEqual(pc.gateway, "192.168.77.1")
                self.assertEqual(pc.dns, "223.5.5.5, 8.8.8.8")
                self.assertEqual(pc.dhcp_server, "192.168.77.1")
                self.assertEqual(pc.dhcp_lease, 3600)
                self.assertEqual(pc.ip_mode, "dhcp")
                self.assertEqual(seen_types[:2], [DHCP_DISCOVER, DHCP_REQUEST])

                st = pc.exec_line("dhcp status")
                self.assertIn("DHCP", st)
                self.assertIn("bound", st)
                self.assertIn("3600s", st)

                rel_out = pc.exec_line("ipconfig /release")
                self.assertIn("released", rel_out)
                self.assertEqual(pc.ip_addr, "")
                self.assertEqual(pc.dhcp_status, "released")
                self.assertEqual(seen_types[-1], DHCP_RELEASE)

                # .topo import honors -simpc_dhcp_state 1 and AR2220 GE0/0/0..2
                xml_text = (
                    '<?xml version="1.0" encoding="utf-8" ?>\n'
                    '<topo version="1.3.00.100"><devices>'
                    '<dev id="11111111-1111-1111-1111-111111111111" name="PC_D" model="PC" '
                    'settings=" -simpc_dhcp_state 1 " cx="10" cy="10">'
                    '<slot number="slot17" isMainBoard="1"><interface sztype="Ethernet" interfacename="Ethernet" count="1"/></slot></dev>'
                    '<dev id="22222222-2222-2222-2222-222222222222" name="R_GE" model="AR2220" cx="100" cy="10">'
                    '<slot number="slot17" isMainBoard="1"><interface sztype="Ethernet" interfacename="GE" count="3"/></slot></dev>'
                    '</devices><lines>'
                    '<line srcDeviceID="11111111-1111-1111-1111-111111111111" destDeviceID="22222222-2222-2222-2222-222222222222">'
                    '<interfacePair lineName="Copper" srcIndex="0" tarIndex="0"/></line>'
                    '</lines><txttips/></topo>'
                )
                tp = Path(tmp) / "dhcp_ar2220.topo"
                tp.write_text(xml_text, encoding="utf-8")
                imported = Topology.import_topo(tp)
                self.assertEqual(imported.resolve_node("PC_D").settings.get("ip_mode"), "dhcp")
                self.assertEqual(imported.links[0].b_if, "GE0/0/0")
            finally:
                pc.stop()
                fabric.stop()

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

    def test_s3700_and_client_topo_roundtrip(self) -> None:
        raw_xml = (
            '<?xml version="1.0" encoding="UNICODE" ?>\r\n'
            '<topo version="1.3.00.100"><devices>'
            '<dev id="11111111-1111-1111-1111-111111111111" name="LSW3" model="S3700" cx="10" cy="10">'
            '<slot number="slot17" isMainBoard="1">'
            '<interface sztype="Ethernet" interfacename="Ethernet" count="22" />'
            '<interface sztype="Ethernet" interfacename="GE" count="2" />'
            '</slot></dev>'
            '<dev id="22222222-2222-2222-2222-222222222222" name="LSW1" model="S5700" cx="100" cy="10">'
            '<slot number="slot17" isMainBoard="1">'
            '<interface sztype="Ethernet" interfacename="GE" count="24" />'
            '</slot></dev>'
            '<dev id="33333333-3333-3333-3333-333333333333" name="Client1" model="Client" cx="200" cy="10" '
            'settings="-domain 0 -eth 54-89-98-8A-6C-E6 -ipaddr 192.168.10.101 -ipmask 255.255.255.0 -gateway 192.168.10.1">'
            '<slot number="slot17" isMainBoard="1">'
            '<interface sztype="Ethernet" interfacename="Ethernet" count="1" />'
            '</slot></dev>'
            '</devices><lines>'
            '<line srcDeviceID="22222222-2222-2222-2222-222222222222" destDeviceID="11111111-1111-1111-1111-111111111111">'
            '<interfacePair lineName="Copper" srcIndex="0" tarIndex="22" /></line>'
            '<line srcDeviceID="11111111-1111-1111-1111-111111111111" destDeviceID="33333333-3333-3333-3333-333333333333">'
            '<interfacePair lineName="Copper" srcIndex="2" tarIndex="0" /></line>'
            '</lines></topo>\r\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "s37_client.topo"
            p.write_text(raw_xml, encoding="utf-8")
            topo = Topology.import_topo(p)
            client = topo.resolve_node("Client1")
            self.assertEqual(client.model, "PC")
            self.assertEqual(client.settings["ip"], "192.168.10.101")
            self.assertEqual(client.settings["gateway"], "192.168.10.1")
            by_id = {n.id: n.name for n in topo.nodes}
            link_pairs = {(by_id[l.a_node], l.a_if, by_id[l.b_node], l.b_if) for l in topo.links}
            self.assertIn(("LSW1", "GE0/0/1", "LSW3", "GE0/0/1"), link_pairs)
            self.assertIn(("LSW3", "Ethernet0/0/3", "Client1", "Ethernet0/0/1"), link_pairs)

            # Export preserves -ipaddr format for Client and Ethernet-before-GE for fresh S3700
            out = Path(tmp) / "out.topo"
            client.settings["ip"] = "192.168.10.102"
            topo.add_node("S3700", name="LSW_NEW")
            topo.export_topo(out)
            out_txt = out.read_bytes().decode("gb18030")
            self.assertIn('name="Client1"', out_txt)
            self.assertIn('model="Client"', out_txt)
            self.assertIn("-ipaddr 192.168.10.102", out_txt)
            self.assertNotIn("-simpc_ip", out_txt)
            new_idx = out_txt.find('name="LSW_NEW"')
            eth_pos = out_txt.find('interfacename="Ethernet" count="22"', new_idx)
            ge_pos = out_txt.find('interfacename="GE" count="2"', new_idx)
            self.assertTrue(0 < eth_pos < ge_pos)

            # MCS (-simpc_* on Server backend) and STA (-simsta_*) preserve their exact flag formats
            t3 = Topology(name="host_formats")
            mcs = t3.add_node("MCS", name="MCS1")
            mcs.raw_settings = " -simpc_ip 1.1.1.2  -simpc_mask 255.255.255.0  -simpc_gateway 1.1.1.1 "
            mcs.settings = {"ip": "1.1.1.9", "prefix": 24, "gateway": "1.1.1.1"}
            sta = t3.add_node("STA", name="STA1")
            sta.raw_settings = " -simsta_ip 0.0.0.0  -simsta_mask 0.0.0.0  -simsta_gateway 0.0.0.0  -simsta_mac 54-89-98-9E-7D-8F  -simsta_check 0 "
            sta.settings = {"ip": "10.0.0.5", "prefix": 24, "gateway": "10.0.0.1"}
            p3 = Path(tmp) / "host_fmt.topo"
            t3.export_topo(p3)
            txt3 = p3.read_bytes().decode("gb18030")
            self.assertIn("-simpc_ip 1.1.1.9", txt3)
            self.assertNotIn("-ipaddr", txt3)
            self.assertIn("-simsta_ip 10.0.0.5", txt3)
            self.assertIn("-simsta_check 0", txt3)
            imp3 = Topology.import_topo(p3)
            self.assertEqual(imp3.resolve_node("STA1").settings["ip"], "10.0.0.5")
            self.assertEqual(imp3.resolve_node("STA1").settings["gateway"], "10.0.0.1")

            # Custom router raw_slots ordering (Ethernet before GE, like Campus_Network.topo) round-trips without swapping
            t4 = Topology(name="ar_slot_order")
            ar = t4.add_node("AR1220", name="AR0")
            ar.raw_slots = [{
                "attrib": {"number": "slot17", "isMainBoard": "1"},
                "interfaces": [
                    {"sztype": "Ethernet", "interfacename": "Ethernet", "count": "2"},
                    {"sztype": "Ethernet", "interfacename": "GE", "count": "4"},
                ],
            }]
            ar_b = t4.add_node("AR1220", name="AR1")
            ar_b.raw_slots = ar.raw_slots
            t4.add_link("AR0", "Ethernet0/0/1", "AR1", "GE0/0/1")
            p4 = Path(tmp) / "ar_slot.topo"
            t4.export_topo(p4)
            imp4 = Topology.import_topo(p4)
            self.assertEqual(imp4.links[0].a_if, "Ethernet0/0/1")
            self.assertEqual(imp4.links[0].b_if, "GE0/0/1")

    def test_native_server_http_get_and_closed_port(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fabric = NetFabric()
            fabric.start()
            client = NativeHost("cli1", "Client1", resolve_model("PC"), Path(tmp) / "cli1", fabric, mac="00:e0:fc:bb:00:01")
            srv = NativeHost("srv1", "Server1", resolve_model("Server"), Path(tmp) / "srv1", fabric, mac="00:e0:fc:bb:00:02")
            try:
                client.start()
                srv.start()
                fabric.connect("cli1", "Ethernet0/0/1", "srv1", "Ethernet0/0/1")
                client.configure_ip("10.50.0.2", "24")
                srv.configure_ip("10.50.0.100", "24")

                # Server has HTTP server enabled on port 80 by default
                self.assertIn("running (port=80)", srv.exec_line("http server status"))
                resp = client.exec_line("curl http://10.50.0.100/hello")
                self.assertIn("HTTP/1.1 200 OK", resp)
                self.assertIn("Server1", resp)
                self.assertIn("10.50.0.100:80", resp)
                self.assertIn("Path: /hello", resp)

                # Closed port returns RST -> connection refused
                refused = client.exec_line("http get http://10.50.0.100:8088/")
                self.assertIn("connection refused", refused)

                # Custom port & stop
                self.assertIn("8080", srv.exec_line("httpd start 8080"))
                resp2 = client.exec_line("http get http://10.50.0.100:8080/test")
                self.assertIn("HTTP/1.1 200 OK", resp2)
                self.assertIn("Path: /test", resp2)
                self.assertIn("stopped", srv.exec_line("http server stop"))
                refused2 = client.exec_line("curl http://10.50.0.100:8080/")
                self.assertIn("connection refused", refused2)
            finally:
                client.stop()
                srv.stop()
                fabric.stop()

    def test_native_ipv6_ndp_dns_ftp_and_cloud_udp_tunnel(self) -> None:
        from ensp_linux.net_fabric import alloc_free_udp_port, release_udp_port

        with tempfile.TemporaryDirectory() as tmp:
            fabric = NetFabric()
            fabric.start()
            pc1 = NativeHost("pc1", "PC1", resolve_model("PC"), Path(tmp) / "pc1", fabric, mac="00:e0:fc:cc:00:01")
            srv = NativeHost("srv1", "Server1", resolve_model("Server"), Path(tmp) / "srv1", fabric, mac="00:e0:fc:cc:00:02")
            try:
                pc1.start()
                srv.start()
                fabric.connect("pc1", "Ethernet0/0/1", "srv1", "Ethernet0/0/1")

                # 1) IPv6 + NDP + ICMPv6 ping (including ping auto-dispatch)
                pc1.exec_line("ipv6 2001:db8:1::10 64 2001:db8:1::1")
                srv.exec_line("ipv6 2001:db8:1::20 64 2001:db8:1::1")
                p6_out = pc1.exec_line("ping 2001:db8:1::20")
                self.assertIn("4 sent, 4 received", p6_out)
                self.assertIn("2001:db8:1::20", pc1.exec_line("ndp"))

                # 2) DNS server (UDP 53) + nslookup + hostname-based HTTP GET & ping
                pc1.configure_ip("10.60.0.2", "24", "", "10.60.0.100")
                srv.configure_ip("10.60.0.100", "24")
                self.assertIn("DNS record added", srv.exec_line("dns add www.lab.local 10.60.0.100"))
                self.assertIn("10.60.0.100", pc1.exec_line("nslookup www.lab.local"))
                self.assertIn("No A record", pc1.exec_line("nslookup missing.lab.local"))
                http_res = pc1.exec_line("curl http://www.lab.local/dns-ok")
                self.assertIn("HTTP/1.1 200 OK", http_res)
                self.assertIn("Path: /dns-ok", http_res)
                self.assertIn("4 sent, 4 received", pc1.exec_line("ping www.lab.local"))

                # 3) FTP server (TCP 21 + PASV) + client put/ls/get
                (Path(tmp) / "pc1" / "ftp").mkdir(parents=True, exist_ok=True)
                sample = b"hello-ensp-ftp-payload-0123456789"
                (Path(tmp) / "pc1" / "ftp" / "up.txt").write_bytes(sample)
                put_out = pc1.exec_line("ftp put 10.60.0.100 up.txt remote.txt")
                self.assertIn("Uploaded", put_out)
                ls_out = pc1.exec_line("ftp ls 10.60.0.100")
                self.assertIn("remote.txt", ls_out)
                get_out = pc1.exec_line("ftp get 10.60.0.100 remote.txt down.txt")
                self.assertIn("Downloaded", get_out)
                self.assertEqual((Path(tmp) / "pc1" / "ftp" / "down.txt").read_bytes(), sample)
            finally:
                pc1.stop()
                srv.stop()
                fabric.stop()

        # 4) Cloud UDP tunnel bridging between two separate NetFabrics
        with tempfile.TemporaryDirectory() as tmp:
            p_a = alloc_free_udp_port()
            p_b = alloc_free_udp_port()
            fa, fb = NetFabric(), NetFabric()
            fa.start()
            fb.start()
            ha = NativeHost("ha", "HA", resolve_model("PC"), Path(tmp) / "ha", fa, mac="00:e0:fc:dd:00:01")
            hb = NativeHost("hb", "HB", resolve_model("PC"), Path(tmp) / "hb", fb, mac="00:e0:fc:dd:00:02")
            ca = NativeHubBridge(
                "ca", "CA", resolve_model("Cloud"), fa, learn_mac=True,
                udp_bindings={"Ethernet0/0/2": {"local_port": p_a, "peer_host": "127.0.0.1", "peer_port": p_b}},
            )
            cb = NativeHubBridge(
                "cb", "CB", resolve_model("Cloud"), fb, learn_mac=True,
                udp_bindings={"Ethernet0/0/2": {"local_port": p_b, "peer_host": "127.0.0.1", "peer_port": p_a}},
            )
            try:
                ha.start()
                hb.start()
                ca.start()
                cb.start()
                fa.connect("ha", "Ethernet0/0/1", "ca", "Ethernet0/0/1")
                fb.connect("hb", "Ethernet0/0/1", "cb", "Ethernet0/0/1")
                ha.configure_ip("10.70.0.1", "24")
                hb.configure_ip("10.70.0.2", "24")
                self.assertIn("4 sent, 4 received", ha.exec_line("ping 10.70.0.2"))
            finally:
                ca.stop()
                cb.stop()
                ha.stop()
                hb.stop()
                fa.stop()
                fb.stop()
                release_udp_port(p_a)
                release_udp_port(p_b)

    def test_ipv6_topo_roundtrip(self) -> None:
        raw_xml = (
            '<?xml version="1.0" encoding="UNICODE" ?>\r\n'
            '<topo version="1.3.00.100"><devices>'
            '<dev id="11111111-1111-1111-1111-111111111111" name="PC1" model="PC" cx="10" cy="10" '
            'settings=" -simpc_ip 0.0.0.0  -simpc_mask 0.0.0.0  -simpc_gateway 0.0.0.0  '
            '-simpc_ipv6 2003::2  -simpc_prefix 64  -simpc_gatewayv6 2003::1  -simpc_dhcp_state 0 ">'
            '<slot number="slot17" isMainBoard="1"><interface sztype="Ethernet" interfacename="Ethernet" count="1" /></slot></dev>'
            '</devices><lines /></topo>\r\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "v6.topo"
            p.write_text(raw_xml, encoding="utf-8")
            t = Topology.import_topo(p)
            pc = t.resolve_node("PC1")
            self.assertEqual(pc.settings["ipv6"], "2003::2")
            self.assertEqual(pc.settings["ipv6_prefix"], 64)
            self.assertEqual(pc.settings["ipv6_gateway"], "2003::1")
            pc.settings["ipv6"] = "2003::9"
            out = Path(tmp) / "v6_out.topo"
            t.export_topo(out)
            t2 = Topology.import_topo(out)
            self.assertEqual(t2.resolve_node("PC1").settings["ipv6"], "2003::9")
            self.assertEqual(t2.resolve_node("PC1").settings["ipv6_gateway"], "2003::1")

    def test_lab_dir_unified_crlf_norm_and_srv_v6_placeholder(self) -> None:
        import socket
        import threading
        from ensp_linux.cli import _lab_dir_for
        from ensp_linux.config import PROJECTS_DIR
        from ensp_linux.console_bridge import TcpConsoleProxy
        from ensp_linux.net_fabric import alloc_free_tcp_port, release_tcp_port
        from ensp_linux.topology import _parse_win_ensp_host_settings

        # 1) CLI _lab_dir_for defaults to GUI's canonical PROJECTS_DIR / topo.name
        with tempfile.TemporaryDirectory() as tmp:
            t = Topology(name="__unit_unified_lab_dir_check__")
            p = Path(tmp) / "lab.topo"
            self.assertEqual(_lab_dir_for(p, t), PROJECTS_DIR / t.name)

        # 2) Server/Client placeholder 2000::2/64 gw 2000::1 is ignored; custom IPv6 is kept
        ph = _parse_win_ensp_host_settings(
            "-ipaddr 192.168.50.100 -ipmask 255.255.255.0 -gateway 192.168.50.1 "
            "-ipv6addr 2000::2 -ipv6gateway 2000::1 -prefixlen 64"
        )
        self.assertNotIn("ipv6", ph)
        cust = _parse_win_ensp_host_settings(
            "-ipaddr 192.168.50.100 -ipmask 255.255.255.0 -gateway 192.168.50.1 "
            "-ipv6addr 2001:db8::99 -ipv6gateway 2001:db8::1 -prefixlen 64"
        )
        self.assertEqual(cust["ipv6"], "2001:db8::99")

        # 3) TcpConsoleProxy collapses CRLF -> CR across single and split chunks
        p_listen = alloc_free_tcp_port()
        p_up = alloc_free_tcp_port()
        got = bytearray()
        done = threading.Event()
        up_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        up_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        up_srv.bind(("127.0.0.1", p_up))
        up_srv.listen(1)

        def _up_reader() -> None:
            conn, _ = up_srv.accept()
            conn.settimeout(0.5)
            try:
                while not done.is_set():
                    try:
                        c = conn.recv(1024)
                        if not c:
                            break
                        got.extend(c)
                        if len(got) >= 8:
                            break
                    except socket.timeout:
                        pass
            finally:
                conn.close()
                up_srv.close()

        th = threading.Thread(target=_up_reader, daemon=True)
        th.start()
        proxy = TcpConsoleProxy(p_listen, p_up, name="test-crlf")
        try:
            proxy.start()
            up_cli = socket.create_connection(("127.0.0.1", p_up), timeout=2.0)
            proxy.attach_upstream(up_cli)
            with socket.create_connection(("127.0.0.1", p_listen), timeout=2.0) as cli:
                cli.sendall(b"save\r\n")
                import time
                time.sleep(0.05)
                cli.sendall(b"ok\r")
                time.sleep(0.05)
                cli.sendall(b"\n")
                th.join(timeout=2.0)
            self.assertEqual(bytes(got), b"save\rok\r")
        finally:
            done.set()
            proxy.stop()
            release_tcp_port(p_listen)
            release_tcp_port(p_up)


class TestCliWorkflow(unittest.TestCase):
    def test_cli_init_add_up_status_down(self) -> None:
        import os
        import subprocess
        root = Path(__file__).resolve().parent.parent
        ensp_bin = str(root / "ensp")
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ)
            env["ENSP_PROJECTS_DIR"] = str(Path(tmp) / "projects")
            lab = str(Path(tmp) / "cli_lab.topo")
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

    def test_vrp_ready_prompt_matches_custom_sysname(self) -> None:
        from ensp_linux.wine_switch import _is_vrp_ready_prompt

        self.assertTrue(_is_vrp_ready_prompt(b"Press ENTER\r\n<Huawei>", (b"<Huawei>",)))
        self.assertTrue(_is_vrp_ready_prompt(b"\r\n<HZ-HZCampus-Acc01-S5731>", (b"<Huawei>",)))
        self.assertTrue(_is_vrp_ready_prompt(b"\r\n[Core-SW1]", (b"<Huawei>",)))
        self.assertTrue(_is_vrp_ready_prompt(b"\r\n<FW_Edge.1>  \x00", (b"<Huawei>",)))
        self.assertFalse(_is_vrp_ready_prompt(b"Press ENTER to get started.\r\n", (b"<Huawei>",)))
        self.assertFalse(_is_vrp_ready_prompt(b"\r\n[V200R003C00]", (b"<Huawei>",)))
        self.assertFalse(_is_vrp_ready_prompt(b"#####\r\n", (b"<Huawei>",)))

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

    def test_flash_efz_codec_roundtrip(self) -> None:
        from ensp_linux.startup_cfg import decode_flash_efz, encode_flash_efz

        raw = bytearray(b"\xff" * (16 * 1024))
        raw[0:24] = b"\x00\x10\x00\x80" + b"header-data-12345678"
        raw[4096:4120] = b"PK\x03\x04" + b"fake-zip-payload-123"
        raw[12288:12304] = b"tail-block-bytes"
        efz = encode_flash_efz(bytes(raw))
        self.assertTrue(efz.startswith(b"eNSP"))
        self.assertEqual(decode_flash_efz(efz), bytes(raw))
        with self.assertRaises(ValueError):
            encode_flash_efz(b"\xff" * 15)

    def test_export_topo_overwrites_stale_sibling_cfg(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            src_cfg = tdir / "src_vrpcfg.zip"
            src_cfg.write_bytes(b"NEW_CFG")
            topo = Topology("overwrite_test")
            r = topo.add_node("AR2220", name="R1")
            r.startup_cfg = str(src_cfg)

            out_dir = tdir / "out"
            stale = out_dir / r.id / "src_vrpcfg.zip"
            stale.parent.mkdir(parents=True)
            stale.write_bytes(b"OLD_CFG")

            topo.export_topo(out_dir / "overwrite_test.topo")
            self.assertEqual(stale.read_bytes(), b"NEW_CFG")

            # skip_cfg_nodes protects freshly synced device configs from being clobbered by old startup_cfg
            stale.write_bytes(b"FRESH_EXPORTED_CFG")
            topo.export_topo(out_dir / "overwrite_test.topo", skip_cfg_nodes={r.id})
            self.assertEqual(stale.read_bytes(), b"FRESH_EXPORTED_CFG")

    def test_export_device_configs_writes_vrpcfg_and_flash_efz(self) -> None:
        from ensp_linux.startup_cfg import decode_flash_efz, needs_apply
        from ensp_linux.vm import LabManager

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            lab_dir = tdir / "lab"
            topo_dir = tdir / "topo"
            topo = Topology("export_cfg_test")
            r = topo.add_node("AR2220", name="R1")
            sw = topo.add_node("S5700", name="SW1")

            r_dir = lab_dir / "nodes" / r.id
            r_dir.mkdir(parents=True)
            (r_dir / "vrpcfg.zip").write_bytes(b"FAKE_VRPCFG_ZIP")

            sw_dir = lab_dir / "nodes" / sw.id
            sw_dir.mkdir(parents=True)
            raw_flash = bytearray(b"\xff" * 4096)
            raw_flash[0:16] = b"SWITCH_FLASH_001"
            raw_flash[2048:2064] = b"VRPCFG_MARKER_02"
            (sw_dir / "flash.dat").write_bytes(bytes(raw_flash))

            mgr = LabManager(topo, lab_dir=lab_dir)
            try:
                exported = mgr.export_device_configs(topo_dir, use_disk_fallback=False)

                r_out = topo_dir / r.id / "vrpcfg.zip"
                sw_out = topo_dir / sw.id / "flash.efz"
                self.assertEqual(exported[r.id], r_out)
                self.assertEqual(exported[sw.id], sw_out)
                self.assertEqual(r_out.read_bytes(), b"FAKE_VRPCFG_ZIP")
                self.assertEqual(decode_flash_efz(sw_out.read_bytes()), bytes(raw_flash))
                self.assertEqual(r.startup_cfg, str(r_out))
                self.assertEqual(sw.startup_cfg, str(sw_out))
                # Marked applied in the node work dir so next boot does not replay over CLI
                self.assertFalse(needs_apply(r_dir, r_out))

                # Unsupported model raises explicit NotImplementedError instead of silently booting AR1220
                topo.add_node("FRSW", name="FRSW1")
                with self.assertRaises(NotImplementedError):
                    mgr.start_node("FRSW1")
            finally:
                mgr.stop_all()

