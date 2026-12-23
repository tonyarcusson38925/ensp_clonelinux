import socket
import tempfile
import time
import unittest
from pathlib import Path

from ensp_linux.assets import assets_ready
from ensp_linux.config import ASSETS_DIR
from ensp_linux.hosts import NativeHost
from ensp_linux.models import resolve_model
from ensp_linux.net_fabric import NetFabric
from ensp_linux.vrp_agent import QemuVrpRunner
from ensp_linux.wine_firewall import WineFirewallRunner
from ensp_linux.wine_switch import WineSwitchRunner, wine_available


def _vrp_cmd(sock: socket.socket, cmd: str, wait: float = 1.0) -> str:
    if cmd:
        sock.sendall((cmd + "\r\n").encode("utf-8"))
    time.sleep(wait)
    out = bytearray()
    while True:
        try:
            chunk = sock.recv(4096)
            if not chunk:
                break
            out.extend(chunk)
        except socket.timeout:
            break
    return out.decode("utf-8", errors="replace")


class TestQemuVrpIntegration(unittest.TestCase):
    def test_two_ar1220_routers_boot_and_ping(self) -> None:
        if not assets_ready():
            self.skipTest("eNSP base qcow2 images not initialized")
        fabric = NetFabric()
        fabric.start()
        with tempfile.TemporaryDirectory(prefix="ensp_int_") as tmp:
            m = resolve_model("AR1220")
            r1 = QemuVrpRunner(
                "11111111-1111-1111-1111-111111111111",
                "R1",
                m,
                Path("assets/images/AR_Base.qcow2").resolve(),
                Path(tmp) / "R1",
                fabric,
                mac="00:e0:fc:01:00:01",
            )
            r2 = QemuVrpRunner(
                "22222222-2222-2222-2222-222222222222",
                "R2",
                m,
                Path("assets/images/AR_Base.qcow2").resolve(),
                Path(tmp) / "R2",
                fabric,
                mac="00:e0:fc:02:00:01",
            )
            early_con = None
            try:
                r1.start()
                r2.start()
                # Simulate GUI ConsoleTab connecting while QEMU is still booting
                early_con = socket.create_connection(("127.0.0.1", r1.console_port), timeout=5.0)
                fabric.connect(r1.node_id, "GE0/0/0", r2.node_id, "GE0/0/0")
                deadline = time.monotonic() + 70.0
                while (r1.state == "booting" or r2.state == "booting") and time.monotonic() < deadline:
                    time.sleep(0.5)
                self.assertEqual(r1.state, "running", f"R1 error: {r1.last_error}")
                self.assertEqual(r2.state, "running", f"R2 error: {r2.last_error}")

                with socket.create_connection(("127.0.0.1", r1.console_port), timeout=5.0) as s1, \
                     socket.create_connection(("127.0.0.1", r2.console_port), timeout=5.0) as s2:
                    s1.settimeout(1.0)
                    s2.settimeout(1.0)
                    for s in (s1, s2):
                        for _ in range(15):
                            if ">" in _vrp_cmd(s, "\r\n", 0.4):
                                break

                    _vrp_cmd(s1, "system-view\ninterface GigabitEthernet0/0/0\nip address 10.12.0.1 24\nundo shutdown\nreturn", 1.5)
                    _vrp_cmd(s2, "system-view\ninterface GigabitEthernet0/0/0\nip address 10.12.0.2 24\nundo shutdown\nreturn", 1.5)
                    time.sleep(2.0)
                    ping_out = _vrp_cmd(s1, "ping -c 3 10.12.0.2", 4.5)
                    self.assertIn("3 packet(s) received", ping_out, f"Ping failed:\n{ping_out}")
            finally:
                if early_con is not None:
                    early_con.close()
                r1.stop()
                r2.stop()
                fabric.stop()


class TestWineSwitchIntegration(unittest.TestCase):
    def test_wine_s5700_boot_and_ping_host(self) -> None:
        exe = (ASSETS_DIR / "wine_bins" / "LSW" / "s5700" / "eNSP_Switch.exe").resolve()
        if not wine_available() or not exe.exists():
            self.skipTest("Wine (wine32/wine) or eNSP_Switch.exe not available")

        fabric = NetFabric()
        fabric.start()
        with tempfile.TemporaryDirectory(prefix="ensp_wine_int_") as tmp:
            tmp_p = Path(tmp)
            sw = WineSwitchRunner(
                node_id="sw1",
                node_name="LSW1",
                model=resolve_model("S5700"),
                exe_path=exe,
                work_dir=tmp_p / "sw1",
                fabric=fabric,
                mac="00:e0:fc:21:00:01",
            )
            pc = NativeHost(
                node_id="pc1",
                node_name="PC1",
                model=resolve_model("PC"),
                work_dir=tmp_p / "pc1",
                fabric=fabric,
                mac="00:e0:fc:21:00:02",
            )
            try:
                sw.start()
                pc.start()
                fabric.connect(pc.node_id, "Ethernet0/0/1", sw.node_id, "GE0/0/1")
                pc.configure_ip("10.22.0.2", "24", "10.22.0.1")

                deadline = time.monotonic() + 30.0
                while sw.state != "running" and time.monotonic() < deadline:
                    time.sleep(0.25)
                self.assertEqual(sw.state, "running")

                with socket.create_connection(("127.0.0.1", sw.console_port), timeout=5.0) as s:
                    s.settimeout(0.5)
                    for cmd in [
                        "system-view",
                        "interface GigabitEthernet 0/0/1",
                        "stp edged-port enable",
                        "quit",
                        "interface Vlanif 1",
                        "ip address 10.22.0.1 24",
                        "quit",
                        "quit",
                    ]:
                        _vrp_cmd(s, cmd, 0.35)

                ping_out = "\n".join(pc.ping("10.22.0.1", count=3))
                self.assertIn("3 received", ping_out, f"Wine S5700 ping failed:\n{ping_out}")
            finally:
                pc.stop()
                sw.stop()
                fabric.stop()

    def test_wine_multiple_switches_concurrent_boot(self) -> None:
        exe_37 = (ASSETS_DIR / "wine_bins" / "LSW" / "s3700" / "eNSP_Switch.exe").resolve()
        exe_57 = (ASSETS_DIR / "wine_bins" / "LSW" / "s5700" / "eNSP_Switch.exe").resolve()
        if not wine_available() or not exe_37.exists() or not exe_57.exists():
            self.skipTest("Wine or S3700/S5700 binaries not available")

        fabric = NetFabric()
        fabric.start()
        with tempfile.TemporaryDirectory(prefix="ensp_wine_multi_") as tmp:
            tmp_p = Path(tmp)
            sw1 = WineSwitchRunner(
                node_id="sw1",
                node_name="LSW1",
                model=resolve_model("S3700"),
                exe_path=exe_37,
                work_dir=tmp_p / "sw1",
                fabric=fabric,
                mac="00:e0:fc:22:00:01",
            )
            sw2 = WineSwitchRunner(
                node_id="sw2",
                node_name="LSW2",
                model=resolve_model("S5700"),
                exe_path=exe_57,
                work_dir=tmp_p / "sw2",
                fabric=fabric,
                mac="00:e0:fc:22:00:02",
            )
            try:
                sw1.start()
                sw2.start()
                deadline = time.monotonic() + 35.0
                while (sw1.state == "booting" or sw2.state == "booting") and time.monotonic() < deadline:
                    time.sleep(0.25)
                self.assertEqual(sw1.state, "running")
                self.assertEqual(sw2.state, "running")
            finally:
                sw1.stop()
                sw2.stop()
                fabric.stop()


class TestWineFirewallIntegration(unittest.TestCase):
    def test_wine_usg5500_boot_and_ping_through_zones(self) -> None:
        exe = (ASSETS_DIR / "wine_bins" / "FW" / "USG5500" / "eNSP_Firewall.exe").resolve()
        if not wine_available() or not exe.exists():
            self.skipTest("Wine (wine32/wine) or eNSP_Firewall.exe not available")

        fabric = NetFabric()
        fabric.start()
        with tempfile.TemporaryDirectory(prefix="ensp_fw_int_") as tmp:
            tmp_p = Path(tmp)
            fw = WineFirewallRunner(
                node_id="fw1",
                node_name="FW1",
                model=resolve_model("USG5500"),
                exe_path=exe,
                work_dir=tmp_p / "fw1",
                fabric=fabric,
                mac="00:e0:fc:31:00:01",
            )
            pc1 = NativeHost(
                node_id="pc1",
                node_name="PC1",
                model=resolve_model("PC"),
                work_dir=tmp_p / "pc1",
                fabric=fabric,
                mac="00:e0:fc:31:00:02",
            )
            pc2 = NativeHost(
                node_id="pc2",
                node_name="PC2",
                model=resolve_model("PC"),
                work_dir=tmp_p / "pc2",
                fabric=fabric,
                mac="00:e0:fc:31:00:03",
            )
            try:
                fw.start()
                pc1.start()
                pc2.start()
                fabric.connect(pc1.node_id, "Ethernet0/0/1", fw.node_id, "GE0/0/0")
                fabric.connect(pc2.node_id, "Ethernet0/0/1", fw.node_id, "GE0/0/1")
                pc1.configure_ip("10.31.0.2", "24", "10.31.0.1")
                pc2.configure_ip("10.32.0.2", "24", "10.32.0.1")

                deadline = time.monotonic() + 30.0
                while fw.state != "running" and time.monotonic() < deadline:
                    time.sleep(0.25)
                self.assertEqual(fw.state, "running")

                with socket.create_connection(("127.0.0.1", fw.console_port), timeout=5.0) as s:
                    s.settimeout(0.5)
                    for cmd in [
                        "system-view",
                        "interface GigabitEthernet 0/0/0",
                        "ip address 10.31.0.1 24",
                        "quit",
                        "interface GigabitEthernet 0/0/1",
                        "ip address 10.32.0.1 24",
                        "quit",
                        "firewall zone trust",
                        "add interface GigabitEthernet 0/0/0",
                        "quit",
                        "firewall zone untrust",
                        "add interface GigabitEthernet 0/0/1",
                        "quit",
                        "policy interzone trust untrust outbound",
                        "policy 0",
                        "action permit",
                        "quit",
                        "quit",
                        "quit",
                    ]:
                        _vrp_cmd(s, cmd, 0.3)

                ping_out = "\n".join(pc1.ping("10.32.0.2", count=4))
                self.assertNotIn("0 received", ping_out, f"Wine USG5500 ping failed:\n{ping_out}")
                self.assertIn("received", ping_out, f"Unexpected ping output:\n{ping_out}")
            finally:
                pc1.stop()
                pc2.stop()
                fw.stop()
                fabric.stop()
