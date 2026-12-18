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
            try:
                r1.start()
                r2.start()
                fabric.connect(r1.node_id, "Ethernet0/0/8", r2.node_id, "Ethernet0/0/8")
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

                    _vrp_cmd(s1, "system-view\ninterface Ethernet0/0/8\nip address 10.12.0.1 24\nundo shutdown\nreturn", 1.5)
                    _vrp_cmd(s2, "system-view\ninterface Ethernet0/0/8\nip address 10.12.0.2 24\nundo shutdown\nreturn", 1.5)
                    time.sleep(2.0)
                    ping_out = _vrp_cmd(s1, "ping -c 3 10.12.0.2", 4.5)
                    self.assertIn("3 packet(s) received", ping_out, f"Ping failed:\n{ping_out}")
            finally:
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
