import shutil
import subprocess
import threading
from pathlib import Path
from typing import Callable

from .models import DeviceModel
from .net_fabric import NetFabric, alloc_free_tcp_port


def wine_available() -> bool:
    return shutil.which("wine") is not None


class WineSwitchRunner:
    """Optional Wine runner for original Win32 eNSP_Switch.exe / eNSP_Firewall.exe when wine is installed."""

    def __init__(
        self,
        node_id: str,
        node_name: str,
        model: DeviceModel,
        exe_path: Path,
        work_dir: Path,
        fabric: NetFabric,
        *,
        mac: str = "00:e0:fc:00:02:01",
        console_port: int = 0,
        on_state: Callable[[str], None] | None = None,
    ) -> None:
        self.node_id = node_id
        self.node_name = node_name
        self.model = model
        self.exe_path = exe_path
        self.work_dir = work_dir
        self.fabric = fabric
        self.mac = mac
        self.console_port = console_port or alloc_free_tcp_port()
        self.on_state = on_state
        self.state = "stopped"
        self.proc: subprocess.Popen | None = None
        self._thread: threading.Thread | None = None

    def _set_state(self, st: str) -> None:
        self.state = st
        if self.on_state:
            try:
                self.on_state(st)
            except Exception:
                pass

    def start(self) -> None:
        if not wine_available():
            raise RuntimeError("Wine is not installed on this system (install wine or use native switch backend).")
        if not self.exe_path.exists():
            raise FileNotFoundError(f"Win32 binary not found: {self.exe_path}")
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self._set_state("booting")

        # Generate hardcfg.tcl with local UDP ports bound to NetFabric endpoints
        tcl_lines = [
            f"SetWVRPInstanceName {self.node_name}:slot17",
            "SetLocalIp 127.0.0.1",
        ]
        for idx, iface in enumerate(self.model.interfaces):
            ep = self.fabric.register_udp_port(self.node_id, iface.name)
            tcl_lines.append(
                f"AddEthernet -local 127.0.0.1 -lport {ep.udp_tx_port} -dest 127.0.0.1 -dport {ep.udp_rx_port}"
            )
        tcl_lines.extend([
            "SetMemorySize 128",
            "SetWinSockOffset 800",
            "SetSelfSlot 17 -ChassisId 1 -ChassisType center -SysType S3300",
        ])
        hardcfg = self.work_dir / "hardcfg.tcl"
        hardcfg.write_text("\r\n".join(tcl_lines) + "\r\n", encoding="ascii")

        mac_ensp = self.mac.replace(":", "-").upper()
        log_fh = open(self.work_dir / "wine.log", "wb")
        self.proc = subprocess.Popen(
            [
                "wine",
                str(self.exe_path),
                "sim",
                str(self.work_dir),
                f"system_mac={mac_ensp}",
                str(hardcfg),
            ],
            cwd=str(self.exe_path.parent),
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )
        self._set_state("running")

    def stop(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=3.0)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
        self.proc = None
        self._set_state("stopped")

    def is_alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None
