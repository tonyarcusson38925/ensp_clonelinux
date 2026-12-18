import json
import os
import signal
import socket
import threading
import time
from pathlib import Path
from typing import Callable

from .config import ASSETS_DIR, IMAGES_DIR, PROJECTS_DIR
from .hosts import NativeHost, NativeHubBridge
from .net_fabric import NetFabric
from .switch_vrp import NativeSwitchVrp
from .topology import NodeConfig, Topology
from .vrp_agent import QemuVrpRunner
from .wine_switch import WineSwitchRunner, wine_available


class LabManager:
    """Manages runtime instances, links, captures, and state for a Topology."""

    def __init__(
        self,
        topo: Topology,
        lab_dir: Path | None = None,
        on_node_state: Callable[[str, str], None] | None = None,
    ) -> None:
        self.topo = topo
        self.lab_dir = lab_dir or (PROJECTS_DIR / topo.name)
        self.lab_dir.mkdir(parents=True, exist_ok=True)
        self.on_node_state = on_node_state
        self.fabric = NetFabric()
        self.runners: dict[str, object] = {}
        self._lock = threading.RLock()

    def _create_runner(self, node: NodeConfig):
        m = node.model_def()
        wdir = self.lab_dir / "nodes" / node.id

        def cb(st: str, nid: str = node.id) -> None:
            if self.on_node_state:
                self.on_node_state(nid, st)

        if m.backend == "qemu_vrp":
            assert m.base_image is not None
            base_img = IMAGES_DIR / m.base_image
            if not base_img.exists():
                raise FileNotFoundError(
                    f"Missing base image {base_img}. Run ./ensp init-assets first."
                )
            return QemuVrpRunner(
                node_id=node.id,
                node_name=node.name,
                model=m,
                base_qcow2=base_img,
                work_dir=wdir,
                fabric=self.fabric,
                mac=node.mac or "00:e0:fc:00:00:01",
                console_port=node.console_port,
                control_port=node.control_port,
                ftp_port=node.ftp_port,
                startup_cfg_path=node.startup_cfg,
                on_state=cb,
            )

        if m.backend in ("native_switch", "native_fw"):
            mode = str(
                node.settings.get("backend")
                or os.environ.get("ENSP_SWITCH_BACKEND")
                or "auto"
            ).strip().lower()
            if m.model in ("S3700", "S5700") and mode in ("auto", "wine"):
                exe_path = ASSETS_DIR / "wine_bins" / "LSW" / m.model.lower() / "eNSP_Switch.exe"
                if wine_available() and exe_path.exists():
                    return WineSwitchRunner(
                        node_id=node.id,
                        node_name=node.name,
                        model=m,
                        exe_path=exe_path,
                        work_dir=wdir,
                        fabric=self.fabric,
                        mac=node.mac or "00:e0:fc:00:02:01",
                        console_port=node.console_port,
                        on_state=cb,
                    )
                if mode == "wine":
                    raise RuntimeError(
                        f"Wine backend requested for {node.name} ({m.model}), "
                        f"but wine32/wine or {exe_path} is missing."
                    )
            return NativeSwitchVrp(
                node_id=node.id,
                node_name=node.name,
                model=m,
                work_dir=wdir,
                fabric=self.fabric,
                mac=node.mac or "00:e0:fc:00:01:01",
                console_port=node.console_port,
                on_state=cb,
            )

        if m.backend in ("native_pc", "native_server"):
            return NativeHost(
                node_id=node.id,
                node_name=node.name,
                model=m,
                work_dir=wdir,
                fabric=self.fabric,
                mac=node.mac or "00:e0:fc:aa:00:01",
                console_port=node.console_port,
                on_state=cb,
            )

        if m.backend == "native_hub":
            return NativeHubBridge(
                node_id=node.id,
                node_name=node.name,
                model=m,
                fabric=self.fabric,
                learn_mac=False,
                on_state=cb,
            )

        if m.backend == "native_cloud":
            return NativeHubBridge(
                node_id=node.id,
                node_name=node.name,
                model=m,
                fabric=self.fabric,
                learn_mac=True,
                on_state=cb,
            )

        raise ValueError(f"Unsupported backend: {m.backend}")

    def sync_links(self) -> None:
        for link in self.topo.links:
            self.fabric.connect(link.a_node, link.a_if, link.b_node, link.b_if)

    def start_node(self, node_ref: str):
        node = self.topo.resolve_node(node_ref)
        self.fabric.start()
        with self._lock:
            runner = self.runners.get(node.id)
            if runner is None:
                runner = self._create_runner(node)
                self.runners[node.id] = runner
            runner.start()
            self.sync_links()
            self._write_runtime_state()
            return runner

    def stop_node(self, node_ref: str) -> None:
        node = self.topo.resolve_node(node_ref)
        with self._lock:
            runner = self.runners.get(node.id)
            if runner is not None:
                runner.stop()
            self._write_runtime_state()

    def start_all(self) -> None:
        self.fabric.start()
        for node in self.topo.nodes:
            self.start_node(node.id)
        self.sync_links()
        self._write_runtime_state()

    def stop_all(self) -> None:
        with self._lock:
            for runner in self.runners.values():
                try:
                    runner.stop()
                except Exception:
                    pass
            self.runners.clear()
        self.fabric.stop()
        self._clear_runtime_state()

    def node_state(self, node_id: str) -> str:
        r = self.runners.get(node_id)
        return getattr(r, "state", "stopped") if r else "stopped"

    def console_port(self, node_ref: str) -> int:
        node = self.topo.resolve_node(node_ref)
        r = self.runners.get(node.id)
        return int(getattr(r, "console_port", 0)) if r else 0

    def status_rows(self) -> list[dict]:
        rows = []
        for n in self.topo.nodes:
            r = self.runners.get(n.id)
            rows.append(
                {
                    "id": n.id,
                    "name": n.name,
                    "model": n.model,
                    "state": getattr(r, "state", "stopped") if r else "stopped",
                    "console_port": getattr(r, "console_port", 0) if r else 0,
                    "error": getattr(r, "last_error", "") if r else "",
                }
            )
        return rows

    def runtime_state_path(self) -> Path:
        return self.lab_dir / "runtime.json"

    def _write_runtime_state(self) -> None:
        data = {
            "pid": os.getpid(),
            "lab": self.topo.name,
            "nodes": self.status_rows(),
        }
        self.runtime_state_path().write_text(json.dumps(data, indent=2), encoding="utf-8")

    def _clear_runtime_state(self) -> None:
        p = self.runtime_state_path()
        if p.exists():
            try:
                p.unlink()
            except OSError:
                pass
