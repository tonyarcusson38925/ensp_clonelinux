import ipaddress
import json
import logging
import os
import threading
from pathlib import Path
from typing import Callable

from .config import ASSETS_DIR, IMAGES_DIR, PROJECTS_DIR
from .hosts import NativeHost, NativeHubBridge, normalize_mac, prefix_to_mask

log = logging.getLogger(__name__)
from .net_fabric import NetFabric
from .startup_cfg import atomic_write_bytes, encode_flash_efz, extract_vrpcfg_from_qcow2, mark_applied
from .topology import NodeConfig, Topology
from .vrp_agent import QemuVrpRunner
from .wine_firewall import WineFirewallRunner
from .wine_switch import WineSwitchRunner, wine_available

_WINE_RUNNER_SPECS = {
    "S3700": (WineSwitchRunner, ASSETS_DIR / "wine_bins" / "LSW" / "s3700" / "eNSP_Switch.exe", "00:e0:fc:00:02:01"),
    "S5700": (WineSwitchRunner, ASSETS_DIR / "wine_bins" / "LSW" / "s5700" / "eNSP_Switch.exe", "00:e0:fc:00:02:01"),
    "USG5500": (WineFirewallRunner, ASSETS_DIR / "wine_bins" / "FW" / "USG5500" / "eNSP_Firewall.exe", "00:e0:fc:00:03:01"),
}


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
        self._rt_lock = threading.Lock()
        self._stopping_all = False

    def _create_runner(self, node: NodeConfig):
        m = node.model_def()
        wdir = self.lab_dir / "nodes" / node.id

        def cb(st: str, nid: str = node.id) -> None:
            if not self._stopping_all:
                try:
                    self._write_runtime_state()
                except OSError as exc:
                    log.debug("Failed to write runtime state: %s", exc)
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

        if m.backend in ("wine_switch", "wine_fw"):
            spec = _WINE_RUNNER_SPECS.get(m.model)
            if spec is None:
                raise ValueError(f"Unsupported Wine device model: {m.model}")
            runner_cls, exe_path, default_mac = spec
            if not wine_available():
                raise RuntimeError(
                    f"Wine (wine32/wine) is required to run {node.name} ({m.model})."
                )
            if not exe_path.exists():
                raise FileNotFoundError(
                    f"Missing Win32 binary {exe_path} for {m.model}. Run ./ensp init-assets first."
                )
            return runner_cls(
                node_id=node.id,
                node_name=node.name,
                model=m,
                exe_path=exe_path,
                work_dir=wdir,
                fabric=self.fabric,
                mac=node.mac or default_mac,
                console_port=node.console_port,
                startup_cfg_path=node.startup_cfg,
                on_state=cb,
            )

        if m.backend in ("native_pc", "native_server"):
            raw_recs = node.settings.get("dns_records")
            return NativeHost(
                node_id=node.id,
                node_name=node.name,
                model=m,
                work_dir=wdir,
                fabric=self.fabric,
                mac=node.mac or "00:e0:fc:aa:00:01",
                console_port=node.console_port,
                ip_addr=str(node.settings.get("ip", "") or ""),
                prefix=int(node.settings.get("prefix", 24) or 24),
                gateway=str(node.settings.get("gateway", "") or ""),
                ip_mode=str(node.settings.get("ip_mode", "static") or "static"),
                dns=str(node.settings.get("dns", "") or ""),
                ipv6_addr=str(node.settings.get("ipv6", "") or ""),
                ipv6_prefix=int(node.settings.get("ipv6_prefix", 64) or 64),
                ipv6_gateway=str(node.settings.get("ipv6_gateway", "") or ""),
                dns_records=raw_recs if isinstance(raw_recs, dict) else None,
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
            udp_b = node.settings.get("udp_bindings")
            return NativeHubBridge(
                node_id=node.id,
                node_name=node.name,
                model=m,
                fabric=self.fabric,
                learn_mac=True,
                udp_bindings=udp_b if isinstance(udp_b, dict) else None,
                on_state=cb,
            )

        if m.backend == "unsupported":
            raise NotImplementedError(f"Model {m.model} ({m.description}) is not supported on Linux yet.")

        raise ValueError(f"Unsupported backend: {m.backend}")

    def sync_links(self) -> None:
        for link in self.topo.links:
            self.fabric.connect(link.a_node, link.a_if, link.b_node, link.b_if)

    def start_node(self, node_ref: str):
        self._stopping_all = False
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
        self._stopping_all = False
        self.fabric.start()
        for node in self.topo.nodes:
            self.start_node(node.id)
        self.sync_links()
        self._write_runtime_state()

    def stop_all(self) -> None:
        self._stopping_all = True
        with self._lock:
            for runner in self.runners.values():
                try:
                    runner.stop()
                except Exception:
                    log.warning("Error stopping runner %s", getattr(runner, "node_name", runner), exc_info=True)
            self.runners.clear()
        self.fabric.stop()
        self._clear_runtime_state()
        self._stopping_all = False

    def sync_host_settings(self) -> None:
        """Pull latest runtime IP/DHCP/MAC settings from active NativeHost runners into Topology nodes."""
        with self._lock:
            runners = dict(self.runners)
        for node in self.topo.nodes:
            r = runners.get(node.id)
            if isinstance(r, NativeHost):
                cfg = r.get_config()
                node.mac = cfg["mac"]
                node.settings = {
                    **node.settings,
                    "ip_mode": cfg["ip_mode"],
                    "ip": cfg["ip"],
                    "prefix": cfg["prefix"],
                    "gateway": cfg["gateway"],
                    "dns": cfg["dns"],
                    "ipv6": cfg["ipv6"],
                    "ipv6_prefix": cfg["ipv6_prefix"],
                    "ipv6_gateway": cfg["ipv6_gateway"],
                    "dns_records": cfg["dns_records"],
                }

    def export_device_configs(
        self,
        topo_dir: Path,
        *,
        use_disk_fallback: bool = True,
        update_startup_cfg: bool = True,
    ) -> dict[str, Path]:
        """Persist latest device configs into Windows-eNSP-compatible ``<topo_dir>/<node_id>/`` folders.

        - QEMU VRP routers (``qemu_vrp``): downloads ``vrpcfg.zip`` over FTP when running, or extracts
          from ``disk.qcow2`` when stopped, or falls back to cached ``wdir/vrpcfg.zip``.
        - Wine switches / firewalls (``wine_switch``, ``wine_fw``): encodes ``wdir/flash.dat`` into
          native Windows eNSP ``flash.efz``.
        """
        exported: dict[str, Path] = {}
        with self._lock:
            runners = dict(self.runners)

        for node in list(self.topo.nodes):
            m = node.model_def()
            wdir = self.lab_dir / "nodes" / node.id
            runner = runners.get(node.id)

            if m.backend == "qemu_vrp":
                cfg_bytes: bytes | None = None
                is_running = isinstance(runner, QemuVrpRunner) and runner.state == "running"
                if is_running:
                    pulled = runner.pull_saved_config()
                    if pulled is not None and pulled.is_file():
                        try:
                            cfg_bytes = pulled.read_bytes()
                        except OSError:
                            cfg_bytes = None
                elif use_disk_fallback:
                    qcow = wdir / "disk.qcow2"
                    if qcow.is_file():
                        cfg_bytes = extract_vrpcfg_from_qcow2(qcow)
                        if cfg_bytes:
                            try:
                                atomic_write_bytes(wdir / "vrpcfg.zip", cfg_bytes)
                            except OSError:
                                pass
                if not cfg_bytes:
                    cached = wdir / "vrpcfg.zip"
                    if cached.is_file():
                        try:
                            cfg_bytes = cached.read_bytes()
                        except OSError:
                            cfg_bytes = None
                if cfg_bytes:
                    dst = topo_dir / node.id / "vrpcfg.zip"
                    try:
                        atomic_write_bytes(dst, cfg_bytes)
                        exported[node.id] = dst
                        if update_startup_cfg:
                            node.startup_cfg = str(dst)
                            # Already present in this node's own saved disk/config; avoid replaying over CLI
                            if wdir.is_dir():
                                mark_applied(wdir, dst)
                    except OSError as exc:
                        log.warning("Failed to export vrpcfg.zip for %s: %s", node.name, exc)

            elif m.backend in ("wine_switch", "wine_fw"):
                flash_dat = wdir / "flash.dat"
                if not flash_dat.is_file():
                    continue
                try:
                    raw = flash_dat.read_bytes()
                    efz = encode_flash_efz(raw)
                    dst = topo_dir / node.id / "flash.efz"
                    atomic_write_bytes(dst, efz)
                    exported[node.id] = dst
                    if update_startup_cfg:
                        node.startup_cfg = str(dst)
                except Exception as exc:
                    log.warning("Failed to export flash.efz for %s: %s", node.name, exc)

        return exported

    def node_state(self, node_id: str) -> str:
        r = self.runners.get(node_id)
        return getattr(r, "state", "stopped") if r else "stopped"

    def get_host_config(self, node_ref: str) -> dict:
        node = self.topo.resolve_node(node_ref)
        r = self.runners.get(node.id)
        if isinstance(r, NativeHost):
            cfg = r.get_config()
            cfg["name"] = node.name
            return cfg
        ip_mode = str(node.settings.get("ip_mode", "static") or "static").lower()
        ip_mode = "dhcp" if ip_mode == "dhcp" else "static"
        ip = str(node.settings.get("ip", "") or "")
        prefix = int(node.settings.get("prefix", 24) or 24)
        gateway = str(node.settings.get("gateway", "") or "")
        dns = str(node.settings.get("dns", "") or "")
        ipv6 = str(node.settings.get("ipv6", "") or "")
        ipv6_prefix = int(node.settings.get("ipv6_prefix", 64) or 64)
        ipv6_gateway = str(node.settings.get("ipv6_gateway", "") or "")
        dns_records = dict(node.settings.get("dns_records") or {}) if isinstance(node.settings.get("dns_records"), dict) else {}
        cfg_file = self.lab_dir / "nodes" / node.id / "host.json"
        if cfg_file.exists():
            try:
                d = json.loads(cfg_file.read_text(encoding="utf-8"))
                raw_mode = str(d.get("ip_mode", ip_mode) or ip_mode).lower()
                ip_mode = "dhcp" if raw_mode == "dhcp" else "static"
                ip = str(d.get("ip", ip) or "")
                prefix = int(d.get("prefix", prefix) or 24)
                gateway = str(d.get("gateway", gateway) or "")
                dns = str(d.get("dns", dns) or "")
                ipv6 = str(d.get("ipv6", ipv6) or "")
                ipv6_prefix = int(d.get("ipv6_prefix", ipv6_prefix) or 64)
                ipv6_gateway = str(d.get("ipv6_gateway", ipv6_gateway) or "")
                if isinstance(d.get("dns_records"), dict):
                    dns_records = {str(k): str(v) for k, v in d["dns_records"].items()}
            except Exception:
                pass
        return {
            "name": node.name,
            "ip_mode": ip_mode,
            "ip": ip,
            "prefix": prefix,
            "mask": prefix_to_mask(prefix) if ip else "",
            "gateway": gateway,
            "dns": dns,
            "ipv6": ipv6,
            "ipv6_prefix": ipv6_prefix,
            "ipv6_gateway": ipv6_gateway,
            "dns_records": dns_records,
            "dhcp_server": "",
            "dhcp_lease": 0,
            "dhcp_status": "",
            "mac": node.mac,
        }

    def apply_host_config(
        self,
        node_ref: str,
        *,
        name: str | None = None,
        ip: str = "",
        mask: str = "255.255.255.0",
        gateway: str = "",
        mac: str | None = None,
        ip_mode: str = "static",
        dns: str = "",
        ipv6: str | None = None,
        ipv6_prefix: int | str = 64,
        ipv6_gateway: str | None = None,
    ) -> dict:
        node = self.topo.resolve_node(node_ref)
        if node.model_def().backend not in ("native_pc", "native_server"):
            raise ValueError(f"Node {node.name} ({node.model}) is not a PC/Server host")

        mode_norm = str(ip_mode or "static").strip().lower()
        if mode_norm not in ("static", "dhcp"):
            raise ValueError(f"Invalid IP mode: {ip_mode}")

        new_name = node.name
        if name is not None:
            cand = name.strip()
            if not cand:
                raise ValueError("Host name cannot be empty")
            for other in self.topo.nodes:
                if other.id != node.id and other.name == cand:
                    raise ValueError(f"Host name already exists: {cand}")
            new_name = cand

        new_mac = node.mac
        if mac is not None and mac.strip():
            new_mac = normalize_mac(mac)

        wdir = self.lab_dir / "nodes" / node.id
        wdir.mkdir(parents=True, exist_ok=True)

        if mode_norm == "dhcp":
            node.name = new_name
            node.mac = new_mac
            with self._lock:
                r = self.runners.get(node.id)
                if isinstance(r, NativeHost):
                    r.node_name = new_name
                    r.set_mac(new_mac)
                    r.set_dhcp_mode()
                    cfg = r.get_config()
                    ip_val, prefix_val, gw_val, dns_val = cfg["ip"], cfg["prefix"], cfg["gateway"], cfg["dns"]
                    srv_val, lease_val, st_val = cfg["dhcp_server"], cfg["dhcp_lease"], cfg["dhcp_status"]
                else:
                    ip_val = str(node.settings.get("ip", "") or "")
                    prefix_val = int(node.settings.get("prefix", 24) or 24)
                    gw_val = str(node.settings.get("gateway", "") or "")
                    dns_val = str(node.settings.get("dns", "") or "")
                    srv_val, lease_val, st_val = "", 0, ""
                node.settings = {
                    **node.settings,
                    "ip_mode": "dhcp",
                    "ip": ip_val,
                    "prefix": prefix_val,
                    "gateway": gw_val,
                    "dns": dns_val,
                }
                v6_val = str(node.settings.get("ipv6", "") or "")
                v6_pfx_val = int(node.settings.get("ipv6_prefix", 64) or 64)
                v6_gw_val = str(node.settings.get("ipv6_gateway", "") or "")
                dns_recs = dict(node.settings.get("dns_records") or {}) if isinstance(node.settings.get("dns_records"), dict) else {}
                (wdir / "host.json").write_text(
                    json.dumps(
                        {
                            "ip_mode": "dhcp",
                            "ip": ip_val,
                            "prefix": prefix_val,
                            "gateway": gw_val,
                            "dns": dns_val,
                            "ipv6": v6_val,
                            "ipv6_prefix": v6_pfx_val,
                            "ipv6_gateway": v6_gw_val,
                            "dns_records": dns_recs,
                        },
                        indent=2,
                    ),
                    encoding="utf-8",
                )
                if r is not None:
                    self._write_runtime_state()
            return {
                "name": new_name,
                "ip_mode": "dhcp",
                "ip": ip_val,
                "prefix": prefix_val,
                "mask": prefix_to_mask(prefix_val) if ip_val else "",
                "gateway": gw_val,
                "dns": dns_val,
                "ipv6": v6_val,
                "ipv6_prefix": v6_pfx_val,
                "ipv6_gateway": v6_gw_val,
                "dns_records": dns_recs,
                "dhcp_server": srv_val,
                "dhcp_lease": lease_val,
                "dhcp_status": st_val,
                "mac": new_mac,
            }

        ip_s = ip.strip()
        gw_s = gateway.strip()
        dns_s = dns.strip()
        if not ip_s:
            if gw_s:
                raise ValueError("Gateway requires an IP address")
            ip_val = ""
            prefix_val = 24
            gw_val = ""
            dns_val = ""
        else:
            mask_s = mask.strip() or "255.255.255.0"
            iface = ipaddress.IPv4Interface(f"{ip_s}/{mask_s}")
            ip_val = str(iface.ip)
            prefix_val = iface.network.prefixlen
            gw_val = str(ipaddress.IPv4Address(gw_s)) if gw_s else ""
            dns_val = (
                ", ".join(str(ipaddress.IPv4Address(x.strip())) for x in dns_s.split(",") if x.strip())
                if dns_s
                else ""
            )

        v6_val = str(node.settings.get("ipv6", "") or "") if ipv6 is None else ipv6.strip()
        v6_gw_val = str(node.settings.get("ipv6_gateway", "") or "") if ipv6_gateway is None else ipv6_gateway.strip()
        v6_pfx_val = int(node.settings.get("ipv6_prefix", 64) or 64)
        if ipv6 is not None:
            if not v6_val:
                if v6_gw_val:
                    raise ValueError("IPv6 gateway requires an IPv6 address")
                v6_pfx_val = 64
                v6_gw_val = ""
            else:
                v6_if = ipaddress.IPv6Interface(v6_val if "/" in v6_val else f"{v6_val}/{str(ipv6_prefix).strip() or '64'}")
                v6_val = str(v6_if.ip)
                v6_pfx_val = v6_if.network.prefixlen
                v6_gw_val = str(ipaddress.IPv6Address(v6_gw_val)) if v6_gw_val else ""

        node.name = new_name
        node.mac = new_mac
        node.settings = {
            **node.settings,
            "ip_mode": "static",
            "ip": ip_val,
            "prefix": prefix_val,
            "gateway": gw_val,
            "dns": dns_val,
            "ipv6": v6_val,
            "ipv6_prefix": v6_pfx_val,
            "ipv6_gateway": v6_gw_val,
        }

        dns_recs = dict(node.settings.get("dns_records") or {}) if isinstance(node.settings.get("dns_records"), dict) else {}
        (wdir / "host.json").write_text(
            json.dumps(
                {
                    "ip_mode": "static",
                    "ip": ip_val,
                    "prefix": prefix_val,
                    "gateway": gw_val,
                    "dns": dns_val,
                    "ipv6": v6_val,
                    "ipv6_prefix": v6_pfx_val,
                    "ipv6_gateway": v6_gw_val,
                    "dns_records": dns_recs,
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        with self._lock:
            r = self.runners.get(node.id)
            if isinstance(r, NativeHost):
                r.node_name = new_name
                r.set_mac(new_mac)
                if ip_val:
                    r.configure_ip(ip_val, str(prefix_val), gw_val, dns_val)
                else:
                    r.clear_ip()
                if ipv6 is not None:
                    if v6_val:
                        r.configure_ipv6(v6_val, v6_pfx_val, v6_gw_val)
                    else:
                        r.clear_ipv6()
            if r is not None:
                self._write_runtime_state()

        return {
            "name": new_name,
            "ip_mode": "static",
            "ip": ip_val,
            "prefix": prefix_val,
            "mask": prefix_to_mask(prefix_val) if ip_val else "",
            "gateway": gw_val,
            "dns": dns_val,
            "ipv6": v6_val,
            "ipv6_prefix": v6_pfx_val,
            "ipv6_gateway": v6_gw_val,
            "dns_records": dns_recs,
            "dhcp_server": "",
            "dhcp_lease": 0,
            "dhcp_status": "",
            "mac": new_mac,
        }

    def console_port(self, node_ref: str) -> int:
        node = self.topo.resolve_node(node_ref)
        r = self.runners.get(node.id)
        return int(getattr(r, "console_port", 0)) if r else 0

    def status_rows(self) -> list[dict]:
        rows = []
        runners = dict(self.runners)
        for n in list(self.topo.nodes):
            r = runners.get(n.id)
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
        with self._rt_lock:
            if self._stopping_all:
                return
            data = {
                "pid": os.getpid(),
                "lab": self.topo.name,
                "nodes": self.status_rows(),
            }
            path = self.runtime_state_path()
            tmp = path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
            os.replace(tmp, path)

    def _clear_runtime_state(self) -> None:
        p = self.runtime_state_path()
        if p.exists():
            try:
                p.unlink()
            except OSError:
                pass
