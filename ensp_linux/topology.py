import ipaddress
import json
import logging
import re
import uuid
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .models import DEVICE_MODELS, DeviceModel, resolve_interface, resolve_model

log = logging.getLogger(__name__)


def _update_win_ensp_host_settings(
    model_name: str,
    mac: str,
    settings: dict,
    raw_settings: str = "",
) -> str:
    """Update owned IPv4/DHCP/DNS/MAC flags inside Windows eNSP settings while preserving all others."""
    ip = str(settings.get("ip", "") or "0.0.0.0")
    prefix = int(settings.get("prefix", 24) or 24)
    try:
        mask = str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask) if ip != "0.0.0.0" else "0.0.0.0"
    except ValueError:
        mask = "0.0.0.0"
    gw = str(settings.get("gateway", "") or "0.0.0.0")
    dns_parts = [p.strip() for p in str(settings.get("dns", "") or "").split(",") if p.strip()]
    dns1 = dns_parts[0] if dns_parts else "0.0.0.0"
    dns2 = dns_parts[1] if len(dns_parts) > 1 else "0.0.0.0"
    mac_dash = (mac or "00:e0:fc:00:00:01").replace(":", "-").upper()
    dhcp_flag = "1" if str(settings.get("ip_mode", "static") or "static").lower() == "dhcp" else "0"

    if raw_settings and ("-simpc_" in raw_settings or "-ipaddr" in raw_settings or "-simsta_" in raw_settings):
        ipv6 = str(settings.get("ipv6", "") or "")
        ipv6_pfx = str(int(settings.get("ipv6_prefix", 64) or 64))
        ipv6_gw = str(settings.get("ipv6_gateway", "") or "")
        if "-simpc_" in raw_settings:
            updates = {
                "simpc_ip": ip,
                "simpc_mask": mask,
                "simpc_gateway": gw,
                "simpc_mac": mac_dash,
                "simpc_dns1": dns1,
                "simpc_dns2": dns2,
                "simpc_dhcp_state": dhcp_flag,
            }
            if "ipv6" in settings:
                updates["simpc_ipv6"] = ipv6 or "::"
                updates["simpc_prefix"] = ipv6_pfx if ipv6 else "128"
                updates["simpc_gatewayv6"] = ipv6_gw or "::"
        elif "-simsta_" in raw_settings:
            updates = {
                "simsta_ip": ip,
                "simsta_mask": mask,
                "simsta_gateway": gw,
                "simsta_mac": mac_dash,
            }
        else:
            srv_mask = mask if ip != "0.0.0.0" else "255.255.255.0"
            updates = {
                "eth": mac_dash,
                "ipaddr": ip,
                "ipmask": srv_mask,
                "gateway": gw,
                "ipv4dns": dns1,
            }
            if ipv6:
                updates["ipv6addr"] = ipv6
                updates["prefixlen"] = ipv6_pfx
                updates["ipv6gateway"] = ipv6_gw or "::"
        out = raw_settings
        for key, val in updates.items():
            pat = re.compile(rf"(-{re.escape(key)}\s+)([^\s]+)")
            if pat.search(out):
                out = pat.sub(lambda m, v=val: f"{m.group(1)}{v}", out, count=1)
            else:
                out = f"{out.rstrip()} -{key} {val} "
        return out

    return _format_win_ensp_host_settings(model_name, mac, settings)


def _format_win_ensp_host_settings(model_name: str, mac: str, settings: dict) -> str:
    """Serialize PC/Server settings in Windows eNSP CLI-flag format."""
    ip = str(settings.get("ip", "") or "0.0.0.0")
    prefix = int(settings.get("prefix", 24) or 24)
    try:
        mask = str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask) if ip != "0.0.0.0" else "0.0.0.0"
    except ValueError:
        mask = "0.0.0.0"
    gw = str(settings.get("gateway", "") or "0.0.0.0")
    dns_parts = [p.strip() for p in str(settings.get("dns", "") or "").split(",") if p.strip()]
    dns1 = dns_parts[0] if dns_parts else "0.0.0.0"
    dns2 = dns_parts[1] if len(dns_parts) > 1 else "0.0.0.0"
    mac_dash = (mac or "00:e0:fc:00:00:01").replace(":", "-").upper()
    if model_name == "Server":
        srv_mask = mask if ip != "0.0.0.0" else "255.255.255.0"
        v6 = str(settings.get("ipv6", "") or "2000::2")
        v6p = str(int(settings.get("ipv6_prefix", 64) or 64))
        v6gw = str(settings.get("ipv6_gateway", "") or "2000::1")
        return (
            f"-domain 0 -eth {mac_dash} -ipaddr {ip} -ipmask {srv_mask} -gateway {gw} "
            f"-ipv6addr {v6} -ipv6gateway {v6gw} -prefixlen {v6p} "
            f"-ipv4dns {dns1} -ipv6dns 3000::1 -dnslist NULL"
        )
    dhcp_flag = 1 if str(settings.get("ip_mode", "static") or "static").lower() == "dhcp" else 0
    v6 = str(settings.get("ipv6", "") or "")
    v6p = str(int(settings.get("ipv6_prefix", 64) or 64)) if v6 else "128"
    v6gw = str(settings.get("ipv6_gateway", "") or "::")
    return (
        f" -simpc_ip {ip}  -simpc_mask {mask}  -simpc_gateway {gw}  -simpc_mac {mac_dash}  "
        f"-simpc_mc_dstip 0.0.0.0  -simpc_mc_dstmac 00-00-00-00-00-00  "
        f"-simpc_dns1 {dns1}  -simpc_dns2 {dns2}  -simpc_ipv6 {v6 or '::'}  -simpc_prefix {v6p}  "
        f"-simpc_gatewayv6 {v6gw}  -simpc_dhcp_state {dhcp_flag}  -simpc_dhcpv6_state 0  "
        f"-simpc_dns_auto_state 0  -simpc_igmp_version 1  -simpc_group_ip_start 0.0.0.0  "
        f"-simpc_src_ip_start 0.0.0.0  -simpc_group_num 0  -simpc_group_step 0  "
        f"-simpc_src_num 0  -simpc_src_step 0  -simpc_type MODE_IS_INCLUDE "
    )


def _parse_win_ensp_host_settings(raw: str) -> dict:
    """Parse Windows eNSP PC (-simpc_*) or Server (-ipaddr) settings flags."""
    pairs = dict(re.findall(r"-([a-zA-Z0-9_]+)\s+([^\s]+)", raw))
    out: dict = {}
    if "simpc_dhcp_state" in pairs:
        if pairs["simpc_dhcp_state"] == "1":
            out["ip_mode"] = "dhcp"
        ip = pairs.get("simpc_ip", "")
        mask = pairs.get("simpc_mask", "")
        gw = pairs.get("simpc_gateway", "")
        dns_vals = [d for d in (pairs.get("simpc_dns1", ""), pairs.get("simpc_dns2", "")) if d and d != "0.0.0.0"]
    elif "simsta_ip" in pairs:
        ip = pairs.get("simsta_ip", "")
        mask = pairs.get("simsta_mask", "")
        gw = pairs.get("simsta_gateway", "")
        dns_vals = []
    elif "ipaddr" in pairs:
        ip = pairs.get("ipaddr", "")
        mask = pairs.get("ipmask", "")
        gw = pairs.get("gateway", "")
        d1 = pairs.get("ipv4dns", "")
        dns_vals = [d1] if d1 and d1 != "0.0.0.0" else []
    else:
        return out

    if ip and ip != "0.0.0.0":
        try:
            net_mask = mask if (mask and mask != "0.0.0.0") else "255.255.255.0"
            iface = ipaddress.IPv4Interface(f"{ip}/{net_mask}")
            out["ip"] = str(iface.ip)
            out["prefix"] = iface.network.prefixlen
        except ValueError:
            pass
    if gw and gw != "0.0.0.0":
        out["gateway"] = gw
    if dns_vals:
        out["dns"] = ", ".join(dns_vals)
    # Parse IPv6 fields for PC (-simpc_ipv6) and Server/Client (-ipv6addr)
    v6_raw = pairs.get("simpc_ipv6", "") or pairs.get("ipv6addr", "")
    v6_pfx_raw = pairs.get("simpc_prefix", "") or pairs.get("prefixlen", "")
    v6_gw_raw = pairs.get("simpc_gatewayv6", "") or pairs.get("ipv6gateway", "")
    is_srv_placeholder = (
        "ipv6addr" in pairs
        and v6_raw == "2000::2"
        and (v6_pfx_raw in ("", "64"))
        and v6_gw_raw == "2000::1"
    )
    if not is_srv_placeholder:
        if v6_raw and v6_raw not in ("::", "0::0"):
            try:
                v6_addr = str(ipaddress.IPv6Address(v6_raw))
                pfx = int(v6_pfx_raw) if v6_pfx_raw else 64
                if not (0 <= pfx <= 128):
                    pfx = 64
                out["ipv6"] = v6_addr
                out["ipv6_prefix"] = pfx
            except ValueError:
                pass
        if v6_gw_raw and v6_gw_raw not in ("::", "0::0"):
            try:
                out["ipv6_gateway"] = str(ipaddress.IPv6Address(v6_gw_raw))
            except ValueError:
                pass
    return out


def _decode_topo_bytes(raw: bytes) -> str:
    """Decode raw bytes from an eNSP .topo XML file (UTF-16, UTF-8, or GB18030/GBK)."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    try:
        return raw.decode("gb18030")
    except UnicodeDecodeError:
        return raw.decode("utf-8", errors="replace")


def _new_uuid() -> str:
    return str(uuid.uuid4()).upper()


def _default_mac(seed: int) -> str:
    # Huawei OUI style MAC 00:e0:fc:xx:xx:xx
    b3 = (seed >> 16) & 0xFF
    b4 = (seed >> 8) & 0xFF
    b5 = seed & 0xFF
    return f"00:e0:fc:{b3:02x}:{b4:02x}:{b5:02x}"


@dataclass
class NodeConfig:
    id: str
    name: str
    model: str
    x: float = 160.0
    y: float = 160.0
    mac: str = ""
    console_port: int = 0
    control_port: int = 0
    ftp_port: int = 0
    startup_cfg: str = ""
    settings: dict = field(default_factory=dict)
    raw_settings: str = ""
    raw_slots: list[dict] = field(default_factory=list)
    extra_dev_attrs: dict[str, str] = field(default_factory=dict)
    raw_model: str = ""

    def model_def(self) -> DeviceModel:
        return resolve_model(self.model)


@dataclass
class LinkConfig:
    id: str
    a_node: str
    a_if: str
    b_node: str
    b_if: str
    line_type: str = "Copper"
    extra_attrs: dict[str, str] = field(default_factory=dict)


def _parse_xy_pair(raw: str) -> tuple[float, float]:
    parts = raw.split(",", 1)
    if len(parts) != 2:
        return 0.0, 0.0
    try:
        return float(parts[0].strip()), float(parts[1].strip())
    except ValueError:
        return 0.0, 0.0


@dataclass
class TextNote:
    x: float
    y: float
    text: str
    extra_attrs: dict[str, str] = field(default_factory=dict)


@dataclass
class TopoShape:
    shape_type: int = 1  # 0=line, 1=rect, 2=ellipse
    x: float = 0.0
    y: float = 0.0
    width: float = 0.0
    height: float = 0.0
    start_x: float = 0.0
    start_y: float = 0.0
    end_x: float = 0.0
    end_y: float = 0.0
    fill_option: int = 1  # 0=outline only, 1=filled
    color: int = 16776960  # Windows COLORREF 0x00BBGGRR
    border_style: int = 0  # 0/5=solid, 1=dash, 2=dot, 3=dashdot, 4=dashdotdot
    border_width: float = 1.0


@dataclass
class Topology:
    name: str = "untitled"
    version: int = 1
    nodes: list[NodeConfig] = field(default_factory=list)
    links: list[LinkConfig] = field(default_factory=list)
    notes: list[TextNote] = field(default_factory=list)
    shapes: list[TopoShape] = field(default_factory=list)
    topo_version: str = "1.3.00.100"

    def resolve_node(self, name_or_id: str) -> NodeConfig:
        for n in self.nodes:
            if n.id == name_or_id or n.name == name_or_id:
                return n
        needle = name_or_id.lower()
        for n in self.nodes:
            if n.name.lower() == needle:
                return n
        raise KeyError(f"Node not found: {name_or_id}")

    def next_name(self, model_name: str) -> str:
        m = resolve_model(model_name)
        existing = {n.name for n in self.nodes}
        idx = 1
        while f"{m.default_prefix}{idx}" in existing:
            idx += 1
        return f"{m.default_prefix}{idx}"

    def _next_mac(self) -> str:
        used = {n.mac.lower().replace("-", ":") for n in self.nodes if n.mac}
        seed = 1
        while True:
            cand = _default_mac(seed)
            if cand not in used:
                return cand
            seed += 1

    def add_node(
        self,
        model_name: str,
        name: str | None = None,
        x: float = 160.0,
        y: float = 160.0,
    ) -> NodeConfig:
        m = resolve_model(model_name)
        node_name = name or self.next_name(m.model)
        if any(n.name == node_name for n in self.nodes):
            raise ValueError(f"Node name already exists: {node_name}")
        mac = self._next_mac()
        node = NodeConfig(
            id=_new_uuid(),
            name=node_name,
            model=m.model,
            x=float(x),
            y=float(y),
            mac=mac,
        )
        self.nodes.append(node)
        return node

    def remove_node(self, name_or_id: str) -> None:
        node = self.resolve_node(name_or_id)
        self.links = [l for l in self.links if l.a_node != node.id and l.b_node != node.id]
        self.nodes = [n for n in self.nodes if n.id != node.id]

    def used_interfaces(self, node_id: str) -> set[str]:
        used: set[str] = set()
        for l in self.links:
            if l.a_node == node_id:
                used.add(l.a_if)
            if l.b_node == node_id:
                used.add(l.b_if)
        return used

    def add_link(
        self,
        a_node_ref: str,
        a_if: str,
        b_node_ref: str,
        b_if: str,
        line_type: str = "Copper",
    ) -> LinkConfig:
        na = self.resolve_node(a_node_ref)
        nb = self.resolve_node(b_node_ref)
        if na.id == nb.id:
            raise ValueError("Cannot connect a node to itself")
        ia = resolve_interface(na.model_def(), a_if).name
        ib = resolve_interface(nb.model_def(), b_if).name
        if ia in self.used_interfaces(na.id):
            raise ValueError(f"Interface already connected: {na.name}:{ia}")
        if ib in self.used_interfaces(nb.id):
            raise ValueError(f"Interface already connected: {nb.name}:{ib}")
        link = LinkConfig(
            id=_new_uuid(),
            a_node=na.id,
            a_if=ia,
            b_node=nb.id,
            b_if=ib,
            line_type=line_type,
        )
        self.links.append(link)
        return link

    def remove_link(self, link_id: str) -> None:
        self.links = [l for l in self.links if l.id != link_id]

    def save(self, path: str | Path) -> Path:
        p = Path(path)
        if p.suffix.lower() != ".topo":
            raise ValueError(f"Only .topo topology format is supported (got '{p.name}')")
        return self.export_topo(p)

    @classmethod
    def load(cls, path: str | Path) -> "Topology":
        p = Path(path)
        if p.suffix.lower() != ".topo":
            raise ValueError(f"Only .topo topology format is supported (got '{p.name}')")
        return cls.import_topo(p)

    @classmethod
    def import_topo(cls, path: str | Path) -> "Topology":
        """Import a Huawei eNSP .topo XML file and resolve sibling startup configs."""
        p = Path(path)
        raw = p.read_bytes()
        # Official eNSP files declare encoding="UNICODE" (may be UTF-16, UTF-8, or GBK/GB18030)
        text = _decode_topo_bytes(raw)
        # Strip misleading encoding="UNICODE" header for ElementTree
        if text.lstrip().startswith("<?xml"):
            idx = text.find("?>")
            if idx != -1:
                text = text[idx + 2 :]
        root = ET.fromstring(text)
        topo = cls(name=p.stem, topo_version=root.attrib.get("version", "1.3.00.100"))

        _KNOWN_DEV_ATTRS = {"id", "name", "model", "settings", "system_mac", "cx", "cy", "edit_left", "edit_top"}
        dev_if_index_map: dict[str, list[str]] = {}
        for dev in root.findall("./devices/dev"):
            dev_id = dev.attrib.get("id", _new_uuid())
            name = dev.attrib.get("name", "Dev")
            raw_model = dev.attrib.get("model", "AR1220")
            try:
                m_def = resolve_model(raw_model)
                model_name = m_def.model
            except ValueError:
                log.warning("Unknown model '%s' for node '%s' in %s; falling back to AR1220", raw_model, name, p.name)
                model_name = "AR1220"
                m_def = DEVICE_MODELS[model_name]

            # eNSP .topo cx/cy is the top-left of a 54x54 icon box; our canvas uses icon center.
            raw_x = dev.attrib.get("cx", dev.attrib.get("edit_left"))
            raw_y = dev.attrib.get("cy", dev.attrib.get("edit_top"))
            cx = float(raw_x) + 27.0 if raw_x is not None else 160.0
            cy = float(raw_y) + 27.0 if raw_y is not None else 160.0
            mac = dev.attrib.get("system_mac", "").replace("-", ":").lower()
            if not mac:
                mac = topo._next_mac()
            raw_settings_attr = dev.attrib.get("settings", "")
            raw_settings = raw_settings_attr.strip()
            settings: dict = {}
            if raw_settings.startswith("{"):
                try:
                    parsed = json.loads(raw_settings)
                    if isinstance(parsed, dict):
                        settings = parsed
                except json.JSONDecodeError:
                    settings = {}
            elif raw_settings:
                settings = _parse_win_ensp_host_settings(raw_settings)

            # Build cumulative logical slot names and preserve exact Windows <slot> elements
            idx_names: list[str] = []
            type_counts: dict[str, int] = {}
            raw_slots: list[dict] = []
            for slot in dev.findall("./slot"):
                slot_if_list: list[dict] = []
                for iface_el in slot.findall("./interface"):
                    slot_if_list.append(dict(iface_el.attrib))
                    iname = iface_el.attrib.get("interfacename", "Ethernet")
                    cnt = int(iface_el.attrib.get("count", "0"))
                    base_idx = type_counts.get(iname, 0)
                    for k in range(cnt):
                        idx_names.append(f"{iname}0/0/{base_idx + k}")
                    type_counts[iname] = base_idx + cnt
                raw_slots.append({"attrib": dict(slot.attrib), "interfaces": slot_if_list})
            dev_if_index_map[dev_id] = idx_names

            # Locate sibling vrpcfg.zip / vrpcfg.cfg / flash.efz
            startup_cfg = ""
            dev_dir = p.parent / dev_id
            if dev_dir.is_dir():
                for cand_name in ("vrpcfg.zip", "vrpcfg.cfg", "flash.efz"):
                    cand_file = dev_dir / cand_name
                    if cand_file.exists():
                        startup_cfg = str(cand_file)
                        break

            extra_dev_attrs = {k: v for k, v in dev.attrib.items() if k not in _KNOWN_DEV_ATTRS}
            preserved_raw_settings = raw_settings_attr if (raw_settings and not raw_settings.startswith("{")) else ""

            topo.nodes.append(
                NodeConfig(
                    id=dev_id,
                    name=name,
                    model=model_name,
                    x=cx,
                    y=cy,
                    mac=mac,
                    startup_cfg=startup_cfg,
                    settings=settings,
                    raw_settings=preserved_raw_settings,
                    raw_slots=raw_slots,
                    extra_dev_attrs=extra_dev_attrs,
                    raw_model=raw_model,
                )
            )

        node_by_id = {n.id: n for n in topo.nodes}

        def _pick_imported_if(dev_id: str, slot_idx: int) -> str | None:
            model_def = node_by_id[dev_id].model_def()
            ifaces = model_def.interfaces
            if not ifaces:
                return None
            used = topo.used_interfaces(dev_id)

            # Non-router eNSP .topo devices index m_def.interfaces positionally (0..N-1).
            if model_def.category != "router":
                if 0 <= slot_idx < len(ifaces):
                    cand = ifaces[slot_idx].name
                    if cand not in used:
                        return cand
                slot_names = dev_if_index_map.get(dev_id, [])
                if 0 <= slot_idx < len(slot_names):
                    try:
                        cand = resolve_interface(model_def, slot_names[slot_idx]).name
                        if cand not in used:
                            return cand
                    except ValueError:
                        pass
                return next((i.name for i in ifaces if i.name not in used), None)

            # Router (.topo GE/Ethernet/Serial slots -> routed GE on AR22xx/AR32xx, or E0/0/8 on AR201/AR1220).
            slot_names = dev_if_index_map.get(dev_id, [])
            raw_name = slot_names[slot_idx] if 0 <= slot_idx < len(slot_names) else f"GE0/0/{slot_idx}"
            has_eth8 = any(i.name == "Ethernet0/0/8" for i in ifaces)
            if has_eth8 and raw_name.lower() == "ge0/0/0" and "Ethernet0/0/8" not in used:
                return "Ethernet0/0/8"
            try:
                exact = resolve_interface(model_def, raw_name).name
                if exact not in used:
                    return exact
            except ValueError:
                pass
            if has_eth8 and "Ethernet0/0/8" not in used:
                return "Ethernet0/0/8"
            if model_def.slot_info and 0 <= slot_idx < len(ifaces):
                cand = ifaces[slot_idx].name
                if cand not in used:
                    return cand
            return next((i.name for i in ifaces if i.name not in used), None)

        for line in root.findall("./lines/line"):
            src_id = line.attrib.get("srcDeviceID", "")
            dst_id = line.attrib.get("destDeviceID", "")
            if src_id not in node_by_id or dst_id not in node_by_id or src_id == dst_id:
                continue
            for pair in line.findall("./interfacePair"):
                src_idx = int(pair.attrib.get("srcIndex", "0"))
                dst_idx = int(pair.attrib.get("tarIndex", "0"))
                line_name = pair.attrib.get("lineName", "Copper")

                a_if = None
                src_if_name = pair.attrib.get("srcIfName", "").strip()
                if src_if_name:
                    try:
                        cand = resolve_interface(node_by_id[src_id].model_def(), src_if_name).name
                        if cand not in topo.used_interfaces(src_id):
                            a_if = cand
                    except ValueError:
                        pass
                if a_if is None:
                    a_if = _pick_imported_if(src_id, src_idx)

                b_if = None
                dst_if_name = pair.attrib.get("tarIfName", "").strip()
                if dst_if_name:
                    try:
                        cand = resolve_interface(node_by_id[dst_id].model_def(), dst_if_name).name
                        if cand not in topo.used_interfaces(dst_id):
                            b_if = cand
                    except ValueError:
                        pass
                if b_if is None:
                    b_if = _pick_imported_if(dst_id, dst_idx)

                if a_if is None or b_if is None:
                    continue
                extra_pair = {
                    k: v
                    for k, v in pair.attrib.items()
                    if k not in ("lineName", "srcIndex", "tarIndex", "srcIfName", "tarIfName")
                }
                topo.links.append(
                    LinkConfig(
                        id=_new_uuid(),
                        a_node=src_id,
                        a_if=a_if,
                        b_node=dst_id,
                        b_if=b_if,
                        line_type=line_name,
                        extra_attrs=extra_pair,
                    )
                )

        for sh in root.findall("./shapes/shape"):
            sx, sy = _parse_xy_pair(sh.attrib.get("upleftcorner", "0,0"))
            stx, sty = _parse_xy_pair(sh.attrib.get("startpt", "0,0"))
            enx, eny = _parse_xy_pair(sh.attrib.get("endpt", "0,0"))
            try:
                shape_type = int(sh.attrib.get("type", "1"))
                width = float(sh.attrib.get("width", "0"))
                height = float(sh.attrib.get("height", "0"))
                fill_option = int(sh.attrib.get("filloption", "1"))
                color = int(sh.attrib.get("color", "16776960"))
                border_style = int(sh.attrib.get("borderStyle", "0"))
                border_width = float(sh.attrib.get("borderWidth", "1"))
            except ValueError:
                continue
            topo.shapes.append(
                TopoShape(
                    shape_type=shape_type,
                    x=sx,
                    y=sy,
                    width=width,
                    height=height,
                    start_x=stx,
                    start_y=sty,
                    end_x=enx,
                    end_y=eny,
                    fill_option=fill_option,
                    color=color,
                    border_style=border_style,
                    border_width=border_width,
                )
            )

        for tip in root.findall("./txttips/txttip"):
            content = tip.attrib.get("content", "").strip()
            if content:
                extra_tip = {k: v for k, v in tip.attrib.items() if k not in ("left", "top", "content")}
                topo.notes.append(
                    TextNote(
                        x=float(tip.attrib.get("left", "100")),
                        y=float(tip.attrib.get("top", "100")),
                        text=content,
                        extra_attrs=extra_tip,
                    )
                )
        return topo

    def export_topo(self, path: str | Path, *, skip_cfg_nodes: set[str] | None = None) -> Path:
        import shutil

        p = Path(path)
        skip_ids = skip_cfg_nodes or set()
        p.parent.mkdir(parents=True, exist_ok=True)
        root = ET.Element("topo", version=self.topo_version or "1.3.00.100")
        devs_el = ET.SubElement(root, "devices")
        for idx, n in enumerate(self.nodes):
            m = n.model_def()
            mac_ensp = n.mac.replace(":", "-").upper()
            if m.backend in ("native_pc", "native_server"):
                settings_attr = _update_win_ensp_host_settings(m.model, n.mac, n.settings, n.raw_settings)
            elif n.raw_settings:
                settings_attr = n.raw_settings
            else:
                settings_attr = ""
            dev_attrs = {
                "id": n.id,
                "name": n.name,
                "poe": n.extra_dev_attrs.get("poe", "0"),
                "model": n.raw_model or n.model,
                "settings": settings_attr,
                "system_mac": mac_ensp,
                "com_port": n.extra_dev_attrs.get("com_port", str(2000 + idx)),
                "bootmode": n.extra_dev_attrs.get("bootmode", "0"),
                "cx": f"{max(0.0, n.x - 27.0):.6f}",
                "cy": f"{max(0.0, n.y - 27.0):.6f}",
                "edit_left": str(int(n.x)),
                "edit_top": str(int(n.y + 27.0)),
            }
            for k, v in n.extra_dev_attrs.items():
                if k not in dev_attrs:
                    dev_attrs[k] = v
            dev_el = ET.SubElement(devs_el, "dev", **dev_attrs)

            # Copy external startup config into Windows eNSP sibling folder <topo_dir>/<node_id>/
            if n.startup_cfg and n.id not in skip_ids:
                sc_path = Path(n.startup_cfg)
                dst_dir = p.parent / n.id
                dst_file = dst_dir / sc_path.name
                if sc_path.is_file() and sc_path.resolve() != dst_file.resolve():
                    try:
                        dst_dir.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(sc_path, dst_file)
                    except OSError:
                        pass

            # Preserve exact Windows <slot> elements if imported; otherwise synthesize standard layout
            if n.raw_slots:
                for sl in n.raw_slots:
                    sl_el = ET.SubElement(dev_el, "slot", **sl.get("attrib", {}))
                    for if_attr in sl.get("interfaces", []):
                        ET.SubElement(sl_el, "interface", **if_attr)
            else:
                main_ge = sum(1 for i in m.interfaces if i.name.startswith("GE0/0/"))
                other_ge = sum(1 for i in m.interfaces if i.name.startswith("GE") and not i.name.startswith("GE0/0/"))
                eth_cnt = sum(1 for i in m.interfaces if i.name.startswith("Ethernet"))
                ser_cnt = sum(1 for i in m.interfaces if i.name.startswith("Serial"))
                slot_el = ET.SubElement(dev_el, "slot", number="slot17", isMainBoard="1")
                if m.model == "S3700":
                    if eth_cnt:
                        ET.SubElement(slot_el, "interface", sztype="Ethernet", interfacename="Ethernet", count=str(eth_cnt))
                    if main_ge:
                        ET.SubElement(slot_el, "interface", sztype="Ethernet", interfacename="GE", count=str(main_ge))
                else:
                    if main_ge:
                        ET.SubElement(slot_el, "interface", sztype="Ethernet", interfacename="GE", count=str(main_ge))
                    if eth_cnt:
                        ET.SubElement(slot_el, "interface", sztype="Ethernet", interfacename="Ethernet", count=str(eth_cnt))
                if other_ge:
                    ET.SubElement(slot_el, "interface", sztype="Ethernet", interfacename="GE", count=str(other_ge))
                if ser_cnt:
                    ET.SubElement(slot_el, "interface", sztype="Serial", interfacename="Serial", count=str(ser_cnt))
                for slot_idx, card_type in m.slot_info:
                    ET.SubElement(dev_el, "slot", isMainBoard="0", id=str(slot_idx), type=str(card_type))

        def _export_slot_index(node: NodeConfig, iface_name: str) -> int:
            m_def = node.model_def()
            if m_def.category == "router" and node.raw_slots:
                slot_names: list[str] = []
                type_counts: dict[str, int] = {}
                for sl in node.raw_slots:
                    for if_attr in sl.get("interfaces", []):
                        iname = if_attr.get("interfacename", "Ethernet")
                        cnt = int(if_attr.get("count", "0"))
                        base_idx = type_counts.get(iname, 0)
                        for k in range(cnt):
                            slot_names.append(f"{iname}0/0/{base_idx + k}")
                        type_counts[iname] = base_idx + cnt
                needle = iface_name.lower()
                for si, sname in enumerate(slot_names):
                    if sname.lower() == needle:
                        return si
                if needle == "ethernet0/0/8":
                    for si, sname in enumerate(slot_names):
                        if sname.lower() == "ge0/0/0":
                            return si
            return next((i for i, iface in enumerate(m_def.interfaces) if iface.name == iface_name), 0)

        node_map = {n.id: n for n in self.nodes}
        lines_el = ET.SubElement(root, "lines")
        for l in self.links:
            na = node_map.get(l.a_node)
            nb = node_map.get(l.b_node)
            if not na or not nb:
                continue
            src_idx = _export_slot_index(na, l.a_if)
            dst_idx = _export_slot_index(nb, l.b_if)
            line_el = ET.SubElement(lines_el, "line", srcDeviceID=na.id, destDeviceID=nb.id)
            pair_attrs = {
                "lineName": l.line_type,
                "srcIndex": str(src_idx),
                "tarIndex": str(dst_idx),
            }
            for k, v in l.extra_attrs.items():
                if k not in pair_attrs:
                    pair_attrs[k] = v
            ET.SubElement(line_el, "interfacePair", **pair_attrs)

        shapes_el = ET.SubElement(root, "shapes")
        for s in self.shapes:
            ET.SubElement(
                shapes_el,
                "shape",
                type=str(s.shape_type),
                filloption=str(s.fill_option),
                color=str(s.color),
                upleftcorner=f"{int(round(s.x))},{int(round(s.y))}",
                width=str(int(round(s.width))),
                height=str(int(round(s.height))),
                startpt=f"{int(round(s.start_x))},{int(round(s.start_y))}",
                endpt=f"{int(round(s.end_x))},{int(round(s.end_y))}",
                borderStyle=str(s.border_style),
                borderWidth=str(int(round(s.border_width))),
            )
        tips_el = ET.SubElement(root, "txttips")
        for note in self.notes:
            tip_attrs = {
                "left": str(int(note.x)),
                "top": str(int(note.y)),
                "content": note.text,
            }
            for k, v in note.extra_attrs.items():
                if k not in tip_attrs:
                    tip_attrs[k] = v
            ET.SubElement(tips_el, "txttip", **tip_attrs)

        ET.indent(root, space="    ")
        xml_body = ET.tostring(root, encoding="unicode")
        full_xml = '<?xml version="1.0" encoding="UNICODE" ?>\r\n' + xml_body.replace("\r\n", "\n").replace("\n", "\r\n") + "\r\n"
        # Windows eNSP (V100R003C00) decodes encoding="UNICODE" .topo files as GB18030/CP936.
        p.write_bytes(full_xml.encode("gb18030", errors="replace"))
        return p
