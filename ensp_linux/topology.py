import json
import uuid
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .models import DEVICE_MODELS, DeviceModel, resolve_interface, resolve_model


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

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "version": self.version,
            "nodes": [asdict(n) for n in self.nodes],
            "links": [asdict(l) for l in self.links],
            "notes": [asdict(t) for t in self.notes],
            "shapes": [asdict(s) for s in self.shapes],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Topology":
        return cls(
            name=data.get("name", "untitled"),
            version=int(data.get("version", 1)),
            nodes=[NodeConfig(**n) for n in data.get("nodes", [])],
            links=[LinkConfig(**l) for l in data.get("links", [])],
            notes=[TextNote(**t) for t in data.get("notes", [])],
            shapes=[TopoShape(**s) for s in data.get("shapes", [])],
        )

    def save(self, path: str | Path) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        if p.suffix.lower() == ".topo":
            return self.export_topo(p)
        p.write_text(json.dumps(self.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
        return p

    @classmethod
    def load(cls, path: str | Path) -> "Topology":
        p = Path(path)
        if p.suffix.lower() == ".topo":
            return cls.import_topo(p)
        data = json.loads(p.read_text(encoding="utf-8"))
        return cls.from_dict(data)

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
        topo = cls(name=p.stem)

        dev_if_index_map: dict[str, list[str]] = {}
        for dev in root.findall("./devices/dev"):
            dev_id = dev.attrib.get("id", _new_uuid())
            name = dev.attrib.get("name", "Dev")
            raw_model = dev.attrib.get("model", "AR1220")
            try:
                m_def = resolve_model(raw_model)
                model_name = m_def.model
            except ValueError:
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
            raw_settings = dev.attrib.get("settings", "").strip()
            settings: dict = {}
            if raw_settings.startswith("{"):
                try:
                    parsed = json.loads(raw_settings)
                    if isinstance(parsed, dict):
                        settings = parsed
                except json.JSONDecodeError:
                    settings = {}
            elif "-simpc_dhcp_state 1" in raw_settings:
                settings = {"ip_mode": "dhcp"}

            # Build cumulative logical slot names from <slot><interface .../> tags
            idx_names: list[str] = []
            type_counts: dict[str, int] = {}
            for slot in dev.findall("./slot"):
                for iface_el in slot.findall("./interface"):
                    iname = iface_el.attrib.get("interfacename", "Ethernet")
                    cnt = int(iface_el.attrib.get("count", "0"))
                    base_idx = type_counts.get(iname, 0)
                    for k in range(cnt):
                        idx_names.append(f"{iname}0/0/{base_idx + k}")
                    type_counts[iname] = base_idx + cnt
            dev_if_index_map[dev_id] = idx_names

            # Locate sibling vrpcfg.zip or vrpcfg.cfg if present
            startup_cfg = ""
            dev_dir = p.parent / dev_id
            if dev_dir.is_dir():
                for cand_name in ("vrpcfg.zip", "vrpcfg.cfg", "flash.efz"):
                    cand_file = dev_dir / cand_name
                    if cand_file.exists():
                        startup_cfg = str(cand_file)
                        break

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

                a_if = _pick_imported_if(src_id, src_idx)
                b_if = _pick_imported_if(dst_id, dst_idx)
                if a_if is None or b_if is None:
                    continue
                topo.links.append(
                    LinkConfig(
                        id=_new_uuid(),
                        a_node=src_id,
                        a_if=a_if,
                        b_node=dst_id,
                        b_if=b_if,
                        line_type=line_name,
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
                topo.notes.append(
                    TextNote(
                        x=float(tip.attrib.get("left", "100")),
                        y=float(tip.attrib.get("top", "100")),
                        text=content,
                    )
                )
        return topo

    def export_topo(self, path: str | Path) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        root = ET.Element("topo", version="1.2.00.390")
        devs_el = ET.SubElement(root, "devices")
        for idx, n in enumerate(self.nodes):
            m = n.model_def()
            mac_ensp = n.mac.replace(":", "-").upper()
            dev_el = ET.SubElement(
                devs_el,
                "dev",
                id=n.id,
                name=n.name,
                poe="0",
                model=n.model,
                settings=json.dumps(n.settings, ensure_ascii=False) if n.settings else "",
                system_mac=mac_ensp,
                com_port=str(2000 + idx),
                bootmode="0",
                cx=f"{max(0.0, n.x - 27.0):.6f}",
                cy=f"{max(0.0, n.y - 27.0):.6f}",
                edit_left=str(int(n.x)),
                edit_top=str(int(n.y + 27.0)),
            )
            slot_el = ET.SubElement(dev_el, "slot", number="slot17", isMainBoard="1")
            ge_cnt = sum(1 for i in m.interfaces if i.name.startswith("GE"))
            eth_cnt = sum(1 for i in m.interfaces if i.name.startswith("Ethernet"))
            if ge_cnt:
                ET.SubElement(slot_el, "interface", sztype="Ethernet", interfacename="GE", count=str(ge_cnt))
            if eth_cnt:
                ET.SubElement(slot_el, "interface", sztype="Ethernet", interfacename="Ethernet", count=str(eth_cnt))

        node_map = {n.id: n for n in self.nodes}
        lines_el = ET.SubElement(root, "lines")
        for l in self.links:
            na = node_map.get(l.a_node)
            nb = node_map.get(l.b_node)
            if not na or not nb:
                continue
            src_idx = next((i for i, iface in enumerate(na.model_def().interfaces) if iface.name == l.a_if), 0)
            dst_idx = next((i for i, iface in enumerate(nb.model_def().interfaces) if iface.name == l.b_if), 0)
            line_el = ET.SubElement(lines_el, "line", srcDeviceID=na.id, destDeviceID=nb.id)
            ET.SubElement(
                line_el,
                "interfacePair",
                lineName=l.line_type,
                srcIndex=str(src_idx),
                tarIndex=str(dst_idx),
            )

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
            ET.SubElement(
                tips_el,
                "txttip",
                left=str(int(note.x)),
                top=str(int(note.y)),
                content=note.text,
            )

        xml_body = ET.tostring(root, encoding="unicode")
        p.write_text('<?xml version="1.0" encoding="utf-8" ?>\n' + xml_body + "\n", encoding="utf-8")
        return p
