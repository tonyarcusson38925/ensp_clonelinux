from dataclasses import dataclass, field


@dataclass(frozen=True)
class InterfaceDef:
    name: str
    short: str
    slot_index: int
    port_name: str = "Ethernet"
    cpu_port: int = 0
    encap_flag: int = 0
    engine_type: int = 3
    port_type: int = 0
    mod_id: int = 0
    port_id: int = 0
    phy_id: int = 1


@dataclass(frozen=True)
class DeviceModel:
    model: str
    category: str          # router | switch | wlan | firewall | host | hub | cloud
    backend: str           # qemu_vrp | wine_switch | wine_fw | native_pc | native_server | native_hub | native_cloud
    ram_mb: int
    base_image: str | None
    device_type_id: int
    icon_file: str
    default_prefix: str
    description: str
    interfaces: tuple[InterfaceDef, ...] = field(default_factory=tuple)
    slot_info: tuple[tuple[int, int], ...] = field(default_factory=tuple)


def _ar_interfaces(ge_count: int = 1, eth_count: int = 8) -> tuple[InterfaceDef, ...]:
    """Build AR router interface list matching AR_Base resource.cfg layout.

    Ethernet0/0/0..7 (mod_id=0) are L2 switch ports;
    Ethernet0/0/8 (mod_id=1, port_id=0, encap_flag=5, engine_type=1) is the routed L3 port.
    """
    ifaces: list[InterfaceDef] = []
    for i in range(eth_count):
        ifaces.append(
            InterfaceDef(
                name=f"Ethernet0/0/{i}",
                short=f"E0/0/{i}",
                slot_index=i,
                port_name="Ethernet",
                cpu_port=i,
                encap_flag=0,
                engine_type=3,
                port_type=0,
                mod_id=0,
                port_id=i,
                phy_id=1,
            )
        )
    for j in range(ge_count):
        idx = eth_count + j
        ifaces.append(
            InterfaceDef(
                name=f"Ethernet0/0/{idx}",
                short=f"E0/0/{idx}",
                slot_index=idx,
                port_name="Ethernet",
                cpu_port=idx,
                encap_flag=5,
                engine_type=1,
                port_type=0,
                mod_id=1,
                port_id=j,
                phy_id=1,
            )
        )
    return tuple(ifaces)


def _ar1220_interfaces() -> tuple[InterfaceDef, ...]:
    """Build real AR1220 interface list (device_type=8): 2x routed GE + 8x L2 Eth.

    AR_Base (device_type=8) maps interface[0..1] to GigabitEthernet0/0/0..1 and
    interface[2..9] to Ethernet0/0/0..7 with uniform mod_id=0, port_id=0..9.
    """
    ifaces: list[InterfaceDef] = [
        InterfaceDef(
            name=f"GE0/0/{j}",
            short=f"GE0/0/{j}",
            slot_index=j,
            port_name="Ethernet",
            cpu_port=j,
            encap_flag=0,
            engine_type=3,
            port_type=0,
            mod_id=0,
            port_id=j,
            phy_id=1,
        )
        for j in range(2)
    ]
    ifaces.extend(
        InterfaceDef(
            name=f"Ethernet0/0/{i}",
            short=f"E0/0/{i}",
            slot_index=2 + i,
            port_name="Ethernet",
            cpu_port=2 + i,
            encap_flag=0,
            engine_type=3,
            port_type=0,
            mod_id=0,
            port_id=2 + i,
            phy_id=1,
        )
        for i in range(8)
    )
    return tuple(ifaces)


def _ar_ge_interfaces(ge_count: int = 3, *, with_4ge_slot4: bool = False) -> tuple[InterfaceDef, ...]:
    """Build routed L3 GigabitEthernet interfaces for AR2220/AR2240/AR3260.

    Base ports GE0/0/0..2 (device_type 3/4/5) are full L3 routed interfaces
    supporting NAT outbound/server/static. When ``with_4ge_slot4`` is enabled,
    a 4GEW-T card (slotinfo[3] = 9, mod_id=3) exposes GE4/0/0..3 as well.
    """
    ifaces: list[InterfaceDef] = [
        InterfaceDef(
            name=f"GE0/0/{i}",
            short=f"GE0/0/{i}",
            slot_index=i,
            port_name="GigabitEthernet",
            cpu_port=i,
            encap_flag=5,
            engine_type=1,
            port_type=1,
            mod_id=1,
            port_id=i,
            phy_id=1,
        )
        for i in range(ge_count)
    ]
    if with_4ge_slot4:
        base = len(ifaces)
        ifaces.extend(
            InterfaceDef(
                name=f"GE4/0/{j}",
                short=f"GE4/0/{j}",
                slot_index=base + j,
                port_name="GigabitEthernet",
                cpu_port=base + j,
                encap_flag=0,
                engine_type=0,
                port_type=1,
                mod_id=3,
                port_id=j,
                phy_id=1,
            )
            for j in range(4)
        )
    return tuple(ifaces)


def _ac6605_interfaces() -> tuple[InterfaceDef, ...]:
    """Build AC6605 interface list matching resource_ac_6605.cfg (device_type=22)."""
    return tuple(
        InterfaceDef(
            name=f"GE0/0/{i + 1}",
            short=f"GE0/0/{i + 1}",
            slot_index=i,
            port_name="GigabitEthernet",
            cpu_port=0,
            encap_flag=0,
            engine_type=6,
            port_type=1,
            mod_id=2,
            port_id=2 + i,
            phy_id=1,
        )
        for i in range(24)
    )


def _ge_interfaces(count: int, start_num: int = 1, slot_prefix: str = "GE0/0/") -> tuple[InterfaceDef, ...]:
    return tuple(
        InterfaceDef(
            name=f"{slot_prefix}{start_num + i}",
            short=f"GE0/0/{start_num + i}",
            slot_index=i,
            port_name="GE",
            cpu_port=i,
            encap_flag=5,
            engine_type=3,
            port_type=0,
            mod_id=1,
            port_id=i,
            phy_id=1,
        )
        for i in range(count)
    )


def _s3700_interfaces() -> tuple[InterfaceDef, ...]:
    ifaces = [
        InterfaceDef(name=f"Ethernet0/0/{i + 1}", short=f"E0/0/{i + 1}", slot_index=i)
        for i in range(24)
    ]
    ifaces.extend(
        InterfaceDef(name=f"GE0/0/{j + 1}", short=f"GE0/0/{j + 1}", slot_index=24 + j)
        for j in range(2)
    )
    return tuple(ifaces)


def _ap_interfaces() -> tuple[InterfaceDef, ...]:
    return (
        InterfaceDef(name="GE0/0/0", short="GE0/0/0", slot_index=0, port_name="GE", cpu_port=0, encap_flag=0, engine_type=1, port_type=1, mod_id=1, port_id=0, phy_id=1),
        InterfaceDef(name="Wlan-Radio0/0/0", short="Radio0", slot_index=1, port_name="Wlan-Radio", cpu_port=1, encap_flag=0, engine_type=1, port_type=16, mod_id=1, port_id=1, phy_id=1),
        InterfaceDef(name="Wlan-Radio0/0/1", short="Radio1", slot_index=2, port_name="Wlan-Radio", cpu_port=2, encap_flag=0, engine_type=1, port_type=16, mod_id=1, port_id=2, phy_id=2),
    )


DEVICE_MODELS: dict[str, DeviceModel] = {
    "AR201": DeviceModel(
        model="AR201",
        category="router",
        backend="qemu_vrp",
        ram_mb=256,
        base_image="AR_Base.qcow2",
        device_type_id=33,
        icon_file="AR201_all.png",
        default_prefix="R",
        description="Huawei AR201 VRP Router (8x L2 Eth + 1x L3 Eth, QEMU/KVM)",
        interfaces=_ar_interfaces(1, 8),
    ),
    "AR1220": DeviceModel(
        model="AR1220",
        category="router",
        backend="qemu_vrp",
        ram_mb=256,
        base_image="AR_Base.qcow2",
        device_type_id=8,
        icon_file="AR1220_all.png",
        default_prefix="R",
        description="Huawei AR1220 VRP Router (2x routed GE + 8x L2 Eth, NAT supported)",
        interfaces=_ar1220_interfaces(),
    ),
    "AR2220": DeviceModel(
        model="AR2220",
        category="router",
        backend="qemu_vrp",
        ram_mb=256,
        base_image="AR_Base.qcow2",
        device_type_id=3,
        icon_file="AR2220_all.png",
        default_prefix="R",
        description="Huawei AR2220 VRP Router (3x GE + 4GEW-T slot4, NAT supported)",
        interfaces=_ar_ge_interfaces(3, with_4ge_slot4=True),
        slot_info=((3, 9),),
    ),
    "AR2240": DeviceModel(
        model="AR2240",
        category="router",
        backend="qemu_vrp",
        ram_mb=256,
        base_image="AR_Base.qcow2",
        device_type_id=4,
        icon_file="AR2240_all.png",
        default_prefix="R",
        description="Huawei AR2240 VRP Router (3x GE + 4GEW-T slot4, NAT supported)",
        interfaces=_ar_ge_interfaces(3, with_4ge_slot4=True),
        slot_info=((3, 9),),
    ),
    "AR3260": DeviceModel(
        model="AR3260",
        category="router",
        backend="qemu_vrp",
        ram_mb=256,
        base_image="AR_Base.qcow2",
        device_type_id=5,
        icon_file="AR3260_all.png",
        default_prefix="R",
        description="Huawei AR3260 VRP Router (3x GE + 4GEW-T slot4, NAT supported)",
        interfaces=_ar_ge_interfaces(3, with_4ge_slot4=True),
        slot_info=((3, 9),),
    ),
    "S3700": DeviceModel(
        model="S3700",
        category="switch",
        backend="wine_switch",
        ram_mb=64,
        base_image=None,
        device_type_id=101,
        icon_file="37-26C-HI.png",
        default_prefix="LSW",
        description="Huawei S3700-26C-HI L2/L3 Switch (Win32 VRP via Wine)",
        interfaces=_s3700_interfaces(),
    ),
    "S5700": DeviceModel(
        model="S5700",
        category="switch",
        backend="wine_switch",
        ram_mb=64,
        base_image=None,
        device_type_id=102,
        icon_file="S5700-28C-HI.png",
        default_prefix="LSW",
        description="Huawei S5700-28C-HI L2/L3 Switch (Win32 VRP via Wine)",
        interfaces=_ge_interfaces(24, start_num=1),
    ),
    "AC6005": DeviceModel(
        model="AC6005",
        category="wlan",
        backend="qemu_vrp",
        ram_mb=650,
        base_image="WLAN_AC_Base.qcow2",
        device_type_id=33,
        icon_file="AC 6005-8.png",
        default_prefix="AC",
        description="Huawei AC6005 Wireless Controller (QEMU/KVM)",
        interfaces=_ge_interfaces(8, start_num=1),
    ),
    "AC6605": DeviceModel(
        model="AC6605",
        category="wlan",
        backend="qemu_vrp",
        ram_mb=650,
        base_image="WLAN_AC_Base.qcow2",
        device_type_id=22,
        icon_file="AC 6605-26.png",
        default_prefix="AC",
        description="Huawei AC6605 Wireless Controller (QEMU/KVM)",
        interfaces=_ac6605_interfaces(),
    ),
    "AP2030DN": DeviceModel(
        model="AP2030DN",
        category="wlan",
        backend="qemu_vrp",
        ram_mb=530,
        base_image="WLAN_AP_Base.qcow2",
        device_type_id=111,
        icon_file="AP2030.png",
        default_prefix="AP",
        description="Huawei AP2030DN Access Point (QEMU/KVM)",
        interfaces=_ap_interfaces(),
    ),
    "AP6050DN": DeviceModel(
        model="AP6050DN",
        category="wlan",
        backend="qemu_vrp",
        ram_mb=530,
        base_image="WLAN_AP_Base.qcow2",
        device_type_id=258,
        icon_file="AP6050.png",
        default_prefix="AP",
        description="Huawei AP6050DN Access Point (QEMU/KVM)",
        interfaces=_ap_interfaces(),
    ),
    "AD9430DN": DeviceModel(
        model="AD9430DN",
        category="wlan",
        backend="qemu_vrp",
        ram_mb=530,
        base_image="WLAN_AD_Base.qcow2",
        device_type_id=245,
        icon_file="AD9430.png",
        default_prefix="AD",
        description="Huawei AD9430DN Agile Distributed AP (QEMU/KVM)",
        interfaces=_ap_interfaces(),
    ),
    "USG5500": DeviceModel(
        model="USG5500",
        category="firewall",
        backend="wine_fw",
        ram_mb=64,
        base_image=None,
        device_type_id=103,
        icon_file="FW-USG5500.png",
        default_prefix="FW",
        description="Huawei USG5500 Security Firewall (Win32 VRP via Wine)",
        interfaces=_ge_interfaces(4, start_num=0),
    ),
    "PC": DeviceModel(
        model="PC",
        category="host",
        backend="native_pc",
        ram_mb=16,
        base_image=None,
        device_type_id=201,
        icon_file="pc.svg",
        default_prefix="PC",
        description="Virtual PC Host (IPv4/ARP/ICMP/DHCP/tracert, GUI config)",
        interfaces=(InterfaceDef(name="Ethernet0/0/1", short="E0/0/1", slot_index=0),),
    ),
    "Server": DeviceModel(
        model="Server",
        category="host",
        backend="native_server",
        ram_mb=16,
        base_image=None,
        device_type_id=202,
        icon_file="server.svg",
        default_prefix="Server",
        description="Virtual Server (IPv4/ARP/ICMP/DHCP/tracert, GUI config)",
        interfaces=(InterfaceDef(name="Ethernet0/0/1", short="E0/0/1", slot_index=0),),
    ),
    "Hub": DeviceModel(
        model="Hub",
        category="hub",
        backend="native_hub",
        ram_mb=8,
        base_image=None,
        device_type_id=203,
        icon_file="hub.svg",
        default_prefix="Hub",
        description="8-Port Ethernet Hub",
        interfaces=tuple(
            InterfaceDef(name=f"Ethernet0/0/{i + 1}", short=f"E0/0/{i + 1}", slot_index=i)
            for i in range(8)
        ),
    ),
    "Cloud": DeviceModel(
        model="Cloud",
        category="cloud",
        backend="native_cloud",
        ram_mb=8,
        base_image=None,
        device_type_id=204,
        icon_file="cloud.svg",
        default_prefix="Cloud",
        description="Cloud Switch / Bridge",
        interfaces=tuple(
            InterfaceDef(name=f"Ethernet0/0/{i + 1}", short=f"E0/0/{i + 1}", slot_index=i)
            for i in range(4)
        ),
    ),
}

MODEL_ALIASES: dict[str, str] = {
    "AR": "AR1220",
    "S5700-28C-HI": "S5700",
    "S3700-26C-HI": "S3700",
    "S3700-52P-SI": "S3700",
    "S5700-52C-SI": "S5700",
    "AC6005-8": "AC6005",
    "AC6605-26": "AC6605",
    "AP6010DN": "AP2030DN",
    "AP5030DN": "AP2030DN",
    "AP4050DN": "AP2030DN",
    "AP7050DE": "AP6050DN",
    "Router": "AR1220",
    "Switch": "S5700",
    "Laptop": "PC",
    "STA": "PC",
    "MCS": "Server",
}


def resolve_model(name: str) -> DeviceModel:
    key = MODEL_ALIASES.get(name, name)
    if key in DEVICE_MODELS:
        return DEVICE_MODELS[key]
    upper = key.upper()
    for m_name, m_def in DEVICE_MODELS.items():
        if m_name.upper() == upper:
            return m_def
    if upper.startswith("AR"):
        return DEVICE_MODELS["AR1220"]
    if upper.startswith("S37"):
        return DEVICE_MODELS["S3700"]
    if upper.startswith("S57") or upper.startswith("S"):
        return DEVICE_MODELS["S5700"]
    if upper.startswith("AC66"):
        return DEVICE_MODELS["AC6605"]
    if upper.startswith("AC"):
        return DEVICE_MODELS["AC6005"]
    if upper.startswith("AD"):
        return DEVICE_MODELS["AD9430DN"]
    if upper.startswith("AP"):
        return DEVICE_MODELS["AP2030DN"]
    if upper.startswith("USG") or upper.startswith("FW"):
        return DEVICE_MODELS["USG5500"]
    raise ValueError(f"Unknown device model: {name}")


def resolve_interface(model: DeviceModel, iface_name: str) -> InterfaceDef:
    needle = iface_name.strip().lower()
    # Normalize GigabitEthernet -> GE
    if needle.startswith("gigabitethernet"):
        needle = "ge" + needle[len("gigabitethernet"):]
    elif needle.startswith("g") and not needle.startswith("ge"):
        needle = "ge" + needle[1:]
    elif needle.startswith("eth") and not needle.startswith("ethernet"):
        needle = "ethernet" + needle[3:]
    for iface in model.interfaces:
        if iface.name.lower() == needle or iface.short.lower() == needle:
            return iface
    # On AR201/AR1220 compatibility layout, map GE0/0/0..1 to Ethernet0/0/8 (the single L3 port)
    if (
        model.category == "router"
        and needle in ("ge0/0/0", "ge0/0/1")
        and any(i.name == "Ethernet0/0/8" for i in model.interfaces)
    ):
        for iface in model.interfaces:
            if iface.name == "Ethernet0/0/8":
                return iface
    raise ValueError(f"Unknown interface '{iface_name}' for model {model.model}")
