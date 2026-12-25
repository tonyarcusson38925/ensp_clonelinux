import argparse
import hashlib
import json
import os
import select
import signal
import socket
import sys
import termios
import time
import tty
from pathlib import Path

from .app_icon import install_desktop_integration
from .assets import init_assets
from .config import BASE_DIR, EXAMPLES_DIR, PROJECTS_DIR
from .i18n import get_lang, set_lang
from .models import DEVICE_MODELS
from .topology import Topology
from .vm import LabManager


def _parse_endpoint(spec: str) -> tuple[str, str]:
    if ":" not in spec:
        raise ValueError(f"Expected <node>:<interface>, got '{spec}'")
    node, iface = spec.split(":", 1)
    return node.strip(), iface.strip()


def _lab_dir_for(topo_path: Path, topo: Topology) -> Path:
    # Share the GUI's projects/<topo.name> directory so saved flash.dat / disk.qcow2 / host.json
    # stay unified between `ensp gui` and `ensp up -d`. Fall back to the hashed path only if a
    # legacy hashed directory already exists without a canonical one.
    canonical = PROJECTS_DIR / topo.name
    if canonical.exists():
        return canonical
    digest = hashlib.sha1(str(topo_path.resolve()).encode("utf-8")).hexdigest()[:8]
    hashed = PROJECTS_DIR / f"{topo.name}_{digest}"
    if hashed.exists():
        return hashed
    return canonical


def _cmd_init_assets(args: argparse.Namespace) -> int:
    res = init_assets(args.installer, force=args.force)
    print(f"Ready images ({len(res)}): {', '.join(sorted(res.keys()))}")
    return 0


def _cmd_models(_args: argparse.Namespace) -> int:
    print(f"{'Model':<12} {'Category':<10} {'Backend':<14} {'RAM':<6} {'Interfaces'}")
    print("-" * 74)
    for name, m in DEVICE_MODELS.items():
        ifnames = ", ".join(i.name for i in m.interfaces[:4])
        if len(m.interfaces) > 4:
            ifnames += f" ... (+{len(m.interfaces) - 4})"
        print(f"{name:<12} {m.category:<10} {m.backend:<14} {m.ram_mb:<6} {ifnames}")
    return 0


def _cmd_examples(_args: argparse.Namespace) -> int:
    if not EXAMPLES_DIR.exists():
        print("Examples not extracted yet. Run ./ensp init-assets")
        return 1
    for p in sorted(EXAMPLES_DIR.rglob("*.topo")):
        print(p.relative_to(EXAMPLES_DIR))
    return 0


def _cmd_init(args: argparse.Namespace) -> int:
    p = Path(args.file)
    topo = Topology(name=args.name or p.stem)
    topo.save(p)
    print(f"Created topology: {p}")
    return 0


def _cmd_import_topo(args: argparse.Namespace) -> int:
    topo = Topology.import_topo(args.src)
    dst = Path(args.dst)
    topo.save(dst)
    print(f"Imported {len(topo.nodes)} nodes, {len(topo.links)} links -> {dst}")
    return 0


def _cmd_export_topo(args: argparse.Namespace) -> int:
    src = Path(args.src)
    dst_path = Path(args.dst)
    topo = Topology.load(src)
    lab_dir = None
    for cand in (_lab_dir_for(src, topo), PROJECTS_DIR / topo.name):
        if (cand / "nodes").is_dir():
            lab_dir = cand
            break
    exported: dict[str, Path] = {}
    if lab_dir is not None:
        mgr = LabManager(topo, lab_dir=lab_dir)
        exported = mgr.export_device_configs(dst_path.parent, update_startup_cfg=False)
    dst = topo.export_topo(dst_path, skip_cfg_nodes=set(exported))
    extra = f" ({len(exported)} device configs synced)" if exported else ""
    print(f"Exported -> {dst}{extra}")
    return 0


def _cmd_add_node(args: argparse.Namespace) -> int:
    p = Path(args.file)
    topo = Topology.load(p)
    node = topo.add_node(args.model, name=args.name, x=args.x, y=args.y)
    topo.save(p)
    print(f"Added {node.name} ({node.model}) id={node.id}")
    return 0


def _cmd_rm_node(args: argparse.Namespace) -> int:
    p = Path(args.file)
    topo = Topology.load(p)
    topo.remove_node(args.node)
    topo.save(p)
    print(f"Removed {args.node}")
    return 0


def _cmd_add_link(args: argparse.Namespace) -> int:
    p = Path(args.file)
    topo = Topology.load(p)
    na, ia = _parse_endpoint(args.a)
    nb, ib = _parse_endpoint(args.b)
    link = topo.add_link(na, ia, nb, ib)
    topo.save(p)
    print(f"Linked {na}:{link.a_if} <-> {nb}:{link.b_if} (id={link.id})")
    return 0


def _cmd_rm_link(args: argparse.Namespace) -> int:
    p = Path(args.file)
    topo = Topology.load(p)
    topo.remove_link(args.link_id)
    topo.save(p)
    print(f"Removed link {args.link_id}")
    return 0


def _control_sock_path(lab_dir: Path) -> Path:
    return lab_dir / "control.sock"


def _send_daemon_cmd(lab_dir: Path, req: dict) -> dict:
    sock_path = _control_sock_path(lab_dir)
    if not sock_path.exists():
        raise RuntimeError("Lab is not running. Start it with: ./ensp up -d <file>")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5.0)
        s.connect(str(sock_path))
        s.sendall((json.dumps(req) + "\n").encode("utf-8"))
        data = b""
        while not data.endswith(b"\n"):
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        return json.loads(data.decode("utf-8"))


def _run_lab_foreground(topo_path: Path, daemonize: bool) -> int:
    topo = Topology.load(topo_path)
    lab_dir = _lab_dir_for(topo_path, topo)
    lab_dir.mkdir(parents=True, exist_ok=True)
    sock_path = _control_sock_path(lab_dir)
    if sock_path.exists():
        try:
            res = _send_daemon_cmd(lab_dir, {"cmd": "status"})
            if res.get("ok"):
                print(f"Lab '{topo.name}' is already running.")
                return 0
        except Exception:
            sock_path.unlink(missing_ok=True)

    if daemonize:
        log_path = lab_dir / "daemon.log"
        pid = os.fork()
        if pid > 0:
            # Wait briefly for control socket while checking for premature child exit
            for _ in range(40):
                if sock_path.exists():
                    print(f"Started lab '{topo.name}' in background (pid={pid}).")
                    return 0
                wpid, status = os.waitpid(pid, os.WNOHANG)
                if wpid == pid:
                    code = os.waitstatus_to_exitcode(status)
                    print(f"Failed to start lab '{topo.name}' (exit={code}). See {log_path}", file=sys.stderr)
                    return 1
                time.sleep(0.1)
            print(f"Started lab '{topo.name}' in background (pid={pid}); control socket not ready yet. See {log_path}")
            return 0
        os.setsid()
        log_fh = open(log_path, "ab")
        os.dup2(log_fh.fileno(), sys.stdout.fileno())
        os.dup2(log_fh.fileno(), sys.stderr.fileno())
        log_fh.close()

    mgr = LabManager(topo, lab_dir=lab_dir)
    mgr.start_all()

    stop_flag = False

    def _on_sig(_signum, _frame):
        nonlocal stop_flag
        stop_flag = True

    signal.signal(signal.SIGTERM, _on_sig)
    signal.signal(signal.SIGINT, _on_sig)

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    srv.listen(8)
    srv.settimeout(0.5)

    try:
        if not daemonize:
            print(f"Lab '{topo.name}' running. Press Ctrl+C to stop.")
        while not stop_flag:
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            with conn:
                raw = conn.recv(4096).decode("utf-8", errors="replace").strip()
                if not raw:
                    continue
                try:
                    req = json.loads(raw)
                except json.JSONDecodeError as exc:
                    conn.sendall((json.dumps({"ok": False, "error": f"invalid json: {exc}"}) + "\n").encode("utf-8"))
                    continue
                cmd = req.get("cmd")
                if cmd == "status":
                    resp = {"ok": True, "nodes": mgr.status_rows(), "stats": mgr.fabric.stats()}
                elif cmd == "stop":
                    stop_flag = True
                    resp = {"ok": True}
                elif cmd == "capture_start":
                    n = topo.resolve_node(req["node"])
                    out = mgr.fabric.start_capture(n.id, req["if_name"], req["out"])
                    resp = {"ok": True, "path": str(out)}
                elif cmd == "capture_stop":
                    n = topo.resolve_node(req["node"])
                    stopped = mgr.fabric.stop_capture(n.id, req["if_name"])
                    resp = {"ok": stopped}
                else:
                    resp = {"ok": False, "error": f"unknown cmd: {cmd}"}
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
    finally:
        srv.close()
        sock_path.unlink(missing_ok=True)
        mgr.stop_all()
    return 0


def _cmd_up(args: argparse.Namespace) -> int:
    return _run_lab_foreground(Path(args.file), daemonize=bool(args.detach))


def _cmd_down(args: argparse.Namespace) -> int:
    p = Path(args.file)
    topo = Topology.load(p)
    lab_dir = _lab_dir_for(p, topo)
    _send_daemon_cmd(lab_dir, {"cmd": "stop"})
    print(f"Stopped lab '{topo.name}'.")
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    p = Path(args.file)
    topo = Topology.load(p)
    lab_dir = _lab_dir_for(p, topo)
    res = _send_daemon_cmd(lab_dir, {"cmd": "status"})
    print(f"{'Name':<14} {'Model':<10} {'State':<10} {'Console'}")
    print("-" * 46)
    for row in res.get("nodes", []):
        cport = str(row["console_port"]) if row["console_port"] else "-"
        print(f"{row['name']:<14} {row['model']:<10} {row['state']:<10} {cport}")
    return 0


def _cmd_console(args: argparse.Namespace) -> int:
    p = Path(args.file)
    topo = Topology.load(p)
    lab_dir = _lab_dir_for(p, topo)
    res = _send_daemon_cmd(lab_dir, {"cmd": "status"})
    target = topo.resolve_node(args.node)
    port = 0
    for row in res.get("nodes", []):
        if row["id"] == target.id:
            port = int(row["console_port"])
            break
    if not port:
        print(f"Node {target.name} has no console port or is not running.")
        return 1

    print(f"Connected to {target.name} (127.0.0.1:{port}). Press Ctrl+] to detach.")
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
        sock.setblocking(False)
        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
        try:
            tty.setraw(fd)
            sock.sendall(b"\r\n")
            while True:
                rlist, _, _ = select.select([fd, sock], [], [])
                if fd in rlist:
                    data = os.read(fd, 1024)
                    if not data or b"\x1d" in data:  # Ctrl+]
                        break
                    sock.sendall(data)
                if sock in rlist:
                    try:
                        data = sock.recv(4096)
                    except BlockingIOError:
                        continue
                    if not data:
                        break
                    os.write(sys.stdout.fileno(), data)
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)
    print("\nDetached.")
    return 0


def _cmd_capture(args: argparse.Namespace) -> int:
    p = Path(args.file)
    topo = Topology.load(p)
    lab_dir = _lab_dir_for(p, topo)
    node_ref, iface = _parse_endpoint(args.endpoint)
    node = topo.resolve_node(node_ref)
    from .models import resolve_interface
    if_name = resolve_interface(node.model_def(), iface).name
    if args.action == "start":
        out = args.out or f"{node.name}_{if_name.replace('/', '_')}.pcap"
        res = _send_daemon_cmd(lab_dir, {"cmd": "capture_start", "node": node.id, "if_name": if_name, "out": out})
        print(f"Capturing on {node.name}:{if_name} -> {res['path']}")
    else:
        _send_daemon_cmd(lab_dir, {"cmd": "capture_stop", "node": node.id, "if_name": if_name})
        print(f"Stopped capture on {node.name}:{if_name}")
    return 0


def _cmd_gui(args: argparse.Namespace) -> int:
    from .gui import launch_gui
    return launch_gui(args.file)


def _cmd_lang(args: argparse.Namespace) -> int:
    if args.lang:
        set_lang(args.lang)
    print(f"Language: {get_lang()}")
    return 0


def _cmd_install_desktop(_args: argparse.Namespace) -> int:
    path = install_desktop_integration(BASE_DIR)
    print(f"Installed desktop entry: {path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="ensp", description="eNSP Linux — Huawei eNSP Native Runner & Workbench")
    sub = ap.add_subparsers(dest="command", required=True)

    p_init_a = sub.add_parser("init-assets", help="Extract base VDI images, icons, and examples from eNSP installer")
    p_init_a.add_argument("--installer", help="Path to eNSP zip or Setup.exe")
    p_init_a.add_argument("--force", action="store_true", help="Re-convert existing qcow2 images")
    p_init_a.set_defaults(func=_cmd_init_assets)

    p_models = sub.add_parser("models", help="List supported device models")
    p_models.set_defaults(func=_cmd_models)

    p_ex = sub.add_parser("examples", help="List official eNSP example .topo files")
    p_ex.set_defaults(func=_cmd_examples)

    p_init = sub.add_parser("init", help="Create a new .topo topology file")
    p_init.add_argument("file", help="Path to .topo file")
    p_init.add_argument("--name", help="Topology name")
    p_init.set_defaults(func=_cmd_init)

    p_imp = sub.add_parser("import-topo", help="Normalize/copy an eNSP .topo XML file")
    p_imp.add_argument("src")
    p_imp.add_argument("dst")
    p_imp.set_defaults(func=_cmd_import_topo)

    p_exp = sub.add_parser("export-topo", help="Export .topo XML together with saved device configs")
    p_exp.add_argument("src")
    p_exp.add_argument("dst")
    p_exp.set_defaults(func=_cmd_export_topo)

    p_an = sub.add_parser("add-node", help="Add a device node to a topology")
    p_an.add_argument("file")
    p_an.add_argument("model")
    p_an.add_argument("--name")
    p_an.add_argument("--x", type=float, default=200.0)
    p_an.add_argument("--y", type=float, default=200.0)
    p_an.set_defaults(func=_cmd_add_node)

    p_rn = sub.add_parser("rm-node", help="Remove a node from a topology")
    p_rn.add_argument("file")
    p_rn.add_argument("node")
    p_rn.set_defaults(func=_cmd_rm_node)

    p_al = sub.add_parser("add-link", help="Connect two interfaces (<node>:<if>)")
    p_al.add_argument("file")
    p_al.add_argument("a")
    p_al.add_argument("b")
    p_al.set_defaults(func=_cmd_add_link)

    p_rl = sub.add_parser("rm-link", help="Remove a link by ID")
    p_rl.add_argument("file")
    p_rl.add_argument("link_id")
    p_rl.set_defaults(func=_cmd_rm_link)

    p_up = sub.add_parser("up", help="Start topology")
    p_up.add_argument("-d", "--detach", action="store_true", help="Run in background")
    p_up.add_argument("file")
    p_up.set_defaults(func=_cmd_up)

    p_dn = sub.add_parser("down", help="Stop background topology")
    p_dn.add_argument("file")
    p_dn.set_defaults(func=_cmd_down)

    p_st = sub.add_parser("status", help="Show running node states")
    p_st.add_argument("file")
    p_st.set_defaults(func=_cmd_status)

    p_con = sub.add_parser("console", help="Attach interactive CLI console to a running node")
    p_con.add_argument("file")
    p_con.add_argument("node")
    p_con.set_defaults(func=_cmd_console)

    p_cap = sub.add_parser("capture", help="Start or stop pcap capture on an interface")
    p_cap.add_argument("action", choices=("start", "stop"))
    p_cap.add_argument("file")
    p_cap.add_argument("endpoint", help="<node>:<interface>")
    p_cap.add_argument("--out", help="Output .pcap path")
    p_cap.set_defaults(func=_cmd_capture)

    p_gui = sub.add_parser("gui", help="Launch GTK4 visual workbench")
    p_gui.add_argument("file", nargs="?", help="Optional topology file to open")
    p_gui.set_defaults(func=_cmd_gui)

    p_lang = sub.add_parser("lang", help="Get or set UI language (zh|en)")
    p_lang.add_argument("lang", nargs="?", choices=("zh", "en"))
    p_lang.set_defaults(func=_cmd_lang)

    p_desk = sub.add_parser("install-desktop", help="Install desktop launcher and SVG icon")
    p_desk.set_defaults(func=_cmd_install_desktop)

    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    return int(args.func(args))
