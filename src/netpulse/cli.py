"""NetPulse command line: python -m netpulse <command>."""

import argparse
import os
import sys
from typing import Any, Dict, List, Optional

from . import __version__
from .core import new_report_path, valid_host
from .diagnose import SIMULATED_FAULTS, RealProbes, SimulatedProbes, run_diagnosis
from .health import collect_health, health_checks
from .modes import DEEP, SAFE
from .report import ICON, build_html_report, build_ticket, save_json

NOTICE = "Only scan networks and hosts you own or are authorised to test."
DEEP_NOTICE = "{what} sends active probes, so it only runs in Deep scan. Re-run with --deep (only on networks you are allowed to test)."


def _need_deep(args: argparse.Namespace, what: str) -> bool:
    """Safe mode is the default. Active tools refuse to run unless --deep is given."""
    if getattr(args, "deep", False):
        return False
    print(DEEP_NOTICE.format(what=what))
    return True


def _color(text: str, status: str) -> str:
    if not sys.stdout.isatty():
        return text
    code = {"GOOD": "32", "WARN": "33", "ISSUE": "31", "SKIPPED": "90"}.get(status, "0")
    return f"\033[{code}m{text}\033[0m"


def print_diagnosis(d: Dict[str, Any]) -> None:
    v = d["verdict"]
    print("=" * 72)
    print(f" NetPulse {__version__} | Network diagnosis ({d['mode']}{', fault: ' + d['fault'] if d.get('fault') else ''})")
    print("=" * 72)
    for c in d["checks"]:
        print(f" {_color('[' + ICON[c['status']] + ']', c['status']):<14} {c['title']}")
        if c["detail"]:
            print(f"        {c['detail']}")
    print("-" * 72)
    print(f" RESULT : {v['headline']}  (confidence: {v.get('confidence', 'High')})")
    print(f" WHY    : {v['explanation']}")
    print(" FIX    :")
    for i, s in enumerate(v["fix_steps"], 1):
        print(f"   {i}. {s}")
    print(f" ESCALATE TO: {v['escalate_to']}")


def _probes(simulate: Optional[str]) -> Any:
    return SimulatedProbes(simulate) if simulate else RealProbes()


def _outputs(args: argparse.Namespace, bundle: Dict[str, Any]) -> None:
    if getattr(args, "html", None):
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(build_html_report(bundle))
        print(f"Saved HTML report -> {args.html}")
    if getattr(args, "json", None):
        save_json(bundle, args.json)
        print(f"Saved JSON -> {args.json}")
    if getattr(args, "ticket", None):
        with open(args.ticket, "w", encoding="utf-8") as fh:
            fh.write(bundle["ticket"])
        print(f"Saved ticket text -> {args.ticket}")


def cmd_diagnose(args: argparse.Namespace) -> int:
    diag = run_diagnosis(_probes(args.simulate))
    print_diagnosis(diag)
    health = collect_health()
    bundle = {"diagnosis": diag, "health": health, "ticket": build_ticket(diag, health)}
    _outputs(args, bundle)
    return 0 if diag["verdict"]["code"] == "HEALTHY" else 1


def cmd_demo(args: argparse.Namespace) -> int:
    """Run every simulated fault and show the verdict (no real network needed)."""
    print(f"{'Scenario':<62}{'Expected':<16}{'Diagnosed':<16}Match")
    print("-" * 100)
    ok = True
    for fault, (desc, expected) in SIMULATED_FAULTS.items():
        got = run_diagnosis(SimulatedProbes(fault))["verdict"]["code"]
        ok &= got == expected
        print(f"{desc:<62}{expected:<16}{got:<16}{'yes' if got == expected else 'NO'}")
    return 0 if ok else 1


def cmd_ping(args: argparse.Namespace) -> int:
    from .latency import ping_stats
    if not valid_host(args.host):
        print("Invalid host name or IP.")
        return 2
    s = ping_stats(args.host, args.count)
    if s["method"] == "unavailable":
        print(s["verdict"])
        return 1
    print(f"{s['host']}: sent {s['sent']}, received {s['received']}, loss {s['loss_pct']}% | "
          f"min/avg/max {s['min_ms']}/{s['avg_ms']}/{s['max_ms']} ms | jitter {s['jitter_ms']} ms | {s['verdict']}")
    return 0


def cmd_trace(args: argparse.Namespace) -> int:
    from .latency import traceroute
    if not valid_host(args.host):
        print("Invalid host name or IP.")
        return 2
    t = traceroute(args.host)
    if not t["available"]:
        print(t["note"])
        return 1
    for h in t["hops"]:
        print(f" {h['hop']:>2}  {h['ip'] or '*':<16} {h['avg_ms'] if h['avg_ms'] is not None else '*'}")
    if t["slow_hop"]:
        print(f"Latency jumps by {t['slow_hop']['jump_ms']} ms at hop {t['slow_hop']['hop']} ({t['slow_hop']['ip']}).")
    return 0


def cmd_lan(args: argparse.Namespace) -> int:
    from .lan_discovery import arp_neighbours, sweep
    print(NOTICE)
    try:
        res = sweep(args.cidr) if args.deep else arp_neighbours()
    except ValueError as exc:
        print(exc)
        return 2
    if res.get("info"):
        print(res["info"])
    print(f"Network {res['cidr']}: {len(res['devices'])} devices")
    for d in res["devices"]:
        print(f" {d['ip']:<16} {d['mac'] or '-':<18} {d['hostname'] or '-':<28} {d['vendor']} {('<- ' + d['role']) if d['role'] else ''}")
    return 0


def cmd_subnet(args: argparse.Namespace) -> int:
    from .subnet import parse_requirements, split_subnet, subnet_info, vlsm_plan
    try:
        if args.vlsm:
            plan = vlsm_plan(args.spec, parse_requirements(args.vlsm))
            for p in plan["plan"]:
                print(f" {p['name']:<10} need {p['requested_hosts']:<5} -> {p['cidr']:<18} mask {p['netmask']:<16} "
                      f"hosts {p['first_host']} - {p['last_host']}  (spare {p['spare_hosts']})")
            print(f" Unused addresses left: {plan['unused_addresses']}")
        elif args.split:
            for s in split_subnet(args.spec, args.split):
                print(f" {s['cidr']:<18} hosts {s['first_host']} - {s['last_host']}  broadcast {s['broadcast']}")
        else:
            for k, v in subnet_info(args.spec).items():
                print(f" {k:<16}: {v}")
    except ValueError as exc:
        print(f"Error: {exc}")
        return 2
    return 0


def cmd_wifi(args: argparse.Namespace) -> int:
    from .wifi import wifi_report
    r = wifi_report()
    if not r["available"]:
        print(r["note"])
        return 1
    c = r.get("connected")
    print(f"Connected: {c['ssid']} | signal {c['signal_pct']}% ({r['quality']}) | channel {c['channel']}" if c else "Not connected to Wi-Fi.")
    for a in r["advice"]:
        print(f" - {a}")
    print(f"{len(r['nearby'])} access points visible.")
    return 0


def cmd_services(args: argparse.Namespace) -> int:
    from .services import PRESETS, check_services
    print(NOTICE)
    ports = [int(p) for p in args.ports.split(",")] if args.ports else None
    try:
        res = check_services(args.host, ports, args.preset, safe=not args.deep)
    except ValueError as exc:
        print(exc)
        return 2
    if res.get("info"):
        print(res["info"])
    for r in res["results"]:
        print(f" {r['port']:>5}/tcp {r['service']:<24} {r['state']:<12} {r['meaning']}")
    print(res["summary"])
    return 0


def cmd_health(args: argparse.Namespace) -> int:
    info = collect_health()
    print(f"{info['hostname']} | {info['os']} | uptime {info['uptime_days']} days | memory {info.get('memory', {}).get('used_pct', '?')}%")
    for c in health_checks(info):
        print(f" [{ICON[c.status]:<4}] {c.title}: {c.detail}")
        if c.fix:
            print(f"        fix: {c.fix}")
    return 0


def cmd_full(args: argparse.Namespace) -> int:
    from .latency import ping_stats, traceroute
    from .lan_discovery import sweep
    from .wifi import wifi_report
    diag = run_diagnosis(_probes(args.simulate))
    print_diagnosis(diag)
    health = collect_health()
    bundle: Dict[str, Any] = {"diagnosis": diag, "health": health}
    if not args.simulate:
        gw = (diag.get("adapter") or {}).get("gateway")
        if gw:
            bundle["latency_gateway"] = ping_stats(gw, 10)
        bundle["latency_internet"] = ping_stats("1.1.1.1", 10)
        bundle["trace"] = traceroute("1.1.1.1")
        bundle["wifi"] = wifi_report()
        if not args.no_lan:
            from .lan_discovery import arp_neighbours
            if args.deep:
                print("Scanning LAN (this takes ~10-30 s)...")
            try:
                bundle["lan"] = sweep() if args.deep else arp_neighbours()
            except ValueError as exc:
                print(exc)
    bundle["ticket"] = build_ticket(diag, health)
    if not args.html:
        args.html = new_report_path("html")
    _outputs(args, bundle)
    return 0


def cmd_ui(args: argparse.Namespace) -> int:
    from .server import serve
    if args.deep and args.safe_mode:
        print("Choose one: --safe-mode (read-only, default) or --deep.")
        return 2
    serve(port=args.port, open_browser=not args.no_browser, mode=DEEP if args.deep else SAFE,
          idle_minutes=args.idle_minutes)
    return 0


def cmd_security(args: argparse.Namespace) -> int:
    from .security import audit
    from .security.report_generator import save_html_report, save_json_report
    if args.nmap and _need_deep(args, "The nmap scan"):
        return 2
    if not audit.is_private_target(args.target) and not args.authorized:
        print("Refusing to scan a public host without --authorized. " + NOTICE)
        return 2
    try:
        results = audit.run_audit(args)
    except ValueError as exc:  # e.g. a port outside the Safe-mode list
        print(exc)
        return 2
    audit.print_terminal_summary(results)
    if args.html_out:
        save_html_report(results, args.html_out)
        print(f"Saved HTML report -> {args.html_out}")
    if args.json_out:
        save_json_report(results, args.json_out)
        print(f"Saved JSON report -> {args.json_out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="netpulse", description=f"NetPulse {__version__}: network & IT support toolkit")
    sub = p.add_subparsers(dest="command")

    deep_flag = argparse.ArgumentParser(add_help=False)
    deep_flag.add_argument("--deep", action="store_true",
                           help="Deep scan: allow active probes (default is Safe mode, read-only checks)")

    def add(name: str, func: Any, help_: str, deep: bool = False) -> argparse.ArgumentParser:
        sp = sub.add_parser(name, help=help_, parents=[deep_flag] if deep else [])
        sp.set_defaults(func=func)
        return sp

    d = add("diagnose", cmd_diagnose, "'Internet not working' wizard: finds the failing layer and the fix")
    d.add_argument("--simulate", choices=list(SIMULATED_FAULTS), help="use a scripted fault instead of the real network")
    for opt in ("--html", "--json", "--ticket"):
        d.add_argument(opt, help="save output to this file")
    add("demo", cmd_demo, "run all simulated fault scenarios and show the verdicts")
    pg = add("ping", cmd_ping, "latency, jitter and packet loss")
    pg.add_argument("host")
    pg.add_argument("-n", "--count", type=int, default=10)
    tr = add("trace", cmd_trace, "traceroute with slow-hop detection")
    tr.add_argument("host")
    ln = add("lan", cmd_lan, "list devices on the local network (Safe: ARP cache; --deep: full sweep)", deep=True)
    ln.add_argument("cidr", nargs="?", help="e.g. 192.168.1.0/24 (default: your own subnet)")
    sn = add("subnet", cmd_subnet, "subnet calculator / splitter / VLSM planner")
    sn.add_argument("spec", help="e.g. 192.168.1.10/24 or '192.168.1.10 255.255.255.0'")
    sn.add_argument("--split", type=int, metavar="PREFIX", help="split into /PREFIX subnets")
    sn.add_argument("--vlsm", metavar="NAME=HOSTS,...", help="e.g. Sales=50,IT=20,Mgmt=10 (spec = base network)")
    add("wifi", cmd_wifi, "Wi-Fi signal, channel and congestion")
    sv = add("services", cmd_services, "can I reach the printer/file server/RDP on this host? (needs --deep)", deep=True)
    sv.add_argument("host")
    sv.add_argument("--preset", default="office", choices=["office", "printer", "windows", "web", "mail"])
    sv.add_argument("--ports", help="comma-separated ports, overrides preset")
    add("health", cmd_health, "disk, memory, uptime, pending restart")
    fl = add("full", cmd_full, "everything + HTML report + helpdesk ticket", deep=True)
    fl.add_argument("--simulate", choices=list(SIMULATED_FAULTS))
    fl.add_argument("--no-lan", action="store_true", help="skip the LAN sweep")
    for opt in ("--html", "--json", "--ticket"):
        fl.add_argument(opt)
    ui = add("ui", cmd_ui, "open the local web interface (no typing needed)", deep=True)
    ui.add_argument("--safe-mode", action="store_true", help="read-only checks only (this is the default)")
    ui.add_argument("--port", type=int, default=0, help="0 = any free port (default)")
    ui.add_argument("--idle-minutes", type=float, default=5, help="stop after the page was closed this long (0 = never)")
    ui.add_argument("--no-browser", action="store_true")
    sc = add("security", cmd_security, "port scan, TLS and HTTP-header checks (needs --deep)", deep=True)
    sc.add_argument("--target", default="127.0.0.1")
    sc.add_argument("--ports", default=None)
    sc.add_argument("--skip-ports", action="store_true")
    sc.add_argument("--tls", action="store_true")
    sc.add_argument("--tls-port", type=int, default=443)
    sc.add_argument("--http", action="store_true")
    sc.add_argument("--no-https", action="store_true")
    sc.add_argument("--local-health", action="store_true")
    sc.add_argument("--nmap", action="store_true")
    sc.add_argument("--timeout", type=float, default=0.8)
    sc.add_argument("--json", dest="json_out")
    sc.add_argument("--html", dest="html_out")
    sc.add_argument("--authorized", action="store_true", help="confirm you are authorised to scan a public host")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    if os.name == "nt":
        os.system("")  # enable ANSI colours in Windows consoles
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    return int(args.func(args))
