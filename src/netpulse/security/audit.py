"""Optional security mode: TCP port scan, TLS and HTTP-header checks (kept from NetPulse v2)."""

import argparse
import ipaddress
import socket
from datetime import datetime, timezone
from typing import List, Optional

from .extra_audits import audit_email_dns, audit_linux_it_triage, audit_live_connections, audit_wifi_linux, run_optional_nmap
from .http_dns_audit import audit_dns, audit_http_headers
from .port_scanner import COMMON_PORTS, scan_ports
from .report_generator import calculate_risk_score, save_html_report, save_json_report
from .system_health import collect_system_health
from .tls_inspector import inspect_tls


def is_private_target(target: str) -> bool:
    """True for loopback/RFC1918 targets; public hosts need explicit --authorized."""
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(target))
    except OSError:
        return False
    return ip.is_private or ip.is_loopback


def parse_port_list(port_arg: Optional[str]) -> List[int]:
    """Parse comma-separated ports or ranges like '22,80,443,8000-8005'."""
    if not port_arg:
        return COMMON_PORTS
    ports: List[int] = []
    for chunk in port_arg.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start_s, end_s = chunk.split("-", 1)
            start_p, end_p = int(start_s), int(end_s)
            if 1 <= start_p <= end_p <= 65535:
                ports.extend(range(start_p, end_p + 1))
        else:
            p = int(chunk)
            if 1 <= p <= 65535:
                ports.append(p)
    return sorted(set(ports))


def run_audit(args: argparse.Namespace) -> dict:
    """Execute selected network security and IT support diagnostic checks."""
    if args.target:
        import re
        args.target = re.sub(r"^https?://", "", args.target.strip()).split("/")[0].strip()
    results = {
        "tool": "NetPulse v3 Security Mode",
        "target": args.target,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "dns": None,
        "port_scan": None,
        "tls": None,
        "http_headers": None,
        "email_dns": None,
        "wifi": None,
        "live_connections": None,
        "nmap": None,
        "it_triage": None,
        "system_health": None,
    }

    if args.local_health:
        results["system_health"] = collect_system_health()
        results["wifi"] = audit_wifi_linux()
        results["live_connections"] = audit_live_connections()
        results["it_triage"] = audit_linux_it_triage()

    if args.target:
        results["dns"] = audit_dns(args.target)
        results["email_dns"] = audit_email_dns(args.target)
        if not args.skip_ports:
            ports = parse_port_list(args.ports)
            results["port_scan"] = scan_ports(args.target, ports=ports, timeout=args.timeout, safe=not getattr(args, "deep", False))
        if args.tls:
            results["tls"] = inspect_tls(args.target, port=args.tls_port, timeout=args.timeout)
        if args.http:
            results["http_headers"] = audit_http_headers(args.target, use_https=not args.no_https, timeout=args.timeout)
        if args.nmap:
            results["nmap"] = run_optional_nmap(args.target)

    results["risk_summary"] = calculate_risk_score(results)
    return results


def print_terminal_summary(results: dict) -> None:
    """Print concise CLI summary for rapid IT/security triage."""
    summary = results["risk_summary"]
    print("=" * 64)
    print(f" NetPulse v3 Security Mode | Target: {results['target'] or 'Local Host'}")
    print(f" Posture Score       : {summary['score']}/100 ({summary['grade']})")
    print("=" * 64)

    if results.get("dns"):
        dns = results["dns"]
        print(f"[DNS] IP: {dns.get('resolved_ip')} | Latency: {dns.get('latency_ms')} ms | PTR: {dns.get('reverse_dns')}")

    if results.get("email_dns"):
        ed = results["email_dns"]
        print(f"[EMAIL-DNS] {ed.get('status')}: {ed.get('note')}")

    if results.get("port_scan"):
        ps = results["port_scan"]
        open_ports = ps.get("open_ports", [])
        print(f"[PORTS] Scanned {ps.get('scanned_count')} ports -> {len(open_ports)} open")
        for p in open_ports:
            banner = f" | Banner: {p['banner']}" if p.get("banner") else ""
            print(f"   - {p['port']}/tcp ({p['service']}) [{p['severity']}]: {p['note']}{banner}")

    if results.get("tls"):
        tls = results["tls"]
        print(f"[TLS] Status: {tls.get('cert_status')} | Protocol: {tls.get('protocol')} | Days Left: {tls.get('days_remaining')}")

    if results.get("http_headers"):
        hh = results["http_headers"]
        print(f"[HTTP] Status: {hh.get('status_code')} | Security Header Score: {hh.get('header_score')}%")

    if results.get("wifi"):
        wf = results["wifi"]
        print(f"[WIFI] {wf.get('status')}: {wf.get('note')}")

    if results.get("live_connections"):
        lc = results["live_connections"]
        print(f"[TRAFFIC] {lc.get('status')}: {len(lc.get('connections', []))} active connections inspected")

    if results.get("nmap"):
        nm = results["nmap"]
        print(f"[NMAP] {nm.get('status')}: {nm.get('note')}")

    if results.get("system_health"):
        sh = results["system_health"]
        mem = sh.get("memory", {})
        disk = sh.get("disk_root", {})
        print(
            f"[SYS] {sh.get('os')} | CPU Cores: {sh.get('cpu_count')} | "
            f"Mem: {mem.get('used_pct', 'N/A')}% | Disk(/): {disk.get('used_pct', 'N/A')}%"
        )

    if summary["key_findings"]:
        print("\nKey Findings:")
        for item in summary["key_findings"]:
            print(f" * {item}")
    print()


