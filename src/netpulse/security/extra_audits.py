"""Cross-platform extra security checks: SPF/DMARC, Wi-Fi audit, live connections, Nmap hook, and Linux IT triage."""

import ipaddress
import shutil
import socket
import subprocess
from typing import Any, Dict, List


def _is_ip_or_local(target: str) -> bool:
    if target.lower() in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


def audit_email_dns(target: str) -> Dict[str, Any]:
    """Check SPF and DMARC TXT records for domain targets using nslookup/dig if available."""
    if _is_ip_or_local(target):
        return {
            "status": "NOT CHECKED",
            "spf_present": None,
            "dmarc_present": None,
            "note": "SPF/DMARC apply to domain names only.",
        }

    dig_bin = shutil.which("dig")
    nslookup_bin = shutil.which("nslookup")
    if not dig_bin and not nslookup_bin:
        return {
            "status": "NOT CHECKED",
            "spf_present": None,
            "dmarc_present": None,
            "note": "Neither dig nor nslookup found for TXT lookup.",
        }

    def query_txt(name: str) -> str:
        try:
            if dig_bin:
                return subprocess.check_output(
                    [dig_bin, "+short", "TXT", name], text=True, stderr=subprocess.DEVNULL, timeout=4
                )
            return subprocess.check_output(
                [nslookup_bin, "-type=TXT", name], text=True, stderr=subprocess.DEVNULL, timeout=4
            )
        except (OSError, subprocess.SubprocessError):
            return ""

    spf_out = query_txt(target)
    dmarc_out = query_txt(f"_dmarc.{target}")
    has_spf = "v=spf1" in spf_out.lower()
    has_dmarc = "v=dmarc1" in dmarc_out.lower()

    return {
        "status": "CHECKED",
        "spf_present": has_spf,
        "dmarc_present": has_dmarc,
        "note": f"SPF: {'Present' if has_spf else 'Missing'} | DMARC: {'Present' if has_dmarc else 'Missing'}",
    }


def audit_wifi_linux() -> Dict[str, Any]:
    """Audit active Wi-Fi security on Linux using nmcli if available."""
    nmcli = shutil.which("nmcli")
    if not nmcli:
        return {"status": "NOT CHECKED", "note": "nmcli not available (or running in VM/Ethernet)."}
    try:
        out = subprocess.check_output(
            [nmcli, "-t", "-f", "ACTIVE,SSID,SECURITY", "dev", "wifi"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=4,
        )
        for line in out.splitlines():
            parts = line.split(":")
            if len(parts) >= 3 and parts[0] == "yes":
                ssid, sec = parts[1], parts[2]
                weak = (sec.strip() in ("", "--") or "WEP" in sec.upper()) and "OWE" not in sec.upper()
                return {
                    "status": "ISSUE" if weak else "GOOD",
                    "ssid": ssid,
                    "security": sec or "Open (None)",
                    "note": f"Connected SSID: {ssid} | Security: {sec or 'Open'}",
                }
        return {"status": "NOT CHECKED", "note": "No active Wi-Fi connection."}
    except (OSError, subprocess.SubprocessError):
        return {"status": "NOT CHECKED", "note": "Unable to query Wi-Fi interfaces."}


def audit_live_connections() -> Dict[str, Any]:
    """Inspect active established TCP connections using ss."""
    ss_bin = shutil.which("ss")
    if not ss_bin:
        return {"status": "NOT CHECKED", "connections": [], "risky": [], "note": "ss utility not available."}
    try:
        out = subprocess.check_output([ss_bin, "-tn", "state", "established"], text=True, stderr=subprocess.DEVNULL, timeout=3)
        conns: List[str] = []
        risky: List[str] = []
        for line in out.splitlines()[1:20]:
            cols = line.split()
            if len(cols) >= 4:
                peer = cols[3]
                if not peer.startswith("127.0.0.1") and not peer.startswith("[::1]"):
                    conns.append(f"{cols[2]} -> {peer}")
                    if peer.endswith(":21") or peer.endswith(":23"):
                        risky.append(peer)
        return {
            "status": "ISSUE" if risky else "GOOD",
            "connections": conns,
            "risky": risky,
            "note": f"Inspected {len(conns)} active external TCP connections; risky plaintext sessions: {len(risky)}",
        }
    except (OSError, subprocess.SubprocessError):
        return {"status": "NOT CHECKED", "connections": [], "risky": [], "note": "Failed to inspect sockets."}


def run_optional_nmap(target: str) -> Dict[str, Any]:
    """Run optional Nmap -sV top-20 scan if nmap is installed."""
    nmap_bin = shutil.which("nmap")
    if not nmap_bin:
        return {"status": "NOT CHECKED", "note": "nmap binary not found in PATH."}
    try:
        out = subprocess.check_output(
            [nmap_bin, "-sV", "--top-ports", "20", "-T4", "--open", target],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=25,
        )
        open_lines = [ln.strip() for ln in out.splitlines() if "/tcp" in ln and "open" in ln]
        return {
            "status": "GOOD",
            "open_services": open_lines,
            "note": " | ".join(open_lines) if open_lines else "No open ports in Nmap top 20.",
        }
    except (OSError, subprocess.SubprocessError) as exc:
        return {"status": "NOT CHECKED", "note": f"Nmap skipped: {exc}"}


def _host_reachable(host: str, tcp_ports: tuple = (443, 80, 53)) -> Dict[str, Any]:
    """Ping up to 3 times, then TCP connect. ICMP is often blocked, so a TCP answer also counts as reachable."""
    import time
    for attempt in range(3):
        try:
            subprocess.check_call(["ping", "-c", "1", "-W", str(2 + attempt), host],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=6 + attempt)
            return {"ok": True, "via": f"ICMP ping (attempt {attempt + 1})"}
        except (OSError, subprocess.SubprocessError):
            time.sleep(0.3)
    for port in tcp_ports:
        try:
            with socket.create_connection((host, port), timeout=2.5):
                return {"ok": True, "via": f"TCP {port} (ping is blocked or filtered)"}
        except ConnectionRefusedError:
            return {"ok": True, "via": f"TCP {port} refused (host answered)"}
        except OSError:
            continue
    return {"ok": False, "via": "ping x3 and TCP " + "/".join(str(x) for x in tcp_ports) + " all failed"}


def audit_linux_it_triage() -> List[Dict[str, str]]:
    """Run Linux IT Support auto-diagnosis: IP/APIPA, Default Gateway, Internet vs DNS, resolv.conf."""
    checks: List[Dict[str, str]] = []

    # 1. Default Gateway & IP check
    gw = None
    iface = None
    try:
        route_out = subprocess.check_output(["ip", "route", "show", "default"], text=True, stderr=subprocess.DEVNULL, timeout=3)
        parts = route_out.strip().split()
        if "via" in parts:
            gw = parts[parts.index("via") + 1]
        if "dev" in parts:
            iface = parts[parts.index("dev") + 1]
    except (OSError, subprocess.SubprocessError, ValueError):
        pass

    ip_addr = None
    if iface:
        try:
            ip_out = subprocess.check_output(["ip", "-4", "-o", "addr", "show", "dev", iface], text=True, stderr=subprocess.DEVNULL, timeout=3)
            for tok in ip_out.split():
                if "/" in tok and tok[0].isdigit():
                    ip_addr = tok.split("/")[0]
                    break
        except (OSError, subprocess.SubprocessError):
            pass

    if ip_addr and ip_addr.startswith("169.254."):
        checks.append({
            "title": "DHCP Lease Failed (APIPA 169.254.x.x)",
            "status": "ISSUE",
            "severity": "HIGH",
            "proof": f"Interface {iface} has fallback IP {ip_addr}",
            "remediation": "Run 'sudo dhclient -r && sudo dhclient' or 'sudo systemctl restart NetworkManager' and check router DHCP.",
        })
    elif ip_addr:
        checks.append({
            "title": "IP & Interface Configuration",
            "status": "GOOD",
            "severity": "INFO",
            "proof": f"Interface: {iface} | IPv4: {ip_addr} | Gateway: {gw or 'None'}",
            "remediation": "IP configuration is healthy.",
        })
    else:
        checks.append({
            "title": "Active Network Interface",
            "status": "NOT CHECKED",
            "severity": "INFO",
            "proof": "No default-route IPv4 interface detected.",
            "remediation": "Verify cable/Wi-Fi or run 'ip a' to inspect interfaces.",
        })

    # 2. Gateway (ping x3, then TCP; ICMP-only failure is not "down")
    gw_ok = True
    if gw:
        g = _host_reachable(gw)
        gw_ok = g["ok"]
        if gw_ok:
            checks.append({
                "title": "Default Gateway (Router) Reachable",
                "status": "GOOD",
                "severity": "INFO",
                "proof": f"Gateway {gw} answered via {g['via']}.",
                "remediation": "Local router link is healthy.",
            })
        else:
            checks.append({
                "title": "Default Gateway (Router) Unreachable",
                "status": "ISSUE",
                "severity": "HIGH",
                "proof": f"Gateway {gw}: {g['via']}",
                "remediation": "Check Wi-Fi/Ethernet link, restart router, or run 'sudo systemctl restart NetworkManager'.",
            })

    # 3. Internet vs DNS. Skipped when the gateway is down: that is the root cause, not a second problem.
    dns_servers = []
    try:
        with open("/etc/resolv.conf", "r", encoding="utf-8") as f:
            for line in f:
                if line.strip().startswith("nameserver"):
                    dns_servers.append(line.split()[1])
    except OSError:
        pass
    dns_str = ", ".join(dns_servers) if dns_servers else "None"

    if not gw_ok:
        checks.append({
            "title": "Internet & DNS checks skipped",
            "status": "SKIPPED",
            "severity": "INFO",
            "proof": f"Default gateway {gw} is unreachable, so internet and DNS results would be misleading.",
            "remediation": "Fix the gateway/link first, then run the check again.",
        })
        return checks

    inet = _host_reachable("8.8.8.8", (443, 53))
    if not inet["ok"]:
        inet = _host_reachable("1.1.1.1", (443, 53))
    dns_ok = False
    for name in ("google.com", "cloudflare.com"):
        try:
            socket.gethostbyname(name)
            dns_ok = True
            break
        except OSError:
            continue

    if inet["ok"] and dns_ok:
        checks.append({
            "title": "Internet & DNS Resolution Healthy",
            "status": "GOOD",
            "severity": "INFO",
            "proof": f"Public IP reachable via {inet['via']} & name resolved | DNS: {dns_str}",
            "remediation": "Internet and DNS are working normally.",
        })
    elif inet["ok"] and not dns_ok:
        checks.append({
            "title": "Internet OK but DNS Resolution Failing",
            "status": "ISSUE",
            "severity": "HIGH",
            "proof": f"Public IP reachable via {inet['via']}, but google.com and cloudflare.com did not resolve | DNS: {dns_str}",
            "remediation": "Check the DNS servers in /etc/resolv.conf (or 'resolvectl status'); flush with 'sudo resolvectl flush-caches'.",
        })
    elif dns_ok:
        checks.append({
            "title": "Direct internet test blocked, but DNS works",
            "status": "GOOD",
            "severity": "INFO",
            "proof": f"8.8.8.8 and 1.1.1.1: {inet['via']}; a name still resolved (DNS: {dns_str}). Probably a firewall or proxy network.",
            "remediation": "No action unless web pages fail to open.",
        })
    else:
        checks.append({
            "title": "External Internet Unreachable",
            "status": "ISSUE",
            "severity": "MEDIUM",
            "proof": f"Tested 8.8.8.8 and 1.1.1.1: {inet['via']}; no name resolved | DNS: {dns_str}",
            "remediation": "Check VM NAT/Bridged adapter, ISP link, proxy or firewall rules.",
        })

    return checks
