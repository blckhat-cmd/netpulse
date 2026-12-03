"""LAN device discovery: ping sweep + ARP table + reverse DNS + vendor hint.

Only scan networks you own or administer.
"""

import csv
import ipaddress
import os
import re
import socket
from concurrent.futures import ThreadPoolExecutor, wait
from typing import Any, Dict, List, Optional

from .core import IS_WINDOWS, ping, run, tcp_probe
from .netinfo import get_adapters, pick_primary

MAX_HOSTS = 1024

# Deliberately small and certain. Extend by adding lines to netpulse/data/oui.csv ("AA:BB:CC,Vendor").
OUI_BUILTIN: Dict[str, str] = {
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi",
    "00:50:56": "VMware", "00:0C:29": "VMware", "00:05:69": "VMware",
    "08:00:27": "VirtualBox", "52:54:00": "QEMU/KVM", "00:15:5D": "Microsoft Hyper-V",
    "00:00:0C": "Cisco",
}

_ARP_WIN = re.compile(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+\w+", re.M)
_ARP_NEIGH = re.compile(r"^(\d+\.\d+\.\d+\.\d+)\s+dev\s+\S+\s+lladdr\s+([0-9a-fA-F:]{17})", re.M)
_ARP_PROC = re.compile(r"^(\d+\.\d+\.\d+\.\d+)\s+\S+\s+(0x[0-9a-fA-F]+)\s+([0-9a-fA-F:]{17})", re.M)


def parse_arp(text: str, fmt: str) -> Dict[str, str]:
    """Return {ip: MAC (upper, colon-separated)} from `arp -a` (win), `ip neigh` (neigh) or /proc/net/arp (proc)."""
    table: Dict[str, str] = {}
    if fmt == "win":
        pairs = _ARP_WIN.findall(text)
    elif fmt == "neigh":
        pairs = _ARP_NEIGH.findall(text)
    else:
        pairs = [(ip, mac) for ip, flags, mac in _ARP_PROC.findall(text) if flags != "0x0"]
    for ip, mac in pairs:
        mac = mac.upper().replace("-", ":")
        if mac not in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
            table[ip] = mac
    return table


def read_arp() -> Dict[str, str]:
    if IS_WINDOWS:
        return parse_arp(run(["arp", "-a"])[1], "win")
    rc, out = run(["ip", "neigh"])
    if rc == 0 and out.strip():
        return parse_arp(out, "neigh")
    try:
        with open("/proc/net/arp", "r", encoding="utf-8") as fh:
            return parse_arp(fh.read(), "proc")
    except OSError:
        return {}


_OUI_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "oui.csv")
_oui_cache: Optional[Dict[str, str]] = None


def load_oui_file(path: str = _OUI_FILE) -> Dict[str, str]:
    """Optional full IEEE list: save https://standards-oui.ieee.org/oui/oui.csv as src/data/oui.csv."""
    table: Dict[str, str] = {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace", newline="") as fh:
            for row in csv.reader(fh):
                if len(row) >= 3 and re.fullmatch(r"[0-9A-Fa-f]{6}", row[1].strip()):
                    a = row[1].strip().upper()
                    table[f"{a[0:2]}:{a[2:4]}:{a[4:6]}"] = row[2].strip()
    except OSError:
        pass
    return table


def vendor_hint(mac: str) -> str:
    global _oui_cache
    mac = mac.upper()
    first_octet = int(mac[:2], 16)
    if first_octet & 0x02:  # locally administered bit => randomised/private address
        return "Private/randomised MAC (typical for phones and tablets)"
    if _oui_cache is None:
        _oui_cache = load_oui_file()
    return _oui_cache.get(mac[:8]) or OUI_BUILTIN.get(mac[:8], "Unknown (not in built-in list)")


def hosts_in(cidr: str, cap: int = MAX_HOSTS) -> List[str]:
    net = ipaddress.ip_network(cidr, strict=False)
    if net.num_addresses > cap + 2:
        raise ValueError(f"{net} is too large to sweep ({net.num_addresses} addresses). Use /22 or smaller.")
    return [str(h) for h in net.hosts()]


def default_cidr() -> Optional[str]:
    primary = pick_primary(get_adapters()[0])
    if not primary:
        return None
    return str(ipaddress.ip_network(f"{primary['ipv4']}/{primary['mask']}", strict=False))


def _alive(ip: str) -> bool:
    p = ping(ip, count=1, timeout_s=1)
    if p["method"] == "unavailable":  # no ping tool: fall back to a few common TCP ports
        return any(tcp_probe(ip, port, 0.4)["state"] in ("open", "closed") for port in (445, 80, 443, 22))
    return p["received"] > 0


def _hostname(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        return ""


def sweep(cidr: Optional[str] = None, workers: int = 64) -> Dict[str, Any]:
    cidr = cidr or default_cidr()
    if not cidr:
        return {"cidr": None, "devices": [], "note": "No active network adapter found."}
    ips = hosts_in(cidr)
    with ThreadPoolExecutor(max_workers=workers) as ex:
        alive = {ip for ip, ok in zip(ips, ex.map(_alive, ips)) if ok}
    arp = read_arp()
    net = ipaddress.ip_network(cidr, strict=False)
    # Hosts that block ping still answer ARP, so they appear in the ARP table.
    found = sorted(alive | {ip for ip in arp if ipaddress.ip_address(ip) in net and ip in set(ips)},
                   key=lambda s: int(ipaddress.ip_address(s)))
    primary = pick_primary(get_adapters()[0]) or {}
    with ThreadPoolExecutor(max_workers=16) as ex:
        futures = {ip: ex.submit(_hostname, ip) for ip in found}
        wait(list(futures.values()), timeout=6)
    devices = []
    for ip in found:
        mac = arp.get(ip, "") or (primary.get("mac") or "" if ip == primary.get("ipv4") else "")
        names = futures[ip].result() if futures[ip].done() else ""
        role = "This computer" if ip == primary.get("ipv4") else "Default gateway" if ip == primary.get("gateway") else ""
        devices.append({"ip": ip, "mac": mac, "vendor": vendor_hint(mac) if mac else "", "hostname": names,
                        "replied_ping": ip in alive, "role": role})
    return {"cidr": cidr, "scanned": len(ips), "devices": devices, "note": ""}


def arp_neighbours() -> Dict[str, Any]:
    """Safe mode: list devices from the ARP cache only (no packets are sent, no name lookups).

    The cache holds only devices this computer talked to recently, so this is NOT a full inventory.
    """
    cidr = default_cidr()
    if not cidr:
        return {"cidr": None, "devices": [], "note": "No active network adapter found."}
    net = ipaddress.ip_network(cidr, strict=False)
    primary = pick_primary(get_adapters()[0]) or {}
    devices = []
    for ip, mac in sorted(read_arp().items(), key=lambda kv: int(ipaddress.ip_address(kv[0]))):
        addr = ipaddress.ip_address(ip)
        if addr not in net or addr.is_multicast or addr == net.broadcast_address or addr == net.network_address:
            continue
        role = "This computer" if ip == primary.get("ipv4") else "Default gateway" if ip == primary.get("gateway") else ""
        devices.append({"ip": ip, "mac": mac, "vendor": vendor_hint(mac), "hostname": "", "replied_ping": None, "role": role})
    note = ("Safe mode: only devices this computer talked to recently are shown (the ARP cache); nothing was sent "
            "to the network. Turn on Deep scan for a full sweep.")
    return {"cidr": cidr, "scanned": 0, "devices": devices, "note": "", "info": note, "mode": "arp-cache"}
