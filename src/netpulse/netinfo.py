"""Local network configuration: IP, mask, gateway, DNS, DHCP (Windows via CIM JSON, Linux via iproute2).

Parsers are separate pure functions so they can be unit-tested with sample command output.
"""

import ipaddress
import json
import re
import socket
import struct
from typing import Any, Dict, List, Optional, Tuple

from .core import IS_WINDOWS, run


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _is_ipv4(text: Any) -> bool:
    try:
        return isinstance(ipaddress.ip_address(str(text)), ipaddress.IPv4Address)
    except ValueError:
        return False


def make_adapter(name: str, ipv4: str, mask: str, gateway: Optional[str], dns: List[str],
                 dhcp: Optional[bool], dhcp_server: Optional[str], mac: Optional[str],
                 wireless: Optional[bool] = None) -> Dict[str, Any]:
    return {"name": name, "ipv4": ipv4, "mask": mask, "gateway": gateway, "dns": dns,
            "dhcp": dhcp, "dhcp_server": dhcp_server, "mac": mac, "wireless": wireless}


# --------------------------------------------------------------------------- Windows
CIM_COMMAND = (
    "Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | "
    "Select-Object Description,IPAddress,IPSubnet,DefaultIPGateway,DNSServerSearchOrder,"
    "DHCPEnabled,DHCPServer,MACAddress | ConvertTo-Json -Depth 3 -Compress"
)


def parse_cim_json(text: str) -> List[Dict[str, Any]]:
    """Parse Win32_NetworkAdapterConfiguration JSON (single object or list; scalars or arrays)."""
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return []
    adapters: List[Dict[str, Any]] = []
    for item in _as_list(data):
        if not isinstance(item, dict):
            continue
        ips = [i for i in _as_list(item.get("IPAddress")) if _is_ipv4(i)]
        if not ips:
            continue
        masks = _as_list(item.get("IPSubnet"))
        gws = [g for g in _as_list(item.get("DefaultIPGateway")) if _is_ipv4(g)]
        desc = str(item.get("Description") or "Adapter")
        dhcp_server = item.get("DHCPServer") or None
        adapters.append(make_adapter(
            desc, ips[0], str(masks[0]) if masks else "255.255.255.0", gws[0] if gws else None,
            [d for d in _as_list(item.get("DNSServerSearchOrder")) if _is_ipv4(d)],
            bool(item.get("DHCPEnabled")), dhcp_server, item.get("MACAddress"),
            wireless=any(k in desc.lower() for k in ("wi-fi", "wifi", "wireless", "802.11", "wlan")),
        ))
    return adapters


# --------------------------------------------------------------------------- Linux
def parse_ip_addr_json(text: str) -> List[Dict[str, Any]]:
    """Parse `ip -j addr` into adapters (loopback and link-down interfaces skipped)."""
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return []
    adapters: List[Dict[str, Any]] = []
    for ifc in data if isinstance(data, list) else []:
        if ifc.get("ifname") == "lo" or "UP" not in ifc.get("flags", []):
            continue
        for addr in ifc.get("addr_info", []):
            if addr.get("family") == "inet" and addr.get("local"):
                mask = str(ipaddress.ip_network(f"0.0.0.0/{addr.get('prefixlen', 24)}").netmask)
                name = ifc["ifname"]
                adapters.append(make_adapter(
                    name, addr["local"], mask, None, [], None, None, ifc.get("address"),
                    wireless=name.startswith(("wl", "wlan"))))
                break
    return adapters


def parse_route_json(text: str) -> Dict[str, str]:
    """Map interface -> default gateway from `ip -j route show default`."""
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return {}
    return {r["dev"]: r["gateway"] for r in data if isinstance(r, dict) and r.get("gateway") and r.get("dev")}


def parse_proc_net_route(text: str) -> Optional[str]:
    """Default gateway from /proc/net/route (little-endian hex) when `ip` is missing."""
    for line in text.splitlines()[1:]:
        cols = line.split()
        if len(cols) >= 3 and cols[1] == "00000000":
            return socket.inet_ntoa(struct.pack("<L", int(cols[2], 16)))
    return None


def parse_resolv_conf(text: str) -> List[str]:
    return [ln.split()[1] for ln in text.splitlines() if ln.startswith("nameserver") and len(ln.split()) > 1]


def _read(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _linux_dns() -> List[str]:
    servers = [s for s in parse_resolv_conf(_read("/etc/resolv.conf")) if _is_ipv4(s)]
    if servers and all(s.startswith("127.") for s in servers):  # systemd-resolved stub -> real upstreams
        real = [s for s in parse_resolv_conf(_read("/run/systemd/resolve/resolv.conf")) if _is_ipv4(s)]
        servers = real or servers
    return servers


def _linux_adapters() -> Tuple[List[Dict[str, Any]], str]:
    rc, out = run(["ip", "-j", "addr", "show"])
    adapters = parse_ip_addr_json(out) if rc == 0 else []
    if not adapters:  # fallback without iproute2: find outbound IP without sending packets
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("192.0.2.1", 9))
                ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                adapters = [make_adapter("default-route", ip, "255.255.255.0", None, [], None, None, None)]
        except OSError:
            pass
    rc, out = run(["ip", "-j", "route", "show", "default"])
    routes = parse_route_json(out) if rc == 0 else {}
    fallback_gw = parse_proc_net_route(_read("/proc/net/route"))
    dns = _linux_dns()
    for a in adapters:
        a["gateway"] = routes.get(a["name"]) or (fallback_gw if len(adapters) == 1 else None)
        a["dns"] = dns
    note = "DHCP status is not detected on Linux (shown as unknown)."
    return adapters, note


def get_adapters() -> Tuple[List[Dict[str, Any]], str]:
    """Return (adapters with an IPv4 address, note)."""
    if IS_WINDOWS:
        rc, out = run(["powershell", "-NoProfile", "-NonInteractive", "-Command", CIM_COMMAND], timeout=20)
        return parse_cim_json(out), "" if rc == 0 else "PowerShell query failed."
    return _linux_adapters()


_VIRTUAL_RE = re.compile(r"vmware|virtualbox|hyper-v|vethernet|bluetooth|loopback|wsl|docker|npcap|pseudo|virtual|"
                         r"^(docker|virbr|veth|br-|vmnet|vboxnet|tap|tun|lo)", re.I)


def is_virtual_name(name: str) -> bool:
    return bool(_VIRTUAL_RE.search(name or ""))


def pick_primary(adapters: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The physical adapter that carries the default route; otherwise the first one.

    A VPN adapter is only chosen when nothing else is available: the router tests must go to the real router.
    """
    from .environment import looks_like_vpn
    physical = [a for a in adapters if not looks_like_vpn(a.get("name", ""))]
    for pool in (physical, adapters):
        for a in pool:
            if a.get("gateway"):
                return a
    real = [a for a in physical if not is_virtual_name(a.get("name", ""))]
    return real[0] if real else None


def same_subnet(ip: str, other: str, mask: str) -> bool:
    try:
        net = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
        return ipaddress.ip_address(other) in net
    except ValueError:
        return False
