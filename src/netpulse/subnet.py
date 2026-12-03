"""Subnet calculator, subnet splitter and VLSM planner (stdlib `ipaddress`)."""

import ipaddress
import math
from typing import Any, Dict, List


def _interface(spec: str) -> ipaddress.IPv4Interface:
    """Accept '192.168.1.10/24' or '192.168.1.10 255.255.255.0'."""
    spec = spec.strip()
    if " " in spec:
        ip, mask = spec.split(None, 1)
        spec = f"{ip}/{mask.strip()}"
    iface = ipaddress.ip_interface(spec)
    if not isinstance(iface, ipaddress.IPv4Interface):
        raise ValueError("Only IPv4 is supported")
    return iface


def ip_class(ip: ipaddress.IPv4Address) -> str:
    first = int(ip) >> 24
    for limit, name in ((127, "A"), (191, "B"), (223, "C"), (239, "D (multicast)")):
        if first <= limit:
            return name
    return "E (reserved)"


def subnet_info(spec: str) -> Dict[str, Any]:
    iface = _interface(spec)
    net = iface.network
    prefix = net.prefixlen
    if prefix <= 30:
        usable = net.num_addresses - 2
        first = net.network_address + 1
        last = net.broadcast_address - 1
    elif prefix == 31:  # point-to-point (RFC 3021)
        usable, first, last = 2, net.network_address, net.broadcast_address
    else:  # /32 single host
        usable, first, last = 1, net.network_address, net.network_address
    return {
        "input": str(iface.ip), "network": str(net.network_address), "prefix": prefix,
        "cidr": str(net), "netmask": str(net.netmask), "wildcard": str(net.hostmask),
        "broadcast": str(net.broadcast_address), "first_host": str(first), "last_host": str(last),
        "usable_hosts": usable, "total_addresses": net.num_addresses,
        "class": ip_class(iface.ip), "private": iface.ip.is_private,
    }


def split_subnet(cidr: str, new_prefix: int, limit: int = 256) -> List[Dict[str, Any]]:
    net = ipaddress.ip_network(cidr, strict=False)
    if new_prefix <= net.prefixlen or new_prefix > 32:
        raise ValueError(f"New prefix must be between /{net.prefixlen + 1} and /32")
    out = []
    for i, sub in enumerate(net.subnets(new_prefix=new_prefix)):
        if i >= limit:
            break
        out.append(subnet_info(str(sub)))
    return out


def vlsm_plan(base: str, requirements: Dict[str, int]) -> Dict[str, Any]:
    """Allocate the largest subnet first, aligned on its own boundary. requirements: {name: hosts_needed}."""
    net = ipaddress.ip_network(base, strict=False)
    end = int(net.broadcast_address) + 1
    cursor = int(net.network_address)
    plan: List[Dict[str, Any]] = []
    for name, hosts in sorted(requirements.items(), key=lambda kv: -kv[1]):
        if hosts < 1:
            raise ValueError(f"{name}: host count must be at least 1")
        host_bits = max(2, math.ceil(math.log2(hosts + 2)))
        size = 2 ** host_bits
        cursor = (cursor + size - 1) // size * size  # align
        if cursor + size > end:
            raise ValueError(f"{base} is too small: cannot fit {name} ({hosts} hosts)")
        sub = ipaddress.ip_network((cursor, 32 - host_bits))
        info = subnet_info(str(sub))
        info.update({"name": name, "requested_hosts": hosts, "spare_hosts": info["usable_hosts"] - hosts})
        plan.append(info)
        cursor += size
    return {"base": str(net), "plan": plan, "unused_addresses": end - cursor}


def parse_requirements(text: str) -> Dict[str, int]:
    """'Sales=50,IT=20,Mgmt=10' -> {'Sales': 50, ...}"""
    reqs: Dict[str, int] = {}
    for chunk in text.split(","):
        if not chunk.strip():
            continue
        name, _, count = chunk.partition("=")
        reqs[name.strip()] = int(count)
    if not reqs:
        raise ValueError("No requirements given, use e.g. Sales=50,IT=20")
    return reqs
