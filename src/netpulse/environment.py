"""Network environment: system proxy / PAC, VPN adapters and full vs split tunnel (read-only).

Used by the diagnosis to scale timeouts and to lower confidence instead of blaming the network when a proxy,
a PAC script or a VPN can explain a failed probe. Everything here only READS: OS route table, adapter list,
proxy settings (Windows registry values are read, never written).
"""

import ipaddress
import re
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from .core import IS_WINDOWS, run

# names of VPN / tunnel adapters (matched case-insensitively against the adapter description or name)
_VPN_WORDS = ("vpn", "tap-windows", "wireguard", "wintun", "anyconnect", "globalprotect", "pangp", "palo alto",
              "fortinet", "forticlient", "pulse secure", "juniper", "openvpn", "ipsec", "l2tp", "pptp", "zscaler",
              "nordlynx", "protonvpn", "expressvpn", "sonicwall", "netextender", "check point", "tailscale",
              "zerotier", "cisco anyconnect")
_VPN_DEV = re.compile(r"^(tun|tap|wg|ppp|utun|ipsec|vti)\d*$", re.I)
# Windows IPv6 transition adapters are called "tunnel" but are not VPNs
_NOT_VPN = ("teredo", "isatap", "6to4", "tunneling pseudo", "microsoft wi-fi direct", "hyper-v", "vmware", "virtualbox")


def looks_like_vpn(name: str) -> bool:
    n = (name or "").strip().lower()
    if not n or any(w in n for w in _NOT_VPN):
        return False
    return _VPN_DEV.match(n) is not None or any(w in n for w in _VPN_WORDS)


# --------------------------------------------------------------------------- route tables
def _prefix(mask: str) -> Optional[int]:
    try:
        return ipaddress.ip_network(f"0.0.0.0/{mask}").prefixlen
    except ValueError:
        return None


_ROUTE_WIN = re.compile(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+)\s*$", re.M)


def parse_route_print(text: str) -> List[Dict[str, Any]]:
    """IPv4 routes from `route print -4` (Windows): dest, prefix, gateway, iface (the interface IP), metric."""
    routes = []
    for dest, mask, gw, iface, metric in _ROUTE_WIN.findall(text):
        prefix = _prefix(mask)
        if prefix is not None:
            routes.append({"dest": dest, "prefix": prefix, "gateway": gw, "iface": iface, "metric": int(metric)})
    return routes


_ROUTE_LINUX = re.compile(r"^(default|\d+\.\d+\.\d+\.\d+(?:/\d+)?)\s+(.*)$", re.M)


def parse_ip_route(text: str) -> List[Dict[str, Any]]:
    """IPv4 routes from `ip route` (Linux): dest, prefix, gateway, iface (the device name), metric."""
    routes = []
    for dest, rest in _ROUTE_LINUX.findall(text):
        dev = re.search(r"\bdev\s+(\S+)", rest)
        via = re.search(r"\bvia\s+(\S+)", rest)
        metric = re.search(r"\bmetric\s+(\d+)", rest)
        if dest == "default":
            dest, prefix = "0.0.0.0", 0
        elif "/" in dest:
            dest, p = dest.split("/")
            prefix = int(p)
        else:
            prefix = 32
        routes.append({"dest": dest, "prefix": prefix, "gateway": via.group(1) if via else "on-link",
                       "iface": dev.group(1) if dev else "", "metric": int(metric.group(1)) if metric else 0})
    return routes


def classify_tunnel(routes: List[Dict[str, Any]], vpn_ifaces: List[str]) -> Tuple[str, List[str]]:
    """('full' | 'split' | 'none', evidence). full: internet-bound traffic prefers the VPN interface."""
    if not vpn_ifaces:
        return "none", []
    vpn = set(vpn_ifaces)
    evidence: List[str] = []
    best_default = None
    for r in routes:
        if r["dest"] == "0.0.0.0" and r["prefix"] == 0 and (best_default is None or r["metric"] < best_default["metric"]):
            best_default = r
    halves = [r for r in routes if r["iface"] in vpn and r["prefix"] == 1 and r["dest"] in ("0.0.0.0", "128.0.0.0")]
    if len({h["dest"] for h in halves}) == 2:
        evidence.append("the VPN adds 0.0.0.0/1 and 128.0.0.0/1 (overrides the normal default route)")
        return "full", evidence
    if best_default and best_default["iface"] in vpn:
        evidence.append(f"the lowest-metric default route (metric {best_default['metric']}) goes through the VPN")
        return "full", evidence
    vpn_routes = [r for r in routes if r["iface"] in vpn and r["prefix"] > 1]
    if best_default:
        evidence.append(f"the default route stays on the normal network (via {best_default['gateway']})")
    if vpn_routes:
        evidence.append(f"{len(vpn_routes)} route(s) point into the VPN (company networks only)")
    return "split", evidence


# --------------------------------------------------------------------------- proxy
def proxy_info() -> Dict[str, Any]:
    """System proxy and PAC/WPAD settings. Windows registry values are only read."""
    info: Dict[str, Any] = {"url": None, "pac": None, "wpad": False, "source": "none"}
    proxies = urllib.request.getproxies()
    url = proxies.get("https") or proxies.get("http")
    if url:
        info["url"], info["source"] = url, "system"
    if IS_WINDOWS:
        try:
            import winreg  # type: ignore[import-not-found]
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as key:
                for name, field in (("AutoConfigURL", "pac"),):
                    try:
                        info[field] = winreg.QueryValueEx(key, name)[0] or None
                    except OSError:
                        pass
                try:
                    info["wpad"] = bool(winreg.QueryValueEx(key, "AutoDetect")[0])
                except OSError:
                    pass
        except (ImportError, OSError):
            pass
    return info


# --------------------------------------------------------------------------- everything together
def summarise_environment(adapters: List[Dict[str, Any]], routes: List[Dict[str, Any]], proxy: Dict[str, Any]) -> Dict[str, Any]:
    vpn_adapters = [a for a in adapters if looks_like_vpn(a.get("name", ""))]
    if IS_WINDOWS:
        ifaces = [a["ipv4"] for a in vpn_adapters if a.get("ipv4")]
    else:
        ifaces = [a["name"] for a in vpn_adapters]
    tunnel, evidence = classify_tunnel(routes, ifaces) if vpn_adapters else ("none", [])
    if vpn_adapters and not routes:
        tunnel, evidence = "unknown", ["the route table could not be read"]
    env = {"proxy": proxy,
           "vpn": {"present": bool(vpn_adapters), "adapters": [a.get("name", "") for a in vpn_adapters],
                   "tunnel": tunnel, "evidence": evidence}}
    env["scale"] = timeout_scale(env)
    env["hint"] = hint(env)
    return env


def detect(adapters: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Read-only look at this computer's proxy and VPN situation."""
    if IS_WINDOWS:
        rc, out = run(["route", "print", "-4"], timeout=10)
        routes = parse_route_print(out) if rc == 0 else []
    else:
        rc, out = run(["ip", "-4", "route"], timeout=10)
        routes = parse_ip_route(out) if rc == 0 else []
    return summarise_environment(adapters, routes, proxy_info())


def timeout_scale(env: Dict[str, Any]) -> float:
    """Proxies, PAC scripts and VPNs add latency: probes wait 1.5x longer before a failure is believed."""
    p = env.get("proxy") or {}
    if p.get("url") or p.get("pac") or p.get("wpad") or (env.get("vpn") or {}).get("present"):
        return 1.5
    return 1.0


def hint(env: Dict[str, Any]) -> str:
    """Why a failed probe may NOT be the network's fault (empty when nothing special is configured)."""
    parts = []
    vpn = env.get("vpn") or {}
    if vpn.get("present"):
        kind = {"full": "full tunnel: internet traffic goes through the VPN, which may filter ping and DNS",
                "split": "split tunnel: only company traffic goes through the VPN",
                "unknown": "tunnel type unknown"}.get(vpn.get("tunnel", ""), "")
        parts.append("A VPN is active (" + ", ".join(vpn.get("adapters") or ["VPN"]) + (f"; {kind}" if kind else "") + ")")
    p = env.get("proxy") or {}
    if p.get("pac") or p.get("wpad"):
        parts.append("a proxy auto-config (PAC/WPAD) is configured: the proxy used for each site cannot be evaluated here")
    return "; ".join(parts) + ("." if parts else "")
