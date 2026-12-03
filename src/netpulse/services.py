"""Service reachability: "why can't I reach the printer / file server / remote desktop?"."""

from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional

from .modes import SAFE_THREADS, jitter_sleep, safe_port_list
from .core import tcp_probe, valid_host

SERVICE_NAMES: Dict[int, str] = {
    22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS (TCP)", 80: "HTTP", 110: "POP3", 135: "Windows RPC",
    139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB file sharing", 515: "Printer LPD",
    587: "SMTP submission", 631: "Printer IPP", 993: "IMAPS", 3389: "Remote Desktop (RDP)",
    5900: "VNC", 5985: "WinRM", 8080: "HTTP-alt", 9100: "Printer RAW (JetDirect)",
}

PRESETS: Dict[str, List[int]] = {
    "office": [22, 80, 443, 445, 3389, 9100],
    "printer": [9100, 631, 515, 80, 443],
    "windows": [135, 139, 445, 3389, 5985],
    "web": [80, 443, 8080],
    "mail": [25, 587, 110, 143, 993],
}

MEANING = {
    "open": "Reachable: the service answered.",
    "closed": "Host is up but nothing listens on this port (connection refused). Service stopped or wrong port.",
    "filtered": "No answer: a firewall is dropping the traffic, or the host is offline.",
    "unreachable": "Network error: no route to the host (check IP, VLAN, gateway).",
}


def check_services(host: str, ports: Optional[List[int]] = None, preset: str = "office",
                   timeout: float = 1.5, safe: bool = False) -> Dict[str, Any]:
    """Can I reach this host's services? safe=True: only ports 53/80/443/445/3389, 5 threads, 50-150 ms pauses."""
    if not valid_host(host):
        raise ValueError(f"Invalid host: {host!r}")
    port_list = safe_port_list(ports) if safe else (ports or PRESETS.get(preset, PRESETS["office"]))

    def probe(port: int) -> Dict[str, Any]:
        if safe:
            jitter_sleep()
        r = tcp_probe(host, port, timeout=timeout)
        return {"port": port, "service": SERVICE_NAMES.get(port, "Unknown"), "state": r["state"],
                "ms": r["ms"], "meaning": MEANING.get(r["state"], "")}

    with ThreadPoolExecutor(max_workers=min(SAFE_THREADS if safe else 32, len(port_list))) as ex:
        results = sorted(ex.map(probe, port_list), key=lambda x: x["port"])
    up = any(r["state"] in ("open", "closed") for r in results)
    summary = ("Host is on the network (it answered at least once)." if up
               else "No port answered. The host may be offline, on another VLAN, or fully firewalled.")
    out = {"host": host, "results": results, "host_up": up, "summary": summary}
    if safe:
        out["info"] = "Safe mode: only ports 53, 80, 443, 445 and 3389 were checked. Turn on Deep scan for other ports."
    return out
