"""Ping statistics (loss, jitter) and traceroute with slow-hop detection."""

import ipaddress
import re
from typing import Any, Dict, List, Optional

from .core import IS_WINDOWS, ping, run, summarize_rtts, valid_host

_HOP_RE = re.compile(r"^\s*(\d+)\??:?\s+(.*)$")
_MS_RE = re.compile(r"(\d+(?:\.\d+)?)\s*ms")
_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def quality_verdict(stats: Dict[str, Any]) -> str:
    """Plain-language rating of a link from loss / latency / jitter."""
    if stats["received"] == 0:
        return "No replies"
    loss, avg, jit = stats["loss_pct"], stats["avg_ms"], stats["jitter_ms"] or 0
    if loss >= 10 or avg > 300:
        return "Poor"
    if loss > 1 or avg > 100 or jit > 30:
        return "Fair"
    return "Good"


def ping_stats(host: str, count: int = 10) -> Dict[str, Any]:
    result = ping(host, count=count)
    stats = summarize_rtts(result["rtts"], result["sent"])
    stats.update({"host": host, "method": result["method"], "rtts": result["rtts"]})
    if result["method"] == "unavailable":
        stats["verdict"] = "ping tool not available on this system"
    else:
        stats["verdict"] = quality_verdict(stats)
    return stats


def parse_traceroute(text: str) -> List[Dict[str, Any]]:
    """Parse Windows tracert, Linux traceroute -n and tracepath -n output into hops."""
    hops: List[Dict[str, Any]] = []
    for line in text.splitlines():
        m = _HOP_RE.match(line)
        if not m:
            continue
        hop, rest = int(m.group(1)), m.group(2)
        rtts = [float(x) for x in _MS_RE.findall(rest.replace("<1", "1"))]
        ip_m = _IP_RE.search(rest)
        if not rtts and not ip_m and "*" not in rest and "timed out" not in rest.lower():
            continue  # header or noise
        hops.append({"hop": hop, "ip": ip_m.group(1) if ip_m else None, "rtts": rtts,
                     "avg_ms": round(sum(rtts) / len(rtts), 1) if rtts else None})
    return hops


def find_slow_hop(hops: List[Dict[str, Any]], jump_ms: float = 40.0) -> Optional[Dict[str, Any]]:
    """First hop where latency jumps by >= jump_ms over the previous answering hop (where the delay starts).

    The first answering hop is only the baseline (over a VPN it already holds the whole tunnel round trip), so
    it is never a jump. A spike that later hops do not share is a router de-prioritising its own ICMP replies.
    """
    prev: Optional[float] = None
    answered = [h for h in hops if h["avg_ms"] is not None]
    for i, h in enumerate(answered):
        if prev is None:
            prev = h["avg_ms"]
            continue
        if h["avg_ms"] - prev >= jump_ms:
            later = [x["avg_ms"] for x in answered[i + 1:]]
            if later and (min(later) < prev + jump_ms / 2 or min(later) < h["avg_ms"] - jump_ms / 2):
                continue
            return {"hop": h["hop"], "ip": h["ip"], "jump_ms": round(h["avg_ms"] - prev, 1)}
        prev = h["avg_ms"]
    return None


def nat_note(hops: List[Dict[str, Any]]) -> str:
    """Two private hops in a row at the start = a router behind another router (double NAT)."""
    first = [h["ip"] for h in hops[:2] if h.get("ip")]
    if len(first) == 2 and all(ipaddress.ip_address(x).is_private for x in first):
        return (f"Hops 1 and 2 ({first[0]}, {first[1]}) are both private addresses: double NAT "
                "(a router behind another router). It works, but port forwarding and some VPN/gaming/VoIP setups can break.")
    return ""


def traceroute(host: str, max_hops: int = 20) -> Dict[str, Any]:
    if not valid_host(host):
        raise ValueError(f"Invalid host: {host!r}")
    if IS_WINDOWS:
        rc, out = run(["tracert", "-d", "-h", str(max_hops), "-w", "1000", host], timeout=max_hops * 4 + 10)
    else:
        rc, out = run(["traceroute", "-n", "-m", str(max_hops), "-w", "1", "-q", "2", host], timeout=max_hops * 3 + 10)
        if rc == -1 and not out:
            rc, out = run(["tracepath", "-n", "-m", str(max_hops), host], timeout=max_hops * 3 + 10)
    if rc == -1 and not out:
        return {"host": host, "available": False, "hops": [], "slow_hop": None,
                "note": "No traceroute tool found (Windows: tracert; Linux: sudo apt install traceroute)."}
    hops = parse_traceroute(out)
    return {"host": host, "available": True, "hops": hops, "slow_hop": find_slow_hop(hops), "note": nat_note(hops)}
