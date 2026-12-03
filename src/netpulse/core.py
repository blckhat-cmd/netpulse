"""Core helpers shared by every NetPulse module (stdlib only, Windows + Linux).

Design rules:
  * never use a shell (commands are argument lists, hosts are validated)
  * never crash when an OS tool is missing: return an explicit "unavailable" result
"""

import email.utils
import http.client
import os
import platform
import random
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple

IS_WINDOWS = platform.system() == "Windows"

_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]{0,252}$")


def valid_host(host: str) -> bool:
    """Accept hostnames / IPv4 only. Blocks leading '-' (option injection) and shell characters."""
    return bool(host) and bool(_HOST_RE.match(host))


@dataclass
class Check:
    """One diagnostic result. status: GOOD | WARN | ISSUE | SKIPPED."""

    id: str
    layer: str
    title: str
    status: str
    detail: str = ""
    fix: str = ""
    raw: List[str] = field(default_factory=list)  # raw probe output behind a warning/failure

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def run(cmd: List[str], timeout: float = 10.0) -> Tuple[int, str]:
    """Run an OS command without a shell. Returns (returncode, output); rc == -1 if missing/timeout."""
    exe = shutil.which(cmd[0])
    if not exe:
        return -1, ""
    kwargs: Dict[str, Any] = {}
    if IS_WINDOWS:
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    try:
        proc = subprocess.run(
            [exe] + cmd[1:], capture_output=True, text=True, errors="replace", timeout=timeout, **kwargs
        )
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except (subprocess.TimeoutExpired, OSError):
        return -1, ""


# --------------------------------------------------------------------------- ping
_RTT_RE = re.compile(r"time[=<]\s*([\d.]+)\s*ms", re.I)


def parse_ping_output(output: str) -> List[float]:
    """Extract per-reply RTTs from Windows or Linux ping output ('time=12.3 ms' / 'time<1ms')."""
    return [float(x) for x in _RTT_RE.findall(output)]


def ping(host: str, count: int = 4, timeout_s: int = 2) -> Dict[str, Any]:
    """ICMP ping via the OS tool. Result: method, sent, received, rtts."""
    if not valid_host(host):
        raise ValueError(f"Invalid host: {host!r}")
    if IS_WINDOWS:
        cmd = ["ping", "-n", str(count), "-w", str(timeout_s * 1000), host]
    else:
        cmd = ["ping", "-c", str(count), "-W", str(timeout_s), host]
    rc, out = run(cmd, timeout=count * (timeout_s + 1) + 5)
    if rc == -1 and not out:
        return {"method": "unavailable", "sent": count, "received": 0, "rtts": [], "error": "ping tool not available"}
    rtts = parse_ping_output(out)
    return {"method": "icmp", "sent": count, "received": len(rtts), "rtts": rtts}


# --------------------------------------------------------------------------- TCP / DNS probes
def tcp_probe(host: str, port: int, timeout: float = 2.0) -> Dict[str, Any]:
    """TCP connect test. state: open | closed (refused: host is up) | filtered (no reply) | unreachable."""
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {"state": "open", "ms": round((time.perf_counter() - start) * 1000, 1)}
    except ConnectionRefusedError:
        return {"state": "closed", "ms": round((time.perf_counter() - start) * 1000, 1)}
    except socket.timeout:
        return {"state": "filtered", "ms": None}
    except OSError as exc:
        return {"state": "unreachable", "ms": None, "error": str(exc)}


def build_dns_query(name: str, tid: int) -> bytes:
    labels = [p for p in name.strip(".").split(".") if p]
    if not labels:
        raise ValueError("empty DNS name")
    qname = b"".join(bytes([len(p)]) + p.encode("idna") for p in labels) + b"\x00"
    return struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", 1, 1)


def dns_query(server: str, name: str = "example.com", timeout: float = 2.0) -> Dict[str, Any]:
    """Ask one specific DNS server for an A record (raw UDP). Tests the server itself, not the OS cache."""
    tid = random.randint(0, 65535)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    start = time.perf_counter()
    try:
        sock.sendto(build_dns_query(name, tid), (server, 53))
        data, _ = sock.recvfrom(512)
    except OSError:
        return {"ok": False, "error": "no reply"}
    finally:
        sock.close()
    if len(data) < 12 or struct.unpack(">H", data[:2])[0] != tid:
        return {"ok": False, "error": "malformed reply"}
    rcode = struct.unpack(">H", data[2:4])[0] & 0xF
    answers = struct.unpack(">H", data[6:8])[0]
    return {"ok": rcode == 0 and answers > 0, "rcode": rcode, "answers": answers,
            "ms": round((time.perf_counter() - start) * 1000, 1)}


def resolve(name: str) -> List[str]:
    """Resolve with the OS resolver (what applications actually use)."""
    try:
        return sorted({i[4][0] for i in socket.getaddrinfo(name, None, socket.AF_INET)})
    except OSError:
        return []


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Do not follow redirects: a redirect to a login page is exactly what captive-portal detection needs to see."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:  # type: ignore[override]
        return None


def system_proxy(url: str) -> Optional[str]:
    """The proxy the OS/environment would use for this URL (Windows registry or *_proxy variables), else None."""
    parsed = urllib.parse.urlparse(url)
    proxy = urllib.request.getproxies().get(parsed.scheme)
    if not proxy:
        return None
    try:
        if urllib.request.proxy_bypass(parsed.hostname or ""):
            return None
    except Exception:  # bypass lookup differs per platform; never fail on it
        pass
    return proxy


def _skew_seconds(date_header: Optional[str]) -> Optional[float]:
    if not date_header:
        return None
    try:
        server = email.utils.parsedate_to_datetime(date_header)
        return round(server.timestamp() - time.time(), 1)
    except (TypeError, ValueError):
        return None


def _is_local_block(exc: BaseException) -> bool:
    """WSAEACCES (10013) / EACCES: the OS refused the connection, i.e. this PC's own firewall or antivirus."""
    reason = getattr(exc, "reason", exc)
    return getattr(reason, "winerror", None) == 10013 or "forbidden by its access permissions" in str(reason)


def http_probe(url: str, timeout: float = 4.0, use_proxy: bool = True, bust: bool = False) -> Dict[str, Any]:
    """HTTP GET without following redirects. use_proxy=False bypasses any configured proxy (to tell proxy faults apart).
    bust=True asks for a fresh answer (cache-buster + no-cache) so the Date header is a real, current reading."""
    handler = urllib.request.ProxyHandler(None if use_proxy else {})
    opener = urllib.request.build_opener(handler, _NoRedirect)
    headers = {"User-Agent": "NetPulse/3.2"}
    if bust:
        url += ("&" if "?" in url else "?") + "np=" + str(random.randint(100000, 999999))
        headers.update({"Cache-Control": "no-cache", "Pragma": "no-cache"})
    req = urllib.request.Request(url, headers=headers)
    try:
        resp = opener.open(req, timeout=timeout)
        status, hdrs = resp.status, resp.headers
        resp.close()
    except urllib.error.HTTPError as exc:  # 3xx/4xx/5xx are still answers
        status, hdrs = exc.code, exc.headers
    except (OSError, ValueError, http.client.HTTPException) as exc:
        return {"ok": False, "status": None, "error": str(getattr(exc, "reason", exc))[:120], "skew_s": None,
                "local_block": _is_local_block(exc)}
    return {"ok": True, "status": status, "skew_s": _skew_seconds(hdrs.get("Date")),
            "via_proxy": system_proxy(url) if use_proxy else None}


def neighbor_state(ip: str) -> str:
    """ARP/neighbour cache state after we tried to talk to the host: reachable | stale | failed | unknown."""
    rc, out = run(["ip", "neigh", "show", ip])
    if rc != 0 or not out.strip():
        return "unknown"
    word = out.split()[-1].upper()
    if word == "REACHABLE":
        return "reachable"
    if word in ("STALE", "DELAY", "PROBE"):
        return "stale"
    if word in ("FAILED", "INCOMPLETE"):
        return "failed"
    return "unknown"


def summarize_rtts(rtts: List[float], sent: int) -> Dict[str, Any]:
    """Loss %, min/avg/max and jitter (mean absolute difference of consecutive RTTs)."""
    received = len(rtts)
    loss = round((sent - received) * 100.0 / sent, 1) if sent else 100.0
    if not rtts:
        return {"sent": sent, "received": 0, "loss_pct": 100.0 if sent else 0.0,
                "min_ms": None, "avg_ms": None, "max_ms": None, "jitter_ms": None}
    jitter = 0.0
    if len(rtts) > 1:
        jitter = sum(abs(a - b) for a, b in zip(rtts, rtts[1:])) / (len(rtts) - 1)
    return {"sent": sent, "received": received, "loss_pct": loss, "min_ms": round(min(rtts), 1),
            "avg_ms": round(sum(rtts) / received, 1), "max_ms": round(max(rtts), 1), "jitter_ms": round(jitter, 1)}


def reach(host: str, tcp_ports: Tuple[int, ...] = (443, 80), count: int = 3) -> Dict[str, Any]:
    """Is the host reachable? ICMP first, TCP fallback (ICMP is often blocked, a dead host is different)."""
    p = ping(host, count=count)
    if p["received"] > 0:
        return {"reachable": True, "via": "icmp", "rtt_ms": round(sum(p["rtts"]) / len(p["rtts"]), 1)}
    for port in tcp_ports:
        t = tcp_probe(host, port, timeout=1.5)
        if t["state"] in ("open", "closed"):  # refused still proves the host answered
            return {"reachable": True, "via": f"tcp/{port} ({t['state']})", "rtt_ms": t["ms"]}
    return {"reachable": False, "via": None, "rtt_ms": None, "icmp_method": p["method"]}


def is_admin() -> bool:
    """True when running with administrator (Windows) or root (Linux) rights. Never raises."""
    try:
        if IS_WINDOWS:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        return os.geteuid() == 0
    except Exception:  # noqa: BLE001 - "unknown" must read as "not admin"
        return False


def _writable_dir(path: str) -> bool:
    try:
        os.makedirs(path, exist_ok=True)
        probe = os.path.join(path, ".np_write_test")
        with open(probe, "w", encoding="utf-8") as fh:
            fh.write("x")
        os.remove(probe)
        return True
    except OSError:
        return False


def reports_dir(env: Optional[Dict[str, str]] = None, windows: Optional[bool] = None) -> str:
    """Folder for reports and logs: <profile>/Documents/NetPulse/reports, else <temp>/NetPulse/reports.

    Never next to the program (Downloads, a USB stick, Program Files): no extra write permissions needed.
    """
    env = os.environ if env is None else env
    win = IS_WINDOWS if windows is None else windows
    home = env.get("USERPROFILE") if win else (env.get("HOME") or os.path.expanduser("~"))
    candidates: List[str] = []
    if home:
        candidates.append(os.path.join(home, "Documents", "NetPulse", "reports"))
    tmp = env.get("TEMP") or env.get("TMPDIR") or tempfile.gettempdir()
    candidates.append(os.path.join(tmp, "NetPulse", "reports"))
    for folder in candidates:
        if _writable_dir(folder):
            return folder
    return candidates[-1]


def new_report_path(ext: str = "html") -> str:
    host = "".join(c for c in socket.gethostname() if c.isalnum() or c in "-_") or "pc"
    return os.path.join(reports_dir(), f"NetPulse_{host}_{time.strftime('%Y%m%d_%H%M%S')}.{ext}")
