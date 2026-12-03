"""Layered connectivity diagnosis: "the internet is not working" -> root cause + plain-language fix.

The engine walks the stack bottom-up (adapter -> IP config -> gateway -> internet -> DNS -> web -> clock -> quality).
The first failing layer is the root cause; dependent layers are SKIPPED instead of producing misleading errors.

False-positive protection (every rule is covered by a simulated scenario and a unit test):
  * every failing test is repeated before it is believed (one-off packet drops never raise a fault)
  * ICMP blocked is not "host down": TCP and the ARP/neighbour table are tried too
  * a proxy-only office network is healthy: the web test goes through the system proxy
  * two DNS test domains and two web test URLs must both fail before DNS / web is blamed
  * latency and jitter alone never raise a fault; only real packet loss or very high latency does
  * a failing test is tried 3 times with growing timeouts (longer still behind a proxy or VPN) before it counts
  * a VPN or a PAC/WPAD proxy lowers the confidence of "no internet / DNS / web" verdicts, and says why
  * every warning carries the raw probe output (what was sent, what came back, how long it took)
Everything runs locally and works with no internet at all.
"""

import math
import re
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import core, environment, netinfo
from .core import Check
from .probelog import LoggedProbes
from .wifi import wifi_report

INTERNET_IPS = ("1.1.1.1", "8.8.8.8")
PUBLIC_DNS = "1.1.1.1"
TEST_DOMAINS = ("example.com", "www.google.com")
WEB_URLS = ("http://connectivitycheck.gstatic.com/generate_204", "http://cp.cloudflare.com/generate_204")
CLOCK_LIMIT_S = 600
CLOCK_AGREE_S = 120  # two readings must agree within this many seconds to count as the same skew
PROXY_ONLY_HEADLINE = "HEALTHY - direct internet blocked, web works through proxy"
LOCAL_FW_ESCALATE = "this PC's firewall/antivirus"
_LOCAL_BLOCK_RE = re.compile(r"forbidden by its access permissions|WSAEACCES", re.I)


def local_block(result: Dict[str, Any]) -> bool:
    """True when the OS itself refused the connection (WSAEACCES): this PC's own firewall/antivirus, not the network."""
    return bool(result.get("local_block")) or bool(_LOCAL_BLOCK_RE.search(str(result.get("error") or "")))

LAYERS: List[Tuple[str, str, str]] = [
    ("adapter", "1 Link", "Network adapter"),
    ("ip", "2 IP address", "IP address (DHCP/static)"),
    ("gateway_cfg", "2 IP address", "Gateway configuration"),
    ("gateway", "3 Network", "Default gateway (router) reachable"),
    ("internet", "3 Network", "Internet reachable by IP"),
    ("dns", "7 Name resolution", "DNS resolution"),
    ("web", "7 Application", "Web access (HTTP/HTTPS)"),
    ("clock", "7 Application", "System clock (needed for HTTPS)"),
    ("quality", "Quality", "Connection quality"),
]

# code -> (headline, explanation, fix steps, escalate-to)
VERDICTS: Dict[str, Tuple[str, str, List[str], str]] = {
    "NO_LINK": (
        "No active network connection",
        "The computer has no adapter with an IP address. Cable unplugged, Wi-Fi off, adapter disabled or driver problem.",
        ["Check the cable at both ends / switch port light, or turn Wi-Fi on (airplane mode off).",
         "Windows: open ncpa.cpl and Enable the adapter. Linux: 'nmcli radio wifi on' / 'sudo ip link set <if> up'.",
         "Try another cable or switch port. If still down, reinstall the network driver."],
        "Desktop support / hardware"),
    "DHCP_FAILED": (
        "DHCP failed: computer gave itself a 169.254.x.x address",
        "The computer asked for an IP address and no DHCP server answered, so it fell back to APIPA (169.254.x.x). "
        "It cannot talk to the router or the internet.",
        ["Check the link to the switch/router (cable, port, Wi-Fi association).",
         "Windows: 'ipconfig /release' then 'ipconfig /renew'. Linux: 'sudo dhclient -r && sudo dhclient'.",
         "On the router/DHCP server: confirm DHCP is enabled and the address pool is not exhausted.",
         "If only this PC is affected, check it is on the right VLAN / switch port."],
        "Network team (DHCP server / VLAN)"),
    "IP_CONFLICT": (
        "IP address conflict: another device is using the same address",
        "The OS reports that this computer's IP address is also in use by another device, so connections drop or "
        "stop randomly.",
        ["If the PC uses DHCP: 'ipconfig /release' then 'ipconfig /renew' to get a new address.",
         "If it uses a static IP: choose an unused address outside the DHCP pool.",
         "Find the other device: ping the IP from another PC and check 'arp -a' for the MAC, or the router's client list.",
         "Long-term: reserve static addresses outside the DHCP range (or use DHCP reservations)."],
        "Network team (IP plan / DHCP pool)"),
    "BAD_IP_CONFIG": (
        "IP configuration error: default gateway is missing or not in this computer's subnet",
        "The computer has no default gateway, or the IP/mask/gateway combination is wrong. The gateway must be inside "
        "the same subnet as the computer, otherwise packets never leave the LAN.",
        ["Compare IP, subnet mask and gateway with the correct values (see another working PC or the router).",
         "Simplest fix: set the adapter to 'Obtain an IP address automatically' (DHCP).",
         "If static is required, set the correct gateway for the mask in use."],
        "Desktop support / network team (IP plan)"),
    "GATEWAY_DOWN": (
        "Router/gateway is not reachable",
        "The computer has a valid IP configuration but the default gateway does not answer (ping, TCP and ARP), "
        "so nothing beyond the local network can work.",
        ["Check the router power and the link lights; reboot the router/switch.",
         "Try pinging another device on the LAN to see if the whole LAN is affected or only this PC.",
         "Check the cable/Wi-Fi to the router and that the gateway IP is correct."],
        "Network team (router/switch)"),
    "NO_INTERNET": (
        "LAN is fine, but there is no internet (WAN/ISP problem)",
        "The router answers, but no internet address can be reached. The fault is between the router and the ISP.",
        ["Check the modem/ONT lights (WAN/Internet/PON) and reboot the modem and router.",
         "Open the router status page and check the WAN IP / PPPoE login.",
         "Check for an outage with the ISP; call them with the router WAN status."],
        "ISP / network team (WAN link)"),
    "DNS_FAILURE": (
        "Internet works, but DNS (name resolution) is failing",
        "Public IP addresses are reachable, but website names cannot be resolved. "
        "Users will say 'internet is not working' although only DNS is broken.",
        ["Windows: 'ipconfig /flushdns'. Linux: 'sudo resolvectl flush-caches'.",
         "Change the DNS server on the adapter (or router) to 1.1.1.1 / 8.8.8.8 and test again.",
         "If the company DNS server is the problem, restart the DNS service / check the server."],
        "Network/server team (DNS server)"),
    "PROXY_BROKEN": (
        "A proxy is configured but it is not working",
        "The system is told to use a web proxy that does not answer (or asks for a sign-in), while the internet "
        "itself works directly.",
        ["Windows: Settings > Network & internet > Proxy: turn off 'Use a proxy server', or correct the address/port "
         "(ask IT for the right one).",
         "If the network really needs the proxy: check the proxy server is up and the login is valid (HTTP 407 = sign-in required).",
         "Run the diagnosis again."],
        "Network/IT (proxy server)"),
    "WEB_BLOCKED": (
        "Web traffic (HTTP/HTTPS) is blocked",
        "Ping and DNS work but web requests fail. Typical causes: firewall rule, antivirus web shield, "
        "or a web-filtering policy.",
        ["Temporarily test from another device on the same network to separate PC vs network.",
         "Check the firewall / web-filter rules for outbound ports 80 and 443; check the antivirus web shield.",
         "Check the proxy settings (Windows: Settings > Network > Proxy)."],
        "Network/security team (firewall, proxy)"),
    "CAPTIVE_PORTAL": (
        "Network requires a web login (captive portal)",
        "The network intercepts web traffic until you sign in (hotel/guest Wi-Fi).",
        ["Open a browser and go to http://neverssl.com to trigger the sign-in page.",
         "Accept the terms / enter the voucher, then test again."],
        "None (user action)"),
    "CLOCK_SKEW": (
        "The computer's date/time is wrong",
        "The network works, but the clock differs from real time by more than 10 minutes. This breaks HTTPS "
        "certificates ('connection is not private' errors) and sign-ins.",
        ["Windows: Settings > Time & language > Date & time: turn on 'Set time automatically' and press 'Sync now'; check the time zone.",
         "Linux: 'timedatectl set-ntp true'.",
         "If the time keeps drifting, the motherboard (CMOS) battery may be dead."],
        "Desktop support"),
    "DEGRADED": (
        "Connected, but the connection quality is poor",
        "Everything works, but packet loss or very high latency will make calls and web pages slow or unreliable.",
        ["If on Wi-Fi: move closer to the access point or switch to cable; change a crowded channel.",
         "Check for heavy downloads/backups using the bandwidth.",
         "Replace a faulty cable; check switch port errors."],
        "Network team if it persists"),
    "HEALTHY": (
        "Network is healthy",
        "Every layer from the adapter to web access passed. If a specific site or app is still failing, "
        "the problem is on that service, not this connection.",
        ["Test the specific application or website from another device.",
         "Check the service status page or the server."],
        "None"),
}


# ----------------------------------------------------------------------------- probes
class RealProbes:
    """Probes that talk to the real network of this computer."""

    mode = "live"
    retry_delay = 0.7
    scale = 1.0  # timeout multiplier set by the engine (retry number x proxy/VPN allowance)

    def adapters(self) -> List[Dict[str, Any]]:
        return netinfo.get_adapters()[0]

    def environment(self, adapters: List[Dict[str, Any]]) -> Dict[str, Any]:
        return environment.detect(adapters)

    def ping(self, host: str, count: int = 3) -> Dict[str, Any]:
        return core.ping(host, count=count, timeout_s=min(6, math.ceil(2 * self.scale)))

    def tcp(self, host: str, port: int, timeout: float = 2.0) -> Dict[str, Any]:
        return core.tcp_probe(host, port, min(6.0, timeout * self.scale))

    def dns_query(self, server: str, name: str = TEST_DOMAINS[0]) -> Dict[str, Any]:
        return core.dns_query(server, name, timeout=min(6.0, 2.0 * self.scale))

    def resolve(self, name: str) -> List[str]:
        return core.resolve(name)

    def http(self, url: str, use_proxy: bool = True, bust: bool = False) -> Dict[str, Any]:
        return core.http_probe(url, timeout=min(12.0, 4.0 * self.scale), use_proxy=use_proxy, bust=bust)

    def system_proxy(self, url: str) -> Optional[str]:
        return core.system_proxy(url)

    def neighbor_state(self, ip: str) -> str:
        return core.neighbor_state(ip)

    def ip_conflict(self) -> bool:
        return False  # real detection is implemented in the Windows edition

    def wifi(self) -> Dict[str, Any]:
        return wifi_report()


# fault -> (description, expected verdict code). The last group must NOT raise a fault (false-positive guards).
SIMULATED_FAULTS: Dict[str, Tuple[str, str]] = {
    "healthy": ("Everything works", "HEALTHY"),
    "adapter_down": ("Cable unplugged / Wi-Fi turned off", "NO_LINK"),
    "dhcp_failed": ("DHCP server not answering (169.254.x.x)", "DHCP_FAILED"),
    "ip_conflict": ("Duplicate IP address on the LAN", "IP_CONFLICT"),
    "wrong_gateway": ("Static IP with a gateway outside the subnet", "BAD_IP_CONFIG"),
    "gateway_down": ("Router powered off / unreachable", "GATEWAY_DOWN"),
    "no_internet": ("Router OK, ISP/WAN link down", "NO_INTERNET"),
    "dns_down": ("DNS server not answering", "DNS_FAILURE"),
    "proxy_broken": ("Wrong proxy configured (direct access works)", "PROXY_BROKEN"),
    "web_blocked": ("Firewall/proxy blocks web traffic", "WEB_BLOCKED"),
    "captive_portal": ("Guest Wi-Fi sign-in page", "CAPTIVE_PORTAL"),
    "clock_skew": ("Computer clock is 3 hours wrong", "CLOCK_SKEW"),
    "no_gateway": ("Static IP with NO default gateway", "BAD_IP_CONFIG"),
    "static_apipa": ("Fixed 169.254.x.x address typed in by hand (DHCP off)", "BAD_IP_CONFIG"),
    "local_fw_block": ("This PC's own firewall/antivirus blocks web (WSAEACCES)", "WEB_BLOCKED"),
    "weak_wifi": ("Weak Wi-Fi: heavy packet loss", "DEGRADED"),
    "icmp_blocked": ("NO FAULT: ping blocked by firewalls, network fine", "HEALTHY"),
    "gateway_filtered": ("NO FAULT: router ignores ping/TCP but forwards traffic", "HEALTHY"),
    "corporate_proxy": ("NO FAULT: office network, web only works via proxy", "HEALTHY"),
    "flaky_once": ("NO FAULT: one-off packet/DNS/HTTP drops", "HEALTHY"),
    "wifi_jitter": ("NO FAULT: normal Wi-Fi jitter, 0% loss", "HEALTHY"),
    "clock_cached": ("NO FAULT: one cached/odd reading shows clock skew, fresh reading is fine", "HEALTHY"),
    "proxy_only": ("NO FAULT: direct internet blocked, web works only through proxy", "HEALTHY"),
    "single_lost_ping": ("NO FAULT: 1 of 10 pings lost once (seen on a real laptop)", "HEALTHY"),
    "flaky_twice": ("NO FAULT: two drops in a row, the third try works", "HEALTHY"),
    "slow_vpn_replies": ("NO FAULT: VPN makes every reply slow (needs the longer timeout)", "HEALTHY"),
    "vpn_split_ok": ("NO FAULT: split-tunnel VPN connected, everything works", "HEALTHY"),
    "vpn_full_no_internet": ("Full-tunnel VPN connected, internet unreachable (verdict is less sure)", "NO_INTERNET"),
}

_GW = "192.168.1.1"
_PROXY = "http://proxy.office.local:8080"


class SimulatedProbes:
    """Scripted network behaviour: demonstrates and tests the diagnosis without touching a real network."""

    mode = "simulated"
    retry_delay = 0.0
    scale = 1.0

    def __init__(self, fault: str = "healthy") -> None:
        if fault not in SIMULATED_FAULTS:
            raise ValueError(f"Unknown fault '{fault}'. Choose: {', '.join(SIMULATED_FAULTS)}")
        self.fault = fault
        self._seen: set = set()
        self._count: Dict[Tuple[Any, ...], int] = {}

    def _drop_first(self, key: Tuple[Any, ...]) -> bool:
        """flaky_once / flaky_twice: the first (two) call(s) of every distinct probe fail, the next one succeeds."""
        limit = {"flaky_once": 1, "flaky_twice": 2}.get(self.fault, 0)
        if not limit:
            return False
        self._count[key] = self._count.get(key, 0) + 1
        return self._count[key] <= limit

    def _too_slow(self) -> bool:
        """slow_vpn_replies: every reply needs more than the default wait; only the longer retry timeouts see it."""
        return self.fault == "slow_vpn_replies" and self.scale < 2.0

    def environment(self, adapters: List[Dict[str, Any]]) -> Dict[str, Any]:
        tunnel = {"slow_vpn_replies": "split", "vpn_split_ok": "split", "vpn_full_no_internet": "full"}.get(self.fault)
        env: Dict[str, Any] = {"proxy": {"url": _PROXY if self.fault in ("corporate_proxy", "proxy_only") else None,
                                         "pac": None, "wpad": False, "source": "simulated"},
                               "vpn": {"present": bool(tunnel), "adapters": ["Corporate VPN (simulated)"] if tunnel else [],
                                       "tunnel": tunnel or "none", "evidence": []}}
        env["scale"] = environment.timeout_scale(env)
        env["hint"] = environment.hint(env)
        return env

    def adapters(self) -> List[Dict[str, Any]]:
        f = self.fault
        if f == "adapter_down":
            return []
        a = netinfo.make_adapter("Ethernet (simulated)", "192.168.1.25", "255.255.255.0", _GW, [_GW],
                                 True, _GW, "AA:BB:CC:11:22:33", wireless=False)
        if f == "dhcp_failed":
            a.update(ipv4="169.254.88.12", mask="255.255.0.0", gateway=None, dns=[], dhcp_server=None)
        elif f == "wrong_gateway":
            a.update(dhcp=False, gateway="192.168.0.1", dhcp_server=None)
        elif f == "no_gateway":
            a.update(dhcp=False, gateway=None, dhcp_server=None)
        elif f == "static_apipa":
            a.update(ipv4="169.254.10.10", mask="255.255.0.0", gateway=None, dns=[], dhcp=False, dhcp_server=None)
        elif f in ("weak_wifi", "captive_portal", "wifi_jitter"):
            a.update(name="Wi-Fi (simulated)", wireless=True)
        return [a]

    @staticmethod
    def _ping_result(sent: int, rtts: List[float]) -> Dict[str, Any]:
        return {"method": "icmp", "sent": sent, "received": len(rtts), "rtts": rtts}

    def ping(self, host: str, count: int = 3) -> Dict[str, Any]:
        f, is_gw = self.fault, host == _GW
        if self._drop_first(("ping", host, count >= 10)) or self._too_slow():
            return self._ping_result(count, [])
        if f == "single_lost_ping" and count == 10 and ("lost", host) not in self._seen:
            self._seen.add(("lost", host))
            return self._ping_result(count, [1.2 if is_gw else 14.0 + i for i in range(9)])
        if f in ("gateway_down", "icmp_blocked") or (f == "gateway_filtered" and is_gw) \
                or (f in ("no_internet", "proxy_only", "vpn_full_no_internet") and not is_gw):
            return self._ping_result(count, [])
        if f == "weak_wifi":
            pattern = [12.0, 180.0, 25.0, 240.0, 30.0, 150.0, 20.0, 310.0, 18.0, 95.0]
            rtts = [pattern[i % len(pattern)] for i in range(count) if i % 5 not in (3, 4)]  # ~40% loss
            return self._ping_result(count, rtts)
        if f == "wifi_jitter":  # avg ~38 ms, jitter ~30 ms, no loss (the real-world screenshot case)
            base = [5.0, 8.0, 4.0, 6.0, 5.0, 7.0, 4.0, 6.0, 5.0, 8.0] if is_gw else \
                [22.0, 70.0, 25.0, 64.0, 30.0, 55.0, 20.0, 68.0, 24.0, 58.0]
            return self._ping_result(count, [base[i % len(base)] for i in range(count)])
        return self._ping_result(count, [1.2] * count if is_gw else [14.0 + i for i in range(count)])

    def tcp(self, host: str, port: int, timeout: float = 2.0) -> Dict[str, Any]:
        f, is_gw = self.fault, host == _GW
        if self._drop_first(("tcp", host, port)) or self._too_slow():
            return {"state": "filtered", "ms": None}
        if f == "gateway_down" or (f in ("no_internet", "proxy_only", "vpn_full_no_internet") and not is_gw) \
                or (f == "gateway_filtered" and is_gw):
            return {"state": "filtered", "ms": None}
        if f == "local_fw_block" and not is_gw and port in (80, 443):
            return {"state": "unreachable", "ms": None, "local_block": True,
                    "error": "An attempt was made to access a socket in a way forbidden by its access permissions"}
        if f in ("web_blocked", "corporate_proxy") and not is_gw and port in (80, 443):
            return {"state": "filtered", "ms": None}
        return {"state": "closed" if is_gw else "open", "ms": 15.0}

    def neighbor_state(self, ip: str) -> str:
        return {"gateway_down": "failed", "gateway_filtered": "reachable"}.get(self.fault, "reachable")

    def dns_query(self, server: str, name: str = TEST_DOMAINS[0]) -> Dict[str, Any]:
        f = self.fault
        if self._drop_first(("dns", server, name)) or self._too_slow():
            return {"ok": False, "error": "no reply"}
        if (f in ("no_internet", "proxy_only", "vpn_full_no_internet") and server != _GW) or (f == "dns_down" and server == _GW):
            return {"ok": False, "error": "no reply"}
        return {"ok": True, "rcode": 0, "answers": 1, "ms": 18.0}

    def resolve(self, name: str) -> List[str]:
        if self._drop_first(("resolve", name)) or self._too_slow() \
                or self.fault in ("dns_down", "no_internet", "proxy_only", "vpn_full_no_internet"):
            return []
        return ["93.184.216.34"]

    def system_proxy(self, url: str) -> Optional[str]:
        return _PROXY if self.fault in ("proxy_broken", "corporate_proxy", "proxy_only") else None

    def http(self, url: str, use_proxy: bool = True, bust: bool = False) -> Dict[str, Any]:
        f = self.fault
        if self._drop_first(("http", url, use_proxy, bust)) or self._too_slow():
            return {"ok": False, "status": None, "error": "timed out", "skew_s": None}
        if f in ("web_blocked", "no_internet", "vpn_full_no_internet") or (f == "proxy_broken" and use_proxy) \
                or (f in ("corporate_proxy", "proxy_only") and not use_proxy):
            return {"ok": False, "status": None, "error": "timed out", "skew_s": None}
        if f == "local_fw_block":
            return {"ok": False, "status": None, "local_block": True, "skew_s": None,
                    "error": "An attempt was made to access a socket in a way forbidden by its access permissions"}
        if f == "clock_cached":  # the first (possibly cached) reading is wrong, a fresh no-cache reading is right
            return {"ok": True, "status": 204, "skew_s": 0.4 if bust else 10800.0}
        if f == "captive_portal":
            return {"ok": True, "status": 302, "skew_s": None}
        return {"ok": True, "status": 204, "skew_s": 10800.0 if f == "clock_skew" else 0.4}

    def ip_conflict(self) -> bool:
        return self.fault == "ip_conflict"

    def wifi(self) -> Dict[str, Any]:
        if self.fault == "weak_wifi":
            return {"available": True, "quality": "Weak", "connected": {"ssid": "Office-WiFi", "signal_pct": 28, "channel": 6},
                    "nearby": [], "advice": ["Signal is weak: move closer to the access point or add one."]}
        return {"available": True, "quality": "Fair" if self.fault == "wifi_jitter" else "Good",
                "connected": {"ssid": "Office-WiFi", "signal_pct": 55 if self.fault == "wifi_jitter" else 82, "channel": 11},
                "nearby": [], "advice": []}


# ----------------------------------------------------------------------------- helpers
_FACTORS = {"net": (1.0, 1.75, 3.0), "http": (1.0, 1.5, 2.2)}  # timeout growth per attempt
TRIES = 3
HINT_CODES = ("NO_INTERNET", "DNS_FAILURE", "WEB_BLOCKED")


def _retry(probes: Any, fn: Callable[[], Any], ok: Callable[[Any], bool], tries: int = TRIES, kind: str = "net") -> Any:
    """Try a test up to 3 times with growing timeouts before believing a failure (x1.5 more behind a proxy/VPN).

    One-off drops and slow VPN/proxy replies must never become a verdict.
    """
    factors = _FACTORS[kind]
    base = getattr(probes, "base_scale", 1.0)
    log = getattr(probes, "log", None)
    result: Any = None
    try:
        for n in range(1, tries + 1):
            if log is not None:
                log.attempt = n
            probes.scale = base * factors[min(n, len(factors)) - 1]
            result = fn()
            if ok(result):
                break
            if n < tries:
                time.sleep(getattr(probes, "retry_delay", 0.7))
    finally:
        if log is not None:
            log.attempt = 1
        probes.scale = base
    return result


def _reach(probes: Any, host: str, count: int = 2, use_neighbor: bool = False) -> Dict[str, Any]:
    """Reachable by ICMP, else TCP, else (gateway only) ARP/neighbour table; 3 tries with growing timeouts."""
    ports = (443, 80, 53)

    def once() -> Dict[str, Any]:
        n = getattr(probes, "attempt", 1)
        p = probes.ping(host, count if n == 1 else 1)
        if p["received"] > 0:
            return {"reachable": True, "via": "icmp", "rtt_ms": round(sum(p["rtts"]) / len(p["rtts"]), 1)}
        if n == 1:  # normal case: one TCP connect is usually enough, keep the traffic small
            tcp = [(port, probes.tcp(host, port, 1.5)) for port in ports[:1]] + []
            if not any(t["state"] in ("open", "closed") for _, t in tcp):
                tcp += [(port, probes.tcp(host, port, 1.5)) for port in ports[1:]]
        else:  # the host already failed once: try the ports side by side (max 3 threads), same total wait
            with ThreadPoolExecutor(max_workers=3) as pool:
                tcp = list(pool.map(lambda pt: (pt, probes.tcp(host, pt, 1.5)), ports))
        for port, t in tcp:
            if t["state"] in ("open", "closed"):  # refused still proves the host answered
                return {"reachable": True, "via": f"tcp/{port} ({t['state']})", "rtt_ms": t["ms"]}
        state = probes.neighbor_state(host) if use_neighbor else "unknown"
        if state == "reachable":
            return {"reachable": True, "via": "arp (ping/TCP filtered)", "rtt_ms": None, "neighbor": state}
        return {"reachable": False, "via": None, "rtt_ms": None, "neighbor": state}

    return _retry(probes, once, lambda r: r["reachable"])


def _fmt(r: Dict[str, Any]) -> str:
    if not r.get("reachable"):
        return "no reply"
    return f"{r['rtt_ms']} ms via {r['via']}" if r.get("rtt_ms") is not None else f"via {r['via']}"


def _measure(probes: Any, host: str) -> Dict[str, Any]:
    """10 pings, up to 3 runs with growing timeouts; the best run counts (transient bursts are not a fault)."""
    runs: List[Dict[str, Any]] = []

    def once() -> Dict[str, Any]:
        p = probes.ping(host, 10)
        runs.append(core.summarize_rtts(p["rtts"], p["sent"]))
        return runs[-1]

    _retry(probes, once, lambda st: st["loss_pct"] == 0)  # even one lost ping is re-tested; Wi-Fi drops one now and then
    return min(runs, key=lambda st: st["loss_pct"])


def _rate(st: Dict[str, Any], kind: str) -> str:
    """Degraded = real user impact (loss, very high latency/jitter). Jitter alone is only a note."""
    if st["received"] == 0:
        return "No replies"
    avg_limit, jit_limit = (100, 50) if kind == "LAN" else (300, 150)
    if st["loss_pct"] >= 10 or st["avg_ms"] > avg_limit or (st["jitter_ms"] or 0) > jit_limit:
        return "Degraded"
    if st["loss_pct"] > 0 or (st["jitter_ms"] or 0) > 30 or (kind == "internet" and st["avg_ms"] > 150):
        return "Note"
    return "Good"


# ----------------------------------------------------------------------------- engine
def run_diagnosis(probes: Optional[Any] = None) -> Dict[str, Any]:
    probes = probes or RealProbes()
    if not isinstance(probes, LoggedProbes):
        probes = LoggedProbes(probes)
    log = probes.log
    checks: List[Check] = []
    state: Dict[str, Any] = {"cause": None, "conf": "High", "headline": None, "message": None, "explain": None,
                             "escalate": None, "extra": [], "proxy_only": False, "ip_filtered": False}
    layer_info = {lid: (layer, title) for lid, layer, title in LAYERS}
    env_hint = ""

    def at(cid: str) -> None:
        log.layer = cid

    def add(cid: str, status: str, detail: str, fix: str = "") -> None:
        layer, title = layer_info[cid]
        raw = log.raw_for(cid) if status not in ("GOOD", "SKIPPED") else []
        checks.append(Check(cid, layer, title, status, detail, fix, raw))

    def fail(code: str, cid: str, detail: str, fix: str = "", conf: str = "High", headline: Optional[str] = None) -> None:
        if env_hint and code in HINT_CODES:  # a VPN / PAC script can explain a failed probe: say so, claim less
            conf = "Medium" if conf == "High" else conf
            detail = f"{detail} {env_hint}"
        add(cid, "ISSUE", detail, fix)
        if state["cause"] is None:
            state["cause"], state["conf"], state["message"], state["headline"] = code, conf, detail, headline

    started = time.time()
    at("adapter")
    adapters = probes.adapters()
    primary = netinfo.pick_primary(adapters)
    env = probes.environment(adapters)
    probes.base_scale = env.get("scale", 1.0)
    probes.scale = probes.base_scale
    env_hint = env.get("hint", "")
    if env_hint:
        state["extra"].append("Environment: " + env_hint)
    gw = None
    via: Dict[str, str] = {}

    def web_try(use_proxy: bool) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for url in WEB_URLS:
            r = _retry(probes, lambda u=url: probes.http(u, use_proxy), lambda r: r["ok"], kind="http")
            out.append(r)
            if r["ok"] and r["status"] == 204:
                break
        return out

    def web_ok(res: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        return next((r for r in res if r["ok"] and r["status"] == 204), None)

    # 1. adapter -----------------------------------------------------------------
    if not primary:
        fail("NO_LINK", "adapter", "No adapter with an IPv4 address (cable unplugged, Wi-Fi off, or adapter disabled).",
             VERDICTS["NO_LINK"][2][0])
    else:
        kind = "Wi-Fi" if primary.get("wireless") else "Wired/other"
        add("adapter", "GOOD", f"{primary['name']} ({kind}) is up.")

    if primary and state["cause"] is None:
        ip, mask, gw = primary["ipv4"], primary["mask"], primary.get("gateway")
        dhcp = {True: "DHCP", False: "static", None: "DHCP status unknown"}[primary.get("dhcp")]
        dns_txt = ", ".join(primary.get("dns") or []) or "none"
        # 2. IP address
        if ip.startswith("169.254.") and primary.get("dhcp") is False:
            # DHCP is switched off: the 169.254 address was typed in, Windows did not fall back to it
            fail("BAD_IP_CONFIG", "ip", f"Fixed address {ip}: DHCP is off on this adapter, so this is a manually set "
                 "169.254.x.x address (not a DHCP failure).", VERDICTS["BAD_IP_CONFIG"][2][1],
                 headline="IP configuration error: a fixed 169.254.x.x address is set (DHCP is off)")
        elif ip.startswith("169.254."):
            fail("DHCP_FAILED", "ip", f"APIPA address {ip}: no DHCP server answered.", VERDICTS["DHCP_FAILED"][2][1])
        elif probes.ip_conflict():
            fail("IP_CONFLICT", "ip", f"The OS reports a duplicate address for {ip}.", VERDICTS["IP_CONFLICT"][2][0])
        else:
            add("ip", "GOOD", f"{ip}/{mask} ({dhcp}), DNS: {dns_txt}")
        if state["cause"] is None:
            if not gw:
                # a DHCP-assigned PC without a gateway can be an intentionally isolated LAN: say "likely", not "sure"
                fail("BAD_IP_CONFIG", "gateway_cfg", "No default gateway is set.", VERDICTS["BAD_IP_CONFIG"][2][1],
                     conf="High" if primary.get("dhcp") is False else "Medium",
                     headline="IP configuration error: no default gateway is set")
            elif not netinfo.same_subnet(ip, gw, mask):
                fail("BAD_IP_CONFIG", "gateway_cfg", f"Default gateway {gw} is not in this subnet ({ip}/{mask}).",
                     VERDICTS["BAD_IP_CONFIG"][2][1],
                     headline="IP configuration error: gateway is not in this computer's subnet")
            else:
                add("gateway_cfg", "GOOD", f"Gateway {gw} is inside the local subnet.")

    at("gateway")
    # 3. gateway -------------------------------------------------------------------
    if state["cause"] is None and gw:
        g = _reach(probes, gw, use_neighbor=True)
        via["gateway"] = g.get("via") or ""
        if g["reachable"]:
            add("gateway", "GOOD", f"{gw} answered: {_fmt(g)}.")
        else:
            nb = g.get("neighbor", "unknown")
            fail("GATEWAY_DOWN", "gateway",
                 f"{gw} does not answer (ping, TCP 443/80/53 and ARP all failed, ARP state: {nb}).",
                 VERDICTS["GATEWAY_DOWN"][2][0], conf="High" if nb == "failed" else "Medium")

    at("internet")
    # 4. internet by IP -----------------------------------------------------------------
    if state["cause"] is None:
        results = {t: _reach(probes, t) for t in INTERNET_IPS}
        ok = [t for t, r in results.items() if r["reachable"]]
        if ok:
            via["internet"] = results[ok[0]]["via"]
            add("internet", "GOOD", f"Reached {', '.join(ok)} ({_fmt(results[ok[0]])}).")
        else:
            ips = ", ".join(INTERNET_IPS)
            proxy = probes.system_proxy(WEB_URLS[0])
            # Blocked test IPs are not proof of "no internet": offices often allow web only through a proxy.
            # Test the real web path first (through the proxy when there is one) before blaming the WAN.
            res = web_try(True)
            good = web_ok(res)
            if good and proxy:
                state["proxy_only"], state["web_res"] = True, res
                via["internet"] = "proxy"
                add("internet", "GOOD", f"Direct internet by IP is blocked ({ips} unreachable), but web works through proxy {proxy} (HTTP 204).")
            elif good:
                state["ip_filtered"], state["web_res"] = True, res
                via["internet"] = "web"
                add("internet", "GOOD", f"Test IPs {ips} do not answer (filtered), but direct web access works (HTTP 204).")
            elif any(r["status"] == 407 for r in res if r["ok"]):
                fail("PROXY_BROKEN", "internet", f"Direct internet is blocked and proxy {proxy or ''} answers HTTP 407: it wants a sign-in.",
                     VERDICTS["PROXY_BROKEN"][2][1])
            else:
                extra = f" Proxy {proxy} did not give working web access either." if proxy else ""
                fail("NO_INTERNET", "internet",
                     f"Gateway is fine but {ips} are unreachable (ping and TCP, tested 3 times) and the web test failed.{extra}",
                     VERDICTS["NO_INTERNET"][2][0], conf="Medium" if proxy else "High")

    at("dns")
    # 5. DNS: both test domains must fail before DNS is blamed -------------------------
    if state["cause"] is None and state["proxy_only"]:
        add("dns", "GOOD", "Not needed here: web goes through the proxy, which resolves names for this PC "
                           "(direct public DNS is blocked on proxy-only networks, this is normal).")
    elif state["cause"] is None:
        resolved: List[str] = []
        for name in TEST_DOMAINS:
            resolved = _retry(probes, lambda n=name: probes.resolve(n), bool)
            if resolved:
                break
        servers = (primary or {}).get("dns") or []
        answers = {s: _retry(probes, lambda s=s: probes.dns_query(s), lambda r: r["ok"]) for s in servers}
        bad = [s for s, r in answers.items() if not r["ok"]]
        slow = [s for s, r in answers.items() if r["ok"] and (r.get("ms") or 0) > 800]
        if resolved and not bad and not slow:
            add("dns", "GOOD", f"{TEST_DOMAINS[0]} resolved to {resolved[0]}; DNS server(s) answer.")
        elif resolved and slow and not bad:
            add("dns", "WARN", f"Resolution works but DNS server(s) {', '.join(slow)} are slow (over 800 ms).",
                "Switch to a faster DNS server (router or 1.1.1.1 / 8.8.8.8).")
        elif resolved:
            add("dns", "WARN", f"Resolution works but DNS server(s) {', '.join(bad)} did not answer directly.",
                "Check the secondary DNS server; the OS may be using a cache or another server.")
        else:
            public_ok = _retry(probes, lambda: probes.dns_query(PUBLIC_DNS), lambda r: r["ok"])["ok"]
            parts = []
            for s, r in answers.items():
                parts.append(f"{s}: " + ("no reply (server down or blocked)" if r.get("error") else f"answered with error (rcode {r.get('rcode')})"))
            cfg = "; ".join(parts) or "no DNS server configured"
            fail("DNS_FAILURE", "dns",
                 f"Cannot resolve {' or '.join(TEST_DOMAINS)}. Configured DNS: {cfg}. "
                 f"Public DNS {PUBLIC_DNS} {'answers' if public_ok else 'also fails (UDP 53 may be blocked)'}.",
                 VERDICTS["DNS_FAILURE"][2][1], conf="High" if public_ok else "Medium")

    at("web")
    # 6. web: through the system proxy first (a proxy-only office is healthy) -------------------
    skew: Optional[float] = None
    if state["cause"] is None:
        proxy = probes.system_proxy(WEB_URLS[0])

        res = state.get("web_res") or web_try(True)
        blocked_locally = False
        good = next((r for r in res if r["ok"] and r["status"] == 204), None)
        answered = [r for r in res if r["ok"]]
        if good:
            skew = good.get("skew_s")
            add("web", "GOOD", "HTTP test returned 204 (no interception)" + (f", through proxy {proxy}." if proxy else "."))
        elif any(r["status"] == 407 for r in answered):
            fail("PROXY_BROKEN", "web", f"Proxy {proxy or ''} answers HTTP 407: it wants a sign-in.", VERDICTS["PROXY_BROKEN"][2][1])
        elif answered:
            code = answered[0]["status"]
            if proxy:
                fail("WEB_BLOCKED", "web", f"Proxy {proxy} answered HTTP {code} instead of 204: a web filter is blocking the test.",
                     VERDICTS["WEB_BLOCKED"][2][1], conf="Medium")
            else:
                fail("CAPTIVE_PORTAL", "web", f"HTTP test returned {code} instead of 204: a sign-in page is intercepting.",
                     VERDICTS["CAPTIVE_PORTAL"][2][0])
        elif proxy:
            direct = web_try(False)
            blocked_locally = any(local_block(r) for r in res + direct)
            if any(r["ok"] for r in direct):
                fail("PROXY_BROKEN", "web", f"Proxy {proxy} does not answer, but direct web access works.",
                     VERDICTS["PROXY_BROKEN"][2][0])
            else:
                fail("WEB_BLOCKED", "web", f"Web fails both through proxy {proxy} and directly ({res[0].get('error', 'no response')}).",
                     VERDICTS["WEB_BLOCKED"][2][0], conf="Medium")
        else:
            t = probes.tcp(INTERNET_IPS[0], 443, 2.0)
            blocked_locally = any(local_block(r) for r in res) or local_block(t)
            extra = ("TCP 443 connects, so check the antivirus web shield / proxy." if t["state"] == "open"
                     else "TCP 443 is also blocked: outbound web is filtered by a firewall.")
            fail("WEB_BLOCKED", "web", f"HTTP request failed ({res[0].get('error', 'no response')}), tested 3 times. {extra}",
                 VERDICTS["WEB_BLOCKED"][2][0], conf="Medium")

    # FIX 2: the OS itself refused the connection -> this PC's own firewall/antivirus, say so with High confidence
    if state["cause"] == "WEB_BLOCKED" and blocked_locally:
        state["conf"] = "High"
        state["escalate"] = LOCAL_FW_ESCALATE
        state["extra"].append("escalate to: " + LOCAL_FW_ESCALATE)

    at("clock")
    # 7. clock (HTTPS needs a correct date). One reading can be a cached/odd response, so a second fresh
    #    (no-cache) reading must confirm it before CLOCK_SKEW is reported (FIX 3). ----------------------
    if state["cause"] is None:
        if skew is None:
            add("clock", "GOOD", "Not measured (the web test returned no Date header).")
        elif abs(skew) <= CLOCK_LIMIT_S:
            add("clock", "GOOD", f"Clock is within {round(abs(skew))} s of internet time.")
        else:
            second: Optional[float] = None
            for url in WEB_URLS:
                r = probes.http(url, True, True)
                if r.get("ok") and r.get("skew_s") is not None:
                    second = r["skew_s"]
                    break
            if second is None:
                add("clock", "WARN", f"One reading differed by about {round(abs(skew) / 60)} minutes, but a second fresh reading "
                                     "could not be taken, so it is not reported as a fault (could be a cached response).",
                    "Run the diagnosis again.")
            elif abs(second) > CLOCK_LIMIT_S and (skew > 0) == (second > 0) and abs(skew - second) <= CLOCK_AGREE_S:
                fail("CLOCK_SKEW", "clock", f"Computer clock differs from internet time by about {round(abs(skew) / 60)} minutes "
                     f"(reading 1: {round(skew)} s, reading 2: {round(second)} s, both agree).", VERDICTS["CLOCK_SKEW"][2][0])
            else:
                add("clock", "GOOD", f"First reading differed ({round(skew)} s) but the second fresh reading is {round(second)} s: "
                                     "not confirmed, so the clock is treated as fine (the first reply was probably cached).")

    at("quality")
    # 8. quality: only real loss / very high latency is a fault -------------------------------------
    if state["cause"] is None:
        degraded: List[str] = []
        notes: List[str] = []
        targets = [(gw, "LAN", "gateway")] if gw else []
        if state["proxy_only"] or state["ip_filtered"]:
            notes.append(f"{INTERNET_IPS[0]}: not measured, direct internet by IP is blocked on this network")
        else:
            targets.append((INTERNET_IPS[0], "internet", "internet"))
        for host, kind, key in targets:
            st = _measure(probes, host)
            rating = _rate(st, kind)
            if rating == "No replies" and not via.get(key, "icmp").startswith("icmp"):
                notes.append(f"{host}: ping is blocked on this network, loss/jitter not measured (TCP works)")
                continue
            if rating == "No replies":
                rating = "Degraded"
            text = f"{host}: loss {st['loss_pct']}%, avg {st['avg_ms']} ms, jitter {st['jitter_ms']} ms"
            if rating == "Note":
                text += " (some variation, normal on Wi-Fi)"
            elif rating == "Degraded":
                text += " (DEGRADED)"
                degraded.append(host)
            notes.append(text)
        wf = probes.wifi() if (primary or {}).get("wireless") else None
        if wf and wf.get("quality") == "Weak" and wf.get("connected"):
            notes.append(f"Wi-Fi signal {wf['connected']['signal_pct']}% (weak)")
        add("quality", "WARN" if degraded else "GOOD", "; ".join(notes), VERDICTS["DEGRADED"][2][0] if degraded else "")
        if degraded:
            state["cause"], state["conf"] = "DEGRADED", "Medium"

    # layers never reached are SKIPPED, not failed
    cause = state["cause"]
    why = f"Not tested: blocked by an earlier failure ({cause})" if cause and cause != "DEGRADED" else "Not applicable"
    ordered: List[Check] = []
    for lid, layer, title in LAYERS:
        found = next((c for c in checks if c.id == lid), None)
        ordered.append(found or Check(lid, layer, title, "SKIPPED", why))

    code = cause or "HEALTHY"
    headline, explanation, steps, escalate = VERDICTS[code]
    if state["headline"]:
        headline = state["headline"]
    if code == "HEALTHY" and state["proxy_only"]:
        headline = PROXY_ONLY_HEADLINE
        explanation = ("Direct internet access (ping/TCP to public IPs) is blocked on this network, which is normal for offices "
                       "that force web traffic through a proxy. Web access through the proxy works.")
    if state["escalate"]:
        escalate = state["escalate"]
    return {
        "mode": getattr(probes, "mode", "live"),
        "fault": getattr(probes, "fault", None),
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "duration_s": round(time.time() - started, 1),
        "adapter": primary,
        "environment": env,
        "probe_log": log.lines(),
        "checks": [c.to_dict() for c in ordered],
        "verdict": {"code": code, "headline": headline, "explanation": explanation, "fix_steps": steps,
                    "escalate_to": escalate, "confidence": state["conf"] if cause else "High",
                    "message": state["message"] or headline,
                    "evidence": [f"{c.title}: {c.detail}" for c in ordered if c.status != "SKIPPED"] + state["extra"],
                    "actions": []},
    }
