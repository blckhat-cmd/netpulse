"""Safe mode / Deep scan policy, shared by the web server and the command line.

Safe mode (default): read-only checks of this computer plus the small set of probes a normal "is my
internet working?" test needs (gateway, DNS, one web request, ping, traceroute). The LAN list comes from the
ARP cache only. One-click fixes are hidden.

Deep scan (opt in): everything that actively probes other hosts or the network: ping sweep, port checks,
DHCP discover, MTU probing, speed test, continuous monitoring, domain checks. One-click fixes also need
administrator rights.
"""

from typing import Tuple

SAFE = "safe"
DEEP = "deep"

# tools that send active probes: locked in Safe mode (the web server enforces this, not only the page)
DEEP_ONLY = frozenset({"mtu", "monitor", "speed", "dhcp", "ad"})
# Safe mode may still check a host you type, but only these ports, 5 at a time, with a short random pause
SAFE_PORTS = (53, 80, 443, 445, 3389)
SAFE_THREADS = 5
SAFE_JITTER_S = (0.05, 0.15)
SAFE_PORTS_MESSAGE = "Safe mode checks only ports 53, 80, 443, 445 and 3389. Turn on Deep scan (--deep) to check others."


def jitter_sleep() -> None:
    """Random 50-150 ms pause so Safe-mode probes never arrive as a burst."""
    import random
    import time
    time.sleep(random.uniform(*SAFE_JITTER_S))


def safe_port_list(ports: "list[int] | None") -> "list[int]":
    """Ports Safe mode may check: the fixed list, or a subset of it. Anything else needs Deep scan."""
    if ports is None:
        return list(SAFE_PORTS)
    if not set(ports) <= set(SAFE_PORTS):
        raise ValueError(SAFE_PORTS_MESSAGE)
    return list(ports)
# tools that change the computer: Deep scan AND administrator
FIX_TOOLS = frozenset({"fix"})

DEEP_REQUIRED = "NP_DEEP_REQUIRED"
ADMIN_REQUIRED = "NP_ADMIN_REQUIRED"

DEEP_MESSAGE = "This tool sends active probes. Turn on Deep scan to use it."
FIX_DEEP_MESSAGE = "One-click fixes are hidden in Safe mode. Turn on Deep scan to use them."
ADMIN_MESSAGE = ("[SKIPPED - Requires Admin] Close NetPulse, right-click Run_NetPulse.bat and choose "
                 "'Run as administrator'.")


def normalise(mode: str) -> str:
    return DEEP if str(mode).strip().lower() == DEEP else SAFE


def check_tool(tool: str, mode: str, admin: bool) -> Tuple[bool, str, str]:
    """Return (allowed, code, message). code/message are empty when allowed."""
    mode = normalise(mode)
    if tool in FIX_TOOLS:
        if mode != DEEP:
            return False, DEEP_REQUIRED, FIX_DEEP_MESSAGE
        if not admin:
            return False, ADMIN_REQUIRED, ADMIN_MESSAGE
    elif tool in DEEP_ONLY and mode != DEEP:
        return False, DEEP_REQUIRED, DEEP_MESSAGE
    return True, "", ""
