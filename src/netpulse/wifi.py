"""Wi-Fi diagnostics: signal strength, channel, neighbouring networks and channel-congestion advice.

Windows parsing expects English `netsh` output; Linux uses NetworkManager (`nmcli`).
"""

import re
from typing import Any, Dict, List, Optional

from .core import IS_WINDOWS, run


def signal_quality(pct: Optional[int]) -> str:
    if pct is None:
        return "Unknown"
    return "Good" if pct >= 70 else "Fair" if pct >= 40 else "Weak"


def parse_netsh_interfaces(text: str) -> Optional[Dict[str, Any]]:
    """Parse `netsh wlan show interfaces` for the connected adapter."""
    fields: Dict[str, str] = {}
    for line in text.splitlines():
        key, sep, val = line.partition(":")
        if sep:
            fields.setdefault(key.strip().lower(), val.strip())
    if fields.get("state", "").lower() != "connected":
        return None
    sig = re.sub(r"\D", "", fields.get("signal", ""))
    chan = re.sub(r"\D", "", fields.get("channel", ""))
    return {"ssid": fields.get("ssid", ""), "bssid": fields.get("bssid", ""),
            "signal_pct": int(sig) if sig else None, "channel": int(chan) if chan else None,
            "radio": fields.get("radio type", ""), "security": fields.get("authentication", ""),
            "rx_rate_mbps": fields.get("receive rate (mbps)", "")}


def parse_netsh_networks(text: str) -> List[Dict[str, Any]]:
    """Parse `netsh wlan show networks mode=bssid` into visible access points."""
    aps: List[Dict[str, Any]] = []
    ssid = ""
    current: Optional[Dict[str, Any]] = None
    for line in text.splitlines():
        m = re.match(r"^\s*SSID\s+\d+\s*:\s*(.*)$", line)
        if m:
            ssid = m.group(1).strip()
            continue
        if re.match(r"^\s*BSSID\s+\d+\s*:", line):
            current = {"ssid": ssid or "(hidden)", "channel": None, "signal_pct": None}
            aps.append(current)
            continue
        if current is not None:
            kv = re.match(r"^\s*(Signal|Channel)\s*:\s*(\d+)", line)
            if kv:
                current["signal_pct" if kv.group(1) == "Signal" else "channel"] = int(kv.group(2))
    return aps


def parse_nmcli_wifi(text: str) -> Dict[str, Any]:
    """Parse `nmcli -t -f IN-USE,SSID,CHAN,SIGNAL,SECURITY dev wifi` (terse, ':' escaped as '\\:')."""
    connected = None
    aps: List[Dict[str, Any]] = []
    for line in text.splitlines():
        parts = re.split(r"(?<!\\):", line)
        if len(parts) < 5:
            continue
        in_use, ssid, chan, sig, sec = parts[0], parts[1].replace("\\:", ":"), parts[2], parts[3], parts[4]
        ap = {"ssid": ssid or "(hidden)", "channel": int(chan) if chan.isdigit() else None,
              "signal_pct": int(sig) if sig.isdigit() else None, "security": sec or "Open"}
        aps.append(ap)
        if in_use.strip() == "*":
            connected = dict(ap, bssid="", radio="", rx_rate_mbps="")
    return {"connected": connected, "nearby": aps}


def channel_advice(connected: Optional[Dict[str, Any]], nearby: List[Dict[str, Any]]) -> List[str]:
    """2.4 GHz channels 1-13 overlap within +/-4; only 1, 6, 11 are clean. Suggest the quietest."""
    advice: List[str] = []
    if not connected or not connected.get("channel") or connected["channel"] > 14:
        return advice
    chans = [a["channel"] for a in nearby if a.get("channel") and a["channel"] <= 14]

    def load(c: int) -> int:
        return sum(1 for x in chans if abs(x - c) <= 4)

    cur = connected["channel"]
    best = min((1, 6, 11), key=load)
    # `nearby` includes our own AP, so subtract it from the current channel's load.
    if load(cur) - 1 > load(best) and best != cur:
        advice.append(f"2.4 GHz channel {cur} is crowded ({load(cur) - 1} other networks overlap). "
                      f"Channel {best} is quieter ({load(best)}). Change it in the router settings.")
    if connected.get("signal_pct") is not None and connected["signal_pct"] < 40:
        advice.append("Signal is weak: move closer to the access point, remove obstacles, or add an access point.")
    return advice


def wifi_report() -> Dict[str, Any]:
    if IS_WINDOWS:
        rc, out = run(["netsh", "wlan", "show", "interfaces"], timeout=10)
        if rc == -1:
            return {"available": False, "note": "netsh not available."}
        connected = parse_netsh_interfaces(out)
        _, nets = run(["netsh", "wlan", "show", "networks", "mode=bssid"], timeout=15)
        nearby = parse_netsh_networks(nets)
    else:
        rc, out = run(["nmcli", "-t", "-f", "IN-USE,SSID,CHAN,SIGNAL,SECURITY", "dev", "wifi"], timeout=10)
        if rc == -1:
            return {"available": False, "note": "nmcli not available (Wi-Fi check needs NetworkManager)."}
        parsed = parse_nmcli_wifi(out)
        connected, nearby = parsed["connected"], parsed["nearby"]
    if not connected:
        return {"available": True, "connected": None, "nearby": nearby, "quality": "Not connected",
                "advice": ["Not connected to Wi-Fi (or no wireless adapter)."]}
    return {"available": True, "connected": connected, "nearby": nearby,
            "quality": signal_quality(connected.get("signal_pct")), "advice": channel_advice(connected, nearby)}
