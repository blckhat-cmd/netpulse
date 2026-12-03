"""Raw probe log: every probe the diagnosis runs is recorded (call, attempt, time, raw result).

Warnings and failures carry the raw evidence of the layer they belong to, so a helpdesk or a security analyst
can see exactly what was measured instead of trusting a summary.
"""

import time
from typing import Any, Dict, List, Optional


def summarise(result: Any) -> str:
    """One compact line for a probe result (dicts, lists, bools, strings)."""
    if isinstance(result, dict):
        parts = []
        for key in ("method", "sent", "received", "rtts", "state", "ms", "ok", "status", "rcode", "answers",
                    "skew_s", "via_proxy", "local_block", "error"):
            if key in result and result[key] is not None:
                value = result[key]
                if key == "rtts":
                    value = "[" + ", ".join(str(v) for v in value[:5]) + (", ..." if len(value) > 5 else "") + "]"
                parts.append(f"{key}={value}")
        return " ".join(parts) or "{}"
    if isinstance(result, (list, tuple)):
        return "[" + ", ".join(str(x) for x in result[:4]) + (", ..." if len(result) > 4 else "") + "]"
    return str(result)


class ProbeLog:
    def __init__(self) -> None:
        self.entries: List[Dict[str, Any]] = []
        self.layer = ""
        self.attempt = 1
        self._t0 = time.monotonic()

    def record(self, call: str, result: Any, ms: float) -> None:
        self.entries.append({"layer": self.layer, "attempt": self.attempt, "call": call,
                             "at_s": round(time.monotonic() - self._t0, 2), "ms": round(ms),
                             "result": summarise(result)})

    @staticmethod
    def _line(e: Dict[str, Any]) -> str:
        return f"try {e['attempt']} | {e['call']} -> {e['result']} ({e['ms']} ms)"

    def raw_for(self, layer: str) -> List[str]:
        return [self._line(e) for e in self.entries if e["layer"] == layer]

    def lines(self) -> List[str]:
        return [f"[{e['layer'] or '-'}] " + self._line(e) for e in self.entries]


class LoggedProbes:
    """Wraps any probes object (real or simulated) and records every call. Same interface as the wrapped object."""

    def __init__(self, inner: Any, log: Optional[ProbeLog] = None) -> None:
        self.inner = inner
        self.log = log or ProbeLog()

    # -- attributes the engine reads/sets
    @property
    def mode(self) -> str:
        return getattr(self.inner, "mode", "live")

    @property
    def fault(self) -> Optional[str]:
        return getattr(self.inner, "fault", None)

    @property
    def retry_delay(self) -> float:
        return getattr(self.inner, "retry_delay", 0.7)

    @property
    def scale(self) -> float:
        return getattr(self.inner, "scale", 1.0)

    @scale.setter
    def scale(self, value: float) -> None:
        self.inner.scale = value

    @property
    def attempt(self) -> int:
        return self.log.attempt

    # -- probes
    def _call(self, label: str, fn: Any, *args: Any, **kwargs: Any) -> Any:
        t0 = time.perf_counter()
        try:
            result = fn(*args, **kwargs)
        except Exception as exc:  # a crashing probe is evidence too
            self.log.record(label, f"EXCEPTION {type(exc).__name__}: {exc}", (time.perf_counter() - t0) * 1000)
            raise
        self.log.record(label, result, (time.perf_counter() - t0) * 1000)
        return result

    def adapters(self) -> Any:
        return self.inner.adapters()

    def environment(self, adapters: Any) -> Any:
        return self.inner.environment(adapters)

    def ping(self, host: str, count: int = 3) -> Any:
        return self._call(f"ping {host} x{count}", self.inner.ping, host, count)

    def tcp(self, host: str, port: int, timeout: float = 2.0) -> Any:
        return self._call(f"tcp {host}:{port} timeout {round(timeout * self.scale, 1)}s", self.inner.tcp, host, port, timeout)

    def dns_query(self, server: str, name: str = "example.com") -> Any:
        return self._call(f"dns {name} @{server}", self.inner.dns_query, server, name)

    def resolve(self, name: str) -> Any:
        return self._call(f"resolve {name} (OS resolver)", self.inner.resolve, name)

    def http(self, url: str, use_proxy: bool = True, bust: bool = False) -> Any:
        tag = ("" if use_proxy else " direct") + (" fresh" if bust else "")
        args = (url, use_proxy, True) if bust else (url, use_proxy)
        return self._call(f"http GET {url}{tag}", self.inner.http, *args)

    def system_proxy(self, url: str) -> Any:
        return self.inner.system_proxy(url)

    def neighbor_state(self, ip: str) -> Any:
        return self._call(f"arp state {ip}", self.inner.neighbor_state, ip)

    def ip_conflict(self) -> Any:
        return self.inner.ip_conflict()

    def wifi(self) -> Any:
        return self.inner.wifi()
