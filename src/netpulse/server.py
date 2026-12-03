"""Local web interface: python -m netpulse ui

Security model: binds to 127.0.0.1 only, on a random free port (no firewall prompt, nothing reachable from
the network); every API call needs a random per-run token sent in a custom header (a web page on another site
cannot send it); the Host header must be localhost. Safe mode (default) locks active probes and fixes; the lock
is enforced here on the server, not only in the page. The server stops by itself when the page is closed.
"""

import hmac
import json
import os
import pathlib
import secrets
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Tuple
from urllib.parse import parse_qs, urlparse

from . import __version__
from .core import is_admin, new_report_path, valid_host
from .diagnose import SIMULATED_FAULTS, RealProbes, SimulatedProbes, run_diagnosis
from .health import collect_health, health_checks
from .modes import DEEP, SAFE, DEEP_ONLY, SAFE_PORTS, check_tool, normalise
from .report import build_html_report, build_ticket


class ServerState:
    """Mode, activity clock and shutdown bookkeeping for one running server."""

    def __init__(self, mode: str = SAFE, idle_seconds: float = 0, first_page_seconds: float = 0) -> None:
        self.mode = normalise(mode)
        self.admin = is_admin()
        self.idle_seconds = idle_seconds              # 0 = never stop because of inactivity
        self.first_page_seconds = first_page_seconds  # 0 = wait for the first page forever
        self.started = time.monotonic()
        self.last_activity = self.started
        self.page_loaded = False
        self.active = 0
        self.stop_reason = ""
        self.stopping = threading.Event()
        self._lock = threading.Lock()

    def touch(self) -> None:
        with self._lock:
            self.last_activity = time.monotonic()

    def begin(self) -> None:
        with self._lock:
            self.active += 1
            self.last_activity = time.monotonic()

    def end(self) -> None:
        with self._lock:
            self.active = max(0, self.active - 1)
            self.last_activity = time.monotonic()

    def idle_expired(self, now: float = 0.0) -> str:
        """Reason to stop ('' = keep running). A request that is still running never counts as idle."""
        now = now or time.monotonic()
        with self._lock:
            if self.active > 0:
                return ""
            if not self.page_loaded:
                if self.first_page_seconds and now - self.started > self.first_page_seconds:
                    return "the page was never opened"
                return ""
            if self.idle_seconds and now - self.last_activity > self.idle_seconds:
                return "the page was closed or idle"
            return ""


def request_shutdown(server: ThreadingHTTPServer, state: ServerState, reason: str) -> None:
    """Stop serve_forever() from any thread (never from inside it)."""
    if state.stopping.is_set():
        return
    state.stop_reason = reason
    state.stopping.set()
    threading.Thread(target=server.shutdown, daemon=True).start()


def start_idle_watch(server: ThreadingHTTPServer, state: ServerState, interval: float = 5.0) -> threading.Thread:
    def loop() -> None:
        while not state.stopping.is_set():
            reason = state.idle_expired()
            if reason:
                request_shutdown(server, state, reason)
                return
            state.stopping.wait(interval)

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return t


import sys as _sys
_BASE_DIR = getattr(_sys, "_MEIPASS", os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")))
UI_PATH = os.path.join(_BASE_DIR, "ui.html")


def load_page() -> str:
    """The web page is shared with the Windows (PowerShell) edition: src/ui.html."""
    with open(UI_PATH, "r", encoding="utf-8") as fh:
        return fh.read()


def _simulate_arg(q: Dict[str, str]) -> Any:
    sim = q.get("simulate", "")
    return SimulatedProbes(sim) if sim else RealProbes()


def _api_diagnose(q: Dict[str, str]) -> Any:
    diag = run_diagnosis(_simulate_arg(q))
    diag["ticket"] = build_ticket(diag, collect_health())
    return diag


def _api_ticket(q: Dict[str, str]) -> Any:
    return {"text": build_ticket(run_diagnosis(_simulate_arg(q)), collect_health())}


def _host(q: Dict[str, str]) -> str:
    host = q.get("host", "").strip()
    if not valid_host(host):
        raise ValueError("Enter a valid host name or IPv4 address.")
    return host


def _api_ping(q: Dict[str, str]) -> Any:
    from .latency import ping_stats
    return ping_stats(_host(q), max(1, min(int(q.get("count", "10")), 100)))


def _api_trace(q: Dict[str, str]) -> Any:
    from .latency import traceroute
    return traceroute(_host(q))


def _api_subnet(q: Dict[str, str]) -> Any:
    from .subnet import subnet_info
    return subnet_info(q.get("spec", ""))


def _api_vlsm(q: Dict[str, str]) -> Any:
    from .subnet import parse_requirements, vlsm_plan
    return vlsm_plan(q.get("base", ""), parse_requirements(q.get("reqs", "")))


def _api_wifi(q: Dict[str, str]) -> Any:
    from .wifi import wifi_report
    return wifi_report()


def _api_services(q: Dict[str, str], st: ServerState, server: Any) -> Any:
    from .services import PRESETS, check_services
    preset = q.get("preset", "office")
    # Safe mode: fixed port list, 5 threads, short random pauses. Deep scan: the chosen preset.
    return check_services(_host(q), preset=preset if preset in PRESETS else "office", safe=st.mode != DEEP)


def _api_health(q: Dict[str, str]) -> Any:
    info = collect_health()
    return {"info": info, "checks": [c.to_dict() for c in health_checks(info)]}


NO_NETWORK_CAUSES = ("NO_LINK", "DHCP_FAILED", "IP_CONFLICT", "BAD_IP_CONFIG", "GATEWAY_DOWN", "NO_INTERNET")


def _report_bundle(q: Dict[str, str]) -> Dict[str, Any]:
    from .latency import ping_stats, traceroute
    from .wifi import wifi_report
    diag = run_diagnosis(_simulate_arg(q))
    health = collect_health()
    bundle: Dict[str, Any] = {"diagnosis": diag, "health": health, "ticket": build_ticket(diag, health)}
    if not q.get("simulate"):
        gw = (diag.get("adapter") or {}).get("gateway")
        if gw:
            bundle["latency_gateway"] = ping_stats(gw, 10)
        if diag["verdict"]["code"] not in NO_NETWORK_CAUSES:  # no point tracing a dead link
            bundle["latency_internet"] = ping_stats("1.1.1.1", 10)
            bundle["trace"] = traceroute("1.1.1.1")
        bundle["wifi"] = wifi_report()
    return bundle


def _api_report(q: Dict[str, str]) -> str:
    return build_html_report(_report_bundle(q))


def _api_savereport(q: Dict[str, str]) -> Any:
    bundle = _report_bundle(q)
    path = new_report_path("html")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(build_html_report(bundle))
    if not os.environ.get("NETPULSE_NO_OPEN"):
        webbrowser.open(pathlib.Path(path).as_uri())
    return {"path": path}


def _api_fix(q: Dict[str, str]) -> Any:
    return {"ok": False, "output": "One-click fixes are available in the Windows edition. On Linux follow the steps listed above."}


# routes that need the server state (mode, shutdown); everything else is stateless
def _api_mode(q: Dict[str, str], st: ServerState, server: Any) -> Any:
    wanted = q.get("set", "")
    if wanted:
        if wanted not in (SAFE, DEEP):
            raise ValueError("mode must be safe or deep")
        st.mode = wanted
    return {"mode": st.mode, "admin": st.admin, "deep_tools": sorted(t for t in DEEP_ONLY if t in ROUTES or t in STATE_ROUTES),
            "safe_ports": list(SAFE_PORTS),
            "fixes_enabled": st.mode == DEEP and st.admin, "idle_seconds": st.idle_seconds, "version": __version__}


def _api_alive(q: Dict[str, str], st: ServerState, server: Any) -> Any:
    return {"ok": True, "mode": st.mode}


def _api_quit(q: Dict[str, str], st: ServerState, server: Any) -> Any:
    request_shutdown(server, st, "closed from the page (Quit)")
    return {"ok": True}


def _api_lan_state(q: Dict[str, str], st: ServerState, server: Any) -> Any:
    from .lan_discovery import arp_neighbours, sweep
    if st.mode == DEEP:
        return sweep(q.get("cidr", "").strip() or None)
    return arp_neighbours()


def _strip_actions(diag: Dict[str, Any], st: ServerState) -> Dict[str, Any]:
    """One-click fixes are only offered in Deep scan with administrator rights."""
    v = diag.get("verdict") or {}
    if not v.get("actions"):
        return diag
    if st.mode != DEEP:
        v["actions"] = []
        v["actions_hidden"] = "One-click fixes are hidden in Safe mode. Turn on Deep scan and run NetPulse as administrator to use them."
    elif not st.admin:
        v["actions"] = []
        v["actions_hidden"] = "[SKIPPED - Requires Admin] One-click fixes need administrator rights. Right-click Run_NetPulse.bat and choose 'Run as administrator'."
    return diag


def _api_diagnose_state(q: Dict[str, str], st: ServerState, server: Any) -> Any:
    return _strip_actions(_api_diagnose(q), st)


STATE_ROUTES: Dict[str, Callable[..., Any]] = {
    "services": _api_services, "mode": _api_mode, "alive": _api_alive, "quit": _api_quit, "lan": _api_lan_state, "diagnose": _api_diagnose_state,
}

ROUTES: Dict[str, Callable[[Dict[str, str]], Any]] = {
    "ticket": _api_ticket, "ping": _api_ping, "trace": _api_trace,
    "subnet": _api_subnet, "vlsm": _api_vlsm, "wifi": _api_wifi,
    "health": _api_health, "report": _api_report,
    "savereport": _api_savereport, "fix": _api_fix,
}


def make_handler(token: str, port: int, state: ServerState) -> type:
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class Handler(BaseHTTPRequestHandler):
        server_version = "NetPulse"

        def log_message(self, fmt: str, *args: Any) -> None:  # keep the console quiet
            pass

        def _send(self, code: int, body: str, ctype: str = "application/json") -> None:
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", f"{ctype}; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline' blob:")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            if self.headers.get("Host", "") not in allowed_hosts:
                return self._send(403, "Forbidden host", "text/plain")
            url = urlparse(self.path)
            if url.path == "/":
                supplied = parse_qs(url.query).get("t", [""])[0]
                if not hmac.compare_digest(supplied, token):
                    return self._send(403, "Open NetPulse with the link printed in the terminal.", "text/plain")
                state.page_loaded = True
                state.touch()
                faults = {k: v[0] for k, v in SIMULATED_FAULTS.items()}
                page = (load_page().replace("__TOKEN__", token).replace("__VER__", __version__)
                        .replace("__FAULTS__", json.dumps(faults)))
                return self._send(200, page, "text/html")
            if url.path.startswith("/api/"):
                if not hmac.compare_digest(self.headers.get("X-NP-Token", ""), token):
                    return self._send(403, "Forbidden", "text/plain")
                name = url.path[5:]
                handler = STATE_ROUTES.get(name) or ROUTES.get(name)
                if not handler:
                    return self._send(404, "Unknown endpoint", "text/plain")
                allowed, code, message = check_tool(name, state.mode, state.admin)
                if not allowed:
                    return self._send(403, f"{code}: {message}", "text/plain")
                query = {k: v[0] for k, v in parse_qs(url.query).items()}
                state.begin()
                try:
                    if name in STATE_ROUTES:
                        result = handler(query, state, self.server)
                    else:
                        result = handler(query)
                except (ValueError, KeyError) as exc:
                    return self._send(400, str(exc), "text/plain")
                except Exception as exc:  # never crash the server on a failed probe
                    return self._send(500, f"Internal error: {type(exc).__name__}", "text/plain")
                finally:
                    state.end()
                if isinstance(result, str):
                    return self._send(200, result, "text/html")
                return self._send(200, json.dumps(result, default=str))
            return self._send(404, "Not found", "text/plain")

    return Handler


def create_server(port: int = 0, mode: str = SAFE, idle_seconds: float = 0,
                  first_page_seconds: float = 0) -> Tuple[ThreadingHTTPServer, str]:
    """Bind 127.0.0.1 only. port 0 = any free port (the default; avoids clashes and firewall prompts)."""
    token = secrets.token_urlsafe(24)
    state = ServerState(mode, idle_seconds, first_page_seconds)
    server = ThreadingHTTPServer(("127.0.0.1", port), BaseHTTPRequestHandler)
    server.state = state  # type: ignore[attr-defined]
    # the handler needs the real bound port (port 0 = any free port) for Host-header checking
    server.RequestHandlerClass = make_handler(token, server.server_address[1], state)
    return server, token


def serve(port: int = 0, open_browser: bool = True, mode: str = SAFE, idle_minutes: float = 5) -> None:
    server, token = create_server(port, mode, idle_seconds=idle_minutes * 60, first_page_seconds=600 if idle_minutes else 0)
    state: ServerState = server.state  # type: ignore[attr-defined]
    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}/?t={token}"
    print(f"NetPulse {__version__} is running at: {url}")
    print(f"Mode: {'DEEP SCAN (active probes allowed)' if state.mode == DEEP else 'Safe mode (read-only checks)'}."
          " It listens on this computer only (127.0.0.1).")
    print("Close the browser tab or press Ctrl+C to stop." if idle_minutes else "Press Ctrl+C to stop.")
    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    if idle_minutes:
        start_idle_watch(server, state)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        state.stop_reason = state.stop_reason or "Ctrl+C"
    finally:
        state.stopping.set()
        server.server_close()
        print(f"\nNetPulse stopped ({state.stop_reason or 'done'}).")
