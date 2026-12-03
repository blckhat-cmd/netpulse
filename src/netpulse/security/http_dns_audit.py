"""DNS resolution latency and HTTP security headers auditor."""

import http.client
import socket
import ssl
import time
from typing import Any, Dict, List
import urllib.error
import urllib.request

RECOMMENDED_HEADERS: Dict[str, str] = {
    "strict-transport-security": "Enforces HTTPS connections (HSTS).",
    "content-security-policy": "Mitigates XSS and data injection attacks (CSP).",
    "x-frame-options": "Prevents clickjacking via iframe embedding.",
    "x-content-type-options": "Prevents MIME-sniffing vulnerabilities.",
    "referrer-policy": "Controls referrer information leakage.",
    "permissions-policy": "Restricts browser APIs (camera, mic, geolocation).",
}


def audit_dns(host: str) -> Dict[str, Any]:
    """Measure forward DNS resolution time and reverse PTR lookup."""
    start = time.perf_counter()
    try:
        ip_addr = socket.gethostbyname(host)
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
    except OSError as exc:
        return {
            "host": host,
            "resolved_ip": None,
            "latency_ms": None,
            "reverse_dns": None,
            "error": str(exc),
        }

    reverse_dns = None
    try:
        reverse_dns = socket.gethostbyaddr(ip_addr)[0]
    except OSError:
        reverse_dns = None

    return {
        "host": host,
        "resolved_ip": ip_addr,
        "latency_ms": latency_ms,
        "reverse_dns": reverse_dns,
        "error": None,
    }


def evaluate_security_headers(headers: Dict[str, str]) -> Dict[str, Any]:
    """Score HTTP response headers against recommended security headers."""
    normalized = {k.lower(): v for k, v in headers.items()}
    present: List[Dict[str, str]] = []
    missing: List[Dict[str, str]] = []

    for header_name, description in RECOMMENDED_HEADERS.items():
        if header_name in normalized:
            present.append({"header": header_name, "value": normalized[header_name]})
        else:
            missing.append({"header": header_name, "purpose": description})

    score = round((len(present) / len(RECOMMENDED_HEADERS)) * 100)
    return {
        "present": present,
        "missing": missing,
        "header_score": score,
        "server_banner": normalized.get("server", ""),
    }


def audit_http_headers(host: str, use_https: bool = True, timeout: float = 3.0) -> Dict[str, Any]:
    """Fetch HTTP/HTTPS headers from target host (with HTTP fallback) and evaluate security posture."""
    host = host.strip()
    schemes = ["https", "http"] if use_https else ["http"]
    last_err = ""
    for scheme in schemes:
        url = f"{scheme}://{host}/"
        req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "NetPulse-Audit/2.1"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw_headers = dict(resp.headers.items())
                eval_result = evaluate_security_headers(raw_headers)
                return {
                    "url": url,
                    "status_code": resp.status,
                    **eval_result,
                    "error": None,
                }
        except urllib.error.HTTPError as exc:
            raw_headers = dict(exc.headers.items()) if exc.headers else {}
            eval_result = evaluate_security_headers(raw_headers)
            return {
                "url": url,
                "status_code": exc.code,
                **eval_result,
                "error": None,
            }
        except Exception as exc:
            last_err = str(exc)

    return {
        "url": f"{schemes[0]}://{host}/",
        "status_code": None,
        "present": [],
        "missing": [],
        "header_score": 0,
        "server_banner": "",
        "error": last_err or "Connection failed",
    }
