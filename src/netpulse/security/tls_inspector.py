"""SSL/TLS certificate and cipher suite inspector."""

from datetime import datetime, timezone
import socket
import ssl
from typing import Any, Dict, List, Optional

from .tls_trust import classify_failure, classify_trust, read_certificate


def parse_cert_date(date_str: str) -> datetime:
    """Parse OpenSSL certificate timestamp (e.g. 'Nov 28 12:00:00 2026 GMT')."""
    return datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)


def _flatten_name(name_tuples: Any) -> str:
    parts: List[str] = []
    for rdn in name_tuples or ():
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def _handshake_info(tls_sock: Any, host: str, port: int) -> Dict[str, Any]:
    cert = tls_sock.getpeercert() or {}
    protocol = tls_sock.version()
    cipher = tls_sock.cipher()
    not_after_raw = cert.get("notAfter", "")
    days_remaining = None
    cert_status = "UNKNOWN"
    if not_after_raw:
        expiry = parse_cert_date(not_after_raw)
        days_remaining = (expiry - datetime.now(timezone.utc)).days
        cert_status = "EXPIRED" if days_remaining < 0 else "EXPIRING_SOON" if days_remaining <= 30 else "VALID"
    sans = [val for kind, val in cert.get("subjectAltName", ()) if kind == "DNS"]
    issuer = _flatten_name(cert.get("issuer"))
    info = {
        "host": host, "port": port, "tls_available": True, "protocol": protocol,
        "weak_protocol": protocol in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"),
        "cipher_name": cipher[0] if cipher else None, "cipher_bits": cipher[2] if cipher else None,
        "subject": _flatten_name(cert.get("subject")), "issuer": issuer,
        "not_before": cert.get("notBefore"), "not_after": not_after_raw, "days_remaining": days_remaining,
        "cert_status": cert_status, "san_count": len(sans), "sans": sans[:10], "error": None,
    }
    info.update(classify_trust(host, issuer))  # accepted by this PC: public CA, corporate inspection or internal CA
    return info


def _peek_certificate(host: str, port: int, timeout: float) -> Dict[str, Any]:
    """Read the certificate WITHOUT trusting it (only to describe who signed it). Sends nothing but the handshake."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                return read_certificate(tls.getpeercert(binary_form=True) or b"")
    except (OSError, ssl.SSLError):
        return {}


def inspect_tls(host: str, port: int = 443, timeout: float = 3.0, cafile: Optional[str] = None) -> Dict[str, Any]:
    """Connect via TLS and inspect certificate validity, protocol, cipher and WHO signed it.

    A certificate that chains to a root in the OS trust store is accepted: if it was re-signed by a company
    (TLS inspection) it is reported as information, not as an attack. Only a certificate this PC rejects is a finding.
    """
    context = ssl.create_default_context(cafile=cafile)  # cafile is for tests; normally the OS trust store
    last_error: Optional[Exception] = None
    for attempt in range(2):  # one retry: a slow proxy or VPN can time out the first handshake
        try:
            with socket.create_connection((host, port), timeout=timeout * (1 + attempt)) as raw_sock:
                with context.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                    return _handshake_info(tls_sock, host, port)
        except ssl.SSLCertVerificationError as exc:
            peek = _peek_certificate(host, port, timeout)
            issuer = peek.get("issuer", "")
            res = classify_failure(host, getattr(exc, "verify_code", None), getattr(exc, "verify_message", str(exc)), issuer)
            return {"host": host, "port": port, "tls_available": True, "weak_protocol": False,
                    "issuer": issuer, "subject": peek.get("subject", ""),
                    "not_after": peek["not_after"].strftime("%Y-%m-%d") if peek.get("not_after") else None,
                    "error": f"Certificate verification failed: {getattr(exc, 'verify_message', exc)}",
                    "verify_code": getattr(exc, "verify_code", None), **res}
        except (OSError, ssl.SSLError) as exc:
            last_error = exc
    return {"host": host, "port": port, "tls_available": False, "cert_status": "UNAVAILABLE", "weak_protocol": False,
            "error": str(last_error)}
