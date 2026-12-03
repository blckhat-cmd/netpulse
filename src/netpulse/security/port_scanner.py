"""Concurrent TCP port scanner with service banner grabbing and risk classification."""

from concurrent.futures import ThreadPoolExecutor, as_completed
import socket
from typing import Dict, List, Optional

from ..modes import SAFE_THREADS, jitter_sleep, safe_port_list

COMMON_PORTS: List[int] = [
    20, 21, 22, 23, 25, 53, 69, 80, 110, 111, 135, 139, 143, 389,
    443, 445, 636, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900,
    5985, 5986, 6379, 8000, 8080, 8443, 8888, 9000, 9090, 9200,
    11211, 27017,
]

PORT_RISK_DB: Dict[int, Dict[str, str]] = {
    20: {"service": "FTP-Data", "severity": "HIGH", "note": "Unencrypted FTP data channel.", "remediation": "Disable FTP; use SFTP (22)."},
    21: {"service": "FTP", "severity": "HIGH", "note": "Unencrypted file transfer; credentials sent in plaintext.", "remediation": "Disable FTP and migrate to SFTP (port 22) or FTPS."},
    22: {"service": "SSH", "severity": "INFO", "note": "Remote administration via SSH.", "remediation": "Enforce key-based auth, disable root login, use fail2ban."},
    23: {"service": "Telnet", "severity": "CRITICAL", "note": "Unencrypted remote shell; trivial credential sniffing.", "remediation": "Disable Telnet immediately and enforce SSHv2."},
    25: {"service": "SMTP", "severity": "LOW", "note": "Mail transfer port; verify it is not an open relay.", "remediation": "Restrict relay permissions and require STARTTLS/AUTH."},
    53: {"service": "DNS", "severity": "LOW", "note": "DNS service; ensure recursion is disabled on public interfaces.", "remediation": "Restrict zone transfers (AXFR) and disable open recursion."},
    69: {"service": "TFTP", "severity": "HIGH", "note": "Unauthenticated trivial file transfer.", "remediation": "Disable TFTP or isolate to provisioning VLAN."},
    80: {"service": "HTTP", "severity": "MEDIUM", "note": "Unencrypted web traffic.", "remediation": "Redirect all HTTP traffic to HTTPS (443) with HSTS."},
    110: {"service": "POP3", "severity": "HIGH", "note": "Unencrypted mail retrieval.", "remediation": "Disable POP3 (110); require POP3S (995)."},
    111: {"service": "RPCBind", "severity": "MEDIUM", "note": "RPC portmapper exposed.", "remediation": "Block port 111 on untrusted interfaces."},
    135: {"service": "MSRPC", "severity": "HIGH", "note": "Windows RPC endpoint mapper; frequent lateral movement target.", "remediation": "Block port 135 at perimeter firewall; restrict to internal VLANs."},
    139: {"service": "NetBIOS", "severity": "HIGH", "note": "Legacy NetBIOS session service.", "remediation": "Disable NetBIOS over TCP/IP if not required."},
    143: {"service": "IMAP", "severity": "HIGH", "note": "Unencrypted mail retrieval.", "remediation": "Disable IMAP (143); enforce IMAPS (993)."},
    389: {"service": "LDAP", "severity": "HIGH", "note": "Unencrypted directory service.", "remediation": "Migrate to LDAPS (636) or require StartTLS."},
    443: {"service": "HTTPS", "severity": "INFO", "note": "Encrypted web traffic (verify TLS 1.2+ and valid certificate).", "remediation": "Ensure TLS 1.0/1.1 are disabled and certificates are current."},
    445: {"service": "SMB", "severity": "CRITICAL", "note": "SMB file sharing; high exposure risk (ransomware/EternalBlue).", "remediation": "Block port 445 externally, disable SMBv1, require SMB signing."},
    636: {"service": "LDAPS", "severity": "INFO", "note": "Encrypted LDAP over TLS.", "remediation": "Restrict access to authorized hosts."},
    993: {"service": "IMAPS", "severity": "INFO", "note": "Encrypted IMAP over TLS.", "remediation": "Maintain valid TLS certificate."},
    995: {"service": "POP3S", "severity": "INFO", "note": "Encrypted POP3 over TLS.", "remediation": "Maintain valid TLS certificate."},
    1433: {"service": "MSSQL", "severity": "HIGH", "note": "Database port exposed.", "remediation": "Bind to localhost or internal subnet behind VPN/firewall."},
    1521: {"service": "Oracle-DB", "severity": "HIGH", "note": "Oracle database listener exposed.", "remediation": "Restrict access to application tier only."},
    3306: {"service": "MySQL", "severity": "HIGH", "note": "Database port exposed.", "remediation": "Bind to 127.0.0.1 or restrict via firewall allowlist."},
    3389: {"service": "RDP", "severity": "CRITICAL", "note": "Remote Desktop exposed; prime brute-force and exploit target.", "remediation": "Place behind VPN/Zero-Trust gateway and enforce NLA + MFA."},
    5432: {"service": "PostgreSQL", "severity": "HIGH", "note": "Database port exposed.", "remediation": "Restrict pg_hba.conf and firewall access to trusted hosts."},
    5900: {"service": "VNC", "severity": "HIGH", "note": "Remote desktop protocol often weakly authenticated.", "remediation": "Tunnel VNC over SSH or VPN and enforce strong passwords."},
    5985: {"service": "WinRM-HTTP", "severity": "MEDIUM", "note": "Unencrypted Windows Remote Management.", "remediation": "Restrict to management VLAN or switch to WinRM-HTTPS (5986)."},
    5986: {"service": "WinRM-HTTPS", "severity": "INFO", "note": "Encrypted Windows Remote Management.", "remediation": "Restrict to authorized admin workstations."},
    6379: {"service": "Redis", "severity": "CRITICAL", "note": "In-memory store often unauthenticated by default.", "remediation": "Bind to localhost, set requirepass/ACL, and block externally."},
    8000: {"service": "HTTP-Dev", "severity": "MEDIUM", "note": "Development HTTP server exposed.", "remediation": "Ensure dev servers are not exposed publicly."},
    8080: {"service": "HTTP-Alt", "severity": "MEDIUM", "note": "Alternate HTTP/proxy port; often unencrypted.", "remediation": "Ensure authentication and TLS termination are enforced."},
    8443: {"service": "HTTPS-Alt", "severity": "INFO", "note": "Alternate HTTPS port.", "remediation": "Verify strong TLS configuration."},
    8888: {"service": "HTTP-Notebook", "severity": "MEDIUM", "note": "Alternate web/notebook console.", "remediation": "Verify strong authentication is enabled."},
    9000: {"service": "App/Sonar", "severity": "LOW", "note": "Management/app service port.", "remediation": "Restrict access to internal/authenticated users."},
    9090: {"service": "Prometheus/Web", "severity": "LOW", "note": "Metrics/admin console port.", "remediation": "Protect with authentication and firewall rules."},
    9200: {"service": "Elasticsearch", "severity": "CRITICAL", "note": "Search engine API often unauthenticated.", "remediation": "Enable X-Pack security/TLS and block port 9200 externally."},
    11211: {"service": "Memcached", "severity": "CRITICAL", "note": "In-memory cache exposed (DDoS/data leak risk).", "remediation": "Bind Memcached to 127.0.0.1."},
    27017: {"service": "MongoDB", "severity": "CRITICAL", "note": "NoSQL database exposed.", "remediation": "Enable authentication, bind to localhost/VLAN, block externally."},
}


def _grab_banner(sock: socket.socket, port: int) -> Optional[str]:
    """Attempt lightweight banner grabbing on an open socket."""
    try:
        sock.settimeout(0.8)
        if port in (80, 8000, 8080, 8888, 9000, 9090):
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        data = sock.recv(256)
        if data:
            return data.decode("utf-8", errors="replace").strip().splitlines()[0][:120]
    except OSError:
        return None
    return None


def scan_port(host: str, port: int, timeout: float = 0.8, safe: bool = False) -> Optional[Dict[str, object]]:
    """Scan a single TCP port and return details if open. Safe mode: connect only (no banner, no HTTP request)."""
    if safe:
        jitter_sleep()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            if result == 0:
                banner = None if safe else _grab_banner(sock, port)
                meta = PORT_RISK_DB.get(
                    port,
                    {
                        "service": "Unknown",
                        "severity": "LOW",
                        "note": "Unclassified open TCP port.",
                        "remediation": "Verify business need and restrict access via firewall.",
                    },
                )
                sev = meta["severity"]
                note = meta["note"]
                if port == 80 and not safe:
                    try:
                        import http.client
                        conn = http.client.HTTPConnection(host, 80, timeout=2.0)
                        conn.request("HEAD", "/", headers={"User-Agent": "Mozilla/5.0"})
                        r80 = conn.getresponse()
                        loc = r80.getheader("Location") or ""
                        conn.close()
                        if r80.status in (301, 302, 307, 308) and loc.startswith("https://"):
                            sev = "INFO"
                            note = f"HTTP {r80.status} redirects safely to {loc}"
                            banner = f"HTTP {r80.status} -> {loc}"
                    except Exception:
                        pass
                return {
                    "port": port,
                    "state": "open",
                    "service": meta["service"],
                    "severity": sev,
                    "note": note,
                    "remediation": meta["remediation"],
                    "banner": banner or "",
                }
    except OSError:
        return None
    return None


def scan_ports(
    host: str,
    ports: Optional[List[int]] = None,
    timeout: float = 0.8,
    max_workers: int = 64,
    safe: bool = False,
) -> Dict[str, object]:
    """Scan a list of TCP ports concurrently on the target host (supports 1-65535).

    safe=True (Safe mode): only ports 53/80/443/445/3389, at most 5 threads, 50-150 ms random pause before each
    connect, no banner grabbing. A port outside that list raises ValueError (it needs Deep scan).
    """
    target_ports = safe_port_list(ports) if safe else (ports if ports is not None else COMMON_PORTS)
    if safe:
        max_workers = SAFE_THREADS
    open_ports: List[Dict[str, object]] = []

    try:
        resolved_ip = socket.gethostbyname(host)
    except OSError as exc:
        return {
            "host": host,
            "resolved_ip": None,
            "scanned_count": len(target_ports),
            "open_ports": [],
            "error": f"DNS resolution failed: {exc}",
        }

    workers = min(max_workers, max(1, len(target_ports)))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(scan_port, resolved_ip, p, timeout, safe): p for p in target_ports}
        for future in as_completed(futures):
            res = future.result()
            if res:
                open_ports.append(res)

    open_ports.sort(key=lambda item: int(item["port"]))
    return {
        "host": host,
        "resolved_ip": resolved_ip,
        "scanned_count": len(target_ports),
        "open_ports": open_ports,
        "error": None,
    }
