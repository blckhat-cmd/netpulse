"""JSON and self-contained HTML security/IT diagnostic report generator (findings are heuristics; a status is only shown when the check actually ran)."""

import html
import json
from typing import Any, Dict, List


SEVERITY_PENALTY = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 0,
}


def calculate_risk_score(audit_data: Dict[str, Any]) -> Dict[str, Any]:
    """Compute a 0-100 posture score (100 = healthiest) and risk grade."""
    score = 100
    findings: List[str] = []

    port_scan = audit_data.get("port_scan") or {}
    for entry in port_scan.get("open_ports", []):
        sev = str(entry.get("severity", "INFO")).upper()
        penalty = SEVERITY_PENALTY.get(sev, 0)
        if penalty > 0:
            score -= penalty
            findings.append(f"Open port {entry['port']}/{entry['service']} ({sev})")

    tls = audit_data.get("tls") or {}
    if tls.get("tls_available"):
        status = tls.get("cert_status")
        if status in ("EXPIRED", "INVALID_CERT"):
            score -= 25
            findings.append(f"TLS certificate status: {status}")
        elif status == "UNTRUSTED_ISSUER":  # could be missing inspection root / private CA: smaller penalty, not CRITICAL
            score -= 8
            findings.append(f"TLS certificate issuer not trusted by this computer ({tls.get('issuer_org') or 'unknown issuer'})")
        elif status == "EXPIRING_SOON":
            score -= 10
            findings.append(f"TLS certificate expiring in {tls.get('days_remaining')} days")
        if tls.get("weak_protocol"):
            score -= 20
            findings.append(f"Weak TLS protocol detected: {tls.get('protocol')}")

    http_audit = audit_data.get("http_headers") or {}
    if http_audit.get("status_code") is not None:
        missing_count = len(http_audit.get("missing", []))
        if missing_count >= 4:
            score -= 12
            findings.append(f"Missing {missing_count} recommended HTTP security headers")
        elif missing_count >= 2:
            score -= 6
            findings.append(f"Missing {missing_count} recommended HTTP security headers")

    for triage in audit_data.get("it_triage") or []:
        if triage.get("status") == "ISSUE":
            sev = triage.get("severity", "LOW")
            pen = SEVERITY_PENALTY.get(sev, 5)
            score -= pen
            findings.append(f"{triage.get('title')} ({sev})")

    sys_health = audit_data.get("system_health") or {}
    disk_pct = (sys_health.get("disk_root") or {}).get("used_pct", 0)
    mem_pct = (sys_health.get("memory") or {}).get("used_pct", 0)
    if disk_pct >= 90:
        score -= 10
        findings.append(f"High root disk utilization ({disk_pct}%)")
    if mem_pct >= 90:
        score -= 10
        findings.append(f"High memory utilization ({mem_pct}%)")

    score = max(0, min(100, score))
    if score >= 85:
        grade = "LOW RISK"
    elif score >= 65:
        grade = "MODERATE RISK"
    elif score >= 40:
        grade = "HIGH RISK"
    else:
        grade = "CRITICAL RISK"

    return {"score": score, "grade": grade, "key_findings": findings}


def save_json_report(audit_data: Dict[str, Any], output_path: str) -> None:
    """Write audit results to a formatted JSON file."""
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(audit_data, f, indent=2)


def _row(fid: str, cat: str, title: str, status: str, sev: str, proof: str, rem: str) -> str:
    st_cls = status.replace(" ", "").lower()
    sev_cls = sev.lower()
    return (
        f"<tr>"
        f"<td><code>{html.escape(fid)}</code></td>"
        f"<td>{html.escape(cat)}</td>"
        f"<td><strong>{html.escape(title)}</strong></td>"
        f"<td><span class='st st-{st_cls}'>{html.escape(status)}</span></td>"
        f"<td><span class='sev sev-{sev_cls}'>{html.escape(sev)}</span></td>"
        f"<td><code>{html.escape(proof)}</code></td>"
        f"<td>{html.escape(rem)}</td>"
        f"</tr>"
    )


def save_html_report(audit_data: Dict[str, Any], output_path: str) -> None:
    """Render an HTML diagnostic & security report with evidence for each finding."""
    summary = audit_data.get("risk_summary", {})
    score = summary.get("score", 100)
    grade = summary.get("grade", "LOW RISK")
    target = str(audit_data.get("target", "127.0.0.1"))
    is_local = target.lower() in ("127.0.0.1", "localhost", "::1")
    timestamp = str(audit_data.get("timestamp_utc", ""))

    badge_color = "#16a34a" if score >= 85 else "#d97706" if score >= 65 else "#dc2626"

    rows: List[str] = []
    idx = 1

    def next_id() -> str:
        nonlocal idx
        val = f"NET-{idx:02d}"
        idx += 1
        return val

    # 1. Ports
    ps = audit_data.get("port_scan") or {}
    open_ports = ps.get("open_ports", [])
    for p in open_ports:
        sev = str(p.get("severity", "LOW"))
        st = "ISSUE" if SEVERITY_PENALTY.get(sev, 0) > 0 else "GOOD"
        proof = f"Open on {ps.get('resolved_ip')}:{p['port']} | Banner: {p.get('banner') or 'TCP handshake OK'}"
        rows.append(_row(next_id(), "Port Exposure", f"Open TCP Port {p['port']} ({p['service']})", st, sev, proof, str(p["remediation"])))
    if ps and not open_ports:
        rows.append(_row(next_id(), "Port Exposure", f"TCP Port Scan ({ps.get('scanned_count', 0)} ports)", "GOOD", "INFO", f"0 open ports detected on {target}", "Attack surface is minimal."))

    # 2. TLS
    tls = audit_data.get("tls")
    if tls:
        if tls.get("cert_status") == "UNAVAILABLE":
            rows.append(_row(next_id(), "SSL/TLS Security", "TLS Certificate & Protocol", "NOT CHECKED", "INFO", f"Port {tls.get('port')} closed/unreachable ({tls.get('error')})", "No action needed unless HTTPS is expected."))
        elif tls.get("cert_status") in ("EXPIRED", "INVALID_CERT"):
            rows.append(_row(next_id(), "SSL/TLS Security", "SSL Certificate Invalid/Expired", "ISSUE", "CRITICAL", str(tls.get("error") or tls.get("not_after")), "Renew and deploy a valid TLS certificate."))
        elif tls.get("cert_status") == "UNTRUSTED_ISSUER":
            rows.append(_row(next_id(), "SSL/TLS Security", "Certificate issuer not trusted by this computer", "ISSUE", "MEDIUM",
                             f"Issuer: {tls.get('issuer') or 'unknown'} | {tls.get('trust_note')}",
                             "Install the company root certificate if this is TLS inspection, or compare with another network before concluding."))
        else:
            st = "ISSUE" if tls.get("weak_protocol") or tls.get("cert_status") == "EXPIRING_SOON" else "GOOD"
            sev = "HIGH" if tls.get("weak_protocol") else ("MEDIUM" if st == "ISSUE" else "INFO")
            proof = f"Protocol: {tls.get('protocol')} | Cipher: {tls.get('cipher_name')} | Days Left: {tls.get('days_remaining')}"
            rows.append(_row(next_id(), "SSL/TLS Security", f"TLS Check ({tls.get('cert_status')})", st, sev, proof, "Maintain TLS 1.2/1.3 and valid certificates."))
            if tls.get("trust") in ("corporate-inspection", "internal-ca", "private-ca-trusted"):
                rows.append(_row(next_id(), "SSL/TLS Security", "Certificate signed by a private / inspection CA (trusted by this PC)", "GOOD", "INFO",
                                 f"Issuer: {tls.get('issuer')} | {tls.get('trust_note')}", "No action: expected on company networks. Verify the root with IT if unexpected."))

    # 3. HTTP Headers (not reported as missing when the host was unreachable)
    hh = audit_data.get("http_headers")
    if hh:
        if hh.get("status_code") is None:
            rows.append(_row(next_id(), "Web Security", "HTTP Security Headers", "NOT CHECKED", "INFO", f"{hh.get('url')} unreachable ({hh.get('error')})", "No web service listening or connection refused."))
        else:
            missing = hh.get("missing", [])
            if missing:
                names = ", ".join(m["header"] for m in missing)
                rows.append(_row(next_id(), "Web Security", f"Missing HTTP Security Headers ({len(missing)}/6)", "ISSUE", "MEDIUM", f"HTTP {hh.get('status_code')} | Missing: {names}", "Configure HSTS, CSP, X-Frame-Options, and X-Content-Type-Options."))
            else:
                rows.append(_row(next_id(), "Web Security", "All 6 OWASP HTTP Headers Present", "GOOD", "INFO", f"HTTP {hh.get('status_code')} | Score: 100%", "Maintain security headers."))

    # 4. Email DNS
    ed = audit_data.get("email_dns")
    if ed:
        st = "NOT CHECKED" if ed.get("status") == "NOT CHECKED" else ("GOOD" if ed.get("spf_present") and ed.get("dmarc_present") else "ISSUE")
        sev = "INFO" if st != "ISSUE" else "LOW"
        rows.append(_row(next_id(), "DNS & Email", "SPF & DMARC Domain Policy", st, sev, str(ed.get("note")), "Publish SPF and DMARC TXT records for domains."))

    # 5. Wi-Fi, Traffic, Nmap, IT Support Triage
    wf = audit_data.get("wifi")
    if wf:
        rows.append(_row(next_id(), "Wi-Fi Security", "Wi-Fi Interface Encryption", str(wf.get("status")), "HIGH" if wf.get("status") == "ISSUE" else "INFO", str(wf.get("note")), "Use WPA2/WPA3 with AES/CCMP."))

    lc = audit_data.get("live_connections")
    if lc:
        rows.append(_row(next_id(), "Live Traffic", "Active TCP Connections", str(lc.get("status")), "HIGH" if lc.get("status") == "ISSUE" else "INFO", str(lc.get("note")), "Monitor outbound connections."))

    nm = audit_data.get("nmap")
    if nm:
        rows.append(_row(next_id(), "Nmap Integration", "Optional Nmap -sV Scan", str(nm.get("status")), "INFO", str(nm.get("note")), "Install nmap for deep service fingerprinting."))

    for tr in audit_data.get("it_triage") or []:
        rows.append(_row(next_id(), "IT Support Triage", tr["title"], tr["status"], tr["severity"], tr["proof"], tr["remediation"]))

    # Context Card (Local vs Remote)
    dns = audit_data.get("dns") or {}
    sys_data = audit_data.get("system_health")
    if is_local and sys_data:
        mem = sys_data.get("memory") or {}
        disk = sys_data.get("disk_root") or {}
        context_html = f"""
        <section class="card">
          <h2>Local IT Support Diagnostics ({html.escape(str(sys_data.get('hostname')))})</h2>
          <div class="grid">
            <div><strong>Host:</strong> {html.escape(str(sys_data.get('hostname')))} ({html.escape(str(sys_data.get('local_ip')))})</div>
            <div><strong>OS:</strong> {html.escape(str(sys_data.get('os')))} ({html.escape(str(sys_data.get('architecture')))})</div>
            <div><strong>CPU Cores:</strong> {html.escape(str(sys_data.get('cpu_count')))} | <strong>Load:</strong> {html.escape(str(sys_data.get('load_average_1m_5m_15m')))}</div>
            <div><strong>Memory:</strong> {mem.get('used_mb', 'N/A')} / {mem.get('total_mb', 'N/A')} MB ({mem.get('used_pct', 'N/A')}%)</div>
            <div><strong>Disk (/):</strong> {disk.get('used_gb', 'N/A')} / {disk.get('total_gb', 'N/A')} GB ({disk.get('used_pct', 'N/A')}%)</div>
            <div><strong>Uptime:</strong> {sys_data.get('uptime_hours', 'N/A')} hrs</div>
          </div>
        </section>
        """
    else:
        context_html = f"""
        <section class="card">
          <h2>Remote Target Overview ({html.escape(target)})</h2>
          <div class="grid">
            <div><strong>Target Input:</strong> {html.escape(target)}</div>
            <div><strong>Resolved IPv4:</strong> {html.escape(str(dns.get('resolved_ip') or 'N/A'))}</div>
            <div><strong>Reverse DNS (PTR):</strong> {html.escape(str(dns.get('reverse_dns') or 'No PTR'))}</div>
            <div><strong>DNS Latency:</strong> {html.escape(str(dns.get('latency_ms') or 'N/A'))} ms</div>
          </div>
        </section>
        """

    document = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NetPulse v3 Security Mode - {html.escape(target)}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }}
    .container {{ max-width: 1180px; margin: 0 auto; }}
    header {{ display: flex; justify-content: space-between; align-items: center; background: #1e293b; padding: 20px 24px; border-radius: 10px; border: 1px solid #334155; margin-bottom: 18px; }}
    .score {{ font-size: 32px; font-weight: 700; color: {badge_color}; text-align: right; }}
    .grade {{ font-size: 13px; font-weight: 700; color: {badge_color}; text-align: right; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 20px 24px; margin-bottom: 18px; }}
    h1 {{ margin: 0 0 6px 0; font-size: 22px; }}
    h2 {{ margin: 0 0 12px 0; font-size: 16px; color: #93c5fd; }}
    .meta {{ color: #94a3b8; font-size: 13px; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 10px 18px; font-size: 14px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
    th, td {{ text-align: left; padding: 10px; border-bottom: 1px solid #334155; vertical-align: top; }}
    th {{ color: #94a3b8; font-weight: 600; }}
    code {{ background: #0f172a; padding: 2px 5px; border-radius: 4px; color: #fbbf24; word-break: break-word; }}
    .sev, .st {{ padding: 2px 8px; border-radius: 999px; font-size: 10px; font-weight: 700; white-space: nowrap; }}
    .sev-critical {{ background: #7f1d1d; color: #fecaca; }}
    .sev-high {{ background: #7c2d12; color: #fed7aa; }}
    .sev-medium {{ background: #78350f; color: #fde68a; }}
    .sev-low {{ background: #1e3a8a; color: #bfdbfe; }}
    .sev-info {{ background: #14532d; color: #bbf7d0; }}
    .st-issue {{ background: #991b1b; color: #fecaca; }}
    .st-good {{ background: #166534; color: #bbf7d0; }}
    .st-notchecked {{ background: #334155; color: #cbd5e1; }}
    .print-btn {{ background: #2563eb; color: #fff; border: none; padding: 8px 14px; border-radius: 6px; font-size: 12px; font-weight: 600; cursor: pointer; margin-top: 8px; }}
    @media print {{ body {{ background: #fff; color: #000; }} .card, header {{ background: #fff; border-color: #ccc; }} .print-btn {{ display: none; }} code {{ background: #f1f5f9; color: #0f172a; }} }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>NetPulse v3 Security Mode - Network Security &amp; IT Diagnostics</h1>
        <div class="meta">Target: <strong>{html.escape(target)}</strong> &bull; {html.escape(timestamp)}</div>
        <button class="print-btn" onclick="window.print()">Print / Save as PDF</button>
      </div>
      <div>
        <div class="score">{score}/100</div>
        <div class="grade">{html.escape(grade)}</div>
      </div>
    </header>

    {context_html}

    <section class="card">
      <h2>Verified Findings &amp; Proof (PoC)</h2>
      <table>
        <thead>
          <tr><th>ID</th><th>Category</th><th>Check / Finding</th><th>Status</th><th>Severity</th><th>Proof (PoC)</th><th>Recommended Remediation</th></tr>
        </thead>
        <tbody>{''.join(rows)}</tbody>
      </table>
    </section>
  </div>
</body>
</html>
"""
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(document)
