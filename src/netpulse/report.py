"""Helpdesk ticket text and self-contained HTML report (everything from the network is HTML-escaped)."""

import html
import json
from typing import Any, Dict, List, Optional

ICON = {"GOOD": "OK", "WARN": "WARN", "ISSUE": "FAIL", "SKIPPED": "SKIP"}
COLOR = {"GOOD": "#1a7f37", "WARN": "#b36b00", "ISSUE": "#cf222e", "SKIPPED": "#6e7781"}


def build_ticket(diag: Dict[str, Any], health: Optional[Dict[str, Any]] = None) -> str:
    """Plain-text helpdesk ticket: paste into any ticketing system."""
    v = diag["verdict"]
    ad = diag.get("adapter") or {}
    lines: List[str] = [
        f"SUMMARY: {v['headline']}",
        f"DATE: {diag['timestamp']}   (NetPulse diagnosis, mode: {diag['mode']})",
        "",
        "ENVIRONMENT:",
        f"  Host: {(health or {}).get('hostname', 'n/a')} | OS: {(health or {}).get('os', 'n/a')}",
        f"  Adapter: {ad.get('name', 'none')} | IP: {ad.get('ipv4', 'none')}/{ad.get('mask', '-')} | "
        f"Gateway: {ad.get('gateway') or 'none'} | DNS: {', '.join(ad.get('dns') or []) or 'none'}",
        "",
        "CHECKS PERFORMED (bottom-up):",
    ]
    for c in diag["checks"]:
        lines.append(f"  [{ICON[c['status']]:<4}] {c['title']}: {c['detail']}")
        lines += [f"           raw: {raw}" for raw in c.get("raw") or []]
    env_hint = (diag.get("environment") or {}).get("hint")
    if env_hint:
        lines += ["", f"NETWORK CONTEXT: {env_hint}"]
    lines += ["", f"PROBABLE CAUSE (confidence: {v.get('confidence', 'High')}):", f"  {v['explanation']}", "", "RECOMMENDED ACTIONS:"]
    lines += [f"  {i}. {s}" for i, s in enumerate(v["fix_steps"], 1)]
    lines += ["", f"ESCALATE TO: {v['escalate_to']}", "RESOLUTION / NOTES: ______________________"]
    return "\n".join(lines)


def _e(x: Any) -> str:
    return html.escape("" if x is None else str(x))


def _table(headers: List[str], rows: List[List[Any]]) -> str:
    head = "".join(f"<th>{_e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{_e(c)}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


def build_html_report(data: Dict[str, Any]) -> str:
    """data keys (all optional except diagnosis): diagnosis, latency, trace, lan, wifi, health, ticket."""
    d = data["diagnosis"]
    v = d["verdict"]
    banner = "#1a7f37" if v["code"] == "HEALTHY" else "#b36b00" if v["code"] in ("DEGRADED", "CAPTIVE_PORTAL") else "#cf222e"
    parts: List[str] = [
        f"<div class='banner' style='background:{banner}'><h1>{_e(v['headline'])}</h1><p>{_e(v['explanation'])}</p><p>Confidence: {_e(v.get('confidence', 'High'))}</p></div>",
        "<h2>Diagnosis by layer</h2>",
        "<table><tr><th>Layer</th><th>Check</th><th>Status</th><th>Details</th><th>Fix</th></tr>",
    ]
    for c in d["checks"]:
        parts.append(f"<tr><td>{_e(c['layer'])}</td><td>{_e(c['title'])}</td>"
                     f"<td style='color:{COLOR[c['status']]};font-weight:700'>{ICON[c['status']]}</td>"
                     f"<td>{_e(c['detail'])}" + ("<pre style='margin:6px 0 0;font-size:12px'>" + _e("\n".join(c["raw"])) + "</pre>" if c.get("raw") else "")
                     + f"</td><td>{_e(c['fix'])}</td></tr>")
    parts.append("</table>")
    if d.get("environment", {}).get("hint"):
        parts.append(f"<p><b>Network context:</b> {_e(d['environment']['hint'])}</p>")
    parts.append("<h2>Recommended actions</h2><ol>" + "".join(f"<li>{_e(s)}</li>" for s in v["fix_steps"]) + "</ol>")
    parts.append(f"<p><b>Escalate to:</b> {_e(v['escalate_to'])}</p>")

    for name, key in (("Latency to gateway", "latency_gateway"), ("Latency to internet", "latency_internet")):
        s = data.get(key)
        if s:
            parts.append(f"<h2>{name} ({_e(s['host'])})</h2>"
                         + _table(["Sent", "Received", "Loss %", "Min", "Avg", "Max", "Jitter", "Rating"],
                                  [[s["sent"], s["received"], s["loss_pct"], s["min_ms"], s["avg_ms"], s["max_ms"],
                                    s["jitter_ms"], s["verdict"]]]))
    tr = data.get("trace")
    if tr and tr.get("hops"):
        parts.append("<h2>Traceroute</h2>" + _table(["Hop", "IP", "Avg ms"], [[h["hop"], h["ip"] or "*", h["avg_ms"]] for h in tr["hops"]]))
        if tr.get("slow_hop"):
            sh = tr["slow_hop"]
            parts.append(f"<p>Latency jumps by {_e(sh['jump_ms'])} ms at hop {_e(sh['hop'])} ({_e(sh['ip'])}).</p>")
    lan = data.get("lan")
    if lan and lan.get("devices"):
        parts.append(f"<h2>LAN devices ({_e(lan['cidr'])})</h2>" + _table(
            ["IP", "MAC", "Vendor hint", "Hostname", "Role"],
            [[x["ip"], x["mac"], x["vendor"], x["hostname"], x["role"]] for x in lan["devices"]]))
    wf = data.get("wifi")
    if wf and wf.get("connected"):
        c = wf["connected"]
        parts.append("<h2>Wi-Fi</h2>" + _table(["SSID", "Signal %", "Channel", "Quality"],
                                              [[c.get("ssid"), c.get("signal_pct"), c.get("channel"), wf["quality"]]]))
        parts += [f"<p>{_e(a)}</p>" for a in wf.get("advice", [])]
    h = data.get("health")
    if h:
        rows = [["Host", h["hostname"]], ["OS", h["os"]], ["Uptime (days)", h["uptime_days"]],
                ["Memory used %", (h.get("memory") or {}).get("used_pct")]]
        rows += [[f"Disk {x['mount']}", f"{x['used_pct']}% of {x['total_gb']} GB"] for x in h.get("disks", [])]
        parts.append("<h2>System health</h2>" + _table(["Item", "Value"], rows))
    if data.get("ticket"):
        parts.append(f"<h2>Helpdesk ticket text</h2><pre>{_e(data['ticket'])}</pre>")

    css = ("body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f6f8fa;color:#1f2328}"
           ".wrap{max-width:1000px;margin:auto;padding:20px}.banner{color:#fff;padding:18px 22px;border-radius:8px}"
           ".banner h1{margin:0 0 6px;font-size:22px}table{border-collapse:collapse;width:100%;background:#fff;margin:8px 0}"
           "th,td{border:1px solid #d0d7de;padding:6px 9px;text-align:left;font-size:14px;vertical-align:top}"
           "th{background:#eaeef2}pre{background:#fff;border:1px solid #d0d7de;padding:12px;white-space:pre-wrap}"
           "h2{margin-top:26px}@media print{body{background:#fff}}")
    return (f"<!doctype html><html><head><meta charset='utf-8'><title>NetPulse report</title><style>{css}</style></head>"
            f"<body><div class='wrap'>{''.join(parts)}<p style='color:#6e7781;font-size:12px'>Generated by NetPulse 3.0 on "
            f"{_e(d['timestamp'])} ({_e(d['mode'])} mode)</p></div></body></html>")


def save_json(data: Dict[str, Any], path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, default=str)
