"""Unit tests for NetPulse Audit toolkit."""

import os
import socket
import tempfile
import threading
import sys
import unittest
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'src')))

from netpulse.security.http_dns_audit import audit_dns, evaluate_security_headers
from netpulse.security.port_scanner import scan_ports
from netpulse.security.report_generator import calculate_risk_score, save_html_report, save_json_report
from netpulse.security.system_health import collect_system_health
from netpulse.security.tls_inspector import parse_cert_date
from netpulse.security.audit import parse_port_list


class TestNetPulseAudit(unittest.TestCase):
    def test_parse_port_list(self) -> None:
        self.assertEqual(parse_port_list("22,80,8000-8002"), [22, 80, 8000, 8001, 8002])

    def test_evaluate_security_headers(self) -> None:
        headers = {
            "Strict-Transport-Security": "max-age=31536000",
            "X-Frame-Options": "DENY",
            "Server": "nginx",
        }
        res = evaluate_security_headers(headers)
        self.assertEqual(len(res["present"]), 2)
        self.assertEqual(len(res["missing"]), 4)
        self.assertEqual(res["header_score"], 33)
        self.assertEqual(res["server_banner"], "nginx")

    def test_parse_cert_date(self) -> None:
        dt = parse_cert_date("Nov 28 12:00:00 2026 GMT")
        self.assertEqual(dt.year, 2026)
        self.assertEqual(dt.month, 11)
        self.assertEqual(dt.day, 28)

    def test_local_port_scan_on_ephemeral_socket(self) -> None:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]

        def accept_once() -> None:
            try:
                conn, _ = server.accept()
                conn.sendall(b"TestBanner/1.0\r\n")
                conn.close()
            except OSError:
                pass

        t = threading.Thread(target=accept_once, daemon=True)
        t.start()
        try:
            res = scan_ports("127.0.0.1", ports=[port], timeout=1.0)
            self.assertEqual(len(res["open_ports"]), 1)
            self.assertEqual(res["open_ports"][0]["port"], port)
        finally:
            server.close()

    def test_dns_localhost(self) -> None:
        res = audit_dns("localhost")
        self.assertIsNotNone(res["resolved_ip"])
        self.assertIsNone(res["error"])

    def test_system_health_collection(self) -> None:
        sh = collect_system_health()
        self.assertIn("os", sh)
        self.assertIn("disk_root", sh)
        self.assertGreater(sh["cpu_count"], 0)

    def test_risk_scoring_and_reports(self) -> None:
        sample = {
            "target": "127.0.0.1",
            "timestamp_utc": "2026-11-28 00:00:00 UTC",
            "port_scan": {
                "scanned_count": 2,
                "open_ports": [
                    {
                        "port": 23,
                        "service": "Telnet",
                        "severity": "CRITICAL",
                        "note": "Unencrypted",
                        "remediation": "Use SSH",
                    }
                ],
            },
            "tls": {"tls_available": False},
            "http_headers": None,
            "system_health": {"disk_root": {"used_pct": 40}, "memory": {"used_pct": 50}},
        }
        summary = calculate_risk_score(sample)
        self.assertEqual(summary["score"], 75)
        self.assertEqual(summary["grade"], "MODERATE RISK")
        sample["risk_summary"] = summary

        with tempfile.TemporaryDirectory() as tmpdir:
            json_path = os.path.join(tmpdir, "report.json")
            html_path = os.path.join(tmpdir, "report.html")
            save_json_report(sample, json_path)
            save_html_report(sample, html_path)
            self.assertTrue(os.path.getsize(json_path) > 0)
            self.assertTrue(os.path.getsize(html_path) > 0)


if __name__ == "__main__":
    unittest.main()
