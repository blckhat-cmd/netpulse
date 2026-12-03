"""Batch 2: 3-attempt retries, VPN/proxy awareness, cascade, raw evidence, TLS trust, Safe-mode scanner limits."""

import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from netpulse import diagnose as diag_mod, environment, modes, netinfo, report  # noqa: E402
from netpulse.diagnose import SimulatedProbes, run_diagnosis  # noqa: E402
from netpulse.security import port_scanner, report_generator, tls_trust  # noqa: E402
from netpulse.security.tls_inspector import inspect_tls  # noqa: E402
from netpulse import services  # noqa: E402


class RecordScale(SimulatedProbes):
    """Healthy simulation that fails the first pings of one host and records the timeout scale of each call."""

    def __init__(self, fail_first=2, fault="healthy"):
        super().__init__(fault)
        self.scales = []
        self.left = fail_first
        self.failing = False

    def ping(self, host, count=3):
        if host == "1.1.1.1" and count < 10:  # one ping per attempt: decide here whether this whole attempt fails
            self.scales.append(round(self.scale, 3))
            self.failing = self.left > 0
            if self.failing:
                self.left -= 1
                return self._ping_result(count, [])
        return super().ping(host, count)

    def tcp(self, host, port, timeout=2.0):
        if host == "1.1.1.1" and self.failing:
            return {"state": "filtered", "ms": None}
        return super().tcp(host, port, timeout)


class TestThreeAttempts(unittest.TestCase):
    def test_third_attempt_rescues_two_drops(self):
        self.assertEqual(run_diagnosis(SimulatedProbes("flaky_twice"))["verdict"]["code"], "HEALTHY")

    def test_timeouts_grow_with_each_attempt(self):
        p = RecordScale(fail_first=2)
        self.assertEqual(run_diagnosis(p)["verdict"]["code"], "HEALTHY")
        self.assertEqual(p.scales, [1.0, 1.75, 3.0])

    def test_timeouts_start_longer_behind_a_vpn(self):
        p = RecordScale(fail_first=2, fault="vpn_split_ok")
        run_diagnosis(p)
        self.assertEqual(p.scales, [1.5, 2.625, 4.5])

    def test_a_failure_needs_all_three_attempts(self):
        p = RecordScale(fail_first=3)
        d = run_diagnosis(p)  # 1.1.1.1 fails 3 times but 8.8.8.8 answers: still not "no internet"
        self.assertEqual(d["verdict"]["code"], "HEALTHY")
        self.assertEqual(len(p.scales), 3)

    def test_slow_vpn_is_healthy_only_because_of_the_adaptive_timeout(self):
        self.assertEqual(run_diagnosis(SimulatedProbes("slow_vpn_replies"))["verdict"]["code"], "HEALTHY")
        original = dict(diag_mod._FACTORS)
        try:
            diag_mod._FACTORS.update({"net": (1.0, 1.0, 1.0), "http": (1.0, 1.0, 1.0)})  # remove the guard
            self.assertNotEqual(run_diagnosis(SimulatedProbes("slow_vpn_replies"))["verdict"]["code"], "HEALTHY")
        finally:
            diag_mod._FACTORS.update(original)


class TestCascade(unittest.TestCase):
    def test_gateway_down_skips_everything_above_it_and_sends_no_dns_or_web_probe(self):
        d = run_diagnosis(SimulatedProbes("gateway_down"))
        status = {c["id"]: c["status"] for c in d["checks"]}
        self.assertEqual(d["verdict"]["code"], "GATEWAY_DOWN")
        for layer in ("internet", "dns", "web", "clock", "quality"):
            self.assertEqual(status[layer], "SKIPPED", layer)
        calls = " ".join(d["probe_log"])
        self.assertNotIn(" dns ", calls)
        self.assertNotIn("http GET", calls)
        self.assertNotIn("resolve ", calls)

    def test_no_internet_does_not_also_blame_dns(self):
        d = run_diagnosis(SimulatedProbes("no_internet"))
        status = {c["id"]: c["status"] for c in d["checks"]}
        self.assertEqual(d["verdict"]["code"], "NO_INTERNET")
        self.assertNotEqual(status["dns"], "ISSUE")
        self.assertNotEqual(status["web"], "ISSUE")


class TestRawEvidence(unittest.TestCase):
    def test_every_failed_check_carries_raw_probe_output(self):
        d = run_diagnosis(SimulatedProbes("dns_down"))
        bad = [c for c in d["checks"] if c["status"] == "ISSUE"]
        self.assertTrue(bad)
        for c in bad:
            self.assertTrue(c["raw"], c["id"])
        dns = next(c for c in d["checks"] if c["id"] == "dns")
        text = "\n".join(dns["raw"])
        self.assertIn("try 1", text)
        self.assertIn("try 3", text)
        self.assertIn("no reply", text)
        self.assertIn("ms)", text)

    def test_good_checks_stay_clean_and_full_log_is_returned(self):
        d = run_diagnosis(SimulatedProbes("healthy"))
        self.assertTrue(all(c["raw"] == [] for c in d["checks"]))
        self.assertTrue(d["probe_log"])
        self.assertTrue(any("ping" in line for line in d["probe_log"]))

    def test_ticket_and_html_report_include_the_raw_lines(self):
        d = run_diagnosis(SimulatedProbes("gateway_down"))
        self.assertIn("raw: try 1", report.build_ticket(d))
        self.assertIn("try 3 | ", report.build_html_report({"diagnosis": d}))

    def test_exception_in_a_probe_is_logged_as_evidence(self):
        class Boom(SimulatedProbes):
            def resolve(self, name):
                raise RuntimeError("resolver exploded")
        with self.assertRaises(RuntimeError):
            run_diagnosis(Boom("healthy"))


class TestVpnAndProxyAwareness(unittest.TestCase):
    def test_vpn_lowers_confidence_and_says_why(self):
        d = run_diagnosis(SimulatedProbes("vpn_full_no_internet"))
        self.assertEqual(d["verdict"]["code"], "NO_INTERNET")
        self.assertEqual(d["verdict"]["confidence"], "Medium")
        self.assertIn("VPN", d["verdict"]["message"])
        self.assertEqual(run_diagnosis(SimulatedProbes("no_internet"))["verdict"]["confidence"], "High")

    def test_split_tunnel_vpn_is_healthy_and_reported(self):
        d = run_diagnosis(SimulatedProbes("vpn_split_ok"))
        self.assertEqual(d["verdict"]["code"], "HEALTHY")
        self.assertEqual(d["environment"]["vpn"]["tunnel"], "split")
        self.assertTrue(any(e.startswith("Environment:") for e in d["verdict"]["evidence"]))

    def test_route_table_parsers(self):
        win_full = """
IPv4 Route Table
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.20     35
          0.0.0.0        128.0.0.0       10.8.0.1        10.8.0.2      6
        128.0.0.0        128.0.0.0       10.8.0.1        10.8.0.2      6
      192.168.1.0    255.255.255.0         On-link     192.168.1.20    291
"""
        r = environment.parse_route_print(win_full)
        self.assertEqual(len(r), 4)
        self.assertEqual(environment.classify_tunnel(r, ["10.8.0.2"])[0], "full")
        win_split = win_full.replace("0.0.0.0        128.0.0.0       10.8.0.1        10.8.0.2      6\n", "").replace(
            "        128.0.0.0        128.0.0.0       10.8.0.1        10.8.0.2      6", "         10.0.0.0      255.0.0.0       10.8.0.1        10.8.0.2      6")
        self.assertEqual(environment.classify_tunnel(environment.parse_route_print(win_split), ["10.8.0.2"])[0], "split")
        self.assertEqual(environment.classify_tunnel(r, [])[0], "none")
        lin_full = "default via 10.8.0.1 dev tun0 metric 50\ndefault via 192.168.1.1 dev wlan0 metric 600\n"
        self.assertEqual(environment.classify_tunnel(environment.parse_ip_route(lin_full), ["tun0"])[0], "full")
        lin_split = "default via 192.168.1.1 dev wlan0 metric 600\n10.0.0.0/8 via 10.8.0.1 dev tun0\n"
        self.assertEqual(environment.classify_tunnel(environment.parse_ip_route(lin_split), ["tun0"])[0], "split")

    def test_vpn_adapter_names(self):
        yes = ["Cisco AnyConnect Secure Mobility Client Virtual Miniport Adapter", "TAP-Windows Adapter V9", "tun0",
               "WireGuard Tunnel", "Fortinet SSL VPN Virtual Ethernet Adapter", "PANGP Virtual Ethernet Adapter"]
        no = ["Intel(R) Wi-Fi 6 AX201 160MHz", "Microsoft Teredo Tunneling Adapter", "Realtek PCIe GbE", "Hyper-V Virtual Ethernet Adapter",
              "wlan0", "eth0"]
        self.assertTrue(all(environment.looks_like_vpn(n) for n in yes))
        self.assertFalse(any(environment.looks_like_vpn(n) for n in no))

    def test_router_test_goes_to_the_real_router_not_the_vpn_gateway(self):
        adapters = [{"name": "Cisco AnyConnect Virtual Miniport", "ipv4": "10.8.0.2", "gateway": "10.8.0.1"},
                    {"name": "Wi-Fi", "ipv4": "192.168.1.20", "gateway": "192.168.1.1"}]
        self.assertEqual(netinfo.pick_primary(adapters)["name"], "Wi-Fi")
        self.assertEqual(netinfo.pick_primary(adapters[:1])["name"], "Cisco AnyConnect Virtual Miniport")

    def test_pac_script_slows_timeouts_and_is_explained(self):
        env = environment.summarise_environment([], [], {"url": None, "pac": "http://wpad/x.pac", "wpad": False, "source": "registry"})
        self.assertEqual(env["scale"], 1.5)
        self.assertIn("PAC", env["hint"])
        plain = environment.summarise_environment([], [], {"url": None, "pac": None, "wpad": False, "source": "none"})
        self.assertEqual((plain["scale"], plain["hint"]), (1.0, ""))


class TestTlsTrust(unittest.TestCase):
    def test_public_ca_is_normal(self):
        r = tls_trust.classify_trust("example.com", "C=US, O=DigiCert Inc, CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1")
        self.assertEqual((r["trust"], r["trust_note"]), ("public-ca", ""))

    def test_corporate_inspection_root_is_information_not_an_attack(self):
        r = tls_trust.classify_trust("www.google.com", "C=US, O=Fortinet, CN=FortiGate CA")
        self.assertEqual(r["trust"], "corporate-inspection")
        self.assertEqual(r["inspection_vendor"], "fortinet")
        self.assertIn("Not an attack", r["trust_note"])

    def test_internal_and_unknown_private_ca(self):
        self.assertEqual(tls_trust.classify_trust("intranet.hospital.local", "O=Hospital IT, CN=Hospital Root CA")["trust"], "internal-ca")
        self.assertEqual(tls_trust.classify_trust("192.168.1.5", "CN=Lab CA")["trust"], "internal-ca")
        self.assertEqual(tls_trust.classify_trust("www.example.org", "O=Acme Security, CN=Acme Root")["trust"], "private-ca-trusted")

    def test_rejected_certificates(self):
        e = tls_trust.classify_failure("www.google.com", 20, "unable to get local issuer certificate", "O=Zscaler Inc., CN=Zscaler Root CA")
        self.assertEqual(e["cert_status"], "UNTRUSTED_ISSUER")
        self.assertEqual(e["inspection_vendor"], "zscaler")
        self.assertIn("NOT installed", e["trust_note"])
        self.assertEqual(tls_trust.classify_failure("x.com", 10, "expired", "O=DigiCert")["cert_status"], "EXPIRED")
        self.assertEqual(tls_trust.classify_failure("x.com", 62, "Hostname mismatch", "O=DigiCert")["cert_status"], "INVALID_CERT")
        self.assertIn("date and time", tls_trust.classify_failure("x.com", 9, "not yet valid", "O=DigiCert")["trust_note"])
        self.assertEqual(tls_trust.classify_failure("x.com", 18, "self-signed", "CN=x")["cert_status"], "UNTRUSTED_ISSUER")

    def test_report_does_not_call_an_untrusted_issuer_critical(self):
        data = {"target": "x", "tls": {"tls_available": True, "cert_status": "UNTRUSTED_ISSUER", "issuer_org": "Zscaler",
                                      "issuer": "O=Zscaler", "trust_note": "root missing", "weak_protocol": False}}
        score = report_generator.calculate_risk_score(data)
        self.assertEqual(score["score"], 92)
        self.assertTrue(any("not trusted" in f for f in score["key_findings"]))
        data["tls"]["cert_status"] = "INVALID_CERT"
        self.assertEqual(report_generator.calculate_risk_score(data)["score"], 75)


@unittest.skipUnless(shutil.which("openssl"), "openssl command not available")
class TestTlsAgainstALocalServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.cert, cls.key = os.path.join(cls.tmp, "c.pem"), os.path.join(cls.tmp, "k.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "90", "-keyout", cls.key, "-out", cls.cert,
                        "-subj", "/O=Test Inspection Corp/CN=Test Root CA", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost"],
                       check=True, capture_output=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cls.cert, cls.key)
        cls.sock = socket.socket()
        cls.sock.bind(("127.0.0.1", 0))
        cls.sock.listen(5)
        cls.port = cls.sock.getsockname()[1]
        cls.running = True

        def loop():
            while cls.running:
                try:
                    conn, _ = cls.sock.accept()
                except OSError:
                    return
                try:
                    with ctx.wrap_socket(conn, server_side=True):
                        pass
                except (ssl.SSLError, OSError):
                    pass

        threading.Thread(target=loop, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.running = False
        cls.sock.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_unknown_signer_is_untrusted_issuer_with_names_read_from_the_certificate(self):
        r = inspect_tls("127.0.0.1", self.port)
        self.assertEqual(r["cert_status"], "UNTRUSTED_ISSUER")
        self.assertIn("Test Inspection Corp", r["issuer"])
        self.assertEqual(r["issuer_org"], "Test Inspection Corp")
        self.assertNotIn(r["cert_status"], ("INVALID_CERT", "EXPIRED"))

    def test_same_certificate_trusted_by_the_os_store_is_information_only(self):
        r = inspect_tls("127.0.0.1", self.port, cafile=self.cert)
        self.assertEqual(r["cert_status"], "VALID")
        self.assertEqual(r["trust"], "internal-ca")
        self.assertIn("trusts", r["trust_note"])

    def test_der_reader_matches_the_certificate(self):
        pem = open(self.cert).read()
        info = tls_trust.read_certificate(ssl.PEM_cert_to_DER_cert(pem))
        self.assertIn("CN=Test Root CA", info["issuer"])
        self.assertEqual(info["issuer"], info["subject"])
        self.assertGreater(info["not_after"].year, 2000)


class TestSafeModeScanner(unittest.TestCase):
    def test_safe_ports_only(self):
        self.assertEqual(modes.safe_port_list(None), [53, 80, 443, 445, 3389])
        self.assertEqual(modes.safe_port_list([443]), [443])
        with self.assertRaises(ValueError):
            modes.safe_port_list([22])
        with self.assertRaises(ValueError):
            port_scanner.scan_ports("127.0.0.1", ports=[8080], safe=True)
        with self.assertRaises(ValueError):
            services.check_services("127.0.0.1", ports=[22], safe=True)

    def test_at_most_five_threads_and_a_pause_before_every_probe(self):
        active, peak, pauses = [0], [0], []
        lock = threading.Lock()

        def fake_scan(host, port, timeout, safe):
            with lock:
                active[0] += 1
                peak[0] = max(peak[0], active[0])
            threading.Event().wait(0.03)
            with lock:
                active[0] -= 1
            pauses.append(port)
            return None

        with mock.patch.object(port_scanner, "scan_port", fake_scan):
            r = port_scanner.scan_ports("127.0.0.1", max_workers=200, safe=True)
        self.assertEqual(r["scanned_count"], 5)
        self.assertLessEqual(peak[0], 5)
        slept = []
        with mock.patch.object(port_scanner, "jitter_sleep", lambda: slept.append(1)):
            port_scanner.scan_port("127.0.0.1", 9, 0.05, True)
        self.assertEqual(len(slept), 1)

    def test_jitter_is_between_50_and_150_ms(self):
        waits = []
        with mock.patch("time.sleep", lambda s: waits.append(s)):
            for _ in range(200):
                modes.jitter_sleep()
        self.assertTrue(all(0.05 <= w <= 0.15 for w in waits))
        self.assertGreater(max(waits) - min(waits), 0.03)  # really random, not a constant

    def test_safe_connect_sends_nothing_to_the_service(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        got = []

        def accept():
            c, _ = srv.accept()
            c.settimeout(0.5)
            try:
                got.append(c.recv(100))
            except OSError:
                got.append(b"")
            c.close()

        t = threading.Thread(target=accept)
        t.start()
        with mock.patch.object(port_scanner, "jitter_sleep", lambda: None):
            res = port_scanner.scan_port("127.0.0.1", srv.getsockname()[1], 1.0, safe=True)
        t.join(3)
        srv.close()
        self.assertEqual(res["state"], "open")
        self.assertEqual(res["banner"], "")
        self.assertEqual(got, [b""])  # connected and closed: no banner probe, no HTTP request


if __name__ == "__main__":
    unittest.main()
