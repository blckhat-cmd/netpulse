"""Tests for fixes 1-4 (wording, local-firewall confidence, clock double reading, proxy-only network)."""

import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from netpulse.diagnose import (LOCAL_FW_ESCALATE, PROXY_ONLY_HEADLINE, SimulatedProbes, local_block,  # noqa: E402
                               run_diagnosis)


class Probes(SimulatedProbes):
    """Simulated network whose HTTP answers can be scripted per test."""

    def __init__(self, fault="healthy", http=None):
        super().__init__(fault)
        self._http = http

    def http(self, url, use_proxy=True, bust=False):
        if self._http:
            return self._http(url, use_proxy, bust)
        return super().http(url, use_proxy, bust)


def verdict(p):
    return run_diagnosis(p)["verdict"]


class TestFix1GatewayWording(unittest.TestCase):
    def test_no_gateway_message(self):
        v = verdict(SimulatedProbes("no_gateway"))
        self.assertEqual(v["code"], "BAD_IP_CONFIG")
        self.assertEqual(v["message"], "No default gateway is set.")
        self.assertNotIn("not in this subnet", " ".join(v["evidence"]))
        self.assertEqual(v["confidence"], "High")  # static IP

    def test_gateway_outside_subnet_message(self):
        v = verdict(SimulatedProbes("wrong_gateway"))
        self.assertEqual(v["message"], "Default gateway 192.168.0.1 is not in this subnet (192.168.1.25/255.255.255.0).")

    def test_dhcp_without_gateway_is_only_medium(self):
        class P(SimulatedProbes):
            def adapters(self):
                a = super().adapters()
                a[0].update(dhcp=True, gateway=None)
                return a
        v = verdict(P("no_gateway"))
        self.assertEqual((v["code"], v["confidence"]), ("BAD_IP_CONFIG", "Medium"))


class TestFix2LocalFirewall(unittest.TestCase):
    TEXT = "An attempt was made to access a socket in a way forbidden by its access permissions"

    def test_detects_text(self):
        self.assertTrue(local_block({"error": self.TEXT}))
        self.assertTrue(local_block({"local_block": True}))
        self.assertFalse(local_block({"error": "timed out"}))

    def test_confidence_high_and_escalate(self):
        v = verdict(SimulatedProbes("local_fw_block"))
        self.assertEqual((v["code"], v["confidence"]), ("WEB_BLOCKED", "High"))
        self.assertIn("escalate to: " + LOCAL_FW_ESCALATE, v["evidence"])
        self.assertEqual(v["escalate_to"], LOCAL_FW_ESCALATE)

    def test_plain_timeout_stays_medium(self):
        v = verdict(SimulatedProbes("web_blocked"))
        self.assertEqual((v["code"], v["confidence"]), ("WEB_BLOCKED", "Medium"))
        self.assertNotIn("escalate to: " + LOCAL_FW_ESCALATE, v["evidence"])


class TestFix3ClockTwoReadings(unittest.TestCase):
    def test_cached_single_reading_is_not_a_fault(self):
        self.assertEqual(verdict(SimulatedProbes("clock_cached"))["code"], "HEALTHY")

    def test_two_confirming_readings_report_skew(self):
        v = verdict(SimulatedProbes("clock_skew"))
        self.assertEqual(v["code"], "CLOCK_SKEW")
        self.assertIn("both agree", v["message"])

    def test_second_reading_missing_is_not_a_fault(self):
        def http(url, proxy, bust):
            return {"ok": True, "status": 204, "skew_s": None if bust else 9000.0}
        v = verdict(Probes("healthy", http))
        self.assertEqual(v["code"], "HEALTHY")
        self.assertIn("not reported as a fault", " ".join(v["evidence"]))

    def test_readings_that_disagree_are_not_a_fault(self):
        def http(url, proxy, bust):
            return {"ok": True, "status": 204, "skew_s": 20000.0 if bust else 9000.0}
        self.assertEqual(verdict(Probes("healthy", http))["code"], "HEALTHY")

    def test_opposite_signs_are_not_a_fault(self):
        def http(url, proxy, bust):
            return {"ok": True, "status": 204, "skew_s": -9000.0 if bust else 9000.0}
        self.assertEqual(verdict(Probes("healthy", http))["code"], "HEALTHY")

    def test_second_reading_is_a_fresh_request(self):
        seen = []

        def http(url, proxy, bust):
            seen.append(bust)
            return {"ok": True, "status": 204, "skew_s": 9000.0}
        verdict(Probes("healthy", http))
        self.assertEqual(seen, [False, True])


class TestFix4ProxyOnly(unittest.TestCase):
    def test_blocked_ping_and_working_proxy_is_healthy(self):
        v = verdict(SimulatedProbes("proxy_only"))
        self.assertEqual((v["code"], v["confidence"]), ("HEALTHY", "High"))
        self.assertEqual(v["headline"], PROXY_ONLY_HEADLINE)

    def test_proxy_only_does_not_blame_dns_or_quality(self):
        d = run_diagnosis(SimulatedProbes("proxy_only"))
        status = {c["id"]: c["status"] for c in d["checks"]}
        self.assertEqual((status["dns"], status["quality"]), ("GOOD", "GOOD"))

    def test_no_internet_without_proxy_is_still_wan_fault(self):
        self.assertEqual(verdict(SimulatedProbes("no_internet"))["code"], "NO_INTERNET")

    def test_dead_proxy_and_blocked_ip_is_medium_no_internet(self):
        class P(SimulatedProbes):
            def system_proxy(self, url):
                return "http://proxy.office.local:8080"
        v = verdict(P("no_internet"))
        self.assertEqual((v["code"], v["confidence"]), ("NO_INTERNET", "Medium"))

    def test_ip_filtered_but_web_works_is_healthy(self):
        class P(SimulatedProbes):
            def http(self, url, use_proxy=True, bust=False):
                return {"ok": True, "status": 204, "skew_s": 0.4}

            def resolve(self, name):
                return ["93.184.216.34"]

            def dns_query(self, server, name="example.com"):
                return {"ok": True, "rcode": 0, "answers": 1, "ms": 18.0}
        self.assertEqual(verdict(P("no_internet"))["code"], "HEALTHY")


if __name__ == "__main__":
    unittest.main()


class TestStaticApipaIsNotDhcpFailure(unittest.TestCase):
    """A 169.254.x.x address typed in by hand (DHCP off) must not be reported as 'no DHCP server answered'."""

    def test_static_link_local_is_config_error(self):
        v = verdict(SimulatedProbes("static_apipa"))
        self.assertEqual(v["code"], "BAD_IP_CONFIG")
        self.assertEqual(v["confidence"], "High")
        self.assertIn("DHCP is off", v["message"])

    def test_real_apipa_fallback_is_still_dhcp_failed(self):
        self.assertEqual(verdict(SimulatedProbes("dhcp_failed"))["code"], "DHCP_FAILED")
