"""Tests for the network / IT-support features of NetPulse v3 (no real network needed)."""

import json
import os
import sys
import threading
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from netpulse import core, diagnose as diag_mod, lan_discovery, latency, netinfo, subnet, wifi  # noqa: E402
from netpulse.diagnose import SIMULATED_FAULTS, SimulatedProbes, run_diagnosis  # noqa: E402
from netpulse.health import health_checks, parse_meminfo  # noqa: E402
from netpulse.report import build_html_report, build_ticket  # noqa: E402
from netpulse.server import create_server  # noqa: E402


class TestSubnet(unittest.TestCase):
    def test_info_slash24(self):
        i = subnet.subnet_info("192.168.1.10/24")
        self.assertEqual((i["network"], i["broadcast"], i["usable_hosts"]), ("192.168.1.0", "192.168.1.255", 254))
        self.assertEqual((i["first_host"], i["last_host"], i["class"]), ("192.168.1.1", "192.168.1.254", "C"))

    def test_info_mask_notation_and_edge_prefixes(self):
        self.assertEqual(subnet.subnet_info("10.1.2.3 255.255.255.192")["cidr"], "10.1.2.0/26")
        self.assertEqual(subnet.subnet_info("10.0.0.0/31")["usable_hosts"], 2)
        self.assertEqual(subnet.subnet_info("10.0.0.5/32")["usable_hosts"], 1)

    def test_split(self):
        subs = subnet.split_subnet("192.168.1.0/24", 26)
        self.assertEqual([s["cidr"] for s in subs], ["192.168.1.0/26", "192.168.1.64/26", "192.168.1.128/26", "192.168.1.192/26"])
        with self.assertRaises(ValueError):
            subnet.split_subnet("192.168.1.0/24", 24)

    def test_vlsm_aligned_largest_first(self):
        plan = subnet.vlsm_plan("192.168.10.0/24", {"IT": 20, "Sales": 50, "Mgmt": 10})["plan"]
        self.assertEqual([(p["name"], p["cidr"]) for p in plan],
                         [("Sales", "192.168.10.0/26"), ("IT", "192.168.10.64/27"), ("Mgmt", "192.168.10.96/28")])
        self.assertTrue(all(p["spare_hosts"] >= 0 for p in plan))

    def test_vlsm_too_small(self):
        with self.assertRaises(ValueError):
            subnet.vlsm_plan("192.168.10.0/26", {"A": 50, "B": 30})

    def test_same_subnet(self):
        self.assertTrue(netinfo.same_subnet("192.168.1.25", "192.168.1.1", "255.255.255.0"))
        self.assertFalse(netinfo.same_subnet("192.168.1.25", "192.168.0.1", "255.255.255.0"))


class TestParsers(unittest.TestCase):
    def test_ping_windows_and_linux(self):
        win = "Reply from 8.8.8.8: bytes=32 time=14ms TTL=117\nReply from 8.8.8.8: bytes=32 time<1ms TTL=117"
        lin = "64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=11.4 ms\n64 bytes from 1.1.1.1: icmp_seq=2 ttl=57 time=12.0 ms"
        self.assertEqual(core.parse_ping_output(win), [14.0, 1.0])
        self.assertEqual(core.parse_ping_output(lin), [11.4, 12.0])
        self.assertEqual(core.parse_ping_output("Request timed out."), [])

    def test_summarize_rtts(self):
        s = core.summarize_rtts([10.0, 20.0, 30.0], 4)
        self.assertEqual((s["loss_pct"], s["avg_ms"], s["jitter_ms"]), (25.0, 20.0, 10.0))
        self.assertEqual(core.summarize_rtts([], 5)["loss_pct"], 100.0)

    def test_host_validation_blocks_option_injection(self):
        self.assertTrue(core.valid_host("example.com"))
        self.assertTrue(core.valid_host("192.168.1.1"))
        for bad in ("-oX", "a b", "x;rm -rf /", "$(id)", "", "a|b"):
            self.assertFalse(core.valid_host(bad), bad)
        with self.assertRaises(ValueError):
            core.ping("-f")

    def test_dns_query_packet(self):
        pkt = core.build_dns_query("example.com", 0x1234)
        self.assertEqual(pkt[:2], b"\x12\x34")
        self.assertIn(b"\x07example\x03com\x00", pkt)

    def test_cim_json_single_and_list(self):
        one = json.dumps({"Description": "Intel Wi-Fi 6", "IPAddress": ["192.168.1.9", "fe80::1"], "IPSubnet": ["255.255.255.0", "64"],
                          "DefaultIPGateway": ["192.168.1.1"], "DNSServerSearchOrder": ["192.168.1.1", "8.8.8.8"],
                          "DHCPEnabled": True, "DHCPServer": "192.168.1.1", "MACAddress": "AA:BB:CC:DD:EE:FF"})
        a = netinfo.parse_cim_json(one)[0]
        self.assertEqual((a["ipv4"], a["mask"], a["gateway"], a["dhcp"], a["wireless"]), ("192.168.1.9", "255.255.255.0", "192.168.1.1", True, True))
        scalar = json.dumps([{"Description": "Realtek", "IPAddress": "169.254.3.4", "IPSubnet": "255.255.0.0", "DefaultIPGateway": None,
                              "DNSServerSearchOrder": None, "DHCPEnabled": True, "DHCPServer": None, "MACAddress": None}])
        b = netinfo.parse_cim_json(scalar)[0]
        self.assertEqual((b["ipv4"], b["gateway"], b["dns"]), ("169.254.3.4", None, []))
        self.assertEqual(netinfo.parse_cim_json("garbage"), [])

    def test_linux_ip_json_route_and_proc(self):
        addr = json.dumps([{"ifname": "lo", "flags": ["UP"], "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]},
                           {"ifname": "wlan0", "flags": ["UP"], "address": "aa:bb:cc:00:00:01",
                            "addr_info": [{"family": "inet", "local": "10.0.0.7", "prefixlen": 24}]}])
        adapters = netinfo.parse_ip_addr_json(addr)
        self.assertEqual([(a["name"], a["ipv4"], a["mask"], a["wireless"]) for a in adapters], [("wlan0", "10.0.0.7", "255.255.255.0", True)])
        self.assertEqual(netinfo.parse_route_json('[{"dst":"default","gateway":"10.0.0.1","dev":"wlan0"}]'), {"wlan0": "10.0.0.1"})
        proc = "Iface\tDestination\tGateway\tFlags\nwlan0\t00000000\t0100000A\t0003\n"
        self.assertEqual(netinfo.parse_proc_net_route(proc), "10.0.0.1")
        self.assertEqual(netinfo.parse_resolv_conf("nameserver 1.1.1.1\nsearch lan\n"), ["1.1.1.1"])

    def test_traceroute_windows_linux_and_slow_hop(self):
        win = ("Tracing route to 1.1.1.1 over a maximum of 20 hops\n\n  1    <1 ms    <1 ms    <1 ms  192.168.1.1\n"
               "  2     9 ms     8 ms    10 ms  10.20.0.1\n  3     *        *        *     Request timed out.\n"
               "  4   180 ms   175 ms   190 ms  93.184.216.34\n\nTrace complete.")
        hops = latency.parse_traceroute(win)
        self.assertEqual([h["hop"] for h in hops], [1, 2, 3, 4])
        self.assertIsNone(hops[2]["ip"])
        self.assertEqual(latency.find_slow_hop(hops)["hop"], 4)
        lin = latency.parse_traceroute("traceroute to 1.1.1.1\n 1  192.168.1.1  0.412 ms  0.388 ms\n 2  * *\n")
        self.assertEqual((lin[0]["ip"], lin[0]["avg_ms"], lin[1]["ip"]), ("192.168.1.1", 0.4, None))

    def test_arp_formats(self):
        win = "Interface: 192.168.1.9 --- 0x4\n  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic\n  192.168.1.255         ff-ff-ff-ff-ff-ff     static\n"
        self.assertEqual(lan_discovery.parse_arp(win, "win"), {"192.168.1.1": "AA:BB:CC:DD:EE:FF"})
        neigh = "192.168.1.20 dev eth0 lladdr b8:27:eb:11:22:33 REACHABLE\n192.168.1.30 dev eth0  FAILED\n"
        self.assertEqual(lan_discovery.parse_arp(neigh, "neigh"), {"192.168.1.20": "B8:27:EB:11:22:33"})
        proc = "IP address HW type Flags HW address Mask Device\n10.0.0.1 0x1 0x2 aa:bb:cc:00:00:01 * eth0\n10.0.0.9 0x1 0x0 00:00:00:00:00:00 * eth0\n"
        self.assertEqual(list(lan_discovery.parse_arp(proc, "proc")), ["10.0.0.1"])

    def test_vendor_hint_and_sweep_limits(self):
        self.assertEqual(lan_discovery.vendor_hint("B8:27:EB:00:00:01"), "Raspberry Pi")
        self.assertIn("randomised", lan_discovery.vendor_hint("DA:A1:19:00:00:01"))
        self.assertEqual(len(lan_discovery.hosts_in("192.168.1.0/24")), 254)
        with self.assertRaises(ValueError):
            lan_discovery.hosts_in("10.0.0.0/16")

    def test_wifi_parsers_and_advice(self):
        iface = "    Name : Wi-Fi\n    State : connected\n    SSID : Office\n    BSSID : aa:bb:cc:dd:ee:ff\n    Radio type : 802.11n\n    Channel : 6\n    Signal : 35%\n"
        c = wifi.parse_netsh_interfaces(iface)
        self.assertEqual((c["ssid"], c["signal_pct"], c["channel"]), ("Office", 35, 6))
        self.assertIsNone(wifi.parse_netsh_interfaces("    State : disconnected\n"))
        nets = ("SSID 1 : Office\n    BSSID 1 : aa:aa\n         Signal : 80%\n         Channel : 6\n"
                "SSID 2 : Neighbour\n    BSSID 1 : bb:bb\n         Signal : 70%\n         Channel : 6\n"
                "SSID 3 : Cafe\n    BSSID 1 : cc:cc\n         Signal : 60%\n         Channel : 7\n")
        aps = wifi.parse_netsh_networks(nets)
        self.assertEqual([(a["ssid"], a["channel"]) for a in aps], [("Office", 6), ("Neighbour", 6), ("Cafe", 7)])
        advice = wifi.channel_advice(c, aps)
        self.assertTrue(any("quieter" in a for a in advice))
        self.assertTrue(any("weak" in a.lower() for a in advice))
        nm = wifi.parse_nmcli_wifi("*:Home\\:5G:36:71:WPA2\n :Guest:1:40:\n")
        self.assertEqual((nm["connected"]["ssid"], nm["connected"]["channel"]), ("Home:5G", 36))
        self.assertEqual(nm["nearby"][1]["security"], "Open")

    def test_double_nat_note(self):
        hops = [{"ip": "192.168.1.1"}, {"ip": "192.168.100.1"}, {"ip": "10.0.0.1"}]
        self.assertIn("double NAT", latency.nat_note(hops))
        self.assertEqual(latency.nat_note([{"ip": "192.168.1.1"}, {"ip": "93.184.216.34"}]), "")

    def test_oui_file_loader_and_fallback(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, encoding="utf-8") as fh:
            fh.write("Registry,Assignment,Organization Name,Organization Address\nMA-L,286FB9,Example Networks Ltd,Somewhere\n")
        table = lan_discovery.load_oui_file(fh.name)
        os.unlink(fh.name)
        self.assertEqual(table["28:6F:B9"], "Example Networks Ltd")
        self.assertEqual(lan_discovery.load_oui_file("/no/such/file.csv"), {})

    def test_meminfo(self):
        self.assertEqual(parse_meminfo("MemTotal: 8000000 kB\nMemAvailable: 2000000 kB\n")["used_pct"], 75)


class TestDiagnosis(unittest.TestCase):
    def test_every_simulated_fault_gets_the_right_root_cause(self):
        for fault, (_, expected) in SIMULATED_FAULTS.items():
            with self.subTest(fault=fault):
                self.assertEqual(run_diagnosis(SimulatedProbes(fault))["verdict"]["code"], expected)

    def test_layers_after_the_root_cause_are_skipped_not_failed(self):
        d = run_diagnosis(SimulatedProbes("dhcp_failed"))
        status = {c["id"]: c["status"] for c in d["checks"]}
        self.assertEqual(status["ip"], "ISSUE")
        self.assertEqual({status[k] for k in ("gateway", "internet", "dns", "web", "quality")}, {"SKIPPED"})
        self.assertEqual(sum(1 for c in d["checks"] if c["status"] == "ISSUE"), 1)

    def test_dns_fault_separates_dns_from_internet(self):
        d = run_diagnosis(SimulatedProbes("dns_down"))
        status = {c["id"]: c["status"] for c in d["checks"]}
        self.assertEqual((status["internet"], status["dns"]), ("GOOD", "ISSUE"))

    def test_gateway_outside_subnet_detected_before_any_ping(self):
        d = run_diagnosis(SimulatedProbes("wrong_gateway"))
        ids = {c["id"]: c["status"] for c in d["checks"]}
        self.assertEqual((ids["gateway_cfg"], ids["gateway"]), ("ISSUE", "SKIPPED"))

    def test_unknown_fault_rejected(self):
        with self.assertRaises(ValueError):
            SimulatedProbes("nope")

    def test_healthy_has_no_issue(self):
        d = run_diagnosis(SimulatedProbes("healthy"))
        self.assertTrue(all(c["status"] in ("GOOD", "SKIPPED") for c in d["checks"]))

    def test_icmp_blocked_but_tcp_answers_is_still_reachable(self):
        class IcmpBlocked(SimulatedProbes):
            def ping(self, host, count=3):
                return {"method": "icmp", "sent": count, "received": 0, "rtts": []} if host == "192.168.1.1" else super().ping(host, count)

        d = run_diagnosis(IcmpBlocked("healthy"))
        gw = next(c for c in d["checks"] if c["id"] == "gateway")
        self.assertEqual(gw["status"], "GOOD")
        self.assertIn("tcp/", gw["detail"])

    def test_missing_tools_do_not_crash(self):
        # sandboxes/minimal systems may lack ping: result must be an explicit "unavailable", not an exception
        r = core.ping("127.0.0.1", count=1)
        self.assertIn(r["method"], ("icmp", "unavailable"))


class TestNoFalsePositives(unittest.TestCase):
    """The tool must stay quiet on healthy-but-unusual networks (what a client's PC will look like)."""

    NO_FAULT = ["icmp_blocked", "gateway_filtered", "corporate_proxy", "flaky_once", "wifi_jitter", "single_lost_ping"]

    def test_no_fault_scenarios_report_healthy_with_no_issue(self):
        for fault in self.NO_FAULT:
            with self.subTest(fault=fault):
                d = run_diagnosis(SimulatedProbes(fault))
                self.assertEqual(d["verdict"]["code"], "HEALTHY")
                self.assertFalse([c for c in d["checks"] if c["status"] == "ISSUE"])

    def test_jitter_alone_is_a_note_not_a_fault(self):
        d = run_diagnosis(SimulatedProbes("wifi_jitter"))
        q = next(c for c in d["checks"] if c["id"] == "quality")
        self.assertEqual(q["status"], "GOOD")
        self.assertIn("normal on Wi-Fi", q["detail"])

    def test_icmp_blocked_network_does_not_report_loss(self):
        d = run_diagnosis(SimulatedProbes("icmp_blocked"))
        q = next(c for c in d["checks"] if c["id"] == "quality")
        self.assertIn("ping is blocked", q["detail"])
        self.assertEqual(q["status"], "GOOD")

    def test_proxy_only_network_is_healthy_and_says_so(self):
        d = run_diagnosis(SimulatedProbes("corporate_proxy"))
        web = next(c for c in d["checks"] if c["id"] == "web")
        self.assertEqual(web["status"], "GOOD")
        self.assertIn("through proxy", web["detail"])

    def test_guards_are_what_keeps_the_scenarios_quiet(self):
        """Mutation check: remove a guard and the matching scenario must produce a false verdict."""
        original = diag_mod._retry
        try:
            diag_mod._retry = lambda probes, fn, ok, tries=3, kind="net": fn()  # no re-test before blaming
            self.assertNotEqual(run_diagnosis(SimulatedProbes("flaky_once"))["verdict"]["code"], "HEALTHY")
        finally:
            diag_mod._retry = original

        class NoNeighbor(SimulatedProbes):
            def neighbor_state(self, ip):
                return "unknown"

        self.assertEqual(run_diagnosis(NoNeighbor("gateway_filtered"))["verdict"]["code"], "GATEWAY_DOWN")

        class IgnoresProxy(SimulatedProbes):  # a naive tester that always connects directly
            def http(self, url, use_proxy=True):
                return super().http(url, False)

        self.assertNotEqual(run_diagnosis(IgnoresProxy("corporate_proxy"))["verdict"]["code"], "HEALTHY")

        # a single lost ping must be re-tested; without the re-test the real-laptop case raises a false "poor connection"
        original_measure = diag_mod._measure
        try:
            diag_mod._measure = lambda probes, host: core.summarize_rtts(*(lambda p: (p["rtts"], p["sent"]))(probes.ping(host, 10)))
            self.assertEqual(run_diagnosis(SimulatedProbes("single_lost_ping"))["verdict"]["code"], "DEGRADED")
        finally:
            diag_mod._measure = original_measure

    def test_real_problems_are_still_caught(self):
        for fault, code in (("weak_wifi", "DEGRADED"), ("gateway_down", "GATEWAY_DOWN"), ("no_internet", "NO_INTERNET")):
            with self.subTest(fault=fault):
                self.assertEqual(run_diagnosis(SimulatedProbes(fault))["verdict"]["code"], code)

    def test_confidence_and_evidence_are_reported(self):
        d = run_diagnosis(SimulatedProbes("gateway_down"))
        self.assertEqual(d["verdict"]["confidence"], "High")
        self.assertTrue(any("ARP state: failed" in e for e in d["verdict"]["evidence"]))
        self.assertEqual(run_diagnosis(SimulatedProbes("web_blocked"))["verdict"]["confidence"], "Medium")

    def test_new_fault_types(self):
        for fault, code in (("ip_conflict", "IP_CONFLICT"), ("proxy_broken", "PROXY_BROKEN"), ("clock_skew", "CLOCK_SKEW")):
            self.assertEqual(run_diagnosis(SimulatedProbes(fault))["verdict"]["code"], code)


class TestReports(unittest.TestCase):
    def test_ticket_and_html_contain_verdict_and_escape_input(self):
        d = run_diagnosis(SimulatedProbes("web_blocked"))
        t = build_ticket(d, {"hostname": "PC-01", "os": "Windows 11"})
        self.assertIn("SUMMARY: Web traffic", t)
        self.assertIn("ESCALATE TO:", t)
        d["checks"][0]["detail"] = "<script>alert(1)</script>"
        html_out = build_html_report({"diagnosis": d, "ticket": t})
        self.assertNotIn("<script>alert(1)</script>", html_out)
        self.assertIn("&lt;script&gt;", html_out)

    def test_health_checks_thresholds(self):
        info = {"disks": [{"mount": "C:\\", "used_pct": 95.0, "total_gb": 256}], "memory": {"used_pct": 50, "total_mb": 8000},
                "uptime_days": 45, "reboot_pending": True}
        status = {c.id: c.status for c in health_checks(info)}
        self.assertEqual((status["disk_C:\\"], status["memory"], status["uptime"], status["reboot"]), ("ISSUE", "GOOD", "WARN", "WARN"))


class TestSharedUi(unittest.TestCase):
    def test_ui_page_is_shared_with_windows_edition(self):
        ui = os.path.join(os.path.dirname(__file__), "..", "src", "ui.html")
        text = open(ui, encoding="utf-8").read()
        for placeholder in ("__TOKEN__", "__VER__", "__FAULTS__"):
            self.assertIn(placeholder, text)
        self.assertTrue(os.path.exists(os.path.join(os.path.dirname(__file__), "..", "src", "netpulse.ps1")))


class TestServerSecurity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.token = create_server(0)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def get(self, path, headers=None):
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", headers=headers or {})
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode()

    def test_page_and_api_need_the_token(self):
        self.assertEqual(self.get("/")[0], 403)
        self.assertEqual(self.get("/api/diagnose?simulate=healthy")[0], 403)
        self.assertEqual(self.get("/api/diagnose?simulate=healthy", {"X-NP-Token": "wrong"})[0], 403)
        self.assertEqual(self.get(f"/?t={self.token}")[0], 200)

    def test_api_works_with_token_and_rejects_bad_input(self):
        h = {"X-NP-Token": self.token}
        code, body = self.get("/api/diagnose?simulate=gateway_down", h)
        self.assertEqual((code, json.loads(body)["verdict"]["code"]), (200, "GATEWAY_DOWN"))
        self.assertEqual(self.get("/api/ping?host=-f", h)[0], 400)
        self.assertEqual(self.get("/api/subnet?spec=notanip", h)[0], 400)
        self.assertEqual(self.get("/api/nothing", h)[0], 404)

    def test_wrong_host_header_blocked(self):
        code, _ = self.get(f"/?t={self.token}", {"Host": "evil.example.com"})
        self.assertEqual(code, 403)


if __name__ == "__main__":
    unittest.main()


class TestTransientHopSpike(unittest.TestCase):
    def _hops(self, avgs):
        return [{"hop": i + 1, "ip": "10.0.0.%d" % (i + 1), "avg_ms": a} for i, a in enumerate(avgs)]

    def test_single_router_spike_is_not_a_slow_hop(self):
        # real trace from a laptop: hop 7 answered slowly, later hops and the destination are fast
        self.assertIsNone(latency.find_slow_hop(self._hops([14, 2.2, 8, 7, 8.4, 8.4, 65.4, 8.3, None, None, None, 20.2, 24.5])))

    def test_delay_that_persists_is_still_reported(self):
        self.assertEqual(latency.find_slow_hop(self._hops([5, 6, 8, 80, 85, 90]))["hop"], 4)

    def test_spike_on_last_hop_is_reported(self):
        self.assertEqual(latency.find_slow_hop(self._hops([5, 6, 8, 90]))["hop"], 4)

    def test_persistent_delay_near_the_end_is_reported_at_its_start(self):
        # real trace: congested last two hops, first hops fine
        a = [46.1, 20.2, 21.8, 31.8, 14.6, 8.3, 53, 10.5, None, None, None, 107.2, 221.5]
        self.assertEqual(latency.find_slow_hop(self._hops(a))["hop"], 12)


class VpnTracerouteFalsePositiveTests(unittest.TestCase):
    def test_first_hop_latency_over_vpn_is_not_a_jump(self):
        hops = [{"hop": i + 1, "ip": f"10.0.0.{i}", "avg_ms": v}
                for i, v in enumerate([126.2, 105.3, 99, 100, 93.7, 104, 51, 88.6, 94])]
        self.assertIsNone(latency.find_slow_hop(hops))

    def test_spike_that_later_hops_do_not_share_is_ignored(self):
        hops = [{"hop": i + 1, "ip": f"10.0.0.{i}", "avg_ms": v} for i, v in enumerate([5, 6, 120, 20, 22])]
        self.assertIsNone(latency.find_slow_hop(hops))
