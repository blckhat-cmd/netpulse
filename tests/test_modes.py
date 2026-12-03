"""Safe mode / Deep scan, localhost-only server, idle shutdown, report folder (batch 1)."""

import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from netpulse import cli, core, lan_discovery, modes, server  # noqa: E402


def http_get(port, path, headers=None):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


class TestPolicy(unittest.TestCase):
    def test_safe_locks_active_tools_and_fixes(self):
        for tool in ("mtu", "monitor", "speed", "dhcp", "ad"):
            self.assertEqual(modes.check_tool(tool, "safe", True)[1], modes.DEEP_REQUIRED, tool)
        self.assertEqual(modes.check_tool("fix", "safe", True)[1], modes.DEEP_REQUIRED)

    def test_read_only_tools_work_in_safe_mode(self):
        for tool in ("diagnose", "ping", "trace", "lan", "subnet", "wifi", "health", "report", "events", "vpn"):
            self.assertTrue(modes.check_tool(tool, "safe", False)[0], tool)

    def test_deep_unlocks_probes_but_fixes_also_need_admin(self):
        self.assertTrue(modes.check_tool("services", "deep", False)[0])
        self.assertEqual(modes.check_tool("fix", "deep", False)[1], modes.ADMIN_REQUIRED)
        self.assertIn("[SKIPPED - Requires Admin]", modes.check_tool("fix", "deep", False)[2])
        self.assertTrue(modes.check_tool("fix", "deep", True)[0])

    def test_unknown_mode_text_means_safe(self):
        self.assertEqual(modes.normalise("DEEP"), "deep")
        self.assertEqual(modes.normalise("anything else"), "safe")
        self.assertEqual(modes.normalise(""), "safe")


class TestReportsDir(unittest.TestCase):
    def test_documents_folder_is_used_when_writable(self):
        with tempfile.TemporaryDirectory() as home:
            path = core.reports_dir({"HOME": home, "TEMP": home + "/tmp"}, windows=False)
            self.assertEqual(path, os.path.join(home, "Documents", "NetPulse", "reports"))
            self.assertTrue(os.path.isdir(path))

    def test_windows_uses_userprofile(self):
        with tempfile.TemporaryDirectory() as home:
            path = core.reports_dir({"USERPROFILE": home, "TEMP": home + "/tmp"}, windows=True)
            self.assertEqual(path, os.path.join(home, "Documents", "NetPulse", "reports"))

    def test_falls_back_to_temp_when_documents_is_not_writable(self):
        with tempfile.TemporaryDirectory() as home:
            open(os.path.join(home, "Documents"), "w").close()  # a FILE named Documents: cannot create folders in it
            path = core.reports_dir({"HOME": home, "TEMP": os.path.join(home, "tmp")}, windows=False)
            self.assertEqual(path, os.path.join(home, "tmp", "NetPulse", "reports"))

    def test_report_path_is_never_next_to_the_program(self):
        with tempfile.TemporaryDirectory() as home, mock.patch.dict(os.environ, {"HOME": home, "USERPROFILE": home}):
            p = core.new_report_path("html")
            self.assertTrue(p.startswith(home))
            self.assertTrue(os.path.basename(p).startswith("NetPulse_"))
            self.assertNotIn(os.path.abspath(os.path.dirname(core.__file__)), p)

    def test_is_admin_returns_a_bool(self):
        self.assertIsInstance(core.is_admin(), bool)


class ServerCase(unittest.TestCase):
    idle = 0
    first = 0

    def setUp(self):
        self.server, self.token = server.create_server(0, idle_seconds=self.idle, first_page_seconds=self.first)
        self.state = self.server.state
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.h = {"X-NP-Token": self.token}

    def tearDown(self):
        self.state.stopping.set()
        if self.thread.is_alive():
            self.server.shutdown()
        self.server.server_close()

    def api(self, path):
        return http_get(self.port, "/api/" + path, self.h)


class TestServerBinding(ServerCase):
    def test_binds_loopback_on_an_ephemeral_port(self):
        host, port = self.server.server_address[:2]
        self.assertEqual(host, "127.0.0.1")
        self.assertGreater(port, 1023)

    def test_default_port_is_ephemeral_and_two_servers_do_not_clash(self):
        other, _ = server.create_server()
        try:
            self.assertNotEqual(other.server_address[1], self.port)
            self.assertEqual(other.server_address[0], "127.0.0.1")
        finally:
            other.server_close()

    def test_source_never_binds_all_interfaces(self):
        src = open(server.__file__, encoding="utf-8").read()
        self.assertNotIn("0.0.0.0", src)


class TestServerModes(ServerCase):
    def test_starts_in_safe_mode(self):
        code, body = self.api("mode")
        self.assertEqual(code, 200)
        info = json.loads(body)
        self.assertEqual(info["mode"], "safe")
        self.assertFalse(info["fixes_enabled"])
        self.assertEqual(info["safe_ports"], [53, 80, 443, 445, 3389])
        self.assertEqual(info["deep_tools"], [])  # Python edition has no Deep-only tools; Windows edition lists them

    def test_active_tools_refused_by_the_server_in_safe_mode(self):
        with mock.patch.dict(server.ROUTES, {"mtu": lambda q: {"ok": 1}}):  # a Deep-only tool (Windows edition)
            code, body = self.api("mtu")
            self.assertEqual(code, 403)
            self.assertIn("NP_DEEP_REQUIRED", body)
        self.assertEqual(self.api("fix?action=flushdns")[0], 403)

    def test_deep_switch_unlocks_active_tools(self):
        with mock.patch.dict(server.ROUTES, {"mtu": lambda q: {"ok": 1}}):
            self.assertEqual(json.loads(self.api("mode?set=deep")[1])["mode"], "deep")
            self.assertEqual(self.api("mtu")[0], 200)
            self.assertEqual(json.loads(self.api("mode?set=safe")[1])["mode"], "safe")
            self.assertEqual(self.api("mtu")[0], 403)

    def test_services_in_safe_mode_checks_only_the_safe_ports(self):
        seen = []

        def fake_tcp(host, port, timeout=1.5):
            seen.append(port)
            return {"state": "closed", "ms": 1.0}

        with mock.patch("netpulse.services.tcp_probe", fake_tcp), mock.patch("netpulse.services.jitter_sleep", lambda: None):
            code, body = self.api("services?host=127.0.0.1&preset=web")
            self.assertEqual(code, 200)
            self.assertEqual(sorted(seen), [53, 80, 443, 445, 3389])
            self.assertIn("Safe mode", json.loads(body)["info"])
            seen.clear()
            self.api("mode?set=deep")
            code, body = self.api("services?host=127.0.0.1&preset=web")
            self.assertEqual(code, 200)
            self.assertNotIn(3389, seen)  # Deep scan: the chosen preset, not the fixed list
            self.assertNotIn("info", json.loads(body))

    def test_bad_mode_value_is_rejected(self):
        self.assertEqual(self.api("mode?set=root")[0], 400)

    def test_fix_needs_deep_and_admin(self):
        self.api("mode?set=deep")
        self.state.admin = False
        code, body = self.api("fix?action=flushdns")
        self.assertEqual(code, 403)
        self.assertIn("[SKIPPED - Requires Admin]", body)
        self.state.admin = True
        self.assertEqual(self.api("fix?action=flushdns")[0], 200)

    def test_mode_needs_the_token(self):
        self.assertEqual(http_get(self.port, "/api/mode")[0], 403)
        self.assertEqual(http_get(self.port, "/api/mode?set=deep", {"X-NP-Token": "wrong"})[0], 403)
        self.assertEqual(self.state.mode, "safe")

    def test_one_click_fixes_hidden_in_safe_mode_and_without_admin(self):
        fake = {"verdict": {"code": "DNS_FAILURE", "actions": [{"id": "flushdns", "label": "Flush", "confirm": "?"}]}}
        with mock.patch.object(server, "_api_diagnose", lambda q: json.loads(json.dumps(fake))):
            out = server._strip_actions(server._api_diagnose({}), self.state)
            self.assertEqual(out["verdict"]["actions"], [])
            self.assertIn("Safe mode", out["verdict"]["actions_hidden"])
            self.state.mode, self.state.admin = "deep", False
            out = server._strip_actions(server._api_diagnose({}), self.state)
            self.assertEqual(out["verdict"]["actions"], [])
            self.assertIn("[SKIPPED - Requires Admin]", out["verdict"]["actions_hidden"])
            self.state.admin = True
            out = server._strip_actions(server._api_diagnose({}), self.state)
            self.assertEqual(len(out["verdict"]["actions"]), 1)
            self.assertNotIn("actions_hidden", out["verdict"])

    def test_diagnose_without_actions_is_unchanged(self):
        code, body = self.api("diagnose?simulate=gateway_down")
        self.assertEqual((code, json.loads(body)["verdict"]["code"]), (200, "GATEWAY_DOWN"))

    def test_lan_in_safe_mode_reads_the_arp_cache_only(self):
        arp = {"192.168.1.1": "AA:BB:CC:00:00:01", "192.168.1.20": "AA:BB:CC:00:00:02",
               "224.0.0.22": "01:00:5E:00:00:16", "192.168.1.255": "FF:FF:FF:FF:FF:FE", "10.9.9.9": "AA:BB:CC:00:00:09"}
        with mock.patch.object(lan_discovery, "default_cidr", lambda: "192.168.1.0/24"), \
                mock.patch.object(lan_discovery, "read_arp", lambda: arp), \
                mock.patch.object(lan_discovery, "get_adapters", lambda: ([],)), \
                mock.patch.object(lan_discovery, "pick_primary", lambda a: {"ipv4": "192.168.1.10", "gateway": "192.168.1.1"}), \
                mock.patch.object(lan_discovery, "sweep", side_effect=AssertionError("no sweep in Safe mode")), \
                mock.patch.object(lan_discovery, "_alive", side_effect=AssertionError("no ping in Safe mode")):
            code, body = self.api("lan")
        self.assertEqual(code, 200)
        res = json.loads(body)
        self.assertEqual([d["ip"] for d in res["devices"]], ["192.168.1.1", "192.168.1.20"])
        self.assertEqual(res["devices"][0]["role"], "Default gateway")
        self.assertIn("Safe mode", res["info"])
        self.assertEqual(res["devices"][0]["hostname"], "")  # no name lookups (NetBIOS/LLMNR traffic) in Safe mode

    def test_lan_in_deep_mode_runs_the_sweep(self):
        self.api("mode?set=deep")
        with mock.patch.object(lan_discovery, "sweep", lambda cidr=None: {"cidr": "x", "devices": [], "note": ""}) as m:
            self.assertEqual(self.api("lan")[0], 200)

    def test_page_is_served_and_has_the_mode_controls(self):
        code, body = http_get(self.port, f"/?t={self.token}")
        self.assertEqual(code, 200)
        for needle in ('id="deep"', 'id="quit"', 'id="banner"'):
            self.assertIn(needle, body)
        self.assertTrue(self.state.page_loaded)


class TestShutdown(ServerCase):
    def test_quit_endpoint_stops_the_server_cleanly(self):
        self.assertEqual(self.api("quit")[0], 200)
        self.thread.join(5)
        self.assertFalse(self.thread.is_alive())
        self.assertIn("Quit", self.state.stop_reason)

    def test_alive_returns_mode(self):
        self.assertEqual(json.loads(self.api("alive")[1])["ok"], True)


class TestIdleShutdown(unittest.TestCase):
    def test_state_logic(self):
        st = server.ServerState("safe", idle_seconds=60, first_page_seconds=600)
        t0 = st.started
        self.assertEqual(st.idle_expired(t0 + 599), "")
        self.assertIn("never opened", st.idle_expired(t0 + 601))
        st.page_loaded = True
        st.last_activity = t0
        self.assertEqual(st.idle_expired(t0 + 59), "")
        self.assertIn("idle", st.idle_expired(t0 + 61))
        st.begin()  # a long probe is still running: not idle
        self.assertEqual(st.idle_expired(t0 + 10_000), "")
        st.end()

    def test_server_stops_after_the_page_goes_quiet(self):
        srv, token = server.create_server(0, idle_seconds=0.4)
        st = srv.state
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        server.start_idle_watch(srv, st, interval=0.05)
        port = srv.server_address[1]
        self.assertEqual(http_get(port, f"/?t={token}")[0], 200)
        t.join(5)
        srv.server_close()
        self.assertFalse(t.is_alive())
        self.assertIn("idle", st.stop_reason)

    def test_heartbeats_keep_it_alive(self):
        srv, token = server.create_server(0, idle_seconds=0.5)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        server.start_idle_watch(srv, srv.state, interval=0.05)
        port = srv.server_address[1]
        http_get(port, f"/?t={token}")
        for _ in range(8):
            time.sleep(0.15)
            self.assertEqual(http_get(port, "/api/alive", {"X-NP-Token": token})[0], 200)
        self.assertTrue(t.is_alive())
        srv.state.stopping.set()
        srv.shutdown()
        srv.server_close()

    def test_server_stops_if_no_page_is_ever_opened(self):
        srv, _ = server.create_server(0, idle_seconds=60, first_page_seconds=0.3)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        server.start_idle_watch(srv, srv.state, interval=0.05)
        t.join(5)
        srv.server_close()
        self.assertFalse(t.is_alive())
        self.assertIn("never opened", srv.state.stop_reason)


class TestCliModes(unittest.TestCase):
    def run_cli(self, argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(argv)
        return rc, buf.getvalue()

    def test_ui_defaults_are_safe_ephemeral_and_auto_stop(self):
        a = cli.build_parser().parse_args(["ui"])
        self.assertEqual((a.port, a.deep, a.safe_mode, a.idle_minutes), (0, False, False, 5))
        self.assertTrue(cli.build_parser().parse_args(["ui", "--deep"]).deep)

    def test_ui_refuses_both_flags(self):
        self.assertEqual(self.run_cli(["ui", "--deep", "--safe-mode"])[0], 2)

    def test_services_cli_is_limited_in_safe_mode(self):
        with mock.patch("netpulse.services.jitter_sleep", lambda: None):
            rc, out = self.run_cli(["services", "127.0.0.1"])
            self.assertEqual(rc, 0)
            self.assertIn("Safe mode", out)
            rc, out = self.run_cli(["services", "127.0.0.1", "--ports", "8080"])
            self.assertEqual(rc, 2)
            self.assertIn("Safe mode checks only", out)
            self.assertEqual(self.run_cli(["services", "127.0.0.1", "--ports", "8080", "--deep"])[0], 0)

    def test_security_scan_nmap_and_other_ports_need_deep(self):
        rc, out = self.run_cli(["security", "--target", "127.0.0.1", "--nmap"])
        self.assertEqual(rc, 2)
        self.assertIn("--deep", out)
        rc, out = self.run_cli(["security", "--target", "127.0.0.1", "--ports", "8080"])
        self.assertEqual(rc, 2)
        self.assertIn("Safe mode checks only", out)

    def test_lan_safe_uses_arp_cache_and_deep_sweeps(self):
        fake = {"cidr": "10.0.0.0/24", "devices": [], "note": "", "info": "Safe mode: ARP cache"}
        with mock.patch.object(lan_discovery, "arp_neighbours", lambda: fake) as a, \
                mock.patch.object(lan_discovery, "sweep", side_effect=AssertionError("no sweep in Safe mode")):
            rc, out = self.run_cli(["lan"])
        self.assertEqual(rc, 0)
        self.assertIn("ARP cache", out)
        with mock.patch.object(lan_discovery, "sweep", lambda cidr=None: {"cidr": "10.0.0.0/24", "devices": [], "note": ""}), \
                mock.patch.object(lan_discovery, "arp_neighbours", side_effect=AssertionError("deep must sweep")):
            self.assertEqual(self.run_cli(["lan", "--deep"])[0], 0)

    def test_full_report_goes_to_the_documents_folder(self):
        with tempfile.TemporaryDirectory() as home, mock.patch.dict(os.environ, {"HOME": home, "USERPROFILE": home}):
            rc, out = self.run_cli(["full", "--simulate", "healthy"])
            folder = os.path.join(home, "Documents", "NetPulse", "reports")
            self.assertTrue(any(f.endswith(".html") for f in os.listdir(folder)))
            self.assertFalse(os.path.exists("netpulse_report.html"))


if __name__ == "__main__":
    unittest.main()


class LauncherAndHardeningTests(unittest.TestCase):
    ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")

    def _read(self, *parts):
        with open(os.path.join(self.ROOT, *parts), encoding="utf-8") as fh:
            return fh.read()

    def test_launcher_uses_absolute_import_and_defaults_to_ui(self):
        src = self._read("src", "netpulse_launcher.py")
        self.assertIn("from netpulse.cli import main", src)
        self.assertIn('["ui"]', src)

    def test_main_defaults_to_ui(self):
        self.assertIn('["ui"]', self._read("src", "netpulse", "__main__.py"))

    def test_build_script_uses_launcher_not_package_main(self):
        s = self._read("build_exe.ps1")
        self.assertIn("netpulse_launcher.py", s)
        self.assertNotIn("netpulse\\__main__.py", s)

    def test_ps1_has_no_add_type_and_checks_language_mode(self):
        s = self._read("src", "netpulse.ps1")
        self.assertNotIn("Add-Type", s)
        self.assertIn("LanguageMode", s)

    def test_ci_does_not_use_execution_policy_bypass(self):
        self.assertNotIn("Bypass", self._read(".github", "workflows", "tests.yml"))

    def test_one_click_build_bat_exists(self):
        s = self._read("Build_NetPulse_EXE.bat")
        self.assertIn("netpulse_launcher.py", s)
        self.assertIn("NetPulse_Portable", s)

    def test_bat_ps1_fallback_uses_process_scope_remotesigned_not_bypass(self):
        s = self._read("Run_NetPulse.bat")
        self.assertIn("-ExecutionPolicy RemoteSigned", s)
        self.assertNotIn("Bypass", s)
        self.assertIn("Unblock-File", s)


class PrimaryAdapterFalsePositiveTests(unittest.TestCase):
    def test_virtual_only_adapters_without_gateway_give_no_primary(self):
        from netpulse.netinfo import make_adapter, pick_primary
        a = [make_adapter("vEthernet (WSL)", "172.20.0.1", "255.255.240.0", None, [], True, None, None),
             make_adapter("docker0", "172.17.0.1", "255.255.0.0", None, [], False, None, None)]
        self.assertIsNone(pick_primary(a))

    def test_real_adapter_without_gateway_is_still_reported(self):
        from netpulse.netinfo import make_adapter, pick_primary
        a = [make_adapter("Ethernet", "192.168.1.25", "255.255.255.0", None, [], False, None, None)]
        self.assertEqual(pick_primary(a)["name"], "Ethernet")

    def test_ps1_primary_selection_rejects_virtual_fallback(self):
        root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "netpulse.ps1")
        with open(root, encoding="utf-8") as fh:
            s = fh.read()
        self.assertIn("-not $_.virtual", s)
        self.assertNotIn("return $adapters[0]", s)


class HealthFalsePositiveTests(unittest.TestCase):
    def _disk(self, pct, free):
        from netpulse.health import health_checks
        info = {"disks": [{"mount": "D:\\", "total_gb": 4000.0, "used_pct": pct, "free_gb": free}]}
        return health_checks(info)[0].status

    def test_big_disk_with_lots_of_free_space_is_good(self):
        self.assertEqual(self._disk(85.0, 600.0), "GOOD")

    def test_small_nearly_full_disk_is_issue(self):
        self.assertEqual(self._disk(95.0, 5.0), "ISSUE")

    def test_linux_triage_skips_internet_when_gateway_down(self):
        from netpulse.security import extra_audits as ea
        from unittest import mock
        with mock.patch.object(ea, "_host_reachable", return_value={"ok": False, "via": "x"}), \
             mock.patch("subprocess.check_output", return_value="default via 10.0.0.1 dev eth0\n"):
            titles = [c["title"] for c in ea.audit_linux_it_triage()]
        self.assertIn("Default Gateway (Router) Unreachable", titles)
        self.assertIn("Internet & DNS checks skipped", titles)
        self.assertFalse(any("External Internet Unreachable" in t for t in titles))

    def test_icmp_blocked_but_tcp_ok_is_not_a_failure(self):
        from netpulse.security import extra_audits as ea
        from unittest import mock
        with mock.patch("subprocess.check_call", side_effect=OSError), mock.patch("time.sleep"), \
             mock.patch("socket.create_connection") as cc:
            cc.return_value.__enter__.return_value = object()
            r = ea._host_reachable("10.0.0.1")
        self.assertTrue(r["ok"])


class PowerShellFalsePositiveRuleTests(unittest.TestCase):
    def setUp(self):
        p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "netpulse.ps1")
        with open(p, encoding="utf-8") as fh:
            self.s = fh.read()

    def test_nxdomain_issue_only_when_public_dns_confirms(self):
        self.assertIn("'DNS_NXDOMAIN_HIJACK' $(if ($conf -eq 'High') { 'ISSUE' } else { 'WARN' })", self.s)

    def test_hosts_blocking_entries_are_info_not_warn(self):
        self.assertIn("DNS_HOSTS_BLOCKS", self.s)

    def test_event_thresholds_ignore_normal_sleep_and_roaming(self):
        for frag in ("$disc.Count -ge 5", "$wdrop.Count -ge 5", "$wfail.Count -ge 2", "$dnsT.Count -ge 10"):
            self.assertIn(frag, self.s)
