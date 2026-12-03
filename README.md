# NetPulse: Network & IT Support Toolkit

[![tests](https://github.com/blckhat-cmd/netpulse/actions/workflows/tests.yml/badge.svg)](https://github.com/blckhat-cmd/netpulse/actions/workflows/tests.yml)

One-click troubleshooting for what an IT support / network technician sees every day.
**Windows: nothing to install** (uses the PowerShell built into Windows 10/11). **Kali / Linux: uses python3** (already installed). 

> "The internet is not working" -> NetPulse checks the network layer by layer, finds the **first** failing layer,
> explains it in plain language, gives the fix steps and a helpdesk ticket.

## Screenshots (real Windows 11 PC, v3.4.0)

| | |
|---|---|
| <img src="docs/screenshots/v34_01_safe_mode.png" width="420"><br>**Safe mode by default**: read-only, Deep tools locked | <img src="docs/screenshots/v34_02_deep_scan_on.png" width="420"><br>**Deep scan is opt-in**, with a warning |
| <img src="docs/screenshots/v34_05_no_internet_wan_down.png" width="420"><br>**Router fine, internet down** (WAN/ISP), tested 3 times | <img src="docs/screenshots/v34_06_no_link_wifi_off.png" width="420"><br>**Wi-Fi off**: names the cause, lists every adapter |
| <img src="docs/screenshots/v34_07_monitor_no_false_alarm.png" width="420"><br>**No false alarm**: 1 lost sample is not an outage | <img src="docs/screenshots/v34_08_vpn_full_tunnel.png" width="420"><br>**VPN-aware**: detects a full tunnel |

More real results: [docs/LAB_SCENARIOS.md](docs/LAB_SCENARIOS.md). Screenshots are cropped to the NetPulse window; computer name, Wi-Fi names and personal data are removed.

## Run it
| OS | How |
|---|---|
| **Windows 10/11** | double-click **`Run_NetPulse.bat`**. A console window opens and your browser shows NetPulse. Keep the console open while you use it |
| **Kali / Linux** | `sh run_netpulse.sh` |

If the browser does not open, copy the `http://127.0.0.1:8765/?t=...` link from the console window.
Port busy? Windows: `Run_NetPulse.bat -Port 8800`. Linux: `sh run_netpulse.sh ui --port 8800`.
The interface listens on this computer only and needs a random per-run token.

## Built for a client's PC: no false alarms, works with no internet
* **Runs fully offline.** Every check is local (adapter, IP, gateway, DNS server queries, ARP). Diagnosing a PC that has *no* internet is the main use case.
* **No false positives by design.** The tool re-tests before blaming, and recognises networks that look broken but are not:

| Looks like a fault, but is fine | What NetPulse does |
|---|---|
| One-off packet / DNS / HTTP drop | Every failing test is repeated before it counts |
| Firewall blocks ping (ICMP) | Falls back to TCP; says "ping is blocked", never reports packet loss |
| Router ignores ping and TCP | Checks the ARP/neighbour table; the router is alive |
| Office where web works only through a proxy | Tests through the system proxy: healthy |
| Normal Wi-Fi jitter (e.g. 38 ms avg, 30 ms jitter, 0% loss) | A note, not a fault. Only real loss or very high latency is "degraded" |
| One blocked test site / test domain | Two DNS domains and two web URLs must both fail |

* **Honest results:** every verdict shows a **confidence** (High / Medium) and the **evidence** (what was measured). Medium means "likely, verify".
* **31 checks in the Windows demo** (19 healthy/fault scenarios + 11 "must NOT raise a fault" + 1 button guard; the Linux demo runs 28) (one of the "must NOT" cases comes from a real laptop test: a single lost ping). Run it with `Run_NetPulse.bat -Mode demo`; the Linux unit tests also *remove* each guard and check that the false alarm comes back, proving the guards are what keeps it quiet.

## What it does
| Tab / feature | Answers |
|---|---|
| **Fix "No Internet"** | Adapter -> IP/DHCP -> gateway config -> router reachable -> internet by IP -> DNS -> web/captive portal -> quality. Root cause, fix steps, who to escalate to, plus a paste-ready **helpdesk ticket** |
| Ping & Quality | Loss, min/avg/max, jitter, rating |
| Traceroute | Hops, where latency jumps, and a **double-NAT** warning (hop times are approximate, +/- a few ms on Windows) |
| LAN Devices | IP, MAC, hostname, vendor hint (ping sweep + ARP). For full vendor names save the IEEE list https://standards-oui.ieee.org/oui/oui.csv as `src/data/oui.csv` |
| Subnet / VLSM | Network, mask, wildcard, broadcast, host range; aligned VLSM plan |
| Wi-Fi | Signal, channel, crowded-channel advice |
| Printer / Server | Port state: open / refused (host up) / filtered (dropped) with meaning |
| PC Health | Disk, RAM, uptime, pending restart |
| Full Report | Everything in one printable HTML |
| **Event Log History** *(Windows)* | Last 6 h - 7 days: IP conflicts, network disconnects, Wi-Fi drops/failures, DNS timeouts, other network errors, as a short timeline |
| **Monitor** *(Windows)* | Samples gateway, internet, DNS and web every 2 s; reports outages (2+ failures in a row), not single lost packets. Console: `-Mode monitor -Duration 600` |
| **MTU** *(Windows)* | Largest packet that passes without fragmentation (DF ping search); tells PPPoE/VPN overhead from a real MTU black hole |
| **DNS Integrity** *(Windows)* | NXDOMAIN hijack, wrong answers for well-known names, hosts-file overrides; compares with public DNS before saying High |
| **Firewall Finder** *(Windows)* | For `host:port`: which outbound rule blocks it, local or policy, and whether NetPulse may remove it (never for policy rules) |
| **Rogue DHCP** *(Windows)* | One DHCP discover broadcast (no lease taken); lists every server that answers, flags unknown ones |
| **VPN** *(Windows)* | Windows VPN profiles and VPN adapters, full vs split tunnel, small MTU. Information only, never a fault by itself |
| **Active Directory** *(Windows)* | Domain controller lookup (DNS SRV), AD ports, Kerberos time skew, secure channel. Read-only |
| **Speed Test** *(Windows)* | Download/upload to speed.cloudflare.com, through the system proxy. Only warns if you give an expected speed |
| **Support Bundle** *(Windows)* | One zip: diagnosis, report, ticket, event log, MTU, DNS, firewall, VPN, AD, ipconfig/route/arp. Read-only data, no passwords |

Every extra tool returns the same shape: `Code, Confidence, Evidence, Advice, EscalateTo`. Console: `-Mode events|mtu|dnscheck|firewall|dhcp|vpn|ad|speed|monitor|bundle`
(e.g. `-Mode firewall -Target 10.0.0.5 -TargetPort 445`).

### Accuracy upgrades (v3.4.0 — both Windows PowerShell and Python editions)
* **3 tries with growing timeouts** (x1, x1.75, x3; HTTP x1, x1.5, x2.2), and 1.5x longer behind a proxy, PAC/WPAD or VPN. A failure counts only when all three agree.
* **VPN / proxy / split tunnel:** detected from adapter names and the route table (read-only). A VPN or PAC script lowers the confidence of "no internet / DNS / web" verdicts to Medium and says why. The router test always goes to the real router, never the VPN gateway.
* **Raw evidence on every warning:** each failed check shows every probe (try number, command, raw result, milliseconds). The full log is in the page, the helpdesk ticket and the HTML report.
* **TLS inspection is not a "man in the middle":** a certificate this PC accepts that was re-signed by a company CA (Fortinet, Zscaler, Palo Alto, an internal CA...) is reported as information. A certificate the PC rejects is `UNTRUSTED_ISSUER` (Medium, with the issuer and the likely cause), never CRITICAL; only expired, wrong-name or not-yet-valid certificates are. NetPulse cannot prove a company root is legitimate: it names the issuer and says to verify with IT.
* **Safe-mode port checks:** only ports 53, 80, 443, 445 and 3389, at most 5 threads, a random 50-150 ms pause before every connect, connect only (no banner, no HTTP request). Other ports, nmap and the LAN ping sweep need Deep scan (`--deep`).

### Safe mode and Deep scan (v3.4.0 — both Windows PowerShell and Python editions)
* **Safe mode is the default.** Read-only checks of this computer plus the few probes a normal "is my internet working?" test needs. The LAN list is read from the ARP cache only (nothing is sent, no name lookups). One-click fixes are hidden.
* **Deep scan is opt-in** (toggle at the top right of the page, or `--deep` on the command line): ping sweep, service/port checks, security scan, speed, MTU, monitor, DHCP and domain checks. One-click fixes additionally need administrator rights; without them the page says `[SKIPPED - Requires Admin]`.
* The lock is enforced by the server (HTTP 403 `NP_DEEP_REQUIRED`), not only by the page.
* The web server binds `127.0.0.1` on a random free port (no firewall prompt), needs the per-run token, stops by itself a few minutes after the tab is closed (`--idle-minutes`, 0 = never) and has a Quit button.
* Reports are written to `Documents\NetPulse\reports` (or `%TEMP%\NetPulse\reports`), never next to the program.

### What changed in 3.3 (found by real-PC lab runs)
0. **Traceroute: one slow router is not a slow path.** On a real trace hop 7 answered in 65 ms while hops 8-13 answered in 8-25 ms (a router de-prioritising its own ICMP replies). The "latency jumps" warning is now only raised when the delay persists in the later hops or on the last hop.
1. **Typed-in 169.254.x.x is not a DHCP failure.** If DHCP is switched off on the adapter, a 169.254 address is a manual setting: `BAD_IP_CONFIG` (High), "DHCP is off". Only a DHCP adapter that fell back to APIPA is `DHCP_FAILED`. Scenario `static_apipa`.
2. **Two new whitelisted fixes (Windows, administrator, confirm, old values shown):** *Reset DNS to automatic* (DNS failure on a DHCP PC; the DNS cache flush alone does not remove a wrongly typed DNS server) and *Switch to automatic IP / DHCP* (static IP with a wrong gateway or a dead gateway). The adapter is looked up again on the PC; nothing from the web page chooses it.

### What changed in 3.2 (accuracy fixes)
1. **BAD_IP_CONFIG** has two exact messages: `No default gateway is set.` and `Default gateway <gw> is not in this subnet (<ip>/<mask>).` A DHCP PC without a gateway is only *Medium* (it can be an isolated LAN).
2. **WEB_BLOCKED** becomes *High* when Windows itself refuses the connection (socket error 10013 / "forbidden by its access permissions", detected by error code too, so it also works on non-English Windows) and adds `escalate to: this PC's firewall/antivirus`.
3. **CLOCK_SKEW** needs two readings: the first from the web test, the second a fresh no-cache request. Both must be skewed, with the same sign, within 120 s of each other. One cached reading never raises it.
4. **Proxy-only networks:** if the test IPs are blocked but web works through the proxy, the result is `HEALTHY - direct internet blocked, web works through proxy`. If the IPs are filtered but direct web works, it is also HEALTHY. Only when web fails too is it NO_INTERNET (High without a proxy, Medium with a dead proxy).
5. **Firewall finder:** on a local block, `Get-NetFirewallRule` names the outbound rule (`Blocked by local rule: 'NAME'`). NetPulse never bypasses anything: the only thing it can remove is its own local test rule whose name starts with `NP-test`; a policy (GPO/MDM) rule is reported and never touched, even if it is named `NP-test`.

Faults it recognises: no link (and which adapters are down), DHCP failure (169.254.x.x), IP address conflict, wrong static
gateway/mask, router down, ISP/WAN down, DNS failure, broken proxy, web blocked (firewall/filter), captive portal,
wrong computer clock (breaks HTTPS), poor connection (real packet loss / latency). Each comes with plain-language
fix steps and who to escalate to.

**One-click fixes (Windows):** flush DNS, renew IP address, reset DNS to automatic, switch a static IP to DHCP (these need administrator), turn off a broken manual proxy. Only these whitelisted actions exist, each asks for confirmation, and none run in simulated mode.

**Reports:** "Full Report" opens a printable report (Ctrl+P -> Save as PDF). "Save report" writes it to the `reports` folder
named with the computer name and time, ready to attach to a ticket or hand to a client. See `docs/sample_report_simulated.html`.
Try them without breaking your network: pick a "Simulate" scenario in the first tab, or run the demo:
* Windows: `Run_NetPulse.bat -Mode demo`
* Linux: `sh run_netpulse.sh demo`

**Accuracy check on a real network:** `Run_NetPulse.bat -Mode soak -Count 20 -Interval 10` repeats the real diagnosis and counts verdicts (all must be HEALTHY on a good network). Full plan: `docs/TEST_PLAN.md`.

Linux extras: `sh run_netpulse.sh diagnose | ping HOST | trace HOST | lan | subnet 10.0.0.0/24 --vlsm A=50,B=20 | wifi | services HOST | health | full | security --target HOST`.

## Project layout
```
Run_NetPulse.bat      Windows smart fallback launcher (NetPulse.exe -> Python -> PowerShell)
build_exe.ps1         Build script for standalone NetPulse.exe (PyInstaller --onedir / Nuitka)
run_netpulse.sh       Kali/Linux launcher
src/netpulse.ps1      Windows edition (PowerShell 5.1+, single file, engine + local web server)
src/netpulse/         Linux edition (Python 3.8+, standard library only)
src/ui.html           the web page, shared by both editions
src/legacy/           v2 PowerShell security scanner (kept for reference)
reports/              saved reports (created on first use)
tests/  docs/         unit tests, lab scenarios, interview notes
```
Both editions implement the same engine and wording; the demo scenarios give identical verdicts.

## Design choices
* **Root cause, not a wall of errors.** After the first failing layer, dependent layers show `SKIPPED`.
* **ICMP blocked != host down.** Reachability tries ping, then TCP; a *refused* connection still proves the host is up.
* **DNS is tested directly** (raw UDP query to each configured server), separate from the OS resolver.
* **Safe by design:** validated host input (no option/command injection), localhost-only server, token + Host check, all network-supplied text HTML-escaped.
* **Missing tools never crash it** (no `ping`, `traceroute`, `netsh`): explicit "not available".

## Tests
```
python -m unittest discover -s tests -v          # Linux edition: 155 tests
powershell -File src/netpulse.ps1 -Mode demo     # Windows edition: 31 scenario checks + 30 logic self-tests (exit code 1 on any failure)
```
GitHub Actions (`.github/workflows/tests.yml`) runs both: the Windows job runs on Windows PowerShell 5.1.

## Known limitations
* The new Windows-only tools (events, monitor, MTU, DNS integrity, firewall finder, rogue DHCP, VPN, AD, speed test, bundle) are not in the Linux edition. Their decision logic is covered by `-Mode demo` self-tests; the probes themselves need a real Windows PC: run the demo first, then each tool once and note the result in `docs/LAB_SCENARIOS.md`.
* Rogue DHCP is best-effort: Windows Firewall or the DHCP Client service can hide replies, so *no offers* means **inconclusive**, never "safe".
* Fault logic is verified with simulated faults. Real-hardware results are what `docs/LAB_SCENARIOS.md` is for; fill it in with your own screenshots.
* `netsh wlan` parsing expects an English Windows UI. On newer Windows 11, listing nearby Wi-Fi networks may need Location services turned on.
* IPv4 only. Linux: no one-click fixes, DHCP status shows "unknown", no real IP-conflict detection; `traceroute` must be installed.
* A verdict with **Medium** confidence is a strong hint, not proof; check the evidence before acting.
* MAC vendor lookup is tiny by default (a few certain prefixes + randomised-MAC detection) until you add `src/data/oui.csv`.
* Wi-Fi nearby-network list needs Windows Location services on; the tool tells you when it is empty.
* Scan only networks you own or are authorised to test.
