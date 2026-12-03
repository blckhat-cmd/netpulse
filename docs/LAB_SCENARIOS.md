# Lab scenarios: proving the diagnosis on real faults

`Run_NetPulse.bat -Mode demo` (Windows) or `sh run_netpulse.sh demo` (Linux) runs 31 **simulated** checks (Windows; the Linux demo runs 28) and checks the tool's verdict.
Simulation proves the *logic*. This page is for proving it on a **real** network, which is what an interviewer wants to see.

Do this on your own lab/home network only. Take one screenshot of the NetPulse result per row and fill the last column.

| # | Fault to create (Windows 10/11) | Undo it | Expected verdict | Real result / screenshot |
|---|---|---|---|---|
| 1 | Disable the adapter: `ncpa.cpl`, right-click, Disable (or Wi-Fi off) | Enable it again | `NO_LINK` | v3.4.0: `NO_LINK`, High; lists every adapter and its state (Wi-Fi off). Correct. [shot](screenshots/v34_06_no_link_wifi_off.png) |
| 2 | Release DHCP while the router's DHCP is off, or set a static `169.254.10.10 / 255.255.0.0` with no gateway | `ipconfig /renew`, switch back to DHCP | `DHCP_FAILED` (real DHCP fallback) or, for a typed-in static 169.254 address (3.3+), `BAD_IP_CONFIG` | Tested on v3.1.0 with a hand-typed 169.254.10.10: said `DHCP_FAILED` (wrong: DHCP was off). **Fixed in 3.3**: now `BAD_IP_CONFIG`, "DHCP is off". Re-test. [shot](screenshots/02_static_169_254.png) |
| 3 | Set a static IP `192.168.1.50 / 255.255.255.0` with gateway `192.168.5.1` (outside the subnet) | Set "Obtain automatically" | `BAD_IP_CONFIG` | v3.1.0: `BAD_IP_CONFIG`, High, "No default gateway is configured" (Windows dropped the out-of-subnet gateway). Correct. [shot](screenshots/03_bad_ip_config.png) |
| 4 | Set a static IP in the right subnet but gateway to an unused address, e.g. `.250` | Restore DHCP | `GATEWAY_DOWN` | v3.1.0: `GATEWAY_DOWN`, High; ping, TCP 443/80/53 and ARP all failed; later layers SKIPPED. Correct. [shot](screenshots/04_gateway_down.png) |
| 5 | Router OK but WAN down: unplug the modem's WAN/ISP cable (keep the router on) | Re-plug | `NO_INTERNET` | v3.4.0, phone hotspot with mobile data off (router answers, no internet): `NO_INTERNET`, High, "tested 3 times". Correct. [shot](screenshots/v34_05_no_internet_wan_down.png) |
| 6 | Set the adapter's DNS to an unused LAN address, e.g. `192.168.1.250` | Restore DNS | `DNS_FAILURE` | v3.1.0: `DNS_FAILURE`, High; names the dead server 192.168.1.250 and that public DNS 1.1.1.1 answers; `nslookup` times out. Correct. [shot](screenshots/06_dns_failure.png), [nslookup](screenshots/06a_dns_nslookup_timeout.png) |
| 7 | Admin PowerShell: `New-NetFirewallRule -DisplayName "NP-test" -Direction Outbound -Protocol TCP -RemotePort 80,443 -Action Block` | `Remove-NetFirewallRule -DisplayName "NP-test"` | `WEB_BLOCKED` | v3.1.0: `WEB_BLOCKED`, **Medium** (error 10013 seen; 3.2+ should say High and name rule `NP-test`). Re-test on 3.3. [shot](screenshots/07_web_blocked.png), [rule](screenshots/07a_np_test_rule.png) |
| 8 | Connect to a guest Wi-Fi/hotspot with a sign-in page (or a phone hotspot with a portal) | Disconnect | `CAPTIVE_PORTAL` | |
| 9 | Move far from the router / use a weak 2.4 GHz spot (real packet loss) | Move back | `DEGRADED` | |
| 10 | Settings > Network & internet > Proxy > manual proxy `10.255.255.1:8080` | Turn the proxy off (or use the Fix button) | `PROXY_BROKEN` | v3.1.0: `PROXY_BROKEN`, High; "Turn off the manual proxy" button offered. Correct. [shot](screenshots/10_proxy_broken.png) |
| 11 | Turn off "Set time automatically" and set the clock 3 hours wrong | Turn it back on, Sync now | `CLOCK_SKEW` | v3.1.0: `CLOCK_SKEW`, High, about 180 min off. Correct. [shot](screenshots/11_clock_skew.png) |
| 12 | Set a static IP equal to another device's IP (lab only) | Restore DHCP | `IP_CONFLICT` | |

### Must NOT raise a fault (false-positive checks, also valuable for the report)
| # | Situation | Expected |
|---|---|---|
| A | Normal home Wi-Fi with 0% loss but some jitter | `HEALTHY` with a note, never "poor" |
| B | A network where the router/firewall blocks ping | `HEALTHY`; quality says "ping is blocked" |
| C | A working network, run Diagnose 5 times | the same `HEALTHY` result every time |

Notes
* Row 1 on Wi-Fi may be reported as `NO_LINK` because no adapter has an IP address; this is by design.
* Some routers drop ICMP. NetPulse retries over TCP before declaring the gateway down; mention this in the README if your results show it.
* Run each scenario with `Run_NetPulse.bat`, open the first tab (Fix "No Internet"), choose the real network and click Diagnose. Note any difference from the expected verdict and tell me; I will fix it.


## 3.2 additions: test on a real Windows PC (run as administrator)

**Fix 5: local firewall rule found and removable.** Create a *temporary* block rule, run the diagnosis, then remove it with the button (or by hand):
```
New-NetFirewallRule -DisplayName "NP-test" -Direction Outbound -Action Block -Protocol TCP -RemotePort 80,443
powershell -File src\netpulse.ps1 -Mode diagnose        # expect WEB_BLOCKED, High, "Blocked by local rule: 'NP-test'"
Remove-NetFirewallRule -DisplayName "NP-test"            # or use the "Remove NetPulse test rule" button in the web page
```
A rule delivered by Group Policy must be reported as `Blocked by policy rule: ...` and have **no** remove button.

**Fix 4: proxy-only network.** On a network that only allows web through a proxy, expect `HEALTHY - direct internet blocked, web works through proxy`.
**Fix 3:** a wrong clock (change the time by 3 hours) should give CLOCK_SKEW with `both agree`.

| Tool | How to try | Expected |
|---|---|---|
| Event log | `-Mode events -Hours 24` | counts match Event Viewer (Network profile 10001, WLAN 8003, Tcpip 4199) |
| Monitor | `-Mode monitor -Duration 60`, unplug the cable for 10 s | MON_GATEWAY_OUTAGE with start/end times |
| MTU | `-Mode mtu` | 1500 on Ethernet; 1492 behind PPPoE |
| DNS integrity | `-Mode dnscheck` | DNS_OK on a normal network |
| Firewall finder | `-Mode firewall -Target 10.0.0.5 -TargetPort 445` | rule name or FW_NO_BLOCK |
| Rogue DHCP | `-Mode dhcp` | one server = DHCP_OK; a second router on the LAN = DHCP_MULTIPLE |
| VPN / AD | `-Mode vpn`, `-Mode ad` | VPN_NONE / AD_NOT_JOINED on a home PC |
| Speed / Bundle | `-Mode speed`, `-Mode bundle` | numbers / a zip in `reports\` |

### More real results (v3.4.0, Windows 11 PC)
* **Safe / Deep scan:** Safe mode is the default and the Speed test tab shows "(Deep)" and is locked. [Safe](screenshots/v34_01_safe_mode.png), [Deep on](screenshots/v34_02_deep_scan_on.png).
* **VPN:** `VPN_ACTIVE` and `VPN_FULL_TUNNEL` (the default route goes through the VPN adapter). [shot](screenshots/v34_08_vpn_full_tunnel.png)
* **Monitor, no false alarm:** one target lost 1 of 35 samples (2.9%); `MON_STABLE`, no outage raised because 2 failures in a row are needed. [shot](screenshots/v34_07_monitor_no_false_alarm.png)
* **Speed test (through the VPN, and it says so):** VPN off 26.6 / 32.6 Mbps, VPN on 16 / 19.5 Mbps. [off](screenshots/v34_03_speed_vpn_off.png), [on](screenshots/v34_04_speed_vpn_on.png)
* **Ping on VPN:** latency is higher through the VPN, rated Fair, not reported as a fault. [shot](screenshots/v34_09_ping_vpn_on.png)

Screenshots are cropped to the NetPulse window: browser bar, computer name, Wi-Fi names, ticket text and personal data are removed.

### Kali Linux run (v3.4.0, real Kali machine on Wi-Fi)
* **Demo:** `sh run_netpulse.sh demo` ran 28 simulated scenarios. All 28 verdicts matched the expected result, including the 11 "must NOT raise a fault" cases and the full-tunnel VPN case.
* **Live diagnose:** `sh run_netpulse.sh diagnose` on a real Wi-Fi connection: all 9 layers `[OK]`, `HEALTHY` (High), router 18.3 ms avg, 0% loss. Correct. [shot](screenshots/kali_demo_and_diagnose.png)
