# Test plan: how to check accuracy and false alarms on real networks

Run everything on **your own** PCs/networks. Admin PowerShell: `cd` to the NetPulse folder, then `.\Run_NetPulse.bat ...`.
No test can prove "zero false positives" for every network in the world. This plan gives evidence for the cases that matter and tells you what you can honestly claim.

## A. False-alarm test: network is fine, NetPulse must say HEALTHY
`.\Run_NetPulse.bat -Mode soak -Count 20 -Interval 10` repeats the real diagnosis 20 times and counts the verdicts (exit code 0 = every run HEALTHY).
Run it on each network you have, at different times (busy and quiet):

| # | Network (you know it works) | Runs | HEALTHY | Anything else (copy the message) |
|---|---|---|---|---|
| A1 | Home Wi-Fi | 20 | | |
| A2 | Office Wi-Fi (company network, double NAT is only a note) | 20 | | |
| A3 | Phone hotspot | 20 | | |
| A4 | Wired / other PC, if you have one | 20 | | |

Any run that is not HEALTHY: do not hide it. Check the evidence; if the network really was fine, it is a bug: send the evidence to fix it.

## B. Guard tests on a real PC (network fine, something looks odd)
| # | Create | Expected | Undo |
|---|---|---|---|
| B1 | Block ICMP: `New-NetFirewallRule -DisplayName "NP-test-icmp" -Direction Outbound -Protocol ICMPv4 -Action Block` then Diagnose | `HEALTHY`, quality says ping is blocked (TCP/ARP fallback), never packet loss | `Remove-NetFirewallRule -DisplayName "NP-test-icmp"` |
| B2 | Diagnose 10 times in a row on a working network (`-Mode soak -Count 10`) | the same HEALTHY every time | none |
| B3 | Run Diagnose while a big download is running (jitter/latency up) | `HEALTHY` with a quality note, or `DEGRADED` only for real loss | stop the download |

## C. Real faults: NetPulse must name the right cause
| # | Create | Expected | Undo |
|---|---|---|---|
| C1 | Disable the adapter (`ncpa.cpl`) | `NO_LINK` | Enable |
| C2 | Hand-typed `169.254.10.10 / 255.255.0.0`, no gateway, DHCP off | `BAD_IP_CONFIG`, "DHCP is off" (3.3) | Obtain automatically |
| C3 | Static IP, gateway not in the subnet | `BAD_IP_CONFIG` | Obtain automatically |
| C4 | Static IP, gateway = unused address (`.250`) | `GATEWAY_DOWN`; button *Switch to automatic IP* works | button |
| C5 | Connect to a phone hotspot with **mobile data off** | `NO_INTERNET` (router/phone answers, no internet) | data on |
| C6 | DNS = unused LAN address on a DHCP PC | `DNS_FAILURE`; button *Reset DNS to automatic* works | button |
| C7 | `New-NetFirewallRule -DisplayName "NP-test" -Direction Outbound -Protocol TCP -RemotePort 80,443 -Action Block` | `WEB_BLOCKED`, **High**, names rule `NP-test`; remove button works | button |
| C8 | Manual proxy `10.255.255.1:8080` | `PROXY_BROKEN`; button works | button |
| C9 | Clock 3 hours wrong | `CLOCK_SKEW` | sync time |
| C10 | Guest Wi-Fi with sign-in page (if you can) | `CAPTIVE_PORTAL` | disconnect |
| C11 | Far from the router, weak signal (if you can) | `DEGRADED` only with real loss | move back |
| C12 | Static IP equal to another device (lab only) | `IP_CONFLICT` | DHCP |

Fill the real result and a screenshot in `docs/LAB_SCENARIOS.md`.

## D. Windows tools: run each once, compare with the real source
| Tool | Command | Compare with |
|---|---|---|
| Events | `-Mode events -Hours 24` | Event Viewer counts |
| MTU | `-Mode mtu` | `ping -f -l 1472 1.1.1.1` (1500 on Ethernet) |
| DNS check | `-Mode dnscheck` | `DNS_OK` on a normal network |
| Rogue DHCP | `-Mode dhcp` | `ipconfig /all` (DHCP server address) |
| VPN | `-Mode vpn` | Settings > VPN |
| AD | `-Mode ad` | `AD_NOT_JOINED` on a home PC |
| Speed | `-Mode speed` | a browser speed test (same ballpark) |
| Bundle | `-Mode bundle` | open the zip, no passwords inside |

## E. What you can honestly claim afterwards
* All of A is HEALTHY and B1-B3 pass: "no false alarms in N runs on M networks" (state N and M).
* C rows that you really ran: "verified on a real Windows PC for these faults" (list them).
* Never claim: "zero false positives", "all features tested" (unless D is done too).
* Every false alarm found and fixed during testing is a point in your favour: write it down (this project already has two).

## F. Windows v3.4 Enterprise & Mode Checklist
1. **Default Safe Mode launch:** Double-click `Run_NetPulse.bat` (or run `NetPulse.exe`). Confirm the top banner shows Safe mode, active tools (`mtu`, `monitor`, `speed`, `dhcp`, `ad`) show `(Deep)`, and one-click fixes are hidden.
2. **Self-tests & Demo:** Run `powershell -File src\netpulse.ps1 -Mode selftest` and `-Mode demo` on a Windows PC; verify all 31 scenarios and 30 logic self-tests pass.
3. **VPN / Proxy / Corporate TLS:** Connect to a corporate VPN or Zscaler/FortiGate proxy and run Diagnose; confirm the `Environment:` line appears, timeouts adapt automatically, and trusted corporate inspection roots are reported as informational (not MITM).
4. **Standalone EXE build:** Run `.\build_exe.ps1 -Builder pyinstaller` on a build PC, copy `dist\NetPulse\` to a clean Windows machine without Python, and verify `Run_NetPulse.bat` launches `NetPulse.exe` seamlessly.
