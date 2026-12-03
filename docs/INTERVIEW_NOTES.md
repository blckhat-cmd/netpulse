# Interview notes: be able to explain every part

**Why build this?** IT support spends its day on "internet not working". I automated the order a good technician follows
(cable -> IP -> gateway -> internet -> DNS -> web) so the first failing layer is the answer.

**Walk me through the diagnosis.**
1. Adapter has an IPv4? No -> link problem. 2. `169.254.x.x` = APIPA = DHCP server never answered.
3. Gateway must be inside IP/mask (catches wrong static configs before any ping). 4. Ping gateway: LAN ok?
5. Ping 1.1.1.1 / 8.8.8.8 by **IP**: if they work, the WAN is fine. 6. Resolve a name: fails here = DNS only.
7. HTTP test to a `generate_204` URL: 204 = clean, redirect/200 = captive portal, failure = firewall/proxy. 8. Loss/jitter.

**Why ping an IP before testing DNS?** It separates "no internet" from "DNS broken". Same symptom for the user, different fix.

**Connection refused vs timeout?** Refused = host is up, nothing listening. Timeout = firewall dropping or host offline.

**What is APIPA?** 169.254.0.0/16 self-assigned address when DHCP fails.

**Subnet/VLSM:** sort requirements largest first, host bits = ceil(log2(hosts+2)), align each block to its own size.

**Jitter?** Mean absolute difference between consecutive ping times; matters for voice/video.

**Why not just Nmap?** NetPulse is not a scanner replacement. It answers support questions (what is broken, how to fix, who to call).

**Why two editions?** IT support PCs rarely have Python, so Windows runs on built-in PowerShell (no install); Kali/Linux runs the Python edition. Same checks and the same web page.

**How did you test it?** Unit tests plus simulated faults for each verdict, CI on Linux and Windows PowerShell 5.1; then I reproduced the faults on a real lab (`docs/LAB_SCENARIOS.md`).
(Only say this after you really did the lab.)

**Did you use AI?** Be honest: "I used AI to speed up the coding, designed the diagnosis flow around real support scenarios,
tested it, and I can explain each module." Then be able to.

**How do you avoid false positives?** Re-test before blaming, ICMP blocked is not "down" (TCP and ARP fallback), proxy-aware web test,
two DNS domains / two web URLs, jitter alone is only a note, and every result shows confidence plus evidence. Unit tests remove each guard
and check that the false alarm returns.

**What if the PC has no internet at all?** That is the main case: all checks are local (adapter, DHCP/APIPA, gateway, ARP, direct DNS-server query).
It works offline and tells you which layer failed.

**What do the one-click fixes do?** Three whitelisted actions (flush DNS, renew DHCP, turn off a manual proxy), each with a confirmation,
and none in simulated mode. They only run through a token-protected localhost API.
