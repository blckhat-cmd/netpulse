# NetPulse: note for IT / Security review

What it is: a local network-troubleshooting tool. Standard library only, no installer, no service, no driver, no downloads, no telemetry.

## What Safe mode (default) does
- Listens on 127.0.0.1 only, on a random free port, with a per-run token. Nothing is reachable from the network. Stops when the page is closed or idle.
- Reads local state: adapters, routes, DNS settings, proxy settings, ARP cache (`arp -a`), Wi-Fi info (`netsh wlan show`), event log, disk/memory/uptime.
- Network probes (small, sequential, 3 attempts with growing timeouts):
  - default gateway: ping, then TCP 53/80/443
  - ping/TCP to 1.1.1.1 and 8.8.8.8, DNS queries to the configured DNS servers and 1.1.1.1
  - HTTP GET to connectivitycheck.gstatic.com and cp.cloudflare.com (generate_204)
  - name lookups: example.com, www.google.com
- Port checks only on 53, 80, 443, 445, 3389, at most 5 at a time, 50-150 ms pause between probes.
- Writes only to `Documents\NetPulse\reports` (or `%TEMP%\NetPulse\reports` if Documents is not writable).

## What needs Deep scan (off by default)
Ping sweep, other ports, DHCP discover, MTU probing, speed test, continuous monitoring, domain controller checks, one-click fixes (fixes also need Administrator).

## What it does not do
No Administrator needed for Safe mode. No `-ExecutionPolicy Bypass`, no `Invoke-Expression`, no encoded commands, no downloaded code. The only registry write is the optional "turn off manual proxy" fix (HKCU), available only in Deep scan with Administrator.

## Launch order (`Run_NetPulse.bat`)
1. `NetPulse.exe` (portable build, no Python needed) 2. `python -m netpulse` 3. `src\netpulse.ps1` (process-scope RemoteSigned policy).

## Allow-listing
Allow-list by file hash. If your policy requires it, sign `NetPulse.exe` and `src\netpulse.ps1` with your code-signing certificate. Environments that enforce AppLocker/WDAC or PowerShell Constrained Language Mode will block the script edition; the signed exe is the supported path there.
