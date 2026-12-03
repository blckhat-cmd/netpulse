# Evidence checklist for GitHub and LinkedIn

## Capture (one screenshot each, real machine)
1. Healthy diagnosis (all layers OK, confidence High)
2. **Internet off** (Wi-Fi switched off): `NO_LINK`, and the tool still runs
3. Wrong DNS set on the adapter: `DNS_FAILURE` with the evidence line
4. Wrong static gateway: `BAD_IP_CONFIG`
5. Wrong manual proxy: `PROXY_BROKEN`, then the **Fix** button turning it off, then Diagnose again = healthy
6. The saved report (`reports` folder) opened in the browser
7. The 19-scenario table from `Run_NetPulse.bat -Mode demo`

Put "fault -> NetPulse verdict" pairs side by side in the README. That is the proof.

## Redact before posting (very important)
Screenshots of a work network expose things you must not publish:
* MAC addresses, device hostnames and IPs in the **LAN Devices** tab
* Wi-Fi SSID, computer name (`LAPTOP-...`), ISP hops in traceroute, public IPs
* the `?t=...` token in the browser address bar (harmless after you close NetPulse, but crop it)
* anything from your employer's or a client's network: ask permission first, or use **your home network / a lab VM** for public screenshots

Blur or crop these. The LAN tab is best shown with a lab network or with the MAC/hostname columns hidden.

## LinkedIn post outline
1. The problem: "internet not working" costs support teams time because the cause could be 10 different things.
2. What you built: layered diagnosis + false-positive guards + fixes, runs offline, no install on Windows.
3. One surprising lesson: a real laptop test showed one lost ping raising a false "poor connection", so you added a re-test rule and a regression scenario.
4. Link to the GitHub repo + 2 screenshots (healthy, one fault).
5. Be honest: built with AI assistance, tested on your own network and lab.
