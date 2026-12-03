<#
 NetPulse - Network & IT Support Toolkit (Windows edition)
 Runs on the PowerShell that is built into Windows 10/11 (5.1). Nothing to install.

   Run_NetPulse.bat                        -> web interface (double-click)
   powershell -File netpulse.ps1 -Mode diagnose [-Simulate dns_down]
   powershell -File netpulse.ps1 -Mode demo

 Same checks, wording and web page (ui.html) as the Linux/Kali edition (python3 -m netpulse).
#>
param(
    [ValidateSet('ui', 'diagnose', 'soak', 'demo', 'monitor', 'events', 'mtu', 'dnscheck', 'firewall', 'dhcp', 'vpn', 'ad', 'speed', 'bundle', 'selftest')][string]$Mode = 'ui',
    [string]$Simulate = '',
    [int]$Port = 0,
    [switch]$Deep,
    [switch]$SafeMode,
    [double]$IdleMinutes = 5,
    [switch]$NoBrowser,
    [string]$Target = '',
    [int]$TargetPort = 443,
    [int]$Duration = 60,
    [int]$Interval = 2,
    [int]$Count = 10,
    [string]$Expect = 'HEALTHY',
    [int]$Hours = 24,
    [double]$ExpectedMbps = 0,
    [switch]$IncludeDhcp,
    [switch]$IncludeSpeed
)

if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    Write-Host "NetPulse cannot run here: PowerShell is in $($ExecutionContext.SessionState.LanguageMode) mode (set by AppLocker/WDAC). Use NetPulse.exe or 'python -m netpulse', or ask IT to allowlist NetPulse." -ForegroundColor Yellow
    exit 3
}

$script:Version = '3.4.0'
$script:ScanMode = if ($Deep) { 'deep' } else { 'safe' }
$script:DeepOnlyTools = @('mtu', 'monitor', 'speed', 'dhcp', 'ad')
$script:SafePorts = @(53, 80, 443, 445, 3389)
$script:BaseScale = 1.0
$script:TimeoutScale = 1.0
$script:CurrentAttempt = 1
$script:CurrentLayer = ''
$script:ProbeLog = New-Object System.Collections.ArrayList
try { [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12 } catch { }
$script:SimFault = ''
$script:Root = $PSScriptRoot
if (-not $script:Root) { $script:Root = Split-Path -Parent $MyInvocation.MyCommand.Path }

# ------------------------------------------------------------------ catalogs
# name = @(description, expected code, expected confidence ('' = any), text the result must contain ('' = any))
$script:Faults = [ordered]@{
    healthy          = @('Everything works', 'HEALTHY', '', '')
    adapter_down     = @('Cable unplugged / Wi-Fi turned off', 'NO_LINK', '', '')
    dhcp_failed      = @('DHCP server not answering (169.254.x.x)', 'DHCP_FAILED', '', '')
    ip_conflict      = @('Duplicate IP address on the LAN', 'IP_CONFLICT', '', '')
    wrong_gateway    = @('Static IP with a gateway outside the subnet', 'BAD_IP_CONFIG', 'High', 'Default gateway 192.168.0.1 is not in this subnet (192.168.1.25/255.255.255.0).')
    no_gateway       = @('Static IP with NO default gateway', 'BAD_IP_CONFIG', 'High', 'No default gateway is set.')
    static_apipa     = @('Fixed 169.254.x.x address typed in by hand (DHCP off)', 'BAD_IP_CONFIG', 'High', 'DHCP is off')
    gateway_down     = @('Router powered off / unreachable', 'GATEWAY_DOWN', '', '')
    no_internet      = @('Router OK, ISP/WAN link down', 'NO_INTERNET', 'High', '')
    dns_down         = @('DNS server not answering', 'DNS_FAILURE', '', '')
    proxy_broken     = @('Wrong proxy configured (direct access works)', 'PROXY_BROKEN', '', '')
    web_blocked      = @('Firewall/proxy blocks web traffic', 'WEB_BLOCKED', 'Medium', '')
    local_fw_block   = @('This PC''s own firewall/antivirus blocks web (WSAEACCES)', 'WEB_BLOCKED', 'High', 'escalate to: this PC''s firewall/antivirus')
    np_test_rule     = @('Web blocked by the temporary local test rule NP-test', 'WEB_BLOCKED', 'High', 'Blocked by local rule: ''NP-test''')
    policy_rule      = @('Web blocked by a policy-enforced (GPO) rule: reported, never removed', 'WEB_BLOCKED', 'High', 'Blocked by policy rule: ''Corp-Block-Web''')
    captive_portal   = @('Guest Wi-Fi sign-in page', 'CAPTIVE_PORTAL', '', '')
    clock_skew       = @('Computer clock is 3 hours wrong (two readings agree)', 'CLOCK_SKEW', '', 'both agree')
    weak_wifi        = @('Weak Wi-Fi: heavy packet loss', 'DEGRADED', '', '')
    icmp_blocked     = @('NO FAULT: ping blocked by firewalls, network fine', 'HEALTHY', '', '')
    gateway_filtered = @('NO FAULT: router ignores ping/TCP but forwards traffic', 'HEALTHY', '', '')
    corporate_proxy  = @('NO FAULT: office network, web only works via proxy', 'HEALTHY', '', '')
    proxy_only       = @('NO FAULT: direct internet blocked, web works only through proxy', 'HEALTHY', 'High', 'HEALTHY - direct internet blocked, web works through proxy')
    flaky_once       = @('NO FAULT: one-off packet/DNS/HTTP drops', 'HEALTHY', '', '')
    wifi_jitter      = @('NO FAULT: normal Wi-Fi jitter, 0% loss', 'HEALTHY', '', '')
    clock_cached     = @('NO FAULT: one cached/odd reading shows clock skew, fresh reading is fine', 'HEALTHY', '', '')
    single_lost_ping = @('NO FAULT: 1 of 10 pings lost once (seen on a real laptop)', 'HEALTHY', '', '')
    flaky_twice      = @('NO FAULT: two drops in a row, the third try works', 'HEALTHY', '', '')
    slow_vpn_replies = @('NO FAULT: VPN makes every reply slow (needs the longer timeout)', 'HEALTHY', '', '')
    vpn_split_ok     = @('NO FAULT: split-tunnel VPN connected, everything works', 'HEALTHY', '', '')
    vpn_full_no_internet = @('Full-tunnel VPN connected, internet unreachable (verdict is less sure)', 'NO_INTERNET', 'Medium', 'VPN')
}

$script:Layers = @(
    @('adapter', '1 Link', 'Network adapter'),
    @('ip', '2 IP address', 'IP address (DHCP/static)'),
    @('gateway_cfg', '2 IP address', 'Gateway configuration'),
    @('gateway', '3 Network', 'Default gateway (router) reachable'),
    @('internet', '3 Network', 'Internet reachable by IP'),
    @('dns', '7 Name resolution', 'DNS resolution'),
    @('web', '7 Application', 'Web access (HTTP/HTTPS)'),
    @('clock', '7 Application', 'System clock (needed for HTTPS)'),
    @('quality', 'Quality', 'Connection quality')
)

$script:Verdicts = @{
    NO_LINK        = @{
        headline = 'No active network connection'
        explanation = 'The computer has no adapter with an IP address. Cable unplugged, Wi-Fi off, adapter disabled or driver problem.'
        steps = @('Check the cable at both ends / switch port light, or turn Wi-Fi on (airplane mode off).',
            "Open ncpa.cpl and Enable the adapter (Linux: 'nmcli radio wifi on').",
            'Try another cable or switch port. If still down, reinstall the network driver.')
        escalate = 'Desktop support / hardware'
    }
    DHCP_FAILED    = @{
        headline = 'DHCP failed: computer gave itself a 169.254.x.x address'
        explanation = 'The computer asked for an IP address and no DHCP server answered, so it fell back to APIPA (169.254.x.x). It cannot talk to the router or the internet.'
        steps = @('Check the link to the switch/router (cable, port, Wi-Fi association).',
            "Run 'ipconfig /release' then 'ipconfig /renew' (or use the Fix button below, as administrator).",
            'On the router/DHCP server: confirm DHCP is enabled and the address pool is not exhausted.',
            'If only this PC is affected, check it is on the right VLAN / switch port.')
        escalate = 'Network team (DHCP server / VLAN)'
    }
    IP_CONFLICT    = @{
        headline = 'IP address conflict: another device is using the same address'
        explanation = "The OS reports that this computer's IP address is also in use by another device, so connections drop or stop randomly."
        steps = @("If the PC uses DHCP: 'ipconfig /release' then 'ipconfig /renew' to get a new address (or use the Fix button, as administrator).",
            'If it uses a static IP: choose an unused address outside the DHCP pool.',
            "Find the other device: ping the IP from another PC and check 'arp -a' for the MAC, or the router's client list.",
            'Long-term: reserve static addresses outside the DHCP range (or use DHCP reservations).')
        escalate = 'Network team (IP plan / DHCP pool)'
    }
    BAD_IP_CONFIG  = @{
        headline = "IP configuration error: default gateway is missing or not in this computer's subnet"
        explanation = 'The computer has no default gateway, or the IP/mask/gateway combination is wrong. The gateway must be inside the same subnet as the computer, otherwise packets never leave the LAN.'
        steps = @('Compare IP, subnet mask and gateway with the correct values (see another working PC or the router).',
            "Simplest fix: set the adapter to 'Obtain an IP address automatically' (DHCP).",
            'If static is required, set the correct gateway for the mask in use.')
        escalate = 'Desktop support / network team (IP plan)'
    }
    GATEWAY_DOWN   = @{
        headline = 'Router/gateway is not reachable'
        explanation = 'The computer has a valid IP configuration but the default gateway does not answer (ping, TCP and ARP), so nothing beyond the local network can work.'
        steps = @('Check the router power and the link lights; reboot the router/switch.',
            'Try pinging another device on the LAN to see if the whole LAN is affected or only this PC.',
            'Check the cable/Wi-Fi to the router and that the gateway IP is correct.')
        escalate = 'Network team (router/switch)'
    }
    NO_INTERNET    = @{
        headline = 'LAN is fine, but there is no internet (WAN/ISP problem)'
        explanation = 'The router answers, but no internet address can be reached. The fault is between the router and the ISP.'
        steps = @('Check the modem/ONT lights (WAN/Internet/PON) and reboot the modem and router.',
            'Open the router status page and check the WAN IP / PPPoE login.',
            'Check for an outage with the ISP; call them with the router WAN status.')
        escalate = 'ISP / network team (WAN link)'
    }
    DNS_FAILURE    = @{
        headline = 'Internet works, but DNS (name resolution) is failing'
        explanation = "Public IP addresses are reachable, but website names cannot be resolved. Users will say 'internet is not working' although only DNS is broken."
        steps = @("Run 'ipconfig /flushdns' (or use the Fix button below).",
            'Change the DNS server on the adapter (or router) to 1.1.1.1 / 8.8.8.8 and test again.',
            'If the company DNS server is the problem, restart the DNS service / check the server.')
        escalate = 'Network/server team (DNS server)'
    }
    PROXY_BROKEN   = @{
        headline = 'A proxy is configured but it is not working'
        explanation = 'The system is told to use a web proxy that does not answer (or asks for a sign-in), while the internet itself works directly.'
        steps = @("Settings > Network & internet > Proxy: turn off 'Use a proxy server', or correct the address/port (ask IT for the right one). The Fix button can turn the manual proxy off.",
            'If the network really needs the proxy: check the proxy server is up and the login is valid (HTTP 407 = sign-in required).',
            'Run the diagnosis again.')
        escalate = 'Network/IT (proxy server)'
    }
    WEB_BLOCKED    = @{
        headline = 'Web traffic (HTTP/HTTPS) is blocked'
        explanation = 'Ping and DNS work but web requests fail. Typical causes: firewall rule, antivirus web shield, or a web-filtering policy.'
        steps = @('Temporarily test from another device on the same network to separate PC vs network.',
            'Check the firewall / web-filter rules for outbound ports 80 and 443; check the antivirus web shield.',
            'Check the proxy settings (Windows: Settings > Network > Proxy).',
            'If the evidence names a firewall rule: the rule owner (this PC admin, or the security team for a policy rule) decides. NetPulse never bypasses a firewall or policy.')
        escalate = 'Network/security team (firewall, proxy)'
    }
    CAPTIVE_PORTAL = @{
        headline = 'Network requires a web login (captive portal)'
        explanation = 'The network intercepts web traffic until you sign in (hotel/guest Wi-Fi).'
        steps = @('Open a browser and go to http://neverssl.com to trigger the sign-in page.',
            'Accept the terms / enter the voucher, then test again.')
        escalate = 'None (user action)'
    }
    CLOCK_SKEW     = @{
        headline = "The computer's date/time is wrong"
        explanation = "The network works, but the clock differs from real time by more than 10 minutes. This breaks HTTPS certificates ('connection is not private' errors) and sign-ins."
        steps = @("Settings > Time & language > Date & time: turn on 'Set time automatically' and press 'Sync now'; check the time zone.",
            "Linux: 'timedatectl set-ntp true'.",
            'If the time keeps drifting, the motherboard (CMOS) battery may be dead.')
        escalate = 'Desktop support'
    }
    DEGRADED       = @{
        headline = 'Connected, but the connection quality is poor'
        explanation = 'Everything works, but packet loss or very high latency will make calls and web pages slow or unreliable.'
        steps = @('If on Wi-Fi: move closer to the access point or switch to cable; change a crowded channel.',
            'Check for heavy downloads/backups using the bandwidth.',
            'Replace a faulty cable; check switch port errors.')
        escalate = 'Network team if it persists'
    }
    HEALTHY        = @{
        headline = 'Network is healthy'
        explanation = 'Every layer from the adapter to web access passed. If a specific site or app is still failing, the problem is on that service, not this connection.'
        steps = @('Test the specific application or website from another device.', 'Check the service status page or the server.')
        escalate = 'None'
    }
}

# One-click fixes (Windows edition, real diagnosis only). Whitelisted: nothing else can be run from the web page.
$script:Actions = @{
    DNS_FAILURE   = @(@{ id = 'flushdns'; label = 'Flush DNS cache'; confirm = 'Run "ipconfig /flushdns" on this computer?' })
    DHCP_FAILED   = @(@{ id = 'renew_dhcp'; label = 'Renew IP address (needs administrator)'; confirm = 'Release and renew the IP address on this computer? The connection drops for a few seconds.' })
    IP_CONFLICT   = @(@{ id = 'renew_dhcp'; label = 'Renew IP address (needs administrator)'; confirm = 'Release and renew the IP address on this computer? The connection drops for a few seconds.' })
    PROXY_BROKEN  = @(@{ id = 'disable_proxy'; label = 'Turn off the manual proxy'; confirm = 'Turn off "Use a proxy server" for your Windows user? (The old value is shown so you can undo it.)' })
}

$script:ServiceNames = @{
    22 = 'SSH'; 23 = 'Telnet'; 25 = 'SMTP'; 53 = 'DNS (TCP)'; 80 = 'HTTP'; 110 = 'POP3'; 135 = 'Windows RPC'
    139 = 'NetBIOS'; 143 = 'IMAP'; 443 = 'HTTPS'; 445 = 'SMB file sharing'; 515 = 'Printer LPD'
    587 = 'SMTP submission'; 631 = 'Printer IPP'; 993 = 'IMAPS'; 3389 = 'Remote Desktop (RDP)'
    5900 = 'VNC'; 5985 = 'WinRM'; 8080 = 'HTTP-alt'; 9100 = 'Printer RAW (JetDirect)'
}
$script:Presets = @{
    office  = @(22, 80, 443, 445, 3389, 9100)
    printer = @(9100, 631, 515, 80, 443)
    windows = @(135, 139, 445, 3389, 5985)
    web     = @(80, 443, 8080)
    mail    = @(25, 587, 110, 143, 993)
}
$script:Meaning = @{
    open        = 'Reachable: the service answered.'
    closed      = 'Host is up but nothing listens on this port (connection refused). Service stopped or wrong port.'
    filtered    = 'No answer: a firewall is dropping the traffic, or the host is offline.'
    unreachable = 'Network error: no route to the host (check IP, VLAN, gateway).'
}
$script:Oui = @{
    'B8:27:EB' = 'Raspberry Pi'; 'DC:A6:32' = 'Raspberry Pi'; 'E4:5F:01' = 'Raspberry Pi'
    '00:50:56' = 'VMware'; '00:0C:29' = 'VMware'; '00:05:69' = 'VMware'
    '08:00:27' = 'VirtualBox'; '52:54:00' = 'QEMU/KVM'; '00:15:5D' = 'Microsoft Hyper-V'; '00:00:0C' = 'Cisco'
}

# ------------------------------------------------------------------ small helpers
function Test-ValidHost([string]$h) { return [bool]($h -match '^[A-Za-z0-9][A-Za-z0-9.\-]{0,252}$') }

function Get-RootEx($ex) { while ($ex.InnerException) { $ex = $ex.InnerException }; return $ex }

function ConvertTo-Long([string]$ip) {
    $b = [System.Net.IPAddress]::Parse($ip).GetAddressBytes()
    return ([long]$b[0] * 16777216) + ([long]$b[1] * 65536) + ([long]$b[2] * 256) + [long]$b[3]
}

function ConvertFrom-Long([long]$n) {
    return ('{0}.{1}.{2}.{3}' -f [math]::Floor($n / 16777216), ([math]::Floor($n / 65536) % 256), ([math]::Floor($n / 256) % 256), ($n % 256))
}

function Get-MaskLong([int]$prefix) { return [long]([math]::Pow(2, 32) - [math]::Pow(2, 32 - $prefix)) }

function Get-PrefixFromMask([string]$mask) {
    $bin = [Convert]::ToString((ConvertTo-Long $mask), 2)
    return ($bin.ToCharArray() | Where-Object { $_ -eq '1' } | Measure-Object).Count
}

function Test-SameSubnet([string]$ip, [string]$other, [string]$mask) {
    try {
        $m = ConvertTo-Long $mask
        return ((ConvertTo-Long $ip) -band $m) -eq ((ConvertTo-Long $other) -band $m)
    } catch { return $false }
}

function Round1($v) { return [math]::Round([double]$v, 1) }

function Fail-Input([string]$msg) { throw (New-Object System.ArgumentException($msg)) }

function New-Check([string]$id, [string]$layer, [string]$title, [string]$status, [string]$detail, [string]$fix, $raw = $null) {
    $r = @(); if ($null -ne $raw) { $r = @($raw) }
    return [ordered]@{ id = $id; layer = $layer; title = $title; status = $status; detail = $detail; fix = $fix; raw = $r }
}

function Add-ProbeLog([string]$call, [string]$resText, [double]$ms) {
    $null = $script:ProbeLog.Add([ordered]@{
        layer = $script:CurrentLayer
        attempt = $script:CurrentAttempt
        call = $call
        ms = [math]::Round($ms)
        result = $resText
    })
}

function Get-RawForLayer([string]$layerId) {
    $out = @()
    foreach ($e in $script:ProbeLog) {
        if ($e.layer -eq $layerId) {
            $out += "try $($e.attempt) | $($e.call) -> $($e.result) ($($e.ms) ms)"
        }
    }
    return $out
}

function Get-AllProbeLines {
    $out = @()
    foreach ($e in $script:ProbeLog) {
        $l = if ($e.layer) { $e.layer } else { '-' }
        $out += "[$l] try $($e.attempt) | $($e.call) -> $($e.result) ($($e.ms) ms)"
    }
    return $out
}

function Get-ReportsDir {
    $candidates = @()
    if ($env:USERPROFILE) { $candidates += (Join-Path $env:USERPROFILE 'Documents\NetPulse\reports') }
    elseif ($env:HOME) { $candidates += (Join-Path $env:HOME 'Documents/NetPulse/reports') }
    $tmp = if ($env:TEMP) { $env:TEMP } elseif ($env:TMPDIR) { $env:TMPDIR } else { [System.IO.Path]::GetTempPath() }
    $candidates += (Join-Path $tmp 'NetPulse\reports')
    foreach ($folder in $candidates) {
        try {
            if (-not (Test-Path $folder)) { [void](New-Item -ItemType Directory -Path $folder -Force -ErrorAction Stop) }
            $probe = Join-Path $folder '.np_write_test'
            [System.IO.File]::WriteAllText($probe, 'x')
            Remove-Item -Path $probe -Force -ErrorAction SilentlyContinue
            return $folder
        } catch { }
    }
    return $candidates[-1]
}

function Test-LooksLikeVpn([string]$name) {
    $n = ($name + '').Trim().ToLower()
    if (-not $n) { return $false }
    if ($n -match 'teredo|isatap|6to4|tunneling pseudo|microsoft wi-fi direct|hyper-v|vmware|virtualbox') { return $false }
    return [bool]($n -match '^(tun|tap|wg|ppp|utun|ipsec|vti)\d*$' -or $n -match 'vpn|tap-windows|wireguard|wintun|anyconnect|globalprotect|pangp|palo alto|fortinet|forticlient|pulse secure|juniper|openvpn|ipsec|l2tp|pptp|zscaler|nordlynx|protonvpn|expressvpn|sonicwall|netextender|check point|tailscale|zerotier|cisco anyconnect')
}

function Get-EnvironmentSummary {
    if ($script:SimFault) {
        $tunnel = 'none'
        if ($script:SimFault -eq 'slow_vpn_replies' -or $script:SimFault -eq 'vpn_split_ok') { $tunnel = 'split' }
        elseif ($script:SimFault -eq 'vpn_full_no_internet') { $tunnel = 'full' }
        $present = ($tunnel -ne 'none')
        $pxUrl = if ($script:SimFault -in @('corporate_proxy', 'proxy_only')) { 'http://proxy.office.local:8080' } else { $null }
        $scale = if ($pxUrl -or $present) { 1.5 } else { 1.0 }
        $hint = ''
        if ($present) {
            $kind = if ($tunnel -eq 'full') { 'full tunnel: internet traffic goes through the VPN, which may filter ping and DNS' } else { 'split tunnel: only company traffic goes through the VPN' }
            $hint = "A VPN is active (Corporate VPN (simulated); $kind)."
        }
        return [ordered]@{
            proxy = @{ url = $pxUrl; pac = $null; wpad = $false; source = 'simulated' }
            vpn = @{ present = $present; adapters = $(if ($present) { @('Corporate VPN (simulated)') } else { @() }); tunnel = $tunnel; evidence = @() }
            scale = $scale; hint = $hint
        }
    }
    $px = @{ url = (Get-SystemProxy $script:WebUrls[0]); pac = $null; wpad = $false; source = 'none' }
    if ($px.url) { $px.source = 'system' }
    try {
        $k = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction Stop
        if ($k.AutoConfigURL) { $px.pac = [string]$k.AutoConfigURL }
        if ($k.AutoDetect) { $px.wpad = ([int]$k.AutoDetect -ne 0) }
    } catch { }
    $vpnAdapters = @()
    try {
        foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ($nic.OperationalStatus.ToString() -ne 'Up') { continue }
            if (Test-LooksLikeVpn ($nic.Name + ' ' + $nic.Description)) { $vpnAdapters += $nic.Name }
        }
    } catch { }
    $vpnFacts = Get-VpnFacts
    $tunnel = 'none'
    if ($vpnAdapters.Count -gt 0 -or @($vpnFacts.builtin | Where-Object { $_.status -eq 'Connected' }).Count -gt 0) {
        $tunnel = if ($vpnFacts.default_route_vpn) { 'full' } else { 'split' }
        if ($vpnAdapters.Count -eq 0 -and $vpnFacts.default_route_vpn) { $vpnAdapters += $vpnFacts.default_route_vpn }
    }
    $present = ($vpnAdapters.Count -gt 0)
    $scale = if ($px.url -or $px.pac -or $px.wpad -or $present) { 1.5 } else { 1.0 }
    $parts = @()
    if ($present) {
        $kind = if ($tunnel -eq 'full') { 'full tunnel: internet traffic goes through the VPN, which may filter ping and DNS' } else { 'split tunnel: only company traffic goes through the VPN' }
        $parts += "A VPN is active ($($vpnAdapters -join ', '); $kind)"
    }
    if ($px.pac -or $px.wpad) {
        $parts += 'a proxy auto-config (PAC/WPAD) is configured: the proxy used for each site cannot be evaluated here'
    }
    $hint = if ($parts.Count -gt 0) { ($parts -join '; ') + '.' } else { '' }
    return [ordered]@{
        proxy = $px
        vpn = @{ present = $present; adapters = $vpnAdapters; tunnel = $tunnel; evidence = @() }
        scale = $scale; hint = $hint
    }
}

function Test-TlsTrust([string]$targetHost, [int]$port = 443, [int]$timeoutMs = 3000) {
    $publicHints = 'digicert|let''s encrypt|isrg|internet security research group|globalsign|sectigo|comodo|usertrust|amazon|google trust services|gts |microsoft|entrust|godaddy|starfield|cloudflare|baltimore|ssl\.com|identrust|actalis|certum|telia|quovadis|swisssign|harica|buypass|zerossl|apple|thawte|geotrust|rapidssl|verisign|symantec'
    $vendors = 'fortinet|fortigate|zscaler|palo alto|forcepoint|blue coat|bluecoat|mcafee web|sophos|netskope|check point|iboss|barracuda|watchguard|sonicwall|cisco umbrella|ironport|websense|trend micro|kaspersky|bitdefender|eset ssl|avast|gateway ca|lightspeed|smoothwall|untangle|squid|mitmproxy'
    $tcp = $null; $ssl = $null
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $ar = $tcp.BeginConnect($targetHost, $port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($effTimeout, $false)) { return [ordered]@{ tls_available = $false; cert_status = 'UNAVAILABLE'; error = 'timed out' } }
        $tcp.EndConnect($ar)
        $cb = {
            param($sender, $cert, $chain, $sslPolicyErrors)
            $script:__lastTlsErrors = $sslPolicyErrors
            $script:__lastTlsCert = $cert
            return $true
        }
        $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, $cb)
        $ssl.AuthenticateAsClient($targetHost)
        $c2 = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($script:__lastTlsCert)
        $issuer = [string]$c2.Issuer
        $org = $issuer
        if ($issuer -match '(?:^|,\s*)O=([^,]+)') { $org = $Matches[1].Trim('"') }
        elseif ($issuer -match '(?:^|,\s*)CN=([^,]+)') { $org = $Matches[1].Trim('"') }
        $errs = $script:__lastTlsErrors
        if ($errs -eq [System.Net.Security.SslPolicyErrors]::None) {
            if ($issuer.ToLower() -match $publicHints) {
                return [ordered]@{ tls_available = $true; cert_status = 'VALID'; trust = 'public-ca'; issuer = $issuer; issuer_org = $org; trust_note = '' }
            }
            if ($issuer.ToLower() -match $vendors) {
                return [ordered]@{ tls_available = $true; cert_status = 'VALID'; trust = 'corporate-inspection'; issuer = $issuer; issuer_org = $org;
                    trust_note = "The certificate was re-signed by '$org' (TLS inspection). This PC trusts that root, so it is expected on a company network. Not an attack." }
            }
            return [ordered]@{ tls_available = $true; cert_status = 'VALID'; trust = 'private-ca-trusted'; issuer = $issuer; issuer_org = $org;
                trust_note = "Issued by '$org', a CA that this PC trusts but that is not a well-known public CA. Confirm with IT if unexpected." }
        }
        if ($c2.NotAfter -lt (Get-Date)) {
            return [ordered]@{ tls_available = $true; cert_status = 'EXPIRED'; trust = 'expired'; issuer = $issuer; issuer_org = $org; trust_note = 'The certificate has expired.' }
        }
        if ($c2.NotBefore -gt (Get-Date)) {
            return [ordered]@{ tls_available = $true; cert_status = 'INVALID_CERT'; trust = 'not-yet-valid'; issuer = $issuer; issuer_org = $org; trust_note = 'The certificate is not valid yet. Check date and time.' }
        }
        if (($errs -band [System.Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch) -ne 0) {
            return [ordered]@{ tls_available = $true; cert_status = 'INVALID_CERT'; trust = 'name-mismatch'; issuer = $issuer; issuer_org = $org; trust_note = 'The certificate was issued for a different name.' }
        }
        $note = if ($issuer.ToLower() -match $vendors) {
            "The certificate was re-signed by '$org' (TLS inspection) but its root is NOT installed on this computer. Install the company root certificate (ask IT); this is not necessarily an attack."
        } else {
            "Signed by '$org', which this computer does not trust. Possible causes: TLS inspection whose root is missing, captive portal, or interception. Verify with IT."
        }
        return [ordered]@{ tls_available = $true; cert_status = 'UNTRUSTED_ISSUER'; trust = 'untrusted-issuer'; issuer = $issuer; issuer_org = $org; trust_note = $note }
    } catch {
        return [ordered]@{ tls_available = $false; cert_status = 'UNAVAILABLE'; error = (Get-RootEx $_.Exception).Message }
    } finally {
        if ($ssl) { try { $ssl.Close() } catch { } }
        if ($tcp) { try { $tcp.Close() } catch { } }
    }
}

# ------------------------------------------------------------------ probes (real or simulated)
$script:Seen = @{}
$script:DropCount = @{}
$script:BestIfIndex = $null
$script:GwSim = '192.168.1.1'

function Test-DropFirst([string]$key) {
    # flaky_once / flaky_twice: first 1 (or 2) calls fail, subsequent retry succeeds
    $limit = 0
    if ($script:SimFault -eq 'flaky_once') { $limit = 1 }
    elseif ($script:SimFault -eq 'flaky_twice') { $limit = 2 }
    if ($limit -eq 0) { return $false }
    $c = if ($script:DropCount.ContainsKey($key)) { [int]$script:DropCount[$key] } else { 0 }
    $c++
    $script:DropCount[$key] = $c
    return ($c -le $limit)
}

function Test-TooSlowSim {
    return ($script:SimFault -eq 'slow_vpn_replies' -and $script:TimeoutScale -lt 2.0)
}

function Test-VirtualName([string]$s) { return [bool]($s -match 'vmware|virtualbox|hyper-v|vethernet|vpn|tap-|bluetooth|loopback|wsl|docker|npcap|pseudo|virtual') }

function Get-SimAdapters {
    $f = $script:SimFault
    if ($f -eq 'adapter_down') { return @() }
    $a = [ordered]@{ name = 'Ethernet (simulated)'; ipv4 = '192.168.1.25'; mask = '255.255.255.0'; gateway = '192.168.1.1'
        dns = @('192.168.1.1'); dhcp = $true; dhcp_server = '192.168.1.1'; mac = 'AA:BB:CC:11:22:33'; wireless = $false; virtual = $false; index = 1 }
    if ($f -eq 'dhcp_failed') { $a.ipv4 = '169.254.88.12'; $a.mask = '255.255.0.0'; $a.gateway = $null; $a.dns = @(); $a.dhcp_server = $null }
    if ($f -eq 'wrong_gateway') { $a.dhcp = $false; $a.gateway = '192.168.0.1'; $a.dhcp_server = $null }
    if ($f -eq 'no_gateway') { $a.dhcp = $false; $a.gateway = $null; $a.dhcp_server = $null }
    if ($f -eq 'static_apipa') { $a.ipv4 = '169.254.10.10'; $a.mask = '255.255.0.0'; $a.gateway = $null; $a.dns = @(); $a.dhcp = $false; $a.dhcp_server = $null }
    if ($f -eq 'weak_wifi' -or $f -eq 'captive_portal' -or $f -eq 'wifi_jitter') { $a.name = 'Wi-Fi (simulated)'; $a.wireless = $true }
    return @($a)
}

function Get-Adapters {
    if ($script:SimFault) { return @(Get-SimAdapters) }
    $script:BestIfIndex = $null
    try {
        $r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Sort-Object { [int]$_.RouteMetric + [int]$_.InterfaceMetric } | Select-Object -First 1
        if ($r) { $script:BestIfIndex = [int]$r.InterfaceIndex }
    } catch { $script:BestIfIndex = $null }
    $list = @()
    foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($nic.OperationalStatus.ToString() -ne 'Up') { continue }
        $type = $nic.NetworkInterfaceType.ToString()
        if ($type -eq 'Loopback' -or $type -eq 'Tunnel') { continue }
        $props = $nic.GetIPProperties()
        $v4 = $props.UnicastAddresses | Where-Object { $_.Address.AddressFamily.ToString() -eq 'InterNetwork' } | Select-Object -First 1
        if (-not $v4) { continue }
        $gw = $props.GatewayAddresses | Where-Object { $_.Address.AddressFamily.ToString() -eq 'InterNetwork' -and $_.Address.ToString() -ne '0.0.0.0' } | Select-Object -First 1
        $dns = @($props.DnsAddresses | Where-Object { $_.AddressFamily.ToString() -eq 'InterNetwork' } | ForEach-Object { $_.ToString() })
        $dhcp = $null
        try { $dhcp = [bool]$props.GetIPv4Properties().IsDhcpEnabled } catch { $dhcp = $null }
        $idx = $null
        try { $idx = [int]$props.GetIPv4Properties().Index } catch { $idx = $null }
        $dhcpSrv = $null
        try {
            $ds = $props.DhcpServerAddresses | Where-Object { $_.AddressFamily.ToString() -eq 'InterNetwork' } | Select-Object -First 1
            if ($ds) { $dhcpSrv = $ds.ToString() }
        } catch { $dhcpSrv = $null }
        $mask = '255.255.255.0'
        try { if ($v4.IPv4Mask -and $v4.IPv4Mask.ToString() -ne '0.0.0.0') { $mask = $v4.IPv4Mask.ToString() } } catch { }
        $mac = $nic.GetPhysicalAddress().ToString()
        if ($mac.Length -eq 12) { $mac = ($mac -replace '(..)(?!$)', '$1:') }
        $gwText = $null
        if ($gw) { $gwText = $gw.Address.ToString() }
        $list += , ([ordered]@{ name = $nic.Name; ipv4 = $v4.Address.ToString(); mask = $mask; gateway = $gwText; dns = $dns
                dhcp = $dhcp; dhcp_server = $dhcpSrv; mac = $mac; wireless = ($type -eq 'Wireless80211')
                virtual = (Test-VirtualName ($nic.Name + ' ' + $nic.Description)); index = $idx })
    }
    return $list
}

function Get-NicSummary {
    # for the "no link" message: which adapters exist and what state they are in
    if ($script:SimFault) { return 'Ethernet (simulated): Down' }
    $parts = @()
    foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        $type = $nic.NetworkInterfaceType.ToString()
        if ($type -eq 'Loopback' -or $type -eq 'Tunnel') { continue }
        $parts += ('{0}: {1}' -f $nic.Name, $nic.OperationalStatus.ToString())
    }
    if ($parts.Count -eq 0) { return 'no network adapters found' }
    return ($parts -join ', ')
}

function Select-PrimaryAdapter($adapters) {
    $adapters = @($adapters)
    $physical = @($adapters | Where-Object { -not (Test-LooksLikeVpn $_.name) })
    foreach ($pool in @($physical, $adapters)) {
        $withGw = @($pool | Where-Object { $_.gateway })
        if ($withGw.Count -gt 0) {
            if ($script:BestIfIndex) { foreach ($a in $withGw) { if ($a.index -eq $script:BestIfIndex) { return $a } } }
            foreach ($a in $withGw) { if (-not $a.virtual) { return $a } }
            return $withGw[0]
        }
    }
    # no adapter has a gateway: only a real (non-virtual) adapter may be blamed for a missing gateway;
    # Hyper-V/WSL/VMware/Bluetooth adapters stay 'Up' with an IP while Wi-Fi is off and would give a false 'no gateway' error
    $real = @($physical | Where-Object { -not $_.virtual })
    if ($real.Count -gt 0) { return $real[0] }
    return $null
}

function Test-IpConflict([string]$ip) {
    if ($script:SimFault) { return ($script:SimFault -eq 'ip_conflict') }
    try {
        $dup = Get-NetIPAddress -IPAddress $ip -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.AddressState.ToString() -eq 'Duplicate' }
        return [bool]$dup
    } catch { return $false }
}

function Get-NeighborState([string]$ip) {
    # ARP/neighbour cache state after we tried to talk to the host: reachable | stale | failed | unknown
    if ($script:SimFault) {
        if ($script:SimFault -eq 'gateway_down') { return 'failed' }
        return 'reachable'
    }
    try {
        $n = Get-NetNeighbor -IPAddress $ip -AddressFamily IPv4 -ErrorAction Stop | Select-Object -First 1
        $s = $n.State.ToString()
        if ($s -eq 'Reachable' -or $s -eq 'Permanent') { return 'reachable' }
        if ($s -eq 'Stale' -or $s -eq 'Delay' -or $s -eq 'Probe') { return 'stale' }
        if ($s -eq 'Incomplete' -or $s -eq 'Unreachable') { return 'failed' }
    } catch { }
    return 'unknown'
}

function Get-SimPing([string]$h, [int]$count) {
    $f = $script:SimFault
    $isGw = ($h -eq $script:GwSim)
    $r = @()
    if ((Test-DropFirst "ping|$h|$($count -ge 10)") -or (Test-TooSlowSim)) { return @{ method = 'icmp'; sent = $count; received = 0; rtts = @() } }
    if ($f -eq 'single_lost_ping' -and $count -eq 10 -and -not $script:Seen.ContainsKey("lost|$h")) {
        $script:Seen["lost|$h"] = $true
        for ($i = 0; $i -lt 9; $i++) { if ($isGw) { $r += 1.2 } else { $r += (14.0 + $i) } }
        return @{ method = 'icmp'; sent = $count; received = 9; rtts = $r }
    }
    if ($f -eq 'gateway_down' -or $f -eq 'icmp_blocked' -or ($f -eq 'gateway_filtered' -and $isGw) -or (($f -eq 'no_internet' -or $f -eq 'proxy_only' -or $f -eq 'vpn_full_no_internet') -and -not $isGw)) {
        return @{ method = 'icmp'; sent = $count; received = 0; rtts = @() }
    }
    if ($f -eq 'weak_wifi') {
        $pattern = @(12.0, 180.0, 25.0, 240.0, 30.0, 150.0, 20.0, 310.0, 18.0, 95.0)
        for ($i = 0; $i -lt $count; $i++) { $m = $i % 5; if ($m -ne 3 -and $m -ne 4) { $r += $pattern[$i % 10] } }
    } elseif ($f -eq 'wifi_jitter') {
        $base = @(22.0, 70.0, 25.0, 64.0, 30.0, 55.0, 20.0, 68.0, 24.0, 58.0)
        if ($isGw) { $base = @(5.0, 8.0, 4.0, 6.0, 5.0, 7.0, 4.0, 6.0, 5.0, 8.0) }
        for ($i = 0; $i -lt $count; $i++) { $r += $base[$i % 10] }
    } else {
        for ($i = 0; $i -lt $count; $i++) { if ($isGw) { $r += 1.2 } else { $r += (14.0 + $i) } }
    }
    return @{ method = 'icmp'; sent = $count; received = $r.Count; rtts = $r }
}

function Invoke-Ping([string]$h, [int]$count = 4, [int]$timeoutMs = 1500) {
    if (-not (Test-ValidHost $h)) { Fail-Input 'Enter a valid host name or IPv4 address.' }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    if ($script:SimFault) {
        $res = Get-SimPing $h $count
        Add-ProbeLog "ping $h x$count" "sent=$($res.sent) received=$($res.received)" $sw.Elapsed.TotalMilliseconds
        return $res
    }
    $effTimeout = [int][math]::Min(6000, [math]::Ceiling($timeoutMs * $script:TimeoutScale))
    $rtts = @()
    $p = New-Object System.Net.NetworkInformation.Ping
    for ($i = 0; $i -lt $count; $i++) {
        try {
            $r = $p.Send($h, $effTimeout)
            if ($r.Status.ToString() -eq 'Success') { $rtts += [double]$r.RoundtripTime }
        } catch { }
        if ($i -lt ($count - 1)) { Start-Sleep -Milliseconds 150 }
    }
    $out = @{ method = 'icmp'; sent = $count; received = $rtts.Count; rtts = $rtts }
    Add-ProbeLog "ping $h x$count" "sent=$count received=$($rtts.Count)" $sw.Elapsed.TotalMilliseconds
    return $out
}

# ---- "this PC's own firewall/antivirus refused the connection" (WSAEACCES 10013) -------------
$script:LocalBlockText = 'An attempt was made to access a socket in a way forbidden by its access permissions'
$script:LocalEscalate = 'this PC''s firewall/antivirus'

function Test-LocalBlockText([string]$t) {
    if (-not $t) { return $false }
    return [bool]($t -match 'forbidden by its access permissions|WSAEACCES')
}

function Test-SocketAccessDenied($ex) {
    # language independent: look at the socket error code, not only at the (translated) message text
    try { if ($ex -is [System.Net.Sockets.SocketException] -and $ex.SocketErrorCode.ToString() -eq 'AccessDenied') { return $true } } catch { }
    return $false
}

function Test-LocalBlock($r) {
    if ($null -eq $r) { return $false }
    if ($r -is [System.Collections.IDictionary]) {
        if ($r.Contains('local_block') -and $r['local_block']) { return $true }
        if ($r.Contains('error')) { return (Test-LocalBlockText ([string]$r['error'])) }
    }
    return $false
}

function Test-TcpPort([string]$h, [int]$port, [int]$timeoutMs = 2000) {
    $effTimeout = [int][math]::Min(6000, [math]::Ceiling($timeoutMs * $script:TimeoutScale))
    if ($script:SimFault) {
        $f = $script:SimFault; $isGw = ($h -eq $script:GwSim)
        if ((Test-DropFirst "tcp|$h|$port") -or (Test-TooSlowSim)) {
            Add-ProbeLog "tcp ${h}:$port" "state=filtered" 12.0
            return @{ state = 'filtered'; ms = $null }
        }
        if ($f -eq 'gateway_down' -or (($f -eq 'no_internet' -or $f -eq 'proxy_only' -or $f -eq 'vpn_full_no_internet') -and -not $isGw) -or ($f -eq 'gateway_filtered' -and $isGw)) {
            Add-ProbeLog "tcp ${h}:$port" "state=filtered" 12.0
            return @{ state = 'filtered'; ms = $null }
        }
        if (($f -eq 'local_fw_block' -or $f -eq 'np_test_rule' -or $f -eq 'policy_rule') -and -not $isGw -and ($port -eq 80 -or $port -eq 443)) {
            return @{ state = 'unreachable'; ms = $null; local_block = $true; error = $script:LocalBlockText }
        }
        if (($f -eq 'web_blocked' -or $f -eq 'corporate_proxy') -and -not $isGw -and ($port -eq 80 -or $port -eq 443)) { return @{ state = 'filtered'; ms = $null } }
        if ($isGw) { return @{ state = 'closed'; ms = 15.0 } }
        return @{ state = 'open'; ms = 15.0 }
    }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $c.BeginConnect($h, $port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($timeoutMs, $false)) { return @{ state = 'filtered'; ms = $null } }
        try { $c.EndConnect($ar) } catch {
            $ex = Get-RootEx $_.Exception
            if ($ex -is [System.Net.Sockets.SocketException] -and $ex.SocketErrorCode.ToString() -eq 'ConnectionRefused') {
                return @{ state = 'closed'; ms = (Round1 $sw.Elapsed.TotalMilliseconds) }
            }
            return @{ state = 'unreachable'; ms = $null; error = $ex.Message; local_block = (Test-SocketAccessDenied $ex) }
        }
        return @{ state = 'open'; ms = (Round1 $sw.Elapsed.TotalMilliseconds) }
    } catch {
        $ex2 = Get-RootEx $_.Exception
        return @{ state = 'unreachable'; ms = $null; error = $ex2.Message; local_block = (Test-SocketAccessDenied $ex2) }
    } finally { $c.Close() }
}

function Skip-DnsName([byte[]]$d, [int]$pos) {
    while ($pos -lt $d.Length) {
        $len = [int]$d[$pos]
        if ($len -eq 0) { return ($pos + 1) }
        if (($len -band 192) -eq 192) { return ($pos + 2) }
        $pos += ($len + 1)
    }
    return $pos
}

function Get-DnsAnswerAddrs([byte[]]$d) {
    # IPv4 addresses (A records) found in a DNS reply; every length is bounds-checked
    $addrs = @()
    if ($d.Length -lt 12) { return $addrs }
    $qd = ([int]$d[4] * 256) + [int]$d[5]
    $an = ([int]$d[6] * 256) + [int]$d[7]
    $pos = 12
    for ($i = 0; $i -lt $qd; $i++) { $pos = Skip-DnsName $d $pos; $pos += 4 }
    for ($i = 0; $i -lt $an; $i++) {
        if ($pos -ge $d.Length) { break }
        $pos = Skip-DnsName $d $pos
        if (($pos + 10) -gt $d.Length) { break }
        $type = ([int]$d[$pos] * 256) + [int]$d[$pos + 1]
        $rdlen = ([int]$d[$pos + 8] * 256) + [int]$d[$pos + 9]
        $pos += 10
        if ($type -eq 1 -and $rdlen -eq 4 -and ($pos + 4) -le $d.Length) {
            $addrs += ('{0}.{1}.{2}.{3}' -f $d[$pos], $d[$pos + 1], $d[$pos + 2], $d[$pos + 3])
        }
        $pos += $rdlen
    }
    return $addrs
}

function Invoke-DnsQuery([string]$server, [string]$name = 'example.com', [int]$timeoutMs = 2000) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    if ($script:SimFault) {
        $f = $script:SimFault
        if ((Test-DropFirst "dns|$server|$name") -or (Test-TooSlowSim)) {
            Add-ProbeLog "dns $name @$server" "ok=False error=no reply" $sw.Elapsed.TotalMilliseconds
            return @{ ok = $false; error = 'no reply' }
        }
        if ((($f -eq 'no_internet' -or $f -eq 'proxy_only' -or $f -eq 'vpn_full_no_internet') -and $server -ne $script:GwSim) -or ($f -eq 'dns_down' -and $server -eq $script:GwSim)) {
            Add-ProbeLog "dns $name @$server" "ok=False error=no reply" $sw.Elapsed.TotalMilliseconds
            return @{ ok = $false; error = 'no reply' }
        }
        Add-ProbeLog "dns $name @$server" "ok=True rcode=0 answers=1" 18.0
        return @{ ok = $true; rcode = 0; answers = 1; ms = 18.0; addrs = @('93.184.216.34') }
    }
    $effTimeout = [int][math]::Min(6000, [math]::Ceiling($timeoutMs * $script:TimeoutScale))
    if (Get-Command Resolve-DnsName -ErrorAction SilentlyContinue) {
        try {
            $recs = @(Resolve-DnsName -Name $name -Type A -Server $server -DnsOnly -NoHostsFile -ErrorAction Stop | Where-Object { $_.QueryType -eq 'A' })
            $addrs = @($recs | ForEach-Object { [string]$_.IPAddress })
            $ms = Round1 $sw.Elapsed.TotalMilliseconds
            $ok = ($addrs.Count -gt 0)
            Add-ProbeLog "Resolve-DnsName $name -Server $server" "ok=$ok answers=$($addrs.Count)" $ms
            return @{ ok = $ok; rcode = 0; answers = $addrs.Count; ms = $ms; addrs = $addrs }
        } catch {
            $msg = (Get-RootEx $_.Exception).Message
            $ms = Round1 $sw.Elapsed.TotalMilliseconds
            if ($msg -match 'DNS name does not exist|NXDOMAIN') {
                Add-ProbeLog "Resolve-DnsName $name -Server $server" "ok=False rcode=3 (NXDOMAIN)" $ms
                return @{ ok = $false; rcode = 3; answers = 0; ms = $ms; addrs = @() }
            }
            Add-ProbeLog "Resolve-DnsName $name -Server $server" "ok=False error=no reply" $ms
            return @{ ok = $false; error = 'no reply' }
        }
    }
    $tid = Get-Random -Minimum 0 -Maximum 65535
    $q = New-Object System.Collections.Generic.List[byte]
    $q.AddRange([byte[]]@([byte][math]::Floor($tid / 256), [byte]($tid % 256), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0))
    foreach ($label in $name.Split('.')) {
        $b = [System.Text.Encoding]::ASCII.GetBytes($label)
        $q.Add([byte]$b.Length)
        $q.AddRange([byte[]]$b)
    }
    $q.Add([byte]0)
    $q.AddRange([byte[]]@(0, 1, 0, 1))
    $udp = New-Object System.Net.Sockets.UdpClient
    $data = $null
    try {
        $udp.Client.ReceiveTimeout = $effTimeout
        $udp.Connect($server, 53)
        $pkt = $q.ToArray()
        [void]$udp.Send($pkt, $pkt.Length)
        $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $data = $udp.Receive([ref]$ep)
    } catch {
        Add-ProbeLog "dns $name @$server" "ok=False error=no reply" $sw.Elapsed.TotalMilliseconds
        return @{ ok = $false; error = 'no reply' }
    } finally { $udp.Close() }
    if ($data.Length -lt 12 -or $data[0] -ne [math]::Floor($tid / 256) -or $data[1] -ne ($tid % 256)) { return @{ ok = $false; error = 'malformed reply' } }
    $rcode = $data[3] -band 15
    $an = ([int]$data[6] * 256) + [int]$data[7]
    $ms = Round1 $sw.Elapsed.TotalMilliseconds
    $ok = (($rcode -eq 0) -and ($an -gt 0))
    Add-ProbeLog "dns $name @$server" "ok=$ok rcode=$rcode answers=$an" $ms
    return @{ ok = $ok; rcode = $rcode; answers = $an; ms = $ms; addrs = @(Get-DnsAnswerAddrs $data) }
}

function Resolve-NameV4([string]$name, [int]$timeoutMs = 4000) {
    if ($script:SimFault) {
        if ((Test-DropFirst "resolve|$name") -or (Test-TooSlowSim) -or $script:SimFault -eq 'dns_down' -or $script:SimFault -eq 'no_internet' -or $script:SimFault -eq 'proxy_only' -or $script:SimFault -eq 'vpn_full_no_internet') { return @() }
        return @('93.184.216.34')
    }
    try {
        $t = [System.Net.Dns]::GetHostAddressesAsync($name)
        if (-not $t.Wait($timeoutMs)) { return @() }
        return @($t.Result | Where-Object { $_.AddressFamily.ToString() -eq 'InterNetwork' } | ForEach-Object { $_.ToString() })
    } catch { return @() }
}

function Get-SystemProxy([string]$url) {
    if ($script:SimFault) {
        if ($script:SimFault -eq 'proxy_broken' -or $script:SimFault -eq 'corporate_proxy' -or $script:SimFault -eq 'proxy_only') { return 'http://proxy.office.local:8080' }
        return $null
    }
    try {
        $uri = New-Object System.Uri($url)
        $wp = [System.Net.WebRequest]::GetSystemWebProxy()
        if ($wp.IsBypassed($uri)) { return $null }
        $p = $wp.GetProxy($uri)
        if ($p -and $p.Authority -ne $uri.Authority) { return $p.ToString() }
    } catch { }
    return $null
}

function Get-SkewSeconds($resp) {
    # seconds the server clock is ahead of this computer (from the HTTP Date header)
    try {
        $d = $resp.Headers['Date']
        if ($d) {
            $styles = ([System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal)
            $t = [DateTime]::Parse($d, [System.Globalization.CultureInfo]::InvariantCulture, $styles)
            return [math]::Round(($t - [DateTime]::UtcNow).TotalSeconds, 1)
        }
    } catch { }
    return $null
}

function Invoke-HttpProbe([string]$url, [bool]$useProxy = $true, [int]$timeoutMs = 4000, [bool]$bust = $false) {
    # $bust = ask for a FRESH answer (cache-buster + no-cache) so the Date header is a real, current reading
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    if ($script:SimFault) {
        $f = $script:SimFault
        if ((Test-DropFirst "http|$url|$useProxy|$bust") -or (Test-TooSlowSim)) {
            Add-ProbeLog "http GET $url" "ok=False error=timed out" $sw.Elapsed.TotalMilliseconds
            return @{ ok = $false; status = $null; error = 'timed out'; skew_s = $null }
        }
        if ($f -eq 'web_blocked' -or $f -eq 'no_internet' -or $f -eq 'vpn_full_no_internet' -or ($f -eq 'proxy_broken' -and $useProxy) -or (($f -eq 'corporate_proxy' -or $f -eq 'proxy_only') -and -not $useProxy)) {
            Add-ProbeLog "http GET $url" "ok=False error=timed out" $sw.Elapsed.TotalMilliseconds
            return @{ ok = $false; status = $null; error = 'timed out'; skew_s = $null }
        }
        if ($f -eq 'local_fw_block' -or $f -eq 'np_test_rule' -or $f -eq 'policy_rule') {
            return @{ ok = $false; status = $null; error = $script:LocalBlockText; local_block = $true; skew_s = $null }
        }
        if ($f -eq 'captive_portal') { return @{ ok = $true; status = 302; skew_s = $null } }
        $sk = 0.4
        if ($f -eq 'clock_skew') { $sk = 10800.0 }
        if ($f -eq 'clock_cached' -and -not $bust) { $sk = 10800.0 }
        return @{ ok = $true; status = 204; skew_s = $sk }
    }
    try {
        $target = $url
        if ($bust) { $target = $url + $(if ($url.Contains('?')) { '&' } else { '?' }) + 'np=' + (Get-Random -Minimum 100000 -Maximum 999999) }
        $req = [System.Net.HttpWebRequest]::Create($target)
        $req.AllowAutoRedirect = $false
        $req.Timeout = [int][math]::Min(12000, [math]::Ceiling($timeoutMs * $script:TimeoutScale))
        $req.UserAgent = 'NetPulse/3.2'
        if (-not $useProxy) { $req.Proxy = $null }
        if ($bust) {
            try { $req.CachePolicy = New-Object System.Net.Cache.RequestCachePolicy([System.Net.Cache.RequestCacheLevel]::BypassCache) } catch { }
            try { $req.Headers.Add('Cache-Control', 'no-cache') } catch { }
        }
        $resp = $req.GetResponse()
        $code = [int]$resp.StatusCode
        $skew = Get-SkewSeconds $resp
        $resp.Close()
        return @{ ok = $true; status = $code; skew_s = $skew }
    } catch {
        $ex = Get-RootEx $_.Exception
        if ($ex -is [System.Net.WebException] -and $ex.Response) {
            $code = [int]$ex.Response.StatusCode
            $skew = Get-SkewSeconds $ex.Response
            return @{ ok = $true; status = $code; skew_s = $skew }
        }
        return @{ ok = $false; status = $null; error = $ex.Message; skew_s = $null; local_block = (Test-SocketAccessDenied $ex) }
    }
}

# ------------------------------------------------------------------ one-click fixes (whitelisted)
function Test-IsAdmin {
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        return (New-Object System.Security.Principal.WindowsPrincipal($id)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

# ------------------------------------------------------------------ firewall: find the rule that blocks (detect and report only)
# NetPulse never bypasses a firewall or a policy. The ONLY thing it may ever remove is its own temporary
# test rule (display name starts with NP-test) that is stored LOCALLY on this PC.
$script:TestRulePattern = '^NP-test'

function Test-RuleRemovable([string]$sourceType, [string]$displayName) {
    if ($sourceType -ne 'Local') { return $false }          # policy (GPO/MDM) and system rules: never
    return [bool]($displayName -match $script:TestRulePattern)
}

function Test-PortSpec($spec, [int]$port) {
    foreach ($x in @($spec)) {
        $t = ([string]$x).Trim()
        if ($t -eq '') { continue }
        if ($t -ieq 'Any') { return $true }
        if ($t -match '^(\d+)-(\d+)$') { if ($port -ge [int]$Matches[1] -and $port -le [int]$Matches[2]) { return $true }; continue }
        if ($t -match '^\d+$') { if ([int]$t -eq $port) { return $true } }
    }
    return $false
}

function Test-AddrSpec($spec, [string]$ip) {
    $n = ConvertTo-Long $ip
    foreach ($x in @($spec)) {
        $t = ([string]$x).Trim()
        if ($t -eq '') { continue }
        if ($t -ieq 'Any') { return $true }
        if ($t -match '^(\d+\.\d+\.\d+\.\d+)/(\d+)$') {
            $m = Get-MaskLong ([int]$Matches[2])
            if (($n -band $m) -eq ((ConvertTo-Long $Matches[1]) -band $m)) { return $true }
            continue
        }
        if ($t -match '^(\d+\.\d+\.\d+\.\d+)/(\d+\.\d+\.\d+\.\d+)$') {
            $m = Get-MaskLong (Get-PrefixFromMask $Matches[2])
            if (($n -band $m) -eq ((ConvertTo-Long $Matches[1]) -band $m)) { return $true }
            continue
        }
        if ($t -match '^(\d+\.\d+\.\d+\.\d+)-(\d+\.\d+\.\d+\.\d+)$') {
            if ($n -ge (ConvertTo-Long $Matches[1]) -and $n -le (ConvertTo-Long $Matches[2])) { return $true }
            continue
        }
        if ($t -match '^\d+\.\d+\.\d+\.\d+$') { if ($t -eq $ip) { return $true } }
    }
    return $false
}

function Get-ActiveFwProfileNames {
    try {
        $names = @()
        foreach ($c in @(Get-NetConnectionProfile -ErrorAction Stop)) {
            $n = $c.NetworkCategory.ToString()
            if ($n -eq 'DomainAuthenticated') { $n = 'Domain' }
            $names += $n
        }
        return @($names | Select-Object -Unique)
    } catch { return @() }
}

function Get-FwProfiles {
    $out = @()
    try {
        foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) {
            $out += , ([ordered]@{ name = [string]$p.Name; enabled = [string]$p.Enabled; default_outbound = [string]$p.DefaultOutboundAction; default_inbound = [string]$p.DefaultInboundAction })
        }
    } catch { }
    return $out
}

function Find-FirewallRules([string]$Address, [int[]]$Ports, [string]$Action = 'Block') {
    # Enabled OUTBOUND rules of the given action that match a TCP connection to $Address on one of $Ports.
    # applicable = applies to this tool's own process (program Any or powershell.exe); other = other programs only.
    $res = @{ available = $false; error = $null; applicable = @(); other = @() }
    if (-not (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue)) { $res.error = 'Get-NetFirewallRule is not available (Windows only).'; return $res }
    try {
        $myExe = ''
        try { $myExe = (Get-Process -Id $PID -ErrorAction Stop).Path } catch { }
        $active = @(Get-ActiveFwProfileNames)
        $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound -Enabled True -Action $Action -ErrorAction Stop)
        $idx = $null
        if ($rules.Count -gt 40) {   # many rules (allow rules): read the filters in bulk, much faster than one query per rule
            $idx = @{ port = @{}; addr = @{}; app = @{} }
            foreach ($f in @(Get-NetFirewallPortFilter -PolicyStore ActiveStore -ErrorAction Stop)) { $idx.port[[string]$f.InstanceID] = $f }
            foreach ($f in @(Get-NetFirewallAddressFilter -PolicyStore ActiveStore -ErrorAction Stop)) { $idx.addr[[string]$f.InstanceID] = $f }
            foreach ($f in @(Get-NetFirewallApplicationFilter -PolicyStore ActiveStore -ErrorAction Stop)) { $idx.app[[string]$f.InstanceID] = $f }
        }
        $res.available = $true
        foreach ($r in $rules) {
            # rules that only apply to some other profile than the active one do not count
            $prof = [string]$r.Profile
            if ($active.Count -gt 0 -and $prof -notmatch 'Any') {
                $hit = $false
                foreach ($a in $active) { if ($prof -match $a) { $hit = $true } }
                if (-not $hit) { continue }
            }
            $pf = $null; $af = $null; $app = $null
            if ($idx) { $pf = $idx.port[[string]$r.Name]; $af = $idx.addr[[string]$r.Name]; $app = $idx.app[[string]$r.Name] }
            if (-not $pf) { $pf = @($r | Get-NetFirewallPortFilter -ErrorAction Stop)[0] }
            if (-not $af) { $af = @($r | Get-NetFirewallAddressFilter -ErrorAction Stop)[0] }
            if (-not $app) { $app = @($r | Get-NetFirewallApplicationFilter -ErrorAction Stop)[0] }
            $svc = @($r | Get-NetFirewallServiceFilter -ErrorAction SilentlyContinue)[0]
            if ($svc -and ([string]$svc.Service) -and ([string]$svc.Service) -ine 'Any') { continue }   # service-only rule: cannot apply to this process
            $proto = ([string]$pf.Protocol).ToUpper()
            if ($proto -ne 'ANY' -and $proto -ne 'TCP' -and $proto -ne '6') { continue }
            $portHit = $false
            foreach ($pt in $Ports) { if (Test-PortSpec $pf.RemotePort $pt) { $portHit = $true } }
            if (-not $portHit) { continue }
            if (-not (Test-AddrSpec $af.RemoteAddress $Address)) { continue }
            $disp = [string]$r.DisplayName
            if (-not $disp -or $disp.StartsWith('@')) { $disp = [string]$r.Name }
            $src = [string]$r.PolicyStoreSourceType
            $prog = [string]$app.Program
            $item = [ordered]@{ name = [string]$r.Name; display = $disp; action = $Action; source = $src; program = $prog
                profile = $prof; removable = (Test-RuleRemovable $src $disp) }
            if (-not $prog -or $prog -ieq 'Any' -or ($myExe -and $prog -ieq $myExe)) { $res.applicable += , $item } else { $res.other += , $item }
        }
    } catch {
        $res.available = $false
        $res.error = (Get-RootEx $_.Exception).Message
    }
    return $res
}

function Get-WebBlockRules {
    if ($script:SimFault) {
        $none = @{ available = $true; error = $null; applicable = @(); other = @() }
        if ($script:SimFault -eq 'np_test_rule') {
            $none.applicable = @([ordered]@{ name = '{sim-1}'; display = 'NP-test'; action = 'Block'; source = 'Local'; program = 'Any'; profile = 'Any'; removable = (Test-RuleRemovable 'Local' 'NP-test') })
        } elseif ($script:SimFault -eq 'policy_rule') {
            $none.applicable = @([ordered]@{ name = '{sim-2}'; display = 'Corp-Block-Web'; action = 'Block'; source = 'GroupPolicy'; program = 'Any'; profile = 'Any'; removable = (Test-RuleRemovable 'GroupPolicy' 'Corp-Block-Web') })
        }
        return $none
    }
    return (Find-FirewallRules '1.1.1.1' @(80, 443) 'Block')
}

function Format-RuleEvidence($rule) {
    if ($rule.source -eq 'Local') { return "Blocked by local rule: '$($rule.display)'" }
    return "Blocked by policy rule: '$($rule.display)' (source: $($rule.source); policy-enforced, NetPulse never changes it)"
}

# Fixes that depend on how this PC is configured (pure function: easy to self-test)
function Get-ContextActions([string]$code, $dhcp, [string]$nic) {
    $a = @()
    if (-not $nic) { return $a }
    if ($code -eq 'DNS_FAILURE' -and $dhcp -eq $true) {
        $a += , ([ordered]@{ id = 'reset_dns'; label = 'Reset DNS to automatic (needs administrator)'
            confirm = "Set the DNS servers of '$nic' back to automatic (from DHCP)? The old DNS servers are shown so you can undo it." })
    }
    if (@('BAD_IP_CONFIG', 'GATEWAY_DOWN') -contains $code -and $dhcp -eq $false) {
        $a += , ([ordered]@{ id = 'set_dhcp'; label = 'Switch to automatic IP / DHCP (needs administrator)'
            confirm = "Switch '$nic' from a fixed IP to automatic (DHCP)? The current fixed settings are shown so you can restore them. The connection drops for a few seconds." })
    }
    return $a
}

function Invoke-Fix([string]$action, [string]$rule = '') {
    if (@('flushdns', 'renew_dhcp', 'disable_proxy', 'remove_np_rule', 'reset_dns', 'set_dhcp') -notcontains $action) { Fail-Input 'Unknown fix.' }
    if (@('reset_dns', 'set_dhcp') -contains $action) {
        if (-not (Get-Command Set-DnsClientServerAddress -ErrorAction SilentlyContinue)) { return [ordered]@{ ok = $false; output = 'Windows network cmdlets are not available on this system (this fix works on Windows).' } }
        if (-not (Test-IsAdmin)) { return [ordered]@{ ok = $false; output = 'Administrator rights are needed. Close NetPulse, right-click Run_NetPulse.bat, choose "Run as administrator", then try again.' } }
        # the adapter is looked up again here; nothing from the web page chooses it
        $p = Select-PrimaryAdapter @(Get-Adapters)
        if (-not $p -or $null -eq $p.index) { return [ordered]@{ ok = $false; output = 'No active adapter was found.' } }
        $idx = [int]$p.index
        $before = "Previous values on '$($p.name)': IP $($p.ipv4)/$($p.mask), gateway $($p.gateway), DNS $(@($p.dns) -join ', ')."
        try {
            if ($action -eq 'reset_dns') {
                Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses -ErrorAction Stop
                & ipconfig /flushdns 2>&1 | Out-Null
                return [ordered]@{ ok = $true; output = ("DNS servers set to automatic and the DNS cache flushed. " + $before + "`nTo undo: Settings > Network & internet > adapter > DNS server assignment > Edit > Manual.") }
            }
            Set-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4 -Dhcp Enabled -ErrorAction Stop
            Remove-NetRoute -InterfaceIndex $idx -DestinationPrefix '0.0.0.0/0' -Confirm:$false -ErrorAction SilentlyContinue
            Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.PrefixOrigin.ToString() -eq 'Manual' } | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
            Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses -ErrorAction Stop
            $o = (& ipconfig /renew 2>&1 | Out-String).Trim()
            return [ordered]@{ ok = $true; output = ("Adapter switched to automatic IP (DHCP). " + $before + "`n" + $o + "`nTo restore the fixed settings: Settings > Network & internet > adapter > IP assignment > Edit > Manual.") }
        } catch {
            return [ordered]@{ ok = $false; output = ("Not completed: " + $_.Exception.Message + "`n" + $before) }
        }
    }
    if (@('flushdns', 'renew_dhcp') -contains $action -and -not (Get-Command ipconfig -ErrorAction SilentlyContinue)) {
        return [ordered]@{ ok = $false; output = 'ipconfig is not available on this system (fixes work on Windows).' }
    }
    switch ($action) {
        'flushdns' {
            $out = (& ipconfig /flushdns 2>&1 | Out-String).Trim()
            return [ordered]@{ ok = ($LASTEXITCODE -eq 0); output = $out }
        }
        'renew_dhcp' {
            if (-not (Test-IsAdmin)) {
                return [ordered]@{ ok = $false; output = 'Administrator rights are needed. Close NetPulse, right-click Run_NetPulse.bat, choose "Run as administrator", then try again.' }
            }
            $o1 = (& ipconfig /release 2>&1 | Out-String).Trim()
            $o2 = (& ipconfig /renew 2>&1 | Out-String).Trim()
            return [ordered]@{ ok = ($LASTEXITCODE -eq 0); output = ($o1 + "`n" + $o2) }
        }
        'disable_proxy' {
            $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
            $before = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
            $note = "Previous values: ProxyEnable=$($before.ProxyEnable), ProxyServer=$($before.ProxyServer)."
            Set-ItemProperty -Path $key -Name ProxyEnable -Value 0 -ErrorAction Stop
            $pac = ''
            if ($before.AutoConfigURL) { $pac = "`nNote: an automatic proxy script is also set ($($before.AutoConfigURL)) and was NOT changed." }
            return [ordered]@{ ok = $true; output = ("Manual proxy turned off. " + $note + $pac + "`nTo undo: Settings > Network & internet > Proxy > turn 'Use a proxy server' on.") }
        }
        'remove_np_rule' {
            # Removes ONLY NetPulse's own temporary test rule (NP-test...), stored locally. Policy rules are never touched.
            if ($rule -notmatch '^NP-test[A-Za-z0-9 _.\-]{0,40}$') { Fail-Input 'Only NetPulse test rules (name starts with NP-test) can be removed.' }
            if (-not (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue)) { return [ordered]@{ ok = $false; output = 'Windows Firewall cmdlets are not available on this system.' } }
            if (-not (Test-IsAdmin)) { return [ordered]@{ ok = $false; output = 'Administrator rights are needed to remove a firewall rule. Run NetPulse as administrator and try again.' } }
            $found = @(Get-NetFirewallRule -PolicyStore PersistentStore -DisplayName $rule -ErrorAction SilentlyContinue)
            if ($found.Count -eq 0) {
                $pol = @(Get-NetFirewallRule -PolicyStore ActiveStore -DisplayName $rule -ErrorAction SilentlyContinue)
                if ($pol.Count -gt 0) { return [ordered]@{ ok = $false; output = "Rule '$rule' exists but is NOT a local rule (policy-enforced). NetPulse does not change policy rules: ask the security/IT admin." } }
                return [ordered]@{ ok = $false; output = "No local rule named '$rule' was found." }
            }
            $removed = 0; $kept = 0
            foreach ($fr in $found) {
                $src = [string]$fr.PolicyStoreSourceType
                if (-not $src) { $src = 'Local' }   # PersistentStore only ever holds local rules
                if (Test-RuleRemovable $src ([string]$fr.DisplayName)) {
                    Remove-NetFirewallRule -Name $fr.Name -PolicyStore PersistentStore -ErrorAction Stop
                    $removed++
                } else { $kept++ }
            }
            return [ordered]@{ ok = ($removed -gt 0); output = "Removed $removed local test rule(s) named '$rule'. Not removed (not a NetPulse test rule): $kept." }
        }
        default { Fail-Input 'Unknown fix.' }
    }
}

# ------------------------------------------------------------------ latency / traceroute
function Get-RttStats($rtts, [int]$sent) {
    $rtts = @($rtts)
    $received = $rtts.Count
    if ($received -eq 0) {
        return [ordered]@{ sent = $sent; received = 0; loss_pct = 100.0; min_ms = $null; avg_ms = $null; max_ms = $null; jitter_ms = $null }
    }
    $jit = 0.0
    if ($received -gt 1) {
        $sum = 0.0
        for ($i = 1; $i -lt $received; $i++) { $sum += [math]::Abs($rtts[$i] - $rtts[$i - 1]) }
        $jit = $sum / ($received - 1)
    }
    $m = $rtts | Measure-Object -Minimum -Maximum -Average
    return [ordered]@{ sent = $sent; received = $received; loss_pct = (Round1 (($sent - $received) * 100.0 / $sent)); min_ms = (Round1 $m.Minimum)
        avg_ms = (Round1 $m.Average); max_ms = (Round1 $m.Maximum); jitter_ms = (Round1 $jit) }
}

function Get-QualityVerdict($s) {
    if ($s.received -eq 0) { return 'No replies' }
    $jit = 0.0
    if ($null -ne $s.jitter_ms) { $jit = $s.jitter_ms }
    if ($s.loss_pct -ge 10 -or $s.avg_ms -gt 300) { return 'Poor' }
    if ($s.loss_pct -gt 1 -or $s.avg_ms -gt 100 -or $jit -gt 30) { return 'Fair' }
    return 'Good'
}

function Get-PingStats([string]$h, [int]$count = 10) {
    $r = Invoke-Ping $h $count
    $s = Get-RttStats $r.rtts $r.sent
    $out = [ordered]@{ host = $h; method = $r.method }
    foreach ($k in $s.Keys) { $out[$k] = $s[$k] }
    $out.rtts = @($r.rtts)
    $out.verdict = Get-QualityVerdict $s
    return $out
}

function Find-SlowHop($hops, [double]$jump = 40.0) {
    # the first answering hop is only the baseline (over a VPN it already holds the whole tunnel round trip)
    $prev = $null
    $answered = @($hops | Where-Object { $null -ne $_.avg_ms })
    for ($i = 0; $i -lt $answered.Count; $i++) {
        $h = $answered[$i]
        if ($null -eq $prev) { $prev = [double]$h.avg_ms; continue }
        if (($h.avg_ms - $prev) -ge $jump) {
            # a router that only de-prioritises its own ICMP replies shows a spike that later hops do not share: not a real delay
            $later = @($answered | Select-Object -Skip ($i + 1))
            $dropsBack = $false
            if ($later.Count -gt 0) {
                # plain loop: hops are ordered hashtables, and Measure-Object -Property does not read hashtable keys
                $min = [double]::MaxValue
                foreach ($x in $later) { if ([double]$x.avg_ms -lt $min) { $min = [double]$x.avg_ms } }
                $dropsBack = (($min -lt ($prev + $jump / 2)) -or ($min -lt ([double]$h.avg_ms - $jump / 2)))
            }
            if (-not $dropsBack) { return [ordered]@{ hop = $h.hop; ip = $h.ip; jump_ms = (Round1 ($h.avg_ms - $prev)) } }
            continue
        }
        $prev = $h.avg_ms
    }
    return $null
}

function Get-NatNote($hops) {
    # two private hops in a row at the start = a router behind another router (double NAT)
    $first = @($hops | Select-Object -First 2 | Where-Object { $_.ip } | ForEach-Object { $_.ip })
    if ($first.Count -eq 2 -and (Test-PrivateIp (ConvertTo-Long $first[0])) -and (Test-PrivateIp (ConvertTo-Long $first[1]))) {
        return "Hops 1 and 2 ($($first[0]), $($first[1])) are both private addresses: double NAT (a router behind another router). It works, but port forwarding and some VPN/gaming/VoIP setups can break."
    }
    return ''
}

function Invoke-Trace([string]$h, [int]$maxHops = 20) {
    if (-not (Test-ValidHost $h)) { Fail-Input 'Enter a valid host name or IPv4 address.' }
    if ($script:SimFault) {
        return [ordered]@{ host = $h; available = $true; hops = @(); slow_hop = $null; note = 'Traceroute is not simulated.' }
    }
    $ping = New-Object System.Net.NetworkInformation.Ping
    $buf = New-Object byte[] 32
    $hops = @()
    $silent = 0
    $target = $h
    $parsedIp = $null
    if (-not [System.Net.IPAddress]::TryParse($h, [ref]$parsedIp)) {
        $resolved = @(Resolve-NameV4 $h)
        if ($resolved.Count -eq 0) { return [ordered]@{ host = $h; available = $false; hops = @(); slow_hop = $null; note = "Cannot resolve $h (DNS problem?)." } }
        $target = $resolved[0]
    }
    for ($ttl = 1; $ttl -le $maxHops; $ttl++) {
        $opt = New-Object System.Net.NetworkInformation.PingOptions($ttl, $true)
        $rtts = @(); $ip = $null; $done = $false
        for ($k = 0; $k -lt 2; $k++) {
            try {
                $sw = [System.Diagnostics.Stopwatch]::StartNew()
                $r = $ping.Send($target, 1500, $buf, $opt)
                $sw.Stop()
                $st = $r.Status.ToString()
                if ($st -eq 'TtlExpired' -or $st -eq 'Success') {
                    $ip = $r.Address.ToString()
                    $rt = [double]$r.RoundtripTime
                    if ($rt -le 0) { $rt = [math]::Round($sw.Elapsed.TotalMilliseconds, 1) }  # Windows reports 0 ms for TTL-expired replies
                    $rtts += $rt
                    if ($st -eq 'Success') { $done = $true }
                }
            } catch {
                return [ordered]@{ host = $h; available = $false; hops = @(); slow_hop = $null; note = 'Traceroute failed: ' + (Get-RootEx $_.Exception).Message }
            }
        }
        $avg = $null
        if ($rtts.Count -gt 0) { $avg = Round1 (($rtts | Measure-Object -Average).Average) }
        $hops += , ([ordered]@{ hop = $ttl; ip = $ip; rtts = $rtts; avg_ms = $avg })
        if ($done) { break }
        if ($rtts.Count -eq 0) { $silent++ } else { $silent = 0 }
        if ($silent -ge 5) { break }
    }
    return [ordered]@{ host = $h; available = $true; hops = $hops; slow_hop = (Find-SlowHop $hops); note = (Get-NatNote $hops) }
}

# ------------------------------------------------------------------ subnet calculator
function Get-IpClass([long]$n) {
    $first = [math]::Floor($n / 16777216)
    if ($first -le 127) { return 'A' }
    if ($first -le 191) { return 'B' }
    if ($first -le 223) { return 'C' }
    if ($first -le 239) { return 'D (multicast)' }
    return 'E (reserved)'
}

function Test-PrivateIp([long]$n) {
    $b1 = [math]::Floor($n / 16777216); $b2 = [math]::Floor($n / 65536) % 256
    return ($b1 -eq 10) -or ($b1 -eq 127) -or ($b1 -eq 192 -and $b2 -eq 168) -or ($b1 -eq 172 -and $b2 -ge 16 -and $b2 -le 31) -or ($b1 -eq 169 -and $b2 -eq 254)
}

function Read-IpSpec([string]$spec) {
    $spec = $spec.Trim()
    $ip = $null; $prefix = $null
    if ($spec -match '^(\d+\.\d+\.\d+\.\d+)\s*/\s*(\d+)$') { $ip = $Matches[1]; $prefix = [int]$Matches[2] }
    elseif ($spec -match '^(\d+\.\d+\.\d+\.\d+)\s*/\s*(\d+\.\d+\.\d+\.\d+)$') { $ip = $Matches[1]; $prefix = Get-PrefixFromMask $Matches[2] }
    elseif ($spec -match '^(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)$') { $ip = $Matches[1]; $prefix = Get-PrefixFromMask $Matches[2] }
    elseif ($spec -match '^(\d+\.\d+\.\d+\.\d+)$') { $ip = $Matches[1]; $prefix = 32 }
    if (-not $ip) { Fail-Input "Cannot read '$spec'. Use 192.168.1.10/24 or '192.168.1.10 255.255.255.0'." }
    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($ip, [ref]$parsed)) { Fail-Input "'$ip' is not a valid IPv4 address." }
    if ($prefix -lt 0 -or $prefix -gt 32) { Fail-Input 'Prefix must be between 0 and 32.' }
    return @{ ip = $ip; prefix = $prefix }
}

function Get-SubnetInfo([string]$spec) {
    $r = Read-IpSpec $spec
    $ipN = ConvertTo-Long $r.ip
    $p = $r.prefix
    $mask = Get-MaskLong $p
    $net = $ipN -band $mask
    $total = [long][math]::Pow(2, 32 - $p)
    $bc = $net + $total - 1
    if ($p -le 30) { $usable = $total - 2; $first = $net + 1; $last = $bc - 1 }
    elseif ($p -eq 31) { $usable = 2; $first = $net; $last = $bc }
    else { $usable = 1; $first = $net; $last = $net }
    return [ordered]@{
        'input' = $r.ip; network = (ConvertFrom-Long $net); prefix = $p; cidr = ('{0}/{1}' -f (ConvertFrom-Long $net), $p)
        netmask = (ConvertFrom-Long $mask); wildcard = (ConvertFrom-Long (4294967295 - $mask)); broadcast = (ConvertFrom-Long $bc)
        first_host = (ConvertFrom-Long $first); last_host = (ConvertFrom-Long $last); usable_hosts = $usable; total_addresses = $total
        'class' = (Get-IpClass $ipN); 'private' = (Test-PrivateIp $ipN)
    }
}

function Get-VlsmPlan([string]$base, [string]$reqText) {
    $b = Read-IpSpec $base
    $netMask = Get-MaskLong $b.prefix
    $start = (ConvertTo-Long $b.ip) -band $netMask
    $end = $start + [long][math]::Pow(2, 32 - $b.prefix)
    $reqs = @()
    foreach ($chunk in $reqText.Split(',')) {
        if (-not $chunk.Trim()) { continue }
        $parts = $chunk.Split('=')
        $cnt = 0
        if ($parts.Count -ne 2 -or -not [int]::TryParse($parts[1].Trim(), [ref]$cnt) -or $cnt -lt 1) { Fail-Input "Bad requirement '$chunk'. Use Name=Hosts, e.g. Sales=50,IT=20." }
        $reqs += , @{ name = $parts[0].Trim(); hosts = $cnt }
    }
    if ($reqs.Count -eq 0) { Fail-Input 'No requirements given, use e.g. Sales=50,IT=20' }
    $cursor = $start
    $plan = @()
    foreach ($r in ($reqs | Sort-Object { - $_.hosts })) {
        $bits = [math]::Max(2, [int][math]::Ceiling([math]::Log($r.hosts + 2, 2)))
        $size = [long][math]::Pow(2, $bits)
        $cursor = [long]([math]::Ceiling($cursor / $size) * $size)
        if (($cursor + $size) -gt $end) { Fail-Input "$base is too small: cannot fit $($r.name) ($($r.hosts) hosts)" }
        $info = Get-SubnetInfo ('{0}/{1}' -f (ConvertFrom-Long $cursor), (32 - $bits))
        $info.name = $r.name; $info.requested_hosts = $r.hosts; $info.spare_hosts = $info.usable_hosts - $r.hosts
        $plan += , $info
        $cursor += $size
    }
    return [ordered]@{ base = ('{0}/{1}' -f (ConvertFrom-Long $start), $b.prefix); plan = $plan; unused_addresses = ($end - $cursor) }
}

# ------------------------------------------------------------------ Wi-Fi
function Get-SignalQuality($pct) {
    if ($null -eq $pct) { return 'Unknown' }
    if ($pct -ge 70) { return 'Good' }
    if ($pct -ge 40) { return 'Fair' }
    return 'Weak'
}

function Get-WifiAdvice($connected, $nearby) {
    $advice = @()
    if (-not $connected -or -not $connected.channel -or $connected.channel -gt 14) { return $advice }
    $chans = @($nearby | Where-Object { $_.channel -and $_.channel -le 14 } | ForEach-Object { $_.channel })
    $cur = [int]$connected.channel
    $load = { param($c) @($chans | Where-Object { [math]::Abs($_ - $c) -le 4 }).Count }
    $best = 1; $bestLoad = & $load 1
    foreach ($c in @(6, 11)) { $l = & $load $c; if ($l -lt $bestLoad) { $best = $c; $bestLoad = $l } }
    $curLoad = (& $load $cur) - 1
    if ($curLoad -gt $bestLoad -and $best -ne $cur) {
        $advice += "2.4 GHz channel $cur is crowded ($curLoad other networks overlap). Channel $best is quieter ($bestLoad). Change it in the router settings."
    }
    if ($null -ne $connected.signal_pct -and $connected.signal_pct -lt 40) {
        $advice += 'Signal is weak: move closer to the access point, remove obstacles, or add an access point.'
    }
    return $advice
}

function Get-WifiReport {
    if ($script:SimFault) {
        if ($script:SimFault -eq 'weak_wifi') {
            return [ordered]@{ available = $true; quality = 'Weak'; connected = [ordered]@{ ssid = 'Office-WiFi'; signal_pct = 28; channel = 6 }; nearby = @()
                advice = @('Signal is weak: move closer to the access point or add one.') }
        }
        if ($script:SimFault -eq 'wifi_jitter') { return [ordered]@{ available = $true; quality = 'Fair'; connected = [ordered]@{ ssid = 'Office-WiFi'; signal_pct = 55; channel = 11 }; nearby = @(); advice = @() } }
        return [ordered]@{ available = $true; quality = 'Good'; connected = [ordered]@{ ssid = 'Office-WiFi'; signal_pct = 82; channel = 11 }; nearby = @(); advice = @() }
    }
    if (-not (Get-Command netsh -ErrorAction SilentlyContinue)) {
        return [ordered]@{ available = $false; note = 'netsh not available (Wi-Fi check works on Windows).' }
    }
    $text = (& netsh wlan show interfaces 2>&1 | Out-String)
    $fields = @{}
    foreach ($line in ($text -split "`r?`n")) {
        if ($line -match '^\s*([^:]+?)\s*:\s*(.*)$') { $k = $Matches[1].ToLower(); if (-not $fields.ContainsKey($k)) { $fields[$k] = $Matches[2].Trim() } }
    }
    $connected = $null
    if ($fields['state'] -and $fields['state'].ToLower() -eq 'connected') {
        $sig = ($fields['signal'] -replace '\D', ''); $chan = ($fields['channel'] -replace '\D', '')
        $connected = [ordered]@{ ssid = $fields['ssid']; bssid = $fields['bssid']; signal_pct = $(if ($sig) { [int]$sig } else { $null })
            channel = $(if ($chan) { [int]$chan } else { $null }); radio = $fields['radio type']; security = $fields['authentication'] }
    }
    $nearby = @()
    $ntext = (& netsh wlan show networks mode=bssid 2>&1 | Out-String)
    $ssid = ''; $cur = $null
    foreach ($line in ($ntext -split "`r?`n")) {
        if ($line -match '^\s*SSID\s+\d+\s*:\s*(.*)$') { $ssid = $Matches[1].Trim(); continue }
        if ($line -match '^\s*BSSID\s+\d+\s*:') {
            if ($cur) { $nearby += , $cur }
            $name = $ssid; if (-not $name) { $name = '(hidden)' }
            $cur = [ordered]@{ ssid = $name; channel = $null; signal_pct = $null }; continue
        }
        if ($cur -and $line -match '^\s*(Signal|Channel)\s*:\s*(\d+)') {
            if ($Matches[1] -eq 'Signal') { $cur.signal_pct = [int]$Matches[2] } else { $cur.channel = [int]$Matches[2] }
        }
    }
    if ($cur) { $nearby += , $cur }
    if (-not $connected) {
        return [ordered]@{ available = $true; connected = $null; nearby = $nearby; quality = 'Not connected'; advice = @('Not connected to Wi-Fi (or no wireless adapter).') }
    }
    $adv = @(Get-WifiAdvice $connected $nearby)
    if ($nearby.Count -eq 0) { $adv += 'Nearby networks could not be listed. On Windows 11 turn on Location (Settings > Privacy & security > Location) so apps can scan Wi-Fi.' }
    return [ordered]@{ available = $true; connected = $connected; nearby = $nearby; quality = (Get-SignalQuality $connected.signal_pct); advice = $adv }
}

# ------------------------------------------------------------------ services
function Get-ServiceCheck([string]$h, [string]$preset = 'office', [int]$timeoutMs = 1500, [bool]$safe = $false) {
    if (-not (Test-ValidHost $h)) { Fail-Input 'Enter a valid host name or IPv4 address.' }
    if (-not $script:Presets.ContainsKey($preset)) { $preset = 'office' }
    $ports = if ($safe) { @($script:SafePorts) } else { @($script:Presets[$preset] | Sort-Object) }
    $results = @()
    if ($safe) {
        # Safe mode: max 5 ports, 50-150ms jitter between probes, connect only
        foreach ($port in $ports) {
            if (-not $script:SimFault) { Start-Sleep -Milliseconds (Get-Random -Minimum 50 -Maximum 151) }
            $r = Test-TcpPort $h $port $timeoutMs
            $svc = 'Unknown'; if ($script:ServiceNames.ContainsKey([int]$port)) { $svc = $script:ServiceNames[[int]$port] }
            $results += , ([ordered]@{ port = $port; service = $svc; state = $r.state; ms = $r.ms; meaning = $script:Meaning[$r.state] })
        }
    } else {
        $items = @()
        foreach ($port in $ports) {
            if ($script:SimFault) { $items += , @{ port = $port; client = $null; task = $null }; continue }
            $c = New-Object System.Net.Sockets.TcpClient
            $items += , @{ port = $port; client = $c; task = $c.ConnectAsync($h, $port) }
        }
        foreach ($it in $items) {
            $state = 'filtered'
            if ($script:SimFault) { $state = (Test-TcpPort $h $it.port).state }
            else {
                try {
                    if ($it.task.Wait($timeoutMs)) { $state = 'open' }
                } catch {
                    $ex = Get-RootEx $_.Exception
                    if ($ex -is [System.Net.Sockets.SocketException] -and $ex.SocketErrorCode.ToString() -eq 'ConnectionRefused') { $state = 'closed' } else { $state = 'unreachable' }
                }
                try { $it.client.Close() } catch { }
            }
            $svc = 'Unknown'; if ($script:ServiceNames.ContainsKey([int]$it.port)) { $svc = $script:ServiceNames[[int]$it.port] }
            $results += , ([ordered]@{ port = $it.port; service = $svc; state = $state; ms = $null; meaning = $script:Meaning[$state] })
        }
    }
    $up = @($results | Where-Object { $_.state -eq 'open' -or $_.state -eq 'closed' }).Count -gt 0
    $summary = 'No port answered. The host may be offline, on another VLAN, or fully firewalled.'
    if ($up) { $summary = 'Host is on the network (it answered at least once).' }
    $out = [ordered]@{ host = $h; results = $results; host_up = $up; summary = $summary }
    if ($safe) { $out.info = 'Safe mode: only ports 53, 80, 443, 445 and 3389 were checked. Turn on Deep scan for other ports.' }
    return $out
}

# ------------------------------------------------------------------ system health
function Get-HealthInfo {
    $os = $null
    try { $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop } catch { $os = $null }
    $mem = [ordered]@{}
    $uptime = $null
    $osName = [Environment]::OSVersion.VersionString
    if ($os) {
        $total = [double]$os.TotalVisibleMemorySize; $free = [double]$os.FreePhysicalMemory
        if ($total -gt 0) { $mem = [ordered]@{ total_mb = [math]::Round($total / 1024); used_pct = [int][math]::Round(($total - $free) * 100 / $total) } }
        $uptime = Round1 (((Get-Date) - $os.LastBootUpTime).TotalDays)
        $osName = $os.Caption
    }
    $disks = @()
    foreach ($d in [System.IO.DriveInfo]::GetDrives()) {
        try {
            if ($d.DriveType.ToString() -eq 'Fixed' -and $d.IsReady -and $d.TotalSize -gt 0) {
                $disks += , ([ordered]@{ mount = $d.Name; total_gb = (Round1 ($d.TotalSize / 1e9)); free_gb = (Round1 ($d.TotalFreeSpace / 1e9)); used_pct = (Round1 (($d.TotalSize - $d.TotalFreeSpace) * 100 / $d.TotalSize)) })
            }
        } catch { }
    }
    $reboot = $null
    try {
        $reboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
        (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
    } catch { $reboot = $null }
    return [ordered]@{ hostname = [Environment]::MachineName; os = $osName; cpu_count = [Environment]::ProcessorCount; memory = $mem; disks = $disks
        uptime_days = $uptime; reboot_pending = $reboot; collected = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') }
}

function Get-HealthChecks($info) {
    $checks = @()
    foreach ($d in @($info.disks)) {
        $pct = $d.used_pct
        $status = 'GOOD'; $fix = ''
        # percent alone is misleading on big disks (85% of 4 TB is still 600 GB free)
        $freeGb = if ($null -ne $d.free_gb) { [double]$d.free_gb } else { 0 }
        if ($pct -ge 90 -and $freeGb -lt 20) { $status = 'ISSUE' } elseif ($pct -ge 80 -and $freeGb -lt 50) { $status = 'WARN' }
        if ($status -ne 'GOOD') { $fix = 'Free space: empty temp files and Recycle Bin, uninstall unused apps, move large files.' }
        $checks += , (New-Check ('disk_' + $d.mount) 'System' ('Disk ' + $d.mount) $status "$pct% used of $($d.total_gb) GB ($($d.free_gb) GB free)" $fix)
    }
    if ($info.memory -and $info.memory.used_pct -ne $null) {
        $pct = $info.memory.used_pct
        $status = 'GOOD'; $fix = ''
        if ($pct -ge 90) { $status = 'WARN'; $fix = 'Close heavy apps/browser tabs or add RAM.' }
        $checks += , (New-Check 'memory' 'System' 'Memory' $status "$pct% of $($info.memory.total_mb) MB in use" $fix)
    }
    if ($null -ne $info.uptime_days) {
        $status = 'GOOD'; $fix = ''
        if ($info.uptime_days -ge 30) { $status = 'WARN'; $fix = 'Use Restart (not Shut down: Windows Fast Startup keeps this counter running). It clears many driver, network and update problems.' }
        $checks += , (New-Check 'uptime' 'System' 'Uptime' $status "$($info.uptime_days) days since last restart" $fix)
    }
    if ($info.reboot_pending -eq $true) {
        $checks += , (New-Check 'reboot' 'System' 'Pending restart' 'WARN' 'The OS is waiting for a restart to finish updates.' 'Save work and restart the computer.')
    }
    return $checks
}

# ------------------------------------------------------------------ LAN discovery
function Get-ArpTable {
    $table = @{}
    $text = ''
    try { $text = (& arp -a 2>$null | Out-String) } catch { $text = '' }
    foreach ($m in [regex]::Matches($text, '(?m)^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+\w+')) {
        $mac = $m.Groups[2].Value.ToUpper().Replace('-', ':')
        if ($mac -ne 'FF:FF:FF:FF:FF:FF') { $table[$m.Groups[1].Value] = $mac }
    }
    if ($table.Count -eq 0) {
        try {
            $text = (& ip neigh 2>$null | Out-String)
            foreach ($m in [regex]::Matches($text, '(?m)^(\d+\.\d+\.\d+\.\d+)\s+dev\s+\S+\s+lladdr\s+([0-9a-fA-F:]{17})')) { $table[$m.Groups[1].Value] = $m.Groups[2].Value.ToUpper() }
        } catch { }
    }
    return $table
}

$script:OuiDb = $null
function Get-VendorHint([string]$mac) {
    $first = [Convert]::ToInt32($mac.Substring(0, 2), 16)
    if (($first -band 2) -ne 0) { return 'Private/randomised MAC (typical for phones and tablets)' }
    $key = $mac.Substring(0, 8).ToUpper()
    if ($null -eq $script:OuiDb) {
        $script:OuiDb = @{}
        $file = Join-Path $script:Root 'data\oui.csv'
        if (Test-Path $file) {
            try {
                foreach ($row in (Import-Csv -Path $file)) {
                    $a = ([string]$row.Assignment).Trim().ToUpper()
                    if ($a.Length -eq 6) { $script:OuiDb[($a.Substring(0, 2) + ':' + $a.Substring(2, 2) + ':' + $a.Substring(4, 2))] = $row.'Organization Name' }
                }
            } catch { }
        }
    }
    if ($script:OuiDb.ContainsKey($key)) { return $script:OuiDb[$key] }
    if ($script:Oui.ContainsKey($key)) { return $script:Oui[$key] }
    return 'Unknown (not in built-in list)'
}

function Get-ArpNeighbours {
    $adapters = @(Get-Adapters)
    $primary = Select-PrimaryAdapter $adapters
    if (-not $primary) { return [ordered]@{ cidr = $null; devices = @(); note = 'No active network adapter found.' } }
    $pfx = Get-PrefixFromMask $primary.mask
    $netLong = (ConvertTo-Long $primary.ipv4) -band (Get-MaskLong $pfx)
    $maskLong = Get-MaskLong $pfx
    $bcLong = $netLong + [long][math]::Pow(2, 32 - $pfx) - 1
    $cidr = ('{0}/{1}' -f (ConvertFrom-Long $netLong), $pfx)
    $arp = Get-ArpTable
    $sorted = @($arp.Keys | Sort-Object { ConvertTo-Long $_ })
    $devices = @()
    foreach ($ip in $sorted) {
        $ipL = ConvertTo-Long $ip
        if ((($ipL -band $maskLong) -ne $netLong) -or $ipL -eq $netLong -or $ipL -eq $bcLong) { continue }
        $firstOct = [math]::Floor($ipL / 16777216)
        if ($firstOct -ge 224) { continue }
        $mac = $arp[$ip]
        $role = ''
        if ($ip -eq $primary.ipv4) { $role = 'This computer' } elseif ($ip -eq $primary.gateway) { $role = 'Default gateway' }
        $devices += , ([ordered]@{ ip = $ip; mac = $mac; vendor = (Get-VendorHint $mac); hostname = ''; replied_ping = $null; role = $role })
    }
    $info = 'Safe mode: only devices this computer talked to recently are shown (the ARP cache); nothing was sent to the network. Turn on Deep scan for a full sweep.'
    return [ordered]@{ cidr = $cidr; scanned = 0; devices = $devices; note = ''; info = $info; mode = 'arp-cache' }
}

function Invoke-LanSweep([string]$cidr) {
    $adapters = @(Get-Adapters)
    $primary = Select-PrimaryAdapter $adapters
    if (-not $cidr) {
        if (-not $primary) { return [ordered]@{ cidr = $null; devices = @(); note = 'No active network adapter found.' } }
        $pfx = Get-PrefixFromMask $primary.mask
        $cidr = ('{0}/{1}' -f (ConvertFrom-Long ((ConvertTo-Long $primary.ipv4) -band (Get-MaskLong $pfx))), $pfx)
    }
    $r = Read-IpSpec $cidr
    if ($r.prefix -lt 22) { Fail-Input "/$($r.prefix) is too large to sweep. Use /22 or smaller." }
    $net = (ConvertTo-Long $r.ip) -band (Get-MaskLong $r.prefix)
    $total = [long][math]::Pow(2, 32 - $r.prefix)
    $ips = @()
    for ($n = $net + 1; $n -lt ($net + $total - 1); $n++) { $ips += (ConvertFrom-Long $n) }
    if ($script:SimFault) { return [ordered]@{ cidr = ('{0}/{1}' -f (ConvertFrom-Long $net), $r.prefix); scanned = $ips.Count; devices = @(); note = 'LAN sweep is not simulated.' } }
    $jobs = @()
    foreach ($ip in $ips) {
        $p = New-Object System.Net.NetworkInformation.Ping
        $jobs += , @{ ip = $ip; ping = $p; task = $p.SendPingAsync($ip, 1000) }
    }
    $alive = @{}
    foreach ($j in $jobs) {
        try { if ($j.task.Wait(5000) -and $j.task.Result.Status.ToString() -eq 'Success') { $alive[$j.ip] = $true } } catch { }
    }
    $arp = Get-ArpTable
    $found = @{}
    foreach ($ip in $alive.Keys) { $found[$ip] = $true }
    foreach ($ip in $arp.Keys) { if ($ips -contains $ip) { $found[$ip] = $true } }
    $sorted = @($found.Keys | Sort-Object { ConvertTo-Long $_ })
    $names = @{}
    foreach ($ip in $sorted) { try { $names[$ip] = [System.Net.Dns]::GetHostEntryAsync($ip) } catch { } }
    $deadline = (Get-Date).AddSeconds(5)
    $devices = @()
    foreach ($ip in $sorted) {
        $mac = ''; if ($arp.ContainsKey($ip)) { $mac = $arp[$ip] } elseif ($primary -and $ip -eq $primary.ipv4) { $mac = $primary.mac }
        $host_ = ''
        if ($names.ContainsKey($ip)) {
            $left = [int][math]::Max(50, ($deadline - (Get-Date)).TotalMilliseconds)
            try { if ($names[$ip].Wait($left)) { $host_ = $names[$ip].Result.HostName } } catch { }
        }
        $role = ''
        if ($primary -and $ip -eq $primary.ipv4) { $role = 'This computer' } elseif ($primary -and $ip -eq $primary.gateway) { $role = 'Default gateway' }
        $vendor = ''; if ($mac) { $vendor = Get-VendorHint $mac }
        $devices += , ([ordered]@{ ip = $ip; mac = $mac; vendor = $vendor; hostname = $host_; replied_ping = [bool]$alive.ContainsKey($ip); role = $role })
    }
    return [ordered]@{ cidr = ('{0}/{1}' -f (ConvertFrom-Long $net), $r.prefix); scanned = $ips.Count; devices = $devices; note = '' }
}

# ------------------------------------------------------------------ diagnosis engine
# False-positive guards (same rules as the Linux edition, each has a simulated scenario):
#   re-test before blaming | ICMP blocked is not "down" (TCP + ARP) | proxy-only office is healthy
#   two DNS domains and two web URLs must fail | jitter alone is a note, only real loss/latency is a fault
$script:InternetIps = @('1.1.1.1', '8.8.8.8')
$script:TestDomains = @('example.com', 'www.google.com')
$script:WebUrls = @('http://connectivitycheck.gstatic.com/generate_204', 'http://cp.cloudflare.com/generate_204')

function Invoke-Retry([scriptblock]$fn, [scriptblock]$ok, [int]$tries = 3, [string]$kind = 'net') {
    $factors = if ($kind -eq 'http') { @(1.0, 1.5, 2.2) } else { @(1.0, 1.75, 3.0) }
    $base = $script:BaseScale
    $res = $null
    try {
        for ($n = 1; $n -le $tries; $n++) {
            $script:CurrentAttempt = $n
            $idx = [math]::Min($n, $factors.Count) - 1
            $script:TimeoutScale = $base * $factors[$idx]
            $res = & $fn
            if (& $ok $res) { break }
            if ($n -lt $tries -and -not $script:SimFault) { Start-Sleep -Milliseconds 700 }
        }
    } finally {
        $script:CurrentAttempt = 1
        $script:TimeoutScale = $base
    }
    if ($null -eq $res) { return @() }
    return $res
}

function Test-Reach([string]$h, [int]$count = 3, [bool]$useNeighbor = $false) {
    $once = {
        $p = Invoke-Ping $h $count
        if ($p.received -gt 0) {
            $avg = ($p.rtts | Measure-Object -Average).Average
            return @{ reachable = $true; via = 'icmp'; rtt_ms = (Round1 $avg) }
        }
        foreach ($port in @(443, 80, 53)) {
            $t = Test-TcpPort $h $port 1500
            if ($t.state -eq 'open' -or $t.state -eq 'closed') { return @{ reachable = $true; via = "tcp/$port ($($t.state))"; rtt_ms = $t.ms } }
        }
        $st = 'unknown'
        if ($useNeighbor) { $st = Get-NeighborState $h }
        if ($st -eq 'reachable') { return @{ reachable = $true; via = 'arp (ping/TCP filtered)'; rtt_ms = $null; neighbor = $st } }
        return @{ reachable = $false; via = $null; rtt_ms = $null; neighbor = $st }
    }
    return (Invoke-Retry $once { param($r) $r.reachable })
}

function Format-Reach($r) {
    if (-not $r.reachable) { return 'no reply' }
    if ($null -ne $r.rtt_ms) { return "$($r.rtt_ms) ms via $($r.via)" }
    return "via $($r.via)"
}

function Measure-Quality([string]$h) {
    # up to 3 runs with growing timeouts; the best run counts (one lost ping or a slow VPN reply is not a fault)
    $runs = New-Object System.Collections.ArrayList
    $once = { $p = Invoke-Ping $h 10 1000; $s = Get-RttStats $p.rtts $p.sent; [void]$runs.Add($s); return $s }
    $null = Invoke-Retry $once { param($r) $r.loss_pct -eq 0 }
    $best = $runs[0]
    foreach ($r in $runs) { if ($r.loss_pct -lt $best.loss_pct) { $best = $r } }
    return $best
}

function Get-QualityRate($st, [string]$kind) {
    if ($st.received -eq 0) { return 'No replies' }
    $avgLimit = 300; $jitLimit = 150
    if ($kind -eq 'LAN') { $avgLimit = 100; $jitLimit = 50 }
    $jit = 0.0; if ($null -ne $st.jitter_ms) { $jit = $st.jitter_ms }
    if ($st.loss_pct -ge 10 -or $st.avg_ms -gt $avgLimit -or $jit -gt $jitLimit) { return 'Degraded' }
    if ($st.loss_pct -gt 0 -or $jit -gt 30 -or ($kind -eq 'internet' -and $st.avg_ms -gt 150)) { return 'Note' }
    return 'Good'
}

function Invoke-WebTry([bool]$useProxy) {
    # tries each test URL (each retried once); stops at the first clean HTTP 204
    $out = @()
    foreach ($u in $script:WebUrls) {
        $r = Invoke-Retry { Invoke-HttpProbe $u $useProxy } { param($x) $x.ok } 3 'http'
        $out += , $r
        if ($r.ok -and $r.status -eq 204) { break }
    }
    return $out
}

function Get-WebGood($res) {
    return (@($res) | Where-Object { $_.ok -and $_.status -eq 204 } | Select-Object -First 1)
}

function Get-FreshClockReading {
    # a SECOND clock reading: a fresh (no-cache) request, so a cached/odd first answer cannot cause a false alarm
    foreach ($u in $script:WebUrls) {
        $r = Invoke-HttpProbe $u $true 4000 $true
        if ($r.ok -and $null -ne $r.skew_s) { return $r.skew_s }
    }
    return $null
}

$script:ClockLimitS = 600
$script:ClockAgreeS = 120
$script:ProxyOnlyHeadline = 'HEALTHY - direct internet blocked, web works through proxy'

function Get-ClockJudgement($first, $second) {
    # decides ONLY from two readings (seconds). returns @{ state = 'ok'|'skew'|'unconfirmed'|'not_confirmed'; text }
    if ($null -eq $first) { return @{ state = 'none'; text = 'Not measured (the web test returned no Date header).' } }
    $a1 = [math]::Abs($first)
    if ($a1 -le $script:ClockLimitS) { return @{ state = 'ok'; text = "Clock is within $([math]::Round($a1)) s of internet time." } }
    if ($null -eq $second) {
        return @{ state = 'unconfirmed'; text = "One reading differed by about $([math]::Round($a1 / 60)) minutes, but a second fresh reading could not be taken, so it is NOT reported as a fault (it could be a cached response)." }
    }
    $a2 = [math]::Abs($second)
    $sameSign = (($first -gt 0) -eq ($second -gt 0))
    if ($a2 -gt $script:ClockLimitS -and $sameSign -and ([math]::Abs($first - $second) -le $script:ClockAgreeS)) {
        return @{ state = 'skew'; text = "Computer clock differs from internet time by about $([math]::Round($a1 / 60)) minutes (reading 1: $([math]::Round($first)) s, reading 2: $([math]::Round($second)) s, both agree)." }
    }
    return @{ state = 'not_confirmed'; text = "First reading differed ($([math]::Round($first)) s) but the second fresh reading is $([math]::Round($second)) s: not confirmed, so the clock is treated as fine (the first reply was probably cached)." }
}

function Invoke-Diagnosis {
    $internetIps = $script:InternetIps
    $started = Get-Date
    $script:ProbeLog = New-Object System.Collections.ArrayList
    $script:DropCount = @{}
    $script:CurrentAttempt = 1
    $script:CurrentLayer = 'adapter'
    $checks = @{}
    $layerInfo = @{}
    foreach ($l in $script:Layers) { $layerInfo[$l[0]] = $l }
    $script:__cause = $null
    $script:__conf = 'High'
    $script:__headline = $null; $script:__message = $null; $script:__escalate = $null
    $script:__extra = @(); $script:__proxyOnly = $false; $script:__ipFiltered = $false; $script:__webRes = $null
    $script:__fw = @(); $script:__dynActions = @()
    $script:__envHint = ''

    $add = {
        param($id, $status, $detail, $fix)
        $raw = @()
        if ($status -ne 'GOOD' -and $status -ne 'SKIPPED') { $raw = @(Get-RawForLayer $id) }
        $checks[$id] = New-Check $id $layerInfo[$id][1] $layerInfo[$id][2] $status $detail $fix $raw
    }
    $fail = {
        param($code, $id, $detail, $fix, $conf, $headline)
        if (-not $conf) { $conf = 'High' }
        if ($script:__envHint -and (@('NO_INTERNET', 'DNS_FAILURE', 'WEB_BLOCKED') -contains $code)) {
            if ($conf -eq 'High') { $conf = 'Medium' }
            $detail = "$detail $($script:__envHint)"
        }
        & $add $id 'ISSUE' $detail $fix
        if (-not $script:__cause) {
            $script:__cause = $code; $script:__conf = $conf; $script:__message = $detail; $script:__headline = $headline
        }
    }

    $adapters = @(Get-Adapters)
    $primary = Select-PrimaryAdapter $adapters
    $env = Get-EnvironmentSummary
    $script:BaseScale = [double]$env.scale
    $script:TimeoutScale = $script:BaseScale
    $script:__envHint = [string]$env.hint
    if ($script:__envHint) { $script:__extra += ('Environment: ' + $script:__envHint) }
    $gw = $null; $ip = $null; $mask = $null
    $via = @{ gateway = ''; internet = '' }

    # 1. adapter
    if (-not $primary) {
        & $fail 'NO_LINK' 'adapter' ("No adapter with an IPv4 address (cable unplugged, Wi-Fi off, or adapter disabled). Adapters found: " + (Get-NicSummary) + '.') $script:Verdicts.NO_LINK.steps[0] 'High'
    } else {
        $kind = 'Wired/other'; if ($primary.wireless) { $kind = 'Wi-Fi' }
        & $add 'adapter' 'GOOD' "$($primary.name) ($kind) is up." ''
    }

    if ($primary -and -not $script:__cause) {
        $ip = $primary.ipv4; $mask = $primary.mask; $gw = $primary.gateway
        $dhcpTxt = 'DHCP status unknown'
        if ($primary.dhcp -eq $true) { $dhcpTxt = 'DHCP' } elseif ($primary.dhcp -eq $false) { $dhcpTxt = 'static' }
        $dnsTxt = 'none'; if (@($primary.dns).Count -gt 0) { $dnsTxt = (@($primary.dns) -join ', ') }
        # 2. IP address
        if ($ip.StartsWith('169.254.') -and $primary.dhcp -eq $false) {
            # DHCP is switched off: the 169.254 address was typed in, Windows did not fall back to it
            & $fail 'BAD_IP_CONFIG' 'ip' "Fixed address ${ip}: DHCP is off on this adapter, so this is a manually set 169.254.x.x address (not a DHCP failure)." $script:Verdicts.BAD_IP_CONFIG.steps[1] 'High' 'IP configuration error: a fixed 169.254.x.x address is set (DHCP is off)'
        } elseif ($ip.StartsWith('169.254.')) {
            & $fail 'DHCP_FAILED' 'ip' "APIPA address ${ip}: no DHCP server answered." $script:Verdicts.DHCP_FAILED.steps[1] 'High'
        } elseif (Test-IpConflict $ip) {
            & $fail 'IP_CONFLICT' 'ip' "The OS reports a duplicate address for $ip." $script:Verdicts.IP_CONFLICT.steps[0] 'High'
        } else {
            & $add 'ip' 'GOOD' "$ip/$mask ($dhcpTxt), DNS: $dnsTxt" ''
        }
        if (-not $script:__cause) {
            if (-not $gw) {
                # a DHCP-assigned PC without a gateway can be an intentionally isolated LAN: say "likely", not "sure"
                $cgw = 'Medium'; if ($primary.dhcp -eq $false) { $cgw = 'High' }
                & $fail 'BAD_IP_CONFIG' 'gateway_cfg' 'No default gateway is set.' $script:Verdicts.BAD_IP_CONFIG.steps[1] $cgw 'IP configuration error: no default gateway is set'
            } elseif (-not (Test-SameSubnet $ip $gw $mask)) {
                & $fail 'BAD_IP_CONFIG' 'gateway_cfg' "Default gateway $gw is not in this subnet ($ip/$mask)." $script:Verdicts.BAD_IP_CONFIG.steps[1] 'High' "IP configuration error: gateway is not in this computer's subnet"
            } else {
                & $add 'gateway_cfg' 'GOOD' "Gateway $gw is inside the local subnet." ''
            }
        }
    }

    $script:CurrentLayer = 'gateway'
    # 3. gateway (ping, then TCP, then ARP; tested 3 times)
    if (-not $script:__cause -and $gw) {
        $g = Test-Reach $gw 3 $true
        if ($g.via) { $via.gateway = $g.via }
        if ($g.reachable) { & $add 'gateway' 'GOOD' "$gw answered: $(Format-Reach $g)." '' }
        else {
            $nb = $g.neighbor; if (-not $nb) { $nb = 'unknown' }
            $conf = 'Medium'; if ($nb -eq 'failed') { $conf = 'High' }
            & $fail 'GATEWAY_DOWN' 'gateway' "$gw does not answer (ping, TCP 443/80/53 and ARP all failed, ARP state: $nb)." $script:Verdicts.GATEWAY_DOWN.steps[0] $conf
        }
    }

    $script:CurrentLayer = 'internet'
    # 4. internet by IP
    if (-not $script:__cause) {
        $okList = @(); $firstOk = $null
        foreach ($t in $internetIps) { $r = Test-Reach $t; if ($r.reachable) { $okList += $t; if (-not $firstOk) { $firstOk = $r } } }
        if ($okList.Count -gt 0) { $via.internet = $firstOk.via; & $add 'internet' 'GOOD' "Reached $($okList -join ', ') ($(Format-Reach $firstOk))." '' }
        else {
            # Blocked test IPs are not proof of "no internet": many offices allow web ONLY through a proxy.
            # Test the real web path first (through the proxy when there is one) before blaming the WAN.
            $ipsTxt = ($internetIps -join ', ')
            $px = Get-SystemProxy $script:WebUrls[0]
            $pres = @(Invoke-WebTry $true)
            $pgood = Get-WebGood $pres
            if ($pgood -and $px) {
                $script:__proxyOnly = $true; $script:__webRes = $pres; $via.internet = 'proxy'
                & $add 'internet' 'GOOD' "Direct internet by IP is blocked ($ipsTxt unreachable), but web works through proxy $px (HTTP 204)." ''
            } elseif ($pgood) {
                $script:__ipFiltered = $true; $script:__webRes = $pres; $via.internet = 'web'
                & $add 'internet' 'GOOD' "Test IPs $ipsTxt do not answer (filtered), but direct web access works (HTTP 204)." ''
            } elseif (@($pres | Where-Object { $_.ok -and $_.status -eq 407 }).Count -gt 0) {
                & $fail 'PROXY_BROKEN' 'internet' "Direct internet is blocked and proxy $px answers HTTP 407: it wants a sign-in." $script:Verdicts.PROXY_BROKEN.steps[1] 'High'
            } else {
                $extraTxt = ''; $cni = 'High'
                if ($px) { $extraTxt = " Proxy $px did not give working web access either."; $cni = 'Medium' }
                & $fail 'NO_INTERNET' 'internet' "Gateway is fine but $ipsTxt are unreachable (ping and TCP, tested 3 times) and the web test failed.$extraTxt" $script:Verdicts.NO_INTERNET.steps[0] $cni
            }
        }
    }

    $script:CurrentLayer = 'dns'
    # 5. DNS: both test domains must fail before DNS is blamed
    if (-not $script:__cause -and $script:__proxyOnly) {
        & $add 'dns' 'GOOD' 'Not needed here: web goes through the proxy, which resolves names for this PC (direct public DNS is blocked on proxy-only networks, this is normal).' ''
    } elseif (-not $script:__cause) {
        $resolved = @()
        foreach ($d in $script:TestDomains) {
            $resolved = @(Invoke-Retry { Resolve-NameV4 $d } { param($r) ($null -ne $r) -and (@($r).Count -gt 0) })
            if ($resolved.Count -gt 0) { break }
        }
        $servers = @($primary.dns)
        $answers = [ordered]@{}
        foreach ($s in $servers) { $answers[$s] = Invoke-Retry { Invoke-DnsQuery $s } { param($r) $r.ok } }
        $bad = @(); $slow = @()
        foreach ($s in $servers) {
            if (-not $answers[$s].ok) { $bad += $s }
            elseif ($null -ne $answers[$s].ms -and $answers[$s].ms -gt 800) { $slow += $s }
        }
        if ($resolved.Count -gt 0 -and $bad.Count -eq 0 -and $slow.Count -eq 0) {
            & $add 'dns' 'GOOD' "$($script:TestDomains[0]) resolved to $($resolved[0]); DNS server(s) answer." ''
        } elseif ($resolved.Count -gt 0 -and $bad.Count -eq 0) {
            & $add 'dns' 'WARN' "Resolution works but DNS server(s) $($slow -join ', ') are slow (over 800 ms)." 'Switch to a faster DNS server (router or 1.1.1.1 / 8.8.8.8).'
        } elseif ($resolved.Count -gt 0) {
            & $add 'dns' 'WARN' "Resolution works but DNS server(s) $($bad -join ', ') did not answer directly." 'Check the secondary DNS server; the OS may be using a cache or another server.'
        } else {
            $pubOk = (Invoke-Retry { Invoke-DnsQuery '1.1.1.1' } { param($r) $r.ok }).ok
            $parts = @()
            foreach ($s in $servers) {
                if ($answers[$s].error) { $parts += "${s}: no reply (server down or blocked)" } else { $parts += "${s}: answered with error (rcode $($answers[$s].rcode))" }
            }
            $cfg = 'no DNS server configured'; if ($parts.Count -gt 0) { $cfg = ($parts -join '; ') }
            $pubTxt = 'also fails (UDP 53 may be blocked)'; if ($pubOk) { $pubTxt = 'answers' }
            $conf = 'Medium'; if ($pubOk) { $conf = 'High' }
            & $fail 'DNS_FAILURE' 'dns' "Cannot resolve $($script:TestDomains -join ' or '). Configured DNS: $cfg. Public DNS 1.1.1.1 $pubTxt." $script:Verdicts.DNS_FAILURE.steps[1] $conf
        }
    }

    $script:CurrentLayer = 'web'
    # 6. web: through the system proxy first (a proxy-only office is healthy)
    $skew = $null
    $blockedLocally = $false
    if (-not $script:__cause) {
        $proxy = Get-SystemProxy $script:WebUrls[0]
        if ($script:__webRes) { $res = @($script:__webRes) } else { $res = @(Invoke-WebTry $true) }
        $good = Get-WebGood $res
        $answered = @($res | Where-Object { $_.ok })
        $viaTxt = '.'; if ($proxy) { $viaTxt = ", through proxy $proxy." }
        $err0 = 'no response'; if ($res[0].error) { $err0 = $res[0].error }
        if ($good) {
            $skew = $good.skew_s
            & $add 'web' 'GOOD' ('HTTP test returned 204 (no interception)' + $viaTxt) ''
        } elseif (@($answered | Where-Object { $_.status -eq 407 }).Count -gt 0) {
            & $fail 'PROXY_BROKEN' 'web' "Proxy $proxy answers HTTP 407: it wants a sign-in." $script:Verdicts.PROXY_BROKEN.steps[1] 'High'
        } elseif ($answered.Count -gt 0) {
            $code = $answered[0].status
            if ($proxy) { & $fail 'WEB_BLOCKED' 'web' "Proxy $proxy answered HTTP $code instead of 204: a web filter is blocking the test." $script:Verdicts.WEB_BLOCKED.steps[1] 'Medium' }
            else { & $fail 'CAPTIVE_PORTAL' 'web' "HTTP test returned $code instead of 204: a sign-in page is intercepting." $script:Verdicts.CAPTIVE_PORTAL.steps[0] 'High' }
        } elseif ($proxy) {
            $direct = @(Invoke-WebTry $false)
            $blockedLocally = (@(@($res) + @($direct) | Where-Object { Test-LocalBlock $_ }).Count -gt 0)
            if (@($direct | Where-Object { $_.ok }).Count -gt 0) {
                & $fail 'PROXY_BROKEN' 'web' "Proxy $proxy does not answer, but direct web access works." $script:Verdicts.PROXY_BROKEN.steps[0] 'High'
            } else {
                & $fail 'WEB_BLOCKED' 'web' "Web fails both through proxy $proxy and directly ($err0)." $script:Verdicts.WEB_BLOCKED.steps[0] 'Medium'
            }
        } else {
            $t = Test-TcpPort '1.1.1.1' 443 2000
            $blockedLocally = ((@($res | Where-Object { Test-LocalBlock $_ }).Count -gt 0) -or (Test-LocalBlock $t))
            $extra = 'TCP 443 is also blocked: outbound web is filtered by a firewall.'
            if ($t.state -eq 'open') { $extra = 'TCP 443 connects, so check the antivirus web shield / proxy.' }
            & $fail 'WEB_BLOCKED' 'web' "HTTP request failed ($err0), tested 3 times. $extra" $script:Verdicts.WEB_BLOCKED.steps[0] 'Medium'
        }
    }

    # FIX 2 + FIX 5: the OS itself refused the connection = this PC's own firewall/antivirus. Say so (High) and
    # name the outbound rule that does it. Detect and report only: no rule is ever changed here.
    if ($script:__cause -eq 'WEB_BLOCKED' -and $blockedLocally) {
        $script:__conf = 'High'
        $script:__escalate = $script:LocalEscalate
        $script:__extra += ('escalate to: ' + $script:LocalEscalate)
        $fwr = Get-WebBlockRules
        if ($fwr.available) {
            foreach ($ru in @($fwr.applicable)) {
                $script:__extra += (Format-RuleEvidence $ru)
                $script:__fw += , $ru
                if ($ru.removable) {
                    $script:__dynActions += , ([ordered]@{ id = 'remove_np_rule'; label = "Remove NetPulse test rule '$($ru.display)'"
                        confirm = "Remove the temporary firewall rule '$($ru.display)'? Only NetPulse test rules (NP-test...) can be removed here; policy rules are never touched."; rule = $ru.display })
                }
            }
            $pol = @(@($fwr.applicable) | Where-Object { $_.source -ne 'Local' })
            if ($pol.Count -gt 0) {
                $script:__escalate = $script:LocalEscalate + ' - blocked by a policy rule: ask the IT/security admin'
                $script:__extra += ("escalate to: IT/security admin (policy-enforced rule '" + $pol[0].display + "'; NetPulse never changes policy rules)")
            }
            if (@($fwr.applicable).Count -eq 0) {
                $script:__extra += "No enabled outbound Block rule of the Windows Firewall matches this test (ports 80/443), so the block probably comes from the antivirus/another security product."
            }
            foreach ($ot in @($fwr.other)) { $script:__extra += "Also blocks web for another program ($($ot.program)): '$($ot.display)' - does not affect this test." }
        } else {
            $script:__extra += 'Windows Firewall rules could not be read (run NetPulse as administrator to name the blocking rule).'
        }
    }

    $script:CurrentLayer = 'clock'
    # 7. clock (HTTPS needs a correct date). One reading can be a cached/odd response, so a SECOND fresh
    #    reading must confirm it before CLOCK_SKEW is reported (FIX 3).
    if (-not $script:__cause) {
        $second = $null
        if ($null -ne $skew -and [math]::Abs($skew) -gt $script:ClockLimitS) { $second = Get-FreshClockReading }
        $cj = Get-ClockJudgement $skew $second
        if ($cj.state -eq 'skew') { & $fail 'CLOCK_SKEW' 'clock' $cj.text $script:Verdicts.CLOCK_SKEW.steps[0] 'High' }
        elseif ($cj.state -eq 'unconfirmed') { & $add 'clock' 'WARN' $cj.text 'Run the diagnosis again.' }
        else { & $add 'clock' 'GOOD' $cj.text '' }
    }

    $script:CurrentLayer = 'quality'
    # 8. quality: only real loss / very high latency is a fault
    if (-not $script:__cause) {
        $degraded = @(); $notes = @()
        $targets = @()
        if ($gw) { $targets += , @($gw, 'LAN', 'gateway') }
        if ($script:__proxyOnly -or $script:__ipFiltered) { $notes += "$($internetIps[0]): not measured, direct internet by IP is blocked on this network" }
        else { $targets += , @($internetIps[0], 'internet', 'internet') }
        foreach ($tg in $targets) {
            $st = Measure-Quality $tg[0]
            $rating = Get-QualityRate $st $tg[1]
            if ($rating -eq 'No replies' -and -not ([string]$via[$tg[2]]).StartsWith('icmp') -and $via[$tg[2]]) {
                $notes += "$($tg[0]): ping is blocked on this network, loss/jitter not measured (TCP works)"
                continue
            }
            if ($rating -eq 'No replies') { $rating = 'Degraded' }
            $text = "$($tg[0]): loss $($st.loss_pct)%, avg $($st.avg_ms) ms, jitter $($st.jitter_ms) ms"
            if ($rating -eq 'Note') { $text += ' (some variation, normal on Wi-Fi)' }
            elseif ($rating -eq 'Degraded') { $text += ' (DEGRADED)'; $degraded += $tg[0] }
            $notes += $text
        }
        if ($primary.wireless) {
            $wf = Get-WifiReport
            if ($wf.available -and $wf.quality -eq 'Weak' -and $wf.connected) { $notes += "Wi-Fi signal $($wf.connected.signal_pct)% (weak)" }
        }
        $stq = 'GOOD'; $fixq = ''
        if ($degraded.Count -gt 0) { $stq = 'WARN'; $fixq = $script:Verdicts.DEGRADED.steps[0]; $script:__cause = 'DEGRADED'; $script:__conf = 'Medium' }
        & $add 'quality' $stq ($notes -join '; ') $fixq
    }

    $cause = $script:__cause
    $conf = $script:__conf
    $why = 'Not applicable'
    if ($cause -and $cause -ne 'DEGRADED') { $why = "Not tested: blocked by an earlier failure ($cause)" }
    $ordered = @()
    foreach ($l in $script:Layers) {
        if ($checks.ContainsKey($l[0])) { $ordered += , $checks[$l[0]] }
        else { $ordered += , (New-Check $l[0] $l[1] $l[2] 'SKIPPED' $why '') }
    }
    $code = 'HEALTHY'; if ($cause) { $code = $cause } else { $conf = 'High' }
    $v = $script:Verdicts[$code]
    $headline = $v.headline; $explanation = $v.explanation; $escalateTo = $v.escalate
    if ($script:__headline) { $headline = $script:__headline }
    if ($code -eq 'HEALTHY' -and $script:__proxyOnly) {
        $headline = $script:ProxyOnlyHeadline
        $explanation = 'Direct internet access (ping/TCP to public IPs) is blocked on this network, which is normal for offices that force web traffic through a proxy. Web access through the proxy works.'
    }
    if ($script:__escalate) { $escalateTo = $script:__escalate }
    $message = $script:__message; if (-not $message) { $message = $headline }
    $evidence = @()
    foreach ($c in $ordered) { if ($c.status -ne 'SKIPPED') { $evidence += "$($c.title): $($c.detail)" } }
    foreach ($x in @($script:__extra)) { $evidence += $x }
    $actions = @()
    if ($script:Actions.ContainsKey($code)) { $actions = @($script:Actions[$code]) }
    foreach ($da in @($script:__dynActions)) { $actions += , $da }
    $pd = $null; $pn = ''; if ($primary) { $pd = $primary.dhcp; $pn = [string]$primary.name }
    foreach ($ca in @(Get-ContextActions $code $pd $pn)) { $actions += , $ca }
    $fwOut = @($script:__fw)
    $fault = $null; if ($script:SimFault) { $fault = $script:SimFault }
    $mode = 'live'; if ($script:SimFault) { $mode = 'simulated' }
    $script:__cause = $null; $script:__headline = $null; $script:__message = $null; $script:__escalate = $null
    $script:__extra = @(); $script:__proxyOnly = $false; $script:__ipFiltered = $false; $script:__webRes = $null; $script:__fw = @(); $script:__dynActions = @()
    return [ordered]@{
        mode = $mode; fault = $fault; timestamp = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); duration_s = (Round1 ((Get-Date) - $started).TotalSeconds)
        adapter = $primary; environment = $env; probe_log = @(Get-AllProbeLines); checks = $ordered
        verdict = [ordered]@{ code = $code; headline = $headline; message = $message; explanation = $explanation; fix_steps = @($v.steps); escalate_to = $escalateTo
            confidence = $conf; evidence = $evidence; actions = $actions; firewall = $fwOut }
    }
}

# ------------------------------------------------------------------ ticket + HTML report
$script:Icon = @{ GOOD = 'OK'; WARN = 'WARN'; ISSUE = 'FAIL'; SKIPPED = 'SKIP' }
$script:Color = @{ GOOD = '#1a7f37'; WARN = '#b36b00'; ISSUE = '#cf222e'; SKIPPED = '#6e7781' }

function Esc($v) { if ($null -eq $v) { return '' }; return [System.Net.WebUtility]::HtmlEncode([string]$v) }

function Build-Ticket($diag, $health) {
    $v = $diag.verdict
    $ad = $diag.adapter
    $hn = 'n/a'; $osn = 'n/a'
    if ($health) { $hn = $health.hostname; $osn = $health.os }
    $adName = 'none'; $adIp = 'none'; $adMask = '-'; $adGw = 'none'; $adDns = 'none'
    if ($ad) {
        $adName = $ad.name; $adIp = $ad.ipv4; $adMask = $ad.mask
        if ($ad.gateway) { $adGw = $ad.gateway }
        if (@($ad.dns).Count -gt 0) { $adDns = (@($ad.dns) -join ', ') }
    }
    $lines = @()
    $lines += "SUMMARY: $($v.headline)"
    $lines += "DATE: $($diag.timestamp)   (NetPulse diagnosis, mode: $($diag.mode))"
    $lines += ''
    $lines += 'ENVIRONMENT:'
    $lines += "  Host: $hn | OS: $osn"
    $lines += "  Adapter: $adName | IP: $adIp/$adMask | Gateway: $adGw | DNS: $adDns"
    $lines += ''
    $lines += 'CHECKS PERFORMED (bottom-up):'
    foreach ($c in $diag.checks) {
        $lines += ('  [{0,-4}] {1}: {2}' -f $script:Icon[$c.status], $c.title, $c.detail)
        foreach ($rw in @($c.raw)) { $lines += "           raw: $rw" }
    }
    if ($diag.environment -and $diag.environment.hint) { $lines += ''; $lines += "NETWORK CONTEXT: $($diag.environment.hint)" }
    $lines += ''
    $lines += "PROBABLE CAUSE (confidence: $($v.confidence)):"
    $lines += "  $($v.explanation)"
    if ($v.message -and $v.message -ne $v.headline) { $lines += "  Detail: $($v.message)" }
    $fwLines = @($v.evidence | Where-Object { $_ -match '^(Blocked by |escalate to:|Windows Firewall|No enabled outbound|Also blocks)' })
    if ($fwLines.Count -gt 0) { $lines += ''; $lines += 'FIREWALL EVIDENCE:'; foreach ($x in $fwLines) { $lines += "  $x" } }
    $lines += ''
    $lines += 'RECOMMENDED ACTIONS:'
    $i = 1; foreach ($s in $v.fix_steps) { $lines += "  $i. $s"; $i++ }
    $lines += ''
    $lines += "ESCALATE TO: $($v.escalate_to)"
    $lines += 'RESOLUTION / NOTES: ______________________'
    return ($lines -join "`n")
}

function Build-Table($headers, $rows) {
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<table><tr>')
    foreach ($h in $headers) { [void]$sb.Append("<th>$(Esc $h)</th>") }
    [void]$sb.Append('</tr>')
    foreach ($r in $rows) {
        [void]$sb.Append('<tr>')
        foreach ($c in $r) { [void]$sb.Append("<td>$(Esc $c)</td>") }
        [void]$sb.Append('</tr>')
    }
    [void]$sb.Append('</table>')
    return $sb.ToString()
}

function Build-HtmlReport($bundle) {
    $d = $bundle.diagnosis; $v = $d.verdict
    $banner = '#cf222e'
    if ($v.code -eq 'HEALTHY') { $banner = '#1a7f37' } elseif ($v.code -eq 'DEGRADED' -or $v.code -eq 'CAPTIVE_PORTAL') { $banner = '#b36b00' }
    $p = New-Object System.Text.StringBuilder
    [void]$p.Append("<div class='banner' style='background:$banner'><h1>$(Esc $v.headline)</h1><p>$(Esc $v.explanation)</p><p>Confidence: $(Esc $v.confidence)</p></div>")
    [void]$p.Append('<h2>Diagnosis by layer</h2><table><tr><th>Layer</th><th>Check</th><th>Status</th><th>Details</th><th>Fix</th></tr>')
    foreach ($c in $d.checks) {
        $rawHtml = ''
        if (@($c.raw).Count -gt 0) { $rawHtml = "<pre style='margin:6px 0 0;font-size:12px'>$(Esc (@($c.raw) -join "`n"))</pre>" }
        [void]$p.Append("<tr><td>$(Esc $c.layer)</td><td>$(Esc $c.title)</td><td style='color:$($script:Color[$c.status]);font-weight:700'>$($script:Icon[$c.status])</td><td>$(Esc $c.detail)$rawHtml</td><td>$(Esc $c.fix)</td></tr>")
    }
    $fwEv = @($v.evidence | Where-Object { $_ -match '^(Blocked by |escalate to:|Windows Firewall|No enabled outbound|Also blocks)' })
    if ($fwEv.Count -gt 0) {
        [void]$p.Append('</table><h2>Firewall evidence</h2><ul>')
        foreach ($x in $fwEv) { [void]$p.Append("<li>$(Esc $x)</li>") }
        [void]$p.Append('</ul><h2>Recommended actions</h2><ol>')
    } else {
        [void]$p.Append('</table><h2>Recommended actions</h2><ol>')
    }
    foreach ($s in $v.fix_steps) { [void]$p.Append("<li>$(Esc $s)</li>") }
    [void]$p.Append("</ol><p><b>Escalate to:</b> $(Esc $v.escalate_to)</p>")
    foreach ($pair in @(@('Latency to gateway', 'latency_gateway'), @('Latency to internet', 'latency_internet'))) {
        $s = $bundle[$pair[1]]
        if ($s) {
            [void]$p.Append("<h2>$($pair[0]) ($(Esc $s.host))</h2>")
            [void]$p.Append((Build-Table @('Sent', 'Received', 'Loss %', 'Min', 'Avg', 'Max', 'Jitter', 'Rating') @(, @($s.sent, $s.received, $s.loss_pct, $s.min_ms, $s.avg_ms, $s.max_ms, $s.jitter_ms, $s.verdict))))
        }
    }
    $tr = $bundle.trace
    if ($tr -and @($tr.hops).Count -gt 0) {
        $rows = @(); foreach ($h in $tr.hops) { $ipt = '*'; if ($h.ip) { $ipt = $h.ip }; $rows += , @($h.hop, $ipt, $h.avg_ms) }
        [void]$p.Append('<h2>Traceroute</h2>'); [void]$p.Append((Build-Table @('Hop', 'IP', 'Avg ms') $rows))
        if ($tr.slow_hop) { [void]$p.Append("<p>Latency jumps by $(Esc $tr.slow_hop.jump_ms) ms at hop $(Esc $tr.slow_hop.hop) ($(Esc $tr.slow_hop.ip)).</p>") }
    }
    $lan = $bundle.lan
    if ($lan -and @($lan.devices).Count -gt 0) {
        $rows = @(); foreach ($x in $lan.devices) { $rows += , @($x.ip, $x.mac, $x.vendor, $x.hostname, $x.role) }
        [void]$p.Append("<h2>LAN devices ($(Esc $lan.cidr))</h2>"); [void]$p.Append((Build-Table @('IP', 'MAC', 'Vendor hint', 'Hostname', 'Role') $rows))
    }
    $wf = $bundle.wifi
    if ($wf -and $wf.connected) {
        [void]$p.Append('<h2>Wi-Fi</h2>'); [void]$p.Append((Build-Table @('SSID', 'Signal %', 'Channel', 'Quality') @(, @($wf.connected.ssid, $wf.connected.signal_pct, $wf.connected.channel, $wf.quality))))
        foreach ($a in @($wf.advice)) { [void]$p.Append("<p>$(Esc $a)</p>") }
    }
    $h = $bundle.health
    if ($h) {
        $rows = @(, @('Host', $h.hostname)); $rows += , @('OS', $h.os); $rows += , @('Uptime (days)', $h.uptime_days); $rows += , @('Memory used %', $h.memory.used_pct)
        foreach ($x in @($h.disks)) { $rows += , @("Disk $($x.mount)", "$($x.used_pct)% of $($x.total_gb) GB") }
        [void]$p.Append('<h2>System health</h2>'); [void]$p.Append((Build-Table @('Item', 'Value') $rows))
    }
    if ($bundle.ticket) { [void]$p.Append("<h2>Helpdesk ticket text</h2><pre>$(Esc $bundle.ticket)</pre>") }
    $css = 'body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f6f8fa;color:#1f2328}.wrap{max-width:1000px;margin:auto;padding:20px}.banner{color:#fff;padding:18px 22px;border-radius:8px}.banner h1{margin:0 0 6px;font-size:22px}table{border-collapse:collapse;width:100%;background:#fff;margin:8px 0}th,td{border:1px solid #d0d7de;padding:6px 9px;text-align:left;font-size:14px;vertical-align:top}th{background:#eaeef2}pre{background:#fff;border:1px solid #d0d7de;padding:12px;white-space:pre-wrap}h2{margin-top:26px}@media print{body{background:#fff}}'
    return "<!doctype html><html><head><meta charset='utf-8'><title>NetPulse report</title><style>$css</style></head><body><div class='wrap'>$($p.ToString())<p style='color:#6e7781;font-size:12px'>Generated by NetPulse $script:Version on $(Esc $d.timestamp) ($(Esc $d.mode) mode)</p></div></body></html>"
}

# ------------------------------------------------------------------ extra tools (v3.2)
# Every tool returns findings: code, status (ISSUE/WARN/INFO/GOOD), confidence, evidence[], advice[], escalate_to.
# The tools only READ. Nothing here changes a setting, a firewall rule or a policy.
function New-Finding([string]$code, [string]$status, [string]$conf, $evidence, $advice, [string]$escalate = '') {
    $ev = @(); if ($null -ne $evidence) { $ev = @($evidence) }
    $ad = @(); if ($null -ne $advice) { $ad = @($advice) }
    return [ordered]@{ code = $code; status = $status; confidence = $conf; evidence = $ev; advice = $ad; escalate_to = $escalate }
}

function New-ToolResult([string]$tool, [string]$title, $findings, $data = $null) {
    return [ordered]@{ tool = $tool; title = $title; timestamp = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); findings = @($findings); data = $data }
}

function Test-IsWindows { return ($env:OS -eq 'Windows_NT') }

function Test-HasCode($findings, [string]$code) {
    return (@(@($findings) | Where-Object { $_.code -eq $code }).Count -gt 0)
}

function Get-PrimaryNow { return (Select-PrimaryAdapter @(Get-Adapters)) }

# ---------------------------------------------------------------- 1. event-log history
$script:NetProviderRegex = 'Tcpip|Dhcp|DNS|NDIS|Netwtw|e1[a-z0-9]*express|e1d|rt640|Rtl|Wlan|NetBT|Netlogon|Kerberos|Time-Service|W32Time|NlaSvc|Network'

function ConvertTo-EventRow($e) {
    $txt = ''
    try { $txt = ([string]$e.Message -split "`r?`n")[0] } catch { }
    if ($txt.Length -gt 160) { $txt = $txt.Substring(0, 160) }
    return [ordered]@{ time = $e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'); log = [string]$e.LogName; id = [int]$e.Id; provider = [string]$e.ProviderName; level = [string]$e.LevelDisplayName; text = $txt }
}

function Read-EventSet($filter, [int]$max, [ref]$errors) {
    try { return @(Get-WinEvent -FilterHashtable $filter -MaxEvents $max -ErrorAction Stop) }
    catch {
        $m = (Get-RootEx $_.Exception).Message
        if ($m -notmatch 'No events were found') { $errors.Value += ([string]$filter.LogName + ': ' + $m) }
        return @()
    }
}

function Get-EventFindings($events, [int]$hours) {
    # pure: rows = @{ time; log; id; provider; level; text }
    $f = @()
    $ev = @($events)
    $line = { param($x) "$($x.time) [$($x.provider) $($x.id)] $($x.text)" }

    $conf = @($ev | Where-Object { $_.provider -match 'Tcpip' -and $_.id -eq 4199 })
    if ($conf.Count -gt 0) {
        $e = @("Windows logged $($conf.Count) IP address conflict event(s) in the last $hours h.") + @($conf | Select-Object -First 3 | ForEach-Object { & $line $_ })
        $f += , (New-Finding 'EVT_IP_CONFLICT' 'ISSUE' 'High' $e @('Find the other device that uses the same IP (ARP table / DHCP leases) and fix the duplicate.', 'Use DHCP, or give static IPs outside the DHCP scope.') 'Desktop support / network team (IP plan)')
    }
    $disc = @($ev | Where-Object { $_.log -match 'NetworkProfile' -and $_.id -eq 10001 })
    if ($disc.Count -ge 5) {
        $e = @("The network was disconnected $($disc.Count) times in the last $hours h (first: $($disc[-1].time), last: $($disc[0].time)).") + @($disc | Select-Object -First 5 | ForEach-Object { & $line $_ })
        $f += , (New-Finding 'EVT_DISCONNECTS' 'WARN' 'Medium' $e @('Check the cable/port, Wi-Fi signal, and the NIC power-saving setting. The log shows THAT it dropped, not why.') 'Desktop support')
    }
    $wdrop = @($ev | Where-Object { $_.log -match 'WLAN' -and $_.id -eq 8003 })
    if ($wdrop.Count -ge 5) {
        $f += , (New-Finding 'EVT_WIFI_DROPS' 'WARN' 'Medium' (@("Wi-Fi disconnected $($wdrop.Count) times in the last $hours h.") + @($wdrop | Select-Object -First 5 | ForEach-Object { & $line $_ })) @('Check signal strength and roaming between access points; update the Wi-Fi driver.') 'Desktop support / Wi-Fi team')
    }
    $wfail = @($ev | Where-Object { $_.log -match 'WLAN' -and $_.id -eq 8002 })
    if ($wfail.Count -ge 2) {
        $f += , (New-Finding 'EVT_WIFI_CONNECT_FAIL' 'WARN' 'High' (@("Wi-Fi failed to connect $($wfail.Count) time(s) in the last $hours h.") + @($wfail | Select-Object -First 3 | ForEach-Object { & $line $_ })) @('Check the Wi-Fi password/certificate and the access point.') 'Wi-Fi team')
    }
    $dnsT = @($ev | Where-Object { $_.provider -match 'DNS' -and $_.id -eq 1014 })
    if ($dnsT.Count -ge 10) {
        $f += , (New-Finding 'EVT_DNS_TIMEOUTS' 'WARN' 'Medium' (@("DNS name resolution timed out $($dnsT.Count) times in the last $hours h.") + @($dnsT | Select-Object -First 3 | ForEach-Object { & $line $_ })) @('Check that the DNS servers answer (NetPulse DNS check) and the DNS server addresses are correct.') 'Network team (DNS)')
    }
    $others = @($ev | Where-Object { -not (($_.id -eq 4199) -or ($_.id -eq 1014) -or ($_.log -match 'NetworkProfile|WLAN')) })
    if ($others.Count -gt 0) {
        $grp = @($others | Group-Object { "$($_.provider) $($_.id)" } | Sort-Object Count -Descending | Select-Object -First 5)
        $e = @("$($others.Count) other warning/error event(s) from network-related components in the last $hours h:")
        foreach ($g in $grp) { $e += "  $($g.Count) x $($g.Name): $($g.Group[0].text)" }
        $f += , (New-Finding 'EVT_OTHER' 'INFO' 'High' $e @('Read the event text for the exact cause; search the provider + event ID.'))
    }
    if ($f.Count -eq 0) {
        $f += , (New-Finding 'EVT_CLEAN' 'GOOD' 'High' "No network-related problems found in the event logs of the last $hours h." @())
    }
    return $f
}

function Get-EventHistory([int]$hours = 24) {
    $hours = [math]::Max(1, [math]::Min($hours, 168))
    if (-not (Get-Command Get-WinEvent -ErrorAction SilentlyContinue)) {
        return (New-ToolResult 'events' 'Event-log history' @(New-Finding 'EVT_UNAVAILABLE' 'INFO' 'High' 'The Windows Event Log (Get-WinEvent) is not available on this system.' @()) $null)
    }
    $start = (Get-Date).AddHours(-$hours)
    $errs = @(); $rows = @()
    $specs = @(
        @{ log = 'Microsoft-Windows-NetworkProfile/Operational'; ids = @(10000, 10001); provider = '' },
        @{ log = 'Microsoft-Windows-WLAN-AutoConfig/Operational'; ids = @(8001, 8002, 8003); provider = '' },
        @{ log = 'System'; ids = @(4199); provider = 'Microsoft-Windows-Tcpip' },
        @{ log = 'System'; ids = @(1014); provider = 'Microsoft-Windows-DNS-Client' }
    )
    foreach ($sp in $specs) {
        $flt = @{ LogName = $sp.log; Id = $sp.ids; StartTime = $start }
        if ($sp.provider) { $flt.ProviderName = $sp.provider }
        foreach ($e in @(Read-EventSet $flt 500 ([ref]$errs))) { $rows += , (ConvertTo-EventRow $e) }
    }
    foreach ($e in @(Read-EventSet @{ LogName = 'System'; Level = @(1, 2, 3); StartTime = $start } 3000 ([ref]$errs))) {
        if ($e.Id -eq 4199 -or $e.Id -eq 1014) { continue }
        if ([string]$e.ProviderName -match $script:NetProviderRegex) { $rows += , (ConvertTo-EventRow $e) }
    }
    $f = @(Get-EventFindings $rows $hours)
    if ($errs.Count -gt 0) { $f += , (New-Finding 'EVT_PARTIAL' 'INFO' 'High' $errs @('Some logs could not be read. Run NetPulse as administrator for the complete history.')) }
    $recent = @($rows | Sort-Object { $_.time } -Descending | Select-Object -First 60)
    return (New-ToolResult 'events' "Event-log history (last $hours h)" $f ([ordered]@{ hours = $hours; total_events = $rows.Count; recent = $recent }))
}

# ---------------------------------------------------------------- 2. monitor mode
function Get-Outages($samples, [int]$minRun = 2) {
    # an outage = at least $minRun failed samples in a row (one lost probe is NOT an outage)
    $out = @(); $run = 0; $startIdx = -1
    $arr = @($samples)
    for ($i = 0; $i -lt $arr.Count; $i++) {
        if (-not $arr[$i].ok) { if ($run -eq 0) { $startIdx = $i }; $run++ }
        else {
            if ($run -ge $minRun) { $out += , @{ start = $startIdx; end = ($i - 1); len = $run; ended = $true } }
            $run = 0
        }
    }
    if ($run -ge $minRun) { $out += , @{ start = $startIdx; end = ($arr.Count - 1); len = $run; ended = $false } }
    return $out
}

function Get-MonitorFindings($log, [int]$intervalS) {
    # pure: $log = ordered map target -> @{ method; samples = @(@{ t; ok; ms }) }
    $f = @()
    $none = @(); $outEv = @()
    foreach ($k in @($log.Keys)) {
        if ($log[$k].method -eq 'none') { $none += $k }
    }
    if ($none.Count -gt 0) {
        $f += , (New-Finding 'MON_NOT_MONITORED' 'INFO' 'High' ("Not monitored (no reply to ping or TCP at the start): " + ($none -join ', ')) @('These targets are skipped so that blocked ping is not reported as an outage.'))
    }
    $gwOut = @()
    if ($log.Contains('gateway') -and $log['gateway'].method -ne 'none') { $gwOut = @(Get-Outages $log['gateway'].samples) }
    foreach ($o in $gwOut) {
        $s = $log['gateway'].samples
        $outEv += "gateway: no answer for $($o.len) samples in a row from $($s[$o.start].t)" + $(if ($o.ended) { " to $($s[$o.end].t)" } else { ' (still down at the end)' })
    }
    if ($gwOut.Count -gt 0) {
        $f += , (New-Finding 'MON_GATEWAY_OUTAGE' 'ISSUE' 'High' $outEv @('The router/gateway stopped answering: check the cable/port, Wi-Fi signal, or router power.') 'Desktop support / network team')
    }
    foreach ($k in @('internet', 'dns', 'web')) {
        if (-not $log.Contains($k) -or $log[$k].method -eq 'none') { continue }
        $oo = @(Get-Outages $log[$k].samples)
        if ($oo.Count -eq 0) { continue }
        $s = $log[$k].samples
        $ev = @()
        $withGwOk = 0
        foreach ($o in $oo) {
            $ev += "${k}: failed $($o.len) samples in a row from $($s[$o.start].t)" + $(if ($o.ended) { " to $($s[$o.end].t)" } else { ' (still failing at the end)' })
            $gwOkAll = $true
            if ($log.Contains('gateway') -and $log['gateway'].method -ne 'none') {
                $gs = @($log['gateway'].samples)
                for ($i = $o.start; $i -le $o.end -and $i -lt $gs.Count; $i++) { if (-not $gs[$i].ok) { $gwOkAll = $false } }
            }
            if ($gwOkAll) { $withGwOk++ }
        }
        if ($withGwOk -gt 0) {
            $code = 'MON_' + $k.ToUpper() + '_DROPS'
            $adv = @('The LAN stayed up while this failed: the problem is beyond the router (ISP/WAN, DNS, proxy or firewall).')
            $conf = 'Medium'
            $f += , (New-Finding $code 'WARN' $conf $ev $adv 'Network team / ISP')
        }
    }
    foreach ($k in @('gateway', 'internet')) {
        if (-not $log.Contains($k) -or $log[$k].method -eq 'none') { continue }
        $ms = @($log[$k].samples | Where-Object { $_.ok -and $null -ne $_.ms } | ForEach-Object { [double]$_.ms })
        if ($ms.Count -ge 10) {
            $sorted = @($ms | Sort-Object)
            $med = $sorted[[int][math]::Floor($sorted.Count / 2)]
            $mx = $sorted[-1]
            $spikes = @($ms | Where-Object { $_ -gt 300 -and $_ -gt (5 * [math]::Max($med, 1)) }).Count
            if ($spikes -gt 0) {
                $f += , (New-Finding 'MON_LATENCY_SPIKES' 'INFO' 'High' "${k}: $spikes sample(s) were much slower than normal (median $([math]::Round($med, 1)) ms, worst $([math]::Round($mx, 1)) ms)." @('Occasional spikes are normal on Wi-Fi; investigate only if users notice freezes.'))
            }
        }
    }
    if (-not (Test-HasCode $f 'MON_GATEWAY_OUTAGE') -and @($f | Where-Object { $_.status -eq 'WARN' }).Count -eq 0) {
        $f += , (New-Finding 'MON_STABLE' 'GOOD' 'High' 'No outage seen: no target failed 2 or more samples in a row. (Single lost samples are ignored on purpose.)' @())
    }
    return $f
}

function Get-MonitorMethod([string]$h) {
    $p = Invoke-Ping $h 2 1000
    if ($p.received -gt 0) { return 'icmp' }
    foreach ($port in @(443, 80)) {
        $t = Test-TcpPort $h $port 1500
        if ($t.state -eq 'open' -or $t.state -eq 'closed') { return "tcp$port" }
    }
    return 'none'
}

function Get-MonitorSample([string]$h, [string]$method) {
    if ($method -eq 'icmp') {
        $p = Invoke-Ping $h 1 1000
        if ($p.received -gt 0) { return @{ ok = $true; ms = $p.rtts[0] } }
        return @{ ok = $false; ms = $null }
    }
    $port = [int]$method.Substring(3)
    $t = Test-TcpPort $h $port 1500
    if ($t.state -eq 'open' -or $t.state -eq 'closed') { return @{ ok = $true; ms = $t.ms } }
    return @{ ok = $false; ms = $null }
}

function Invoke-Monitor([int]$durationS = 60, [int]$intervalS = 2, [bool]$console = $false, [int]$maxDuration = 600) {
    $durationS = [math]::Max(10, [math]::Min($durationS, $maxDuration))
    $intervalS = [math]::Max(1, [math]::Min($intervalS, 30))
    $pr = Get-PrimaryNow
    $targets = [ordered]@{}
    if ($pr -and $pr.gateway) { $targets['gateway'] = @{ host = $pr.gateway; method = (Get-MonitorMethod $pr.gateway) } }
    $targets['internet'] = @{ host = '1.1.1.1'; method = (Get-MonitorMethod '1.1.1.1') }
    $dnsOk = (@(Resolve-NameV4 'example.com' 3000).Count -gt 0)
    $targets['dns'] = @{ host = 'example.com'; method = $(if ($dnsOk) { 'dns' } else { 'none' }) }
    $webOk = ((Invoke-HttpProbe $script:WebUrls[0] $true 4000).status -eq 204)
    $targets['web'] = @{ host = $script:WebUrls[0]; method = $(if ($webOk) { 'http' } else { 'none' }) }
    $log = [ordered]@{}
    foreach ($k in $targets.Keys) { $log[$k] = @{ method = $targets[$k].method; samples = @() } }
    $end = (Get-Date).AddSeconds($durationS)
    $tick = 0
    while ((Get-Date) -lt $end) {
        $t0 = Get-Date
        $stamp = $t0.ToString('HH:mm:ss')
        $parts = @()
        foreach ($k in $targets.Keys) {
            $m = $targets[$k].method
            if ($m -eq 'none') { continue }
            if ($k -eq 'web' -and ($tick % 5) -ne 0) { continue }   # web test every 5th round only (light on the network)
            $r = $null
            if ($k -eq 'dns') { $a = @(Resolve-NameV4 'example.com' 2500); $r = @{ ok = ($a.Count -gt 0); ms = $null } }
            elseif ($k -eq 'web') { $h = Invoke-HttpProbe $script:WebUrls[0] $true 4000; $r = @{ ok = ($h.ok -and $h.status -eq 204); ms = $null } }
            else { $r = Get-MonitorSample $targets[$k].host $m }
            $log[$k].samples += , @{ t = $stamp; ok = [bool]$r.ok; ms = $r.ms }
            $parts += ($k + '=' + $(if ($r.ok) { 'ok' } else { 'FAIL' }))
        }
        if ($console -and $parts.Count -gt 0) { Write-Host ("  {0}  {1}" -f $stamp, ($parts -join '  ')) }
        $tick++
        $wait = $intervalS - ((Get-Date) - $t0).TotalSeconds
        if ($wait -gt 0 -and (Get-Date).AddSeconds($wait) -lt $end) { Start-Sleep -Milliseconds ([int]($wait * 1000)) } else { Start-Sleep -Milliseconds 200 }
    }
    $summary = [ordered]@{}
    foreach ($k in $log.Keys) {
        $s = @($log[$k].samples); $okc = @($s | Where-Object { $_.ok }).Count
        $ms = @($s | Where-Object { $_.ok -and $null -ne $_.ms } | ForEach-Object { [double]$_.ms })
        $avg = $null; $mx = $null
        if ($ms.Count -gt 0) { $avg = Round1 (($ms | Measure-Object -Average).Average); $mx = Round1 (($ms | Measure-Object -Maximum).Maximum) }
        $lossPct = $null; if ($s.Count -gt 0) { $lossPct = Round1 ((100.0 * ($s.Count - $okc)) / $s.Count) }
        $summary[$k] = [ordered]@{ method = $log[$k].method; samples = $s.Count; ok = $okc; loss_pct = $lossPct; avg_ms = $avg; max_ms = $mx; outages = @(Get-Outages $s).Count }
    }
    return (New-ToolResult 'monitor' "Monitor mode ($durationS s, every $intervalS s)" (Get-MonitorFindings $log $intervalS) ([ordered]@{ duration_s = $durationS; interval_s = $intervalS; summary = $summary }))
}

# ---------------------------------------------------------------- 3. MTU
function Test-DfPing([string]$h, [int]$payload, [int]$timeoutMs = 1500) {
    $p = New-Object System.Net.NetworkInformation.Ping
    $o = New-Object System.Net.NetworkInformation.PingOptions(64, $true)
    $buf = New-Object byte[] $payload
    try { return $p.Send($h, $timeoutMs, $buf, $o).Status.ToString() } catch { return 'Error' }
}

function Test-DfOk([string]$h, [int]$payload) {
    $st = Test-DfPing $h $payload
    if ($st -ne 'Success') { $st = Test-DfPing $h $payload }   # one retry: a single lost packet must not decide
    return @{ ok = ($st -eq 'Success'); status = $st }
}

function Measure-PathMtu([string]$h) {
    $small = Test-DfOk $h 32
    if (-not $small.ok) { return @{ small_ok = $false; payload = $null; too_big_seen = $false } }
    $hi = 1472
    $top = Test-DfOk $h $hi
    if ($top.ok) { return @{ small_ok = $true; payload = 1472; too_big_seen = $false } }
    $lo = 32; $tooBig = ($top.status -eq 'PacketTooBig')
    while (($hi - $lo) -gt 1) {
        $mid = [int][math]::Floor(($lo + $hi) / 2)
        $r = Test-DfOk $h $mid
        if ($r.ok) { $lo = $mid } else { $hi = $mid; if ($r.status -eq 'PacketTooBig') { $tooBig = $true } }
    }
    return @{ small_ok = $true; payload = $lo; too_big_seen = $tooBig }
}

function Get-MtuFindings($f) {
    # pure: f = @{ target; small_ok; payload; too_big_seen; adapter_mtu }
    if (-not $f.small_ok) {
        return @(New-Finding 'MTU_UNMEASURABLE' 'INFO' 'High' "$($f.target) does not answer small ping packets (ICMP is blocked or the host is down), so the path MTU cannot be measured." @('Nothing is wrong with MTU as far as this test can tell. Try another target, e.g. the gateway.'))
    }
    $path = [int]$f.payload + 28
    $adapter = 1500; if ($f.adapter_mtu) { $adapter = [int]$f.adapter_mtu }
    $ev = @("Largest packet that passes without fragmentation to $($f.target): $path bytes (payload $($f.payload) + 28 header).", "Adapter MTU: $adapter bytes.")
    if ($path -ge $adapter) { return @(New-Finding 'MTU_OK' 'GOOD' 'High' $ev @()) }
    if (-not $f.too_big_seen) {
        return @(New-Finding 'MTU_BLACKHOLE' 'WARN' 'Medium' ($ev + 'Larger packets got NO reply and no "packet too big" message came back.') @('Possible MTU black hole: some device drops big packets AND blocks the ICMP "fragmentation needed" message. Symptom: small pages work, big downloads/uploads hang.', 'Ask the network team to allow ICMP type 3 code 4, or lower the MTU on the tunnel/router.') 'Network team')
    }
    if ($path -lt 1400) {
        return @(New-Finding 'MTU_LOW' 'WARN' 'High' ($ev + 'A device on the path reported the smaller size (it answered "packet too big").') @('A tunnel/VPN or special link is on the path. Windows adapts by itself; act only if some apps hang or are slow.', 'If needed, the owner of the tunnel/VPN should set the correct MTU (or MSS clamping).') 'Network team (tunnel/VPN owner)')
    }
    return @(New-Finding 'MTU_REDUCED' 'INFO' 'High' ($ev + 'Slightly below 1500: typical for PPPoE (1492) or a small tunnel overhead.') @('Normal. No action needed unless big transfers hang.'))
}

function Get-MtuReport([string]$target = '') {
    if (-not $target) { $target = '1.1.1.1' }
    if (-not (Test-ValidHost $target)) { Fail-Input 'Enter a valid host name or IPv4 address.' }
    $pr = Get-PrimaryNow
    $am = $null
    if ($pr -and (Get-Command Get-NetIPInterface -ErrorAction SilentlyContinue)) {
        try { $am = [int](Get-NetIPInterface -InterfaceIndex $pr.index -AddressFamily IPv4 -ErrorAction Stop).NlMtu } catch { }
    }
    $m = Measure-PathMtu $target
    $facts = @{ target = $target; small_ok = $m.small_ok; payload = $m.payload; too_big_seen = $m.too_big_seen; adapter_mtu = $am }
    return (New-ToolResult 'mtu' "Path MTU to $target" (Get-MtuFindings $facts) $facts)
}

# ---------------------------------------------------------------- 4. DNS integrity
function Get-HostsEntries($lines) {
    $out = @()
    foreach ($l in @($lines)) {
        $t = ([string]$l)
        $i = $t.IndexOf('#'); if ($i -ge 0) { $t = $t.Substring(0, $i) }
        $parts = @($t.Trim() -split '\s+' | Where-Object { $_ })
        if ($parts.Count -lt 2) { continue }
        for ($k = 1; $k -lt $parts.Count; $k++) {
            if ($parts[$k] -ieq 'localhost') { continue }
            $out += , @{ ip = $parts[0]; name = $parts[$k] }
        }
    }
    return $out
}

function Get-DnsIntegrityFindings($facts) {
    # pure. facts = @{ servers = @(@{ server; canaries = @(@{ name; replied; ok; addrs; expect }); nx = @{ replied; rcode; answers; addrs } }); refs = (same shape); hosts = @(@{ip;name}) }
    $f = @()
    $refs = @($facts.refs)
    $baseNx = (@($refs | Where-Object { $_.nx.replied -and $_.nx.rcode -eq 3 }).Count -gt 0)
    $servers = @($facts.servers)
    if ($servers.Count -eq 0) { $f += , (New-Finding 'DNS_NO_SERVERS' 'INFO' 'High' 'No DNS server is configured on the active adapter, so there is nothing to verify.' @()) }
    $problems = 0
    foreach ($sv in $servers) {
        $answered = ($sv.nx.replied -or @($sv.canaries | Where-Object { $_.replied }).Count -gt 0)
        if (-not $answered) {
            $f += , (New-Finding 'DNS_SERVER_SILENT' 'INFO' 'High' "DNS server $($sv.server) did not answer these test queries, so its answers could not be verified." @('Use the main diagnosis to check whether DNS works at all.'))
            continue
        }
        if ($sv.nx.replied -and $sv.nx.rcode -eq 0 -and $sv.nx.answers -gt 0) {
            $problems++
            $conf = 'Medium'; $cmp = 'Public DNS could not be asked for comparison.'
            if ($baseNx) { $conf = 'High'; $cmp = 'Public DNS (1.1.1.1 / 8.8.8.8) correctly answered "does not exist" for the same name.' }
            $f += , (New-Finding 'DNS_NXDOMAIN_HIJACK' $(if ($conf -eq 'High') { 'ISSUE' } else { 'WARN' }) $conf @("DNS server $($sv.server) answered a name that cannot exist with an address ($(@($sv.nx.addrs) -join ', ')). A correct server says NXDOMAIN.", $cmp) @('This server redirects unknown names (ISP search page, filter, captive portal or tampering).', 'If it is not an intended policy, use another DNS server and tell the network/security team.') 'Network/security team (DNS)')
        }
        foreach ($c in @($sv.canaries)) {
            if (-not $c.ok -or @($c.addrs).Count -eq 0) { continue }
            $good = $false
            foreach ($a in @($c.addrs)) { if (@($c.expect) -contains $a) { $good = $true } }
            if (-not $good) {
                $problems++
                $f += , (New-Finding 'DNS_ANSWER_MISMATCH' 'WARN' 'Medium' @("DNS server $($sv.server) resolves $($c.name) to $(@($c.addrs) -join ', '); the well-known answer is $(@($c.expect) -join ', ').", 'This can be tampering OR an intentional filter/sinkhole policy (some offices block DNS-over-HTTPS hosts this way).') @('If no such policy exists, treat the DNS server as untrusted and ask the network/security team.') 'Network/security team (DNS)')
            }
        }
    }
    $susAll = @(@($facts.hosts) | Where-Object { $_.name -match 'google|microsoft|windowsupdate|apple|cloudflare|facebook|amazon|one\.one\.one\.one|dns\.google' })
    # 0.0.0.0 / loopback entries only BLOCK a name (ad/telemetry blocking): not a redirect to another server
    $sus = @($susAll | Where-Object { $_.ip -notmatch '^(0\.0\.0\.0|127\.|::1$|0:0:0:0:0:0:0:[01]$)' })
    $blocked = @($susAll | Where-Object { $sus -notcontains $_ })
    if ($sus.Count -gt 0) {
        $problems++
        $f += , (New-Finding 'DNS_HOSTS_OVERRIDE' 'WARN' 'Medium' (@("The hosts file overrides well-known names: " + ((@($sus | Select-Object -First 8 | ForEach-Object { "$($_.name) -> $($_.ip)" })) -join '; '))) @('Open C:\Windows\System32\drivers\etc\hosts and remove entries nobody added on purpose.') 'Desktop support / security team')
    } elseif ($blocked.Count -gt 0) {
        $f += , (New-Finding 'DNS_HOSTS_BLOCKS' 'INFO' 'High' "The hosts file blocks $($blocked.Count) well-known name(s) (0.0.0.0 / loopback), for example $((@($blocked | Select-Object -First 3 | ForEach-Object { $_.name })) -join ', '). This is normal for ad/telemetry blocking; remove the line if that site must work." @())
    } elseif (@($facts.hosts).Count -gt 0) {
        $f += , (New-Finding 'DNS_HOSTS_ENTRIES' 'INFO' 'High' "The hosts file has $(@($facts.hosts).Count) custom entr(ies) (none for well-known sites): $((@($facts.hosts | Select-Object -First 5 | ForEach-Object { $_.name })) -join ', ')." @())
    }
    if ($problems -eq 0 -and $servers.Count -gt 0 -and @($f | Where-Object { $_.code -eq 'DNS_SERVER_SILENT' }).Count -lt $servers.Count) {
        $f += , (New-Finding 'DNS_OK' 'GOOD' 'High' 'The DNS servers answered correctly: non-existent names give NXDOMAIN and well-known names give the expected addresses.' @())
    }
    return $f
}

function Get-DnsQueryFacts([string]$server, [bool]$withCanaries, [string]$nxName) {
    $row = @{ server = $server; canaries = @(); nx = @{ replied = $false; rcode = $null; answers = 0; addrs = @() } }
    $q = Invoke-Retry { Invoke-DnsQuery $server $nxName } { param($r) -not $r.error }
    if (-not $q.error) { $row.nx = @{ replied = $true; rcode = $q.rcode; answers = $q.answers; addrs = @($q.addrs) } }
    if ($withCanaries) {
        $cans = @(@{ name = 'one.one.one.one'; expect = @('1.1.1.1', '1.0.0.1') }, @{ name = 'dns.google'; expect = @('8.8.8.8', '8.8.4.4') })
        foreach ($c in $cans) {
            $r = Invoke-Retry { Invoke-DnsQuery $server $c.name } { param($x) -not $x.error }
            $row.canaries += , @{ name = $c.name; expect = $c.expect; replied = (-not $r.error); ok = [bool]$r.ok; addrs = @($r.addrs) }
        }
    }
    return $row
}

function Get-DnsIntegrity {
    $pr = Get-PrimaryNow
    $servers = @(); if ($pr) { $servers = @($pr.dns) }
    $nxName = 'np-' + (-join ((1..12) | ForEach-Object { [char](Get-Random -Minimum 97 -Maximum 123) })) + '.com'
    $facts = @{ servers = @(); refs = @(); hosts = @() }
    foreach ($s in $servers) { $facts.servers += , (Get-DnsQueryFacts $s $true $nxName) }
    foreach ($r in @('1.1.1.1', '8.8.8.8')) { if ($servers -notcontains $r) { $facts.refs += , (Get-DnsQueryFacts $r $false $nxName) } }
    try {
        $hp = Join-Path $env:windir 'System32\drivers\etc\hosts'
        if (Test-Path $hp) { $facts.hosts = @(Get-HostsEntries (Get-Content -Path $hp -ErrorAction Stop)) }
    } catch { }
    $data = [ordered]@{ servers = $servers; test_name = $nxName; hosts_entries = @($facts.hosts).Count }
    return (New-ToolResult 'dnscheck' 'DNS integrity' (Get-DnsIntegrityFindings $facts) $data)
}

# ---------------------------------------------------------------- 5. firewall finder
function Get-FirewallFinderFindings($f) {
    # pure. f = @{ target; port; available; error; profiles = @(@{name; enabled; default_outbound}); active = @(names); block = @{applicable; other}; allow = @{applicable} }
    $dest = "$($f.target):$($f.port)"
    if (-not $f.available) {
        $why = 'Windows Firewall rules could not be read.'
        if ($f.error) { $why += " ($($f.error))" }
        return @(New-Finding 'FW_UNAVAILABLE' 'INFO' 'High' $why @('Run NetPulse as administrator on Windows to read the firewall rules.'))
    }
    $out = @()
    $off = @(@($f.profiles) | Where-Object { $_.enabled -match 'False' -and (@($f.active).Count -eq 0 -or @($f.active) -contains $_.name) })
    if ($off.Count -gt 0) { $out += , (New-Finding 'FW_PROFILE_OFF' 'INFO' 'High' ("Windows Firewall is OFF for profile: " + ((@($off | ForEach-Object { $_.name })) -join ', ') + '. Its rules do not apply there.') @()) }
    $blocks = @($f.block.applicable)
    foreach ($r in $blocks) {
        $ev = @("Outbound traffic to $dest is blocked by $(if ($r.source -eq 'Local') { 'local' } else { 'policy' }) rule: '$($r.display)' (source: $($r.source), program: $($r.program)).", 'In Windows Firewall a Block rule beats an Allow rule.')
        if ($r.removable) {
            $out += , (New-Finding 'FW_BLOCK_RULE' 'ISSUE' 'High' $ev @("This is a NetPulse test rule ('NP-test...'): the web-interface fix button 'Remove NetPulse test rule' can delete it.") 'This PC admin')
        } elseif ($r.source -eq 'Local') {
            $out += , (New-Finding 'FW_BLOCK_RULE' 'ISSUE' 'High' $ev @('Local rule: only its owner/admin should disable or change it. NetPulse does not touch it.') 'This PC admin')
        } else {
            $out += , (New-Finding 'FW_BLOCK_RULE' 'ISSUE' 'High' $ev @('Policy-enforced rule (Group Policy/MDM). It cannot and must not be changed locally: ask the security/IT admin.') 'IT/security admin')
        }
    }
    foreach ($r in @($f.block.other)) {
        $out += , (New-Finding 'FW_BLOCK_OTHER_PROGRAM' 'INFO' 'High' "Rule '$($r.display)' blocks $dest only for the program $($r.program); other programs are not affected." @())
    }
    if ($blocks.Count -eq 0) {
        $act = @($f.active)
        $defBlock = @(@($f.profiles) | Where-Object { $_.default_outbound -match 'Block' -and ($act.Count -eq 0 -or $act -contains $_.name) })
        $allows = @($f.allow.applicable)
        if ($defBlock.Count -gt 0 -and $allows.Count -eq 0) {
            $out += , (New-Finding 'FW_DEFAULT_BLOCK' 'ISSUE' 'Medium' @("The default outbound action is Block for profile $((@($defBlock | ForEach-Object { $_.name })) -join ', ') and no Allow rule for $dest was found.", 'Program-specific Allow rules are only matched for all programs, so this is a strong hint, not proof.') @('Check that an outbound Allow rule exists for the program that needs this connection.') 'This PC admin / IT')
        } else {
            $out += , (New-Finding 'FW_NO_BLOCK' 'GOOD' 'Medium' "No enabled outbound Block rule of the Windows Firewall matches $dest (TCP). If it still fails, the cause is elsewhere: the remote host, a network firewall, antivirus or routing." @())
        }
    }
    return $out
}

function Get-FirewallFinder([string]$target, [int]$port) {
    if (-not (Test-ValidHost $target)) { Fail-Input 'Enter a valid host name or IPv4 address.' }
    if ($port -lt 1 -or $port -gt 65535) { Fail-Input 'Port must be between 1 and 65535.' }
    $ip = $target
    if ($target -notmatch '^\d+\.\d+\.\d+\.\d+$') {
        $r = @(Resolve-NameV4 $target)
        if ($r.Count -eq 0) { Fail-Input "Cannot resolve $target to an IPv4 address." }
        $ip = $r[0]
    }
    $blk = Find-FirewallRules $ip @($port) 'Block'
    $alw = @{ applicable = @() }
    if ($blk.available -and @($blk.applicable).Count -eq 0) { $alw = Find-FirewallRules $ip @($port) 'Allow' }
    $facts = @{ target = $ip; port = $port; available = $blk.available; error = $blk.error; profiles = @(Get-FwProfiles); active = @(Get-ActiveFwProfileNames); block = $blk; allow = $alw }
    $data = [ordered]@{ target = $target; ip = $ip; port = $port; profiles = $facts.profiles; active_profiles = $facts.active; block_rules = @($blk.applicable) + @($blk.other) }
    return (New-ToolResult 'firewall' "Firewall finder: outbound to ${ip}:$port" (Get-FirewallFinderFindings $facts) $data)
}

# ---------------------------------------------------------------- 6. rogue DHCP
function ConvertTo-MacBytes([string]$mac) {
    $hex = @(($mac -replace '-', ':') -split ':' | Where-Object { $_ })
    if ($hex.Count -ne 6) { return $null }
    $b = New-Object byte[] 6
    for ($i = 0; $i -lt 6; $i++) { $b[$i] = [Convert]::ToByte($hex[$i], 16) }
    return $b
}

function New-DhcpDiscover([byte[]]$mac, [byte[]]$xid) {
    # DHCPDISCOVER only (it asks "who is a DHCP server?"). It never sends a REQUEST, so no lease is taken.
    $p = New-Object byte[] 300
    $p[0] = 1; $p[1] = 1; $p[2] = 6
    [Array]::Copy($xid, 0, $p, 4, 4)
    $p[10] = 128                                   # flags: ask for a broadcast reply
    [Array]::Copy($mac, 0, $p, 28, 6)
    $p[236] = 99; $p[237] = 130; $p[238] = 83; $p[239] = 99
    $o = @(53, 1, 1, 61, 7, 1) + @($mac) + @(55, 4, 1, 3, 6, 15, 255)
    for ($i = 0; $i -lt $o.Count; $i++) { $p[240 + $i] = [byte]$o[$i] }
    return $p
}

function ConvertFrom-DhcpOffer([byte[]]$d, [byte[]]$xid) {
    if ($d.Length -lt 241 -or $d[0] -ne 2) { return $null }
    for ($i = 0; $i -lt 4; $i++) { if ($d[4 + $i] -ne $xid[$i]) { return $null } }
    if ($d[236] -ne 99 -or $d[237] -ne 130 -or $d[238] -ne 83 -or $d[239] -ne 99) { return $null }
    $o = @{ type = 0; server = $null; router = $null; mask = $null; dns = @(); lease_s = $null }
    $o.offered_ip = ('{0}.{1}.{2}.{3}' -f $d[16], $d[17], $d[18], $d[19])
    $pos = 240
    while ($pos -lt $d.Length) {
        $code = [int]$d[$pos]
        if ($code -eq 255) { break }
        if ($code -eq 0) { $pos++; continue }
        if (($pos + 1) -ge $d.Length) { break }
        $len = [int]$d[$pos + 1]
        $v = $pos + 2
        if (($v + $len) -gt $d.Length) { break }
        if ($code -eq 53 -and $len -ge 1) { $o.type = [int]$d[$v] }
        elseif ($code -eq 54 -and $len -eq 4) { $o.server = ('{0}.{1}.{2}.{3}' -f $d[$v], $d[$v + 1], $d[$v + 2], $d[$v + 3]) }
        elseif ($code -eq 1 -and $len -eq 4) { $o.mask = ('{0}.{1}.{2}.{3}' -f $d[$v], $d[$v + 1], $d[$v + 2], $d[$v + 3]) }
        elseif ($code -eq 3 -and $len -ge 4) { $o.router = ('{0}.{1}.{2}.{3}' -f $d[$v], $d[$v + 1], $d[$v + 2], $d[$v + 3]) }
        elseif ($code -eq 6 -and $len -ge 4) { for ($k = 0; ($k + 4) -le $len; $k += 4) { $o.dns += ('{0}.{1}.{2}.{3}' -f $d[$v + $k], $d[$v + $k + 1], $d[$v + $k + 2], $d[$v + $k + 3]) } }
        elseif ($code -eq 51 -and $len -eq 4) { $o.lease_s = ([long]$d[$v] * 16777216) + ([long]$d[$v + 1] * 65536) + ([long]$d[$v + 2] * 256) + [long]$d[$v + 3] }
        $pos = $v + $len
    }
    if ($o.type -ne 2 -or -not $o.server) { return $null }   # only real OFFERs that name their server
    return $o
}

function Get-DhcpFindings($offers, [string]$leaseServer, $allowed, [string]$bindError) {
    # pure
    if ($bindError) {
        return @(New-Finding 'DHCP_INCONCLUSIVE' 'INFO' 'High' "Could not listen for DHCP answers: $bindError" @('The check could not run here, so it says NOTHING about rogue servers. Try as administrator, with the Windows DHCP Client running normally.'))
    }
    $of = @($offers)
    if ($of.Count -eq 0) {
        return @(New-Finding 'DHCP_NO_OFFERS' 'INFO' 'High' 'No DHCP offer was received.' @('Inconclusive: Windows Firewall or the DHCP Client service can hide the replies from this tool, and a static network has no DHCP. This does NOT prove that no (rogue) DHCP server exists.'))
    }
    $servers = @($of | ForEach-Object { $_.server } | Select-Object -Unique)
    $ev = @()
    foreach ($o in $of) {
        $lease = ''; if ($o.lease_s) { $lease = ", lease $([math]::Round($o.lease_s / 3600, 1)) h" }
        $ev += "Server $($o.server) offers IP $($o.offered_ip), gateway $($o.router), DNS $((@($o.dns)) -join '/')$lease"
    }
    $allow = @($allowed | Where-Object { $_ })
    $f = @()
    $unlisted = @()
    if ($allow.Count -gt 0) { $unlisted = @($servers | Where-Object { $allow -notcontains $_ }) }
    if ($unlisted.Count -gt 0) {
        $f += , (New-Finding 'DHCP_ROGUE' 'ISSUE' 'High' (@("DHCP server(s) NOT on your allowed list answered: $($unlisted -join ', ').") + $ev) @('Find the device (switch port / MAC), take it off the network, and enable DHCP snooping on the switches.') 'Network/security team')
        return $f
    }
    if ($servers.Count -ge 2) {
        $f += , (New-Finding 'DHCP_MULTIPLE' 'WARN' 'Medium' (@("$($servers.Count) different DHCP servers answered: $($servers -join ', ').") + $ev) @('Check that every one of them is an authorised server (split scope or failover is legitimate).', 'If one is unknown (often a home router plugged into the LAN), find and remove it. To get a firm verdict, run again with the list of allowed servers.') 'Network team')
        return $f
    }
    if ($leaseServer -and $servers[0] -ne $leaseServer) {
        $f += , (New-Finding 'DHCP_DIFFERENT_SERVER' 'WARN' 'Medium' (@("Only $($servers[0]) answered, but this PC got its lease from $leaseServer.") + $ev) @('Can be normal with a DHCP relay or failover pair; otherwise check where the lease really comes from.') 'Network team')
        return $f
    }
    $f += , (New-Finding 'DHCP_OK' 'GOOD' 'Medium' (@("One DHCP server answered: $($servers[0]).") + $ev + 'This only shows servers that answer on this PC''s network segment.') @())
    return $f
}

function Get-RogueDhcp($allowed = @()) {
    if (-not (Test-IsWindows)) { return (New-ToolResult 'dhcp' 'Rogue DHCP check' (Get-DhcpFindings @() '' @() 'This check works on Windows only.') $null) }
    $pr = Get-PrimaryNow
    if (-not $pr) { return (New-ToolResult 'dhcp' 'Rogue DHCP check' (Get-DhcpFindings @() '' @() 'There is no active network adapter.') $null) }
    $mac = ConvertTo-MacBytes ([string]$pr.mac)
    if (-not $mac) { return (New-ToolResult 'dhcp' 'Rogue DHCP check' (Get-DhcpFindings @() '' @() 'The adapter MAC address is unknown.') $null) }
    $xid = New-Object byte[] 4
    (New-Object System.Random).NextBytes($xid)
    $offers = @(); $bindErr = ''
    $sock = New-Object System.Net.Sockets.Socket([System.Net.Sockets.AddressFamily]::InterNetwork, [System.Net.Sockets.SocketType]::Dgram, [System.Net.Sockets.ProtocolType]::Udp)
    try {
        try {
            $sock.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::Socket, [System.Net.Sockets.SocketOptionName]::ReuseAddress, $true)
            $sock.EnableBroadcast = $true
            $sock.Bind((New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 68)))
        } catch { $bindErr = 'UDP port 68 is not available (' + (Get-RootEx $_.Exception).Message + ')' }
        if (-not $bindErr) {
            $pkt = New-DhcpDiscover $mac $xid
            $dest = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Broadcast, 67)
            $end = (Get-Date).AddSeconds(5); $sent2 = $false
            [void]$sock.SendTo($pkt, $dest)
            while ((Get-Date) -lt $end) {
                if (-not $sent2 -and (Get-Date) -gt $end.AddSeconds(-3)) { [void]$sock.SendTo($pkt, $dest); $sent2 = $true }   # UDP can lose one packet
                if ($sock.Poll(300000, [System.Net.Sockets.SelectMode]::SelectRead)) {
                    $buf = New-Object byte[] 1500
                    $ep = [System.Net.EndPoint](New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0))
                    $n = $sock.ReceiveFrom($buf, [ref]$ep)
                    $d = New-Object byte[] $n
                    [Array]::Copy($buf, 0, $d, 0, $n)
                    $o = ConvertFrom-DhcpOffer $d $xid
                    if ($o) { $offers += , $o }
                }
            }
        }
    } catch { $bindErr = (Get-RootEx $_.Exception).Message }
    finally { $sock.Close() }
    $data = [ordered]@{ adapter = $pr.name; offers = $offers; lease_server = $pr.dhcp_server }
    return (New-ToolResult 'dhcp' 'Rogue DHCP check' (Get-DhcpFindings $offers ([string]$pr.dhcp_server) $allowed $bindErr) $data)
}

# ---------------------------------------------------------------- 7. VPN
function Get-VpnFindings($f) {
    # pure. f = @{ builtin = @(@{ name; server; status; split }); adapters = @(@{ name; up; ipv4; mtu }); default_route_vpn = bool/name }
    $out = @()
    $conn = @(@($f.builtin) | Where-Object { $_.status -eq 'Connected' })
    foreach ($c in $conn) {
        $mode = 'full tunnel'; if ($c.split) { $mode = 'split tunnel' }
        $out += , (New-Finding 'VPN_CONNECTED' 'INFO' 'High' "Windows VPN '$($c.name)' to $($c.server) is connected ($mode)." @())
    }
    $active = @(@($f.adapters) | Where-Object { $_.up -and $_.ipv4 -and -not ([string]$_.ipv4).StartsWith('169.254.') })
    foreach ($a in $active) {
        if (@($conn | Where-Object { $a.name -match [regex]::Escape($_.name) }).Count -gt 0) { continue }
        $out += , (New-Finding 'VPN_ACTIVE' 'INFO' 'High' "VPN adapter '$($a.name)' is up with address $($a.ipv4)." @())
    }
    if ($f.default_route_vpn) {
        $out += , (New-Finding 'VPN_FULL_TUNNEL' 'INFO' 'High' "The default route (all internet traffic) goes through the VPN adapter '$($f.default_route_vpn)'." @('If the internet is slow or sites are blocked while the VPN is on, the VPN/corporate policy can be the reason: compare with the VPN switched off.'))
    }
    foreach ($a in @($f.adapters)) {
        if ($a.up -and $a.mtu -and [int]$a.mtu -lt 1400) {
            $out += , (New-Finding 'VPN_LOW_MTU' 'INFO' 'High' "VPN adapter '$($a.name)' has a small MTU ($($a.mtu)). Normal for tunnels." @('If big downloads hang over the VPN, run the MTU check and ask the VPN owner to adjust the MTU/MSS.'))
        }
    }
    foreach ($c in @(@($f.builtin) | Where-Object { $_.status -ne 'Connected' })) {
        $out += , (New-Finding 'VPN_DISCONNECTED' 'INFO' 'High' "Windows VPN profile '$($c.name)' exists but is not connected." @())
    }
    $idle = @(@($f.adapters) | Where-Object { -not $_.ipv4 -or ([string]$_.ipv4).StartsWith('169.254.') })
    if ($idle.Count -gt 0 -and $conn.Count -eq 0 -and $active.Count -eq 0) {
        $out += , (New-Finding 'VPN_IDLE' 'INFO' 'High' ("VPN software is installed but not connected: " + ((@($idle | ForEach-Object { $_.name })) -join ', ') + '.') @())
    }
    if ($out.Count -eq 0) { $out += , (New-Finding 'VPN_NONE' 'GOOD' 'High' 'No VPN connection or VPN adapter was found.' @()) }
    return $out
}

function Get-VpnFacts {
    $f = @{ builtin = @(); adapters = @(); default_route_vpn = $null }
    $vpnRx = 'vpn|tap-windows|wintun|wireguard|openvpn|anyconnect|cisco|fortinet|forticlient|globalprotect|pangp|nordlynx|nordvpn|expressvpn|proton|zscaler|checkpoint|sonicwall|pulse secure|juniper|softether|l2tp|sstp|ikev2|wan miniport'
    $skipRx = 'vmware|virtualbox|hyper-v|vethernet|bluetooth|loopback|docker|wsl|npcap'
    if (Get-Command Get-VpnConnection -ErrorAction SilentlyContinue) {
        $seen = @{}
        foreach ($all in @($false, $true)) {
            try {
                $list = @(); if ($all) { $list = @(Get-VpnConnection -AllUserConnection -ErrorAction Stop) } else { $list = @(Get-VpnConnection -ErrorAction Stop) }
                foreach ($v in $list) {
                    if ($seen.ContainsKey([string]$v.Name)) { continue }
                    $seen[[string]$v.Name] = $true
                    $f.builtin += , @{ name = [string]$v.Name; server = [string]$v.ServerAddress; status = [string]$v.ConnectionStatus; split = [bool]$v.SplitTunneling }
                }
            } catch { }
        }
    }
    try {
        foreach ($n in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            $txt = ($n.Name + ' ' + $n.Description)
            if ($txt -match $skipRx -or $txt -notmatch $vpnRx) { continue }
            if ($n.NetworkInterfaceType.ToString() -eq 'Loopback') { continue }
            $ip = $null; $mtu = $null
            try { $ip = ($n.GetIPProperties().UnicastAddresses | Where-Object { $_.Address.AddressFamily.ToString() -eq 'InterNetwork' } | Select-Object -First 1).Address.ToString() } catch { }
            try { $mtu = $n.GetIPProperties().GetIPv4Properties().Mtu } catch { }
            $f.adapters += , @{ name = $n.Name; up = ($n.OperationalStatus.ToString() -eq 'Up'); ipv4 = $ip; mtu = $mtu }
        }
    } catch { }
    if (Get-Command Get-NetRoute -ErrorAction SilentlyContinue) {
        try {
            $best = $null; $bestMetric = [int]::MaxValue
            foreach ($r in @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop)) {
                $im = 0
                try { $im = [int](Get-NetIPInterface -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 -ErrorAction Stop).InterfaceMetric } catch { }
                $m = [int]$r.RouteMetric + $im
                if ($m -lt $bestMetric) { $bestMetric = $m; $best = $r }
            }
            if ($best) {
                $nic = $null
                try { $nic = Get-NetAdapter -InterfaceIndex $best.InterfaceIndex -ErrorAction Stop } catch { }
                if ($nic) {
                    $txt = ([string]$nic.Name + ' ' + [string]$nic.InterfaceDescription)
                    if ($txt -match $vpnRx -and $txt -notmatch $skipRx) { $f.default_route_vpn = [string]$nic.Name }
                }
            }
        } catch { }
    }
    return $f
}

function Get-VpnReport {
    $facts = Get-VpnFacts
    return (New-ToolResult 'vpn' 'VPN' (Get-VpnFindings $facts) $facts)
}

# ---------------------------------------------------------------- 8. Active Directory
function Get-AdFindings($f) {
    # pure. f = @{ joined; domain; dns_servers; dns_private; srv_ok; dcs; dc_ip; ports = @{389=..}; skew_s; secure_channel }
    if (-not $f.joined) {
        return @(New-Finding 'AD_NOT_JOINED' 'INFO' 'High' 'This PC is not joined to an Active Directory domain (workgroup PC), so the AD checks do not apply.' @())
    }
    $out = @()
    $dom = [string]$f.domain
    if (-not $f.srv_ok) {
        $conf = 'Medium'; $pub = 'Medium'
        if ($f.dns_private -eq $false) { $conf = 'High' }
        $dnsTxt = (@($f.dns_servers) -join ', '); if (-not $dnsTxt) { $dnsTxt = 'none' }
        $out += , (New-Finding 'AD_DC_NOT_FOUND' 'ISSUE' $conf @("No domain controller could be located for $dom (DNS SRV record _ldap._tcp.dc._msdcs.$dom not found).", "DNS servers used by this PC: $dnsTxt.") @('A domain PC must use the domain DNS servers (the domain controllers). Public DNS (8.8.8.8 / 1.1.1.1) cannot find domain controllers.', 'Set the adapter DNS to the domain DNS servers (or DHCP), then run the check again.') 'Network/AD team')
        return $out
    }
    $dcTxt = "Domain controller: $(@($f.dcs) -join ', ')"
    $bad = @(); $okp = @()
    foreach ($p in @(389, 88, 445, 135)) { if ($f.ports[$p] -eq 'open') { $okp += $p } else { $bad += $p } }
    if ($okp.Count -eq 0) {
        $out += , (New-Finding 'AD_DC_UNREACHABLE' 'ISSUE' 'High' @($dcTxt, "None of the AD ports (389 LDAP, 88 Kerberos, 445 SMB, 135 RPC) is reachable on $($f.dc_ip).") @('Check the network path/VPN to the domain controller and any firewall between this PC and it.') 'Network team')
    } elseif ($bad.Count -gt 0) {
        $out += , (New-Finding 'AD_DC_PORT_BLOCKED' 'WARN' 'Medium' @($dcTxt, "Reachable AD ports: $($okp -join ', '). NOT reachable: $($bad -join ', ') on $($f.dc_ip).") @('Logon, Group Policy or file shares can fail when these ports are filtered. Ask the network team to allow them from this PC.') 'Network team (firewall)')
    }
    if ($null -ne $f.skew_s) {
        $a = [math]::Abs([double]$f.skew_s)
        if ($a -gt 300) {
            $out += , (New-Finding 'AD_TIME_SKEW' 'ISSUE' 'High' @("This PC's clock differs from the domain controller by about $([math]::Round($a / 60, 1)) minutes.", 'Kerberos allows a maximum of 5 minutes.') @('Sync the clock with the domain: w32tm /resync (administrator), and check the time service.') 'Desktop support')
        } elseif ($a -gt 240) {
            $out += , (New-Finding 'AD_TIME_NEAR_LIMIT' 'WARN' 'Medium' "Clock difference to the domain controller is $([math]::Round($a)) s, close to the Kerberos limit of 300 s." @('Check the Windows Time service.'))
        }
    }
    if ($f.secure_channel -eq $false) {
        $out += , (New-Finding 'AD_SECURE_CHANNEL' 'ISSUE' 'High' 'The secure channel between this PC and the domain is broken (trust relationship failed).' @('Typical symptom: "The trust relationship between this workstation and the primary domain failed". The AD admin must repair it (the machine password reset). NetPulse does not change it.') 'AD admin')
    }
    if ($out.Count -eq 0) {
        $e = @($dcTxt, 'AD ports 389, 88, 445, 135 are reachable.')
        if ($null -ne $f.skew_s) { $e += "Clock difference to the DC: $([math]::Round([math]::Abs([double]$f.skew_s), 1)) s." }
        if ($f.secure_channel -eq $true) { $e += 'The secure channel to the domain is healthy.' }
        $out += , (New-Finding 'AD_OK' 'GOOD' 'High' $e @())
    }
    return $out
}

function Get-AdFacts {
    $f = @{ joined = $false; domain = ''; dns_servers = @(); dns_private = $null; srv_ok = $false; dcs = @(); dc_ip = $null; ports = @{}; skew_s = $null; secure_channel = $null }
    if (-not (Test-IsWindows)) { return $f }
    try {
        $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
        $f.joined = [bool]$cs.PartOfDomain
        $f.domain = [string]$cs.Domain
    } catch { return $f }
    if (-not $f.joined -or -not (Test-ValidHost $f.domain)) { $f.joined = $false; return $f }
    $pr = Get-PrimaryNow
    if ($pr) {
        $f.dns_servers = @($pr.dns)
        $priv = $true
        foreach ($d in $f.dns_servers) { if ($d -match '^\d+\.\d+\.\d+\.\d+$' -and -not (Test-PrivateIp (ConvertTo-Long $d))) { $priv = $false } }
        if ($f.dns_servers.Count -gt 0) { $f.dns_private = $priv }
    }
    if (Get-Command Resolve-DnsName -ErrorAction SilentlyContinue) {
        try {
            $srv = @(Resolve-DnsName -Name "_ldap._tcp.dc._msdcs.$($f.domain)" -Type SRV -ErrorAction Stop | Where-Object { $_.Type -eq 'SRV' })
            $f.dcs = @($srv | Select-Object -First 3 | ForEach-Object { [string]$_.NameTarget })
            $f.srv_ok = ($f.dcs.Count -gt 0)
        } catch { $f.srv_ok = $false }
    }
    if ($f.srv_ok -and (Test-ValidHost $f.dcs[0])) {
        $ips = @(Resolve-NameV4 $f.dcs[0])
        if ($ips.Count -gt 0) {
            $f.dc_ip = $ips[0]
            foreach ($p in @(389, 88, 445, 135)) { $f.ports[$p] = (Test-TcpPort $f.dc_ip $p 2000).state }
            if (Get-Command w32tm -ErrorAction SilentlyContinue) {
                try {
                    $o = (& w32tm /stripchart /computer:$($f.dc_ip) /samples:1 /dataonly 2>&1 | Out-String)
                    $m = [regex]::Match($o, '([+-]\d+[.,]\d+)s')
                    if ($m.Success) { $f.skew_s = [double]::Parse(($m.Groups[1].Value -replace ',', '.'), [System.Globalization.CultureInfo]::InvariantCulture) }
                } catch { }
            }
        } else { $f.srv_ok = $false }
    }
    if (Get-Command Test-ComputerSecureChannel -ErrorAction SilentlyContinue) {
        try { $f.secure_channel = [bool](Test-ComputerSecureChannel -ErrorAction Stop) } catch { $f.secure_channel = $null }   # read-only: never -Repair
    }
    return $f
}

function Get-AdReport {
    $facts = Get-AdFacts
    return (New-ToolResult 'ad' 'Active Directory' (Get-AdFindings $facts) ([ordered]@{ joined = $facts.joined; domain = $facts.domain; dcs = $facts.dcs; dc_ip = $facts.dc_ip; skew_s = $facts.skew_s; secure_channel = $facts.secure_channel }))
}

# ---------------------------------------------------------------- 9. speed test
function Get-SpeedFindings($f, [double]$expected = 0) {
    # pure. f = @{ down_mbps; up_mbps; error_down; error_up }
    $out = @()
    $parts = @()
    if ($null -ne $f.down_mbps) { $parts += "Download: $($f.down_mbps) Mbps" }
    if ($null -ne $f.up_mbps) { $parts += "Upload: $($f.up_mbps) Mbps" }
    if ($parts.Count -gt 0) {
        $out += , (New-Finding 'SPEED_RESULT' 'INFO' 'Medium' (($parts -join '   ') + '   (one connection to speed.cloudflare.com, through the system proxy if any)') @('A single-connection test can read lower than the real line speed on very fast links. Repeat it, and use a wired connection for a fair number.'))
    }
    if ($f.error_down -or $f.error_up) {
        $e = @(); if ($f.error_down) { $e += "Download test failed: $($f.error_down)" }; if ($f.error_up) { $e += "Upload test failed: $($f.error_up)" }
        $out += , (New-Finding 'SPEED_FAILED' 'INFO' 'High' $e @('The test server may be blocked by a firewall/proxy. A failed speed test alone is not a network fault.'))
    }
    if ($expected -gt 0 -and $null -ne $f.down_mbps -and [double]$f.down_mbps -lt (0.5 * $expected)) {
        $out += , (New-Finding 'SPEED_BELOW_EXPECTED' 'WARN' 'Medium' "Download $($f.down_mbps) Mbps is under half of the expected $expected Mbps." @('Repeat on a wired connection and without other downloads running. If it stays low, contact the ISP/network team.') 'Network team / ISP')
    }
    if ($out.Count -eq 0) { $out += , (New-Finding 'SPEED_FAILED' 'INFO' 'High' 'No speed result could be measured.' @()) }
    return $out
}

function Measure-DownloadMbps([int]$bytes = 50000000, [int]$maxSeconds = 10) {
    $req = [System.Net.HttpWebRequest]::Create("https://speed.cloudflare.com/__down?bytes=$bytes")
    $req.Timeout = 8000; $req.ReadWriteTimeout = 8000; $req.UserAgent = 'NetPulse/3.2'
    $resp = $req.GetResponse()
    try {
        $st = $resp.GetResponseStream()
        $buf = New-Object byte[] 65536
        $total = 0L; $sw = $null
        while ($true) {
            $n = $st.Read($buf, 0, $buf.Length)
            if ($n -le 0) { break }
            if ($null -eq $sw) { $sw = [System.Diagnostics.Stopwatch]::StartNew(); continue }   # time starts after the first chunk (excludes connect/TLS)
            $total += $n
            if ($sw.Elapsed.TotalSeconds -ge $maxSeconds) { break }
        }
        if ($null -eq $sw -or $sw.Elapsed.TotalSeconds -lt 0.3 -or $total -le 0) { throw 'the transfer was too short to measure' }
        return (Round1 (($total * 8.0) / $sw.Elapsed.TotalSeconds / 1000000.0))
    } finally { $resp.Close() }
}

function Measure-UploadOnce([int]$bytes) {
    $data = New-Object byte[] $bytes
    (New-Object System.Random).NextBytes($data)
    $req = [System.Net.HttpWebRequest]::Create('https://speed.cloudflare.com/__up')
    $req.Method = 'POST'; $req.Timeout = 20000; $req.UserAgent = 'NetPulse/3.2'
    $req.ContentType = 'application/octet-stream'; $req.ContentLength = $bytes; $req.AllowWriteStreamBuffering = $false
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $rs = $req.GetRequestStream()
    $rs.Write($data, 0, $bytes); $rs.Close()
    $resp = $req.GetResponse(); $resp.Close()
    $sw.Stop()
    if ($sw.Elapsed.TotalSeconds -lt 0.2) { return $null }
    return (($bytes * 8.0) / $sw.Elapsed.TotalSeconds / 1000000.0)
}

function Measure-UploadMbps {
    $first = Measure-UploadOnce 1000000                       # 1 MB probe, then a size that lasts a few seconds
    if ($null -eq $first) { $first = 500.0 }
    $size = [int][math]::Max(1000000, [math]::Min(20000000, ($first * 1000000.0 / 8.0) * 4.0))
    $second = Measure-UploadOnce $size
    if ($null -eq $second) { $second = $first }
    return (Round1 $second)
}

function Get-SpeedTest([double]$expected = 0) {
    $f = @{ down_mbps = $null; up_mbps = $null; error_down = $null; error_up = $null }
    try { $f.down_mbps = Measure-DownloadMbps } catch { $f.error_down = (Get-RootEx $_.Exception).Message }
    try { $f.up_mbps = Measure-UploadMbps } catch { $f.error_up = (Get-RootEx $_.Exception).Message }
    return (New-ToolResult 'speed' 'Speed test' (Get-SpeedFindings $f $expected) $f)
}

# ---------------------------------------------------------------- 10. support bundle (zip)
function Save-BundleText([string]$dir, [string]$name, [string]$text, $manifest) {
    [System.IO.File]::WriteAllText((Join-Path $dir $name), $text, (New-Object System.Text.UTF8Encoding($false)))
    $manifest.Add($name) | Out-Null
}

function New-SupportBundle([bool]$includeDhcp = $false, [bool]$includeSpeed = $false) {
    $folder = Get-ReportsDir
    if (-not (Test-Path $folder)) { [void](New-Item -ItemType Directory -Path $folder) }
    $hostName = ([Environment]::MachineName -replace '[^A-Za-z0-9_-]', ''); if (-not $hostName) { $hostName = 'pc' }
    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $tmp = Join-Path $folder ("bundle_tmp_{0}_{1}" -f $hostName, $stamp)
    [void](New-Item -ItemType Directory -Path $tmp)
    $files = New-Object System.Collections.ArrayList
    $problems = @()
    try {
        # one section failing must never lose the others
        try { $b = Get-ReportBundle; Save-BundleText $tmp 'diagnosis.json' (ConvertTo-JsonText $b.diagnosis) $files; Save-BundleText $tmp 'report.html' (Build-HtmlReport $b) $files; Save-BundleText $tmp 'ticket.txt' ([string]$b.ticket) $files } catch { $problems += "diagnosis: $((Get-RootEx $_.Exception).Message)" }
        $tools = @(
            @{ n = 'events'; s = { Get-EventHistory 24 } }, @{ n = 'mtu'; s = { Get-MtuReport '' } }, @{ n = 'dnscheck'; s = { Get-DnsIntegrity } },
            @{ n = 'firewall'; s = { Get-FirewallFinder '1.1.1.1' 443 } }, @{ n = 'vpn'; s = { Get-VpnReport } }, @{ n = 'ad'; s = { Get-AdReport } }
        )
        if ($includeDhcp) { $tools += , @{ n = 'dhcp'; s = { Get-RogueDhcp @() } } }
        if ($includeSpeed) { $tools += , @{ n = 'speed'; s = { Get-SpeedTest 0 } } }
        foreach ($t in $tools) {
            try { $r = & $t.s; Save-BundleText $tmp ("{0}.json" -f $t.n) (ConvertTo-JsonText $r) $files }
            catch { $problems += "$($t.n): $((Get-RootEx $_.Exception).Message)" }
        }
        # read-only system facts (no Wi-Fi keys, no passwords)
        $cmds = @(
            @{ n = 'ipconfig_all.txt'; c = 'ipconfig'; a = @('/all') }, @{ n = 'route_print.txt'; c = 'route'; a = @('print') }, @{ n = 'arp.txt'; c = 'arp'; a = @('-a') },
            @{ n = 'winhttp_proxy.txt'; c = 'netsh'; a = @('winhttp', 'show', 'proxy') }, @{ n = 'firewall_profiles.txt'; c = 'netsh'; a = @('advfirewall', 'show', 'allprofiles') },
            @{ n = 'wlan_interfaces.txt'; c = 'netsh'; a = @('wlan', 'show', 'interfaces') }
        )
        foreach ($c in $cmds) {
            if (-not (Get-Command $c.c -ErrorAction SilentlyContinue)) { continue }
            try { $al = @($c.a); Save-BundleText $tmp $c.n ((& $c.c @al 2>&1 | Out-String)) $files } catch { $problems += "$($c.n): $((Get-RootEx $_.Exception).Message)" }
        }
        $man = @("NetPulse support bundle", "Version: $script:Version", "Host: $hostName", "Created: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')", "Administrator: $(Test-IsAdmin)", '',
            'This bundle only contains read-only information. It contains IP/MAC addresses and the host name; no passwords or Wi-Fi keys.', '', 'Files:')
        foreach ($x in $files) { $man += "  $x" }
        if ($problems.Count -gt 0) { $man += ''; $man += 'Sections that could not be collected:'; foreach ($x in $problems) { $man += "  $x" } }
        [System.IO.File]::WriteAllText((Join-Path $tmp 'manifest.txt'), ($man -join "`r`n"), (New-Object System.Text.UTF8Encoding($false)))
        $zip = Join-Path $folder ("NetPulse_Bundle_{0}_{1}.zip" -f $hostName, $stamp)
        Compress-Archive -Path (Join-Path $tmp '*') -DestinationPath $zip -Force -ErrorAction Stop
        return [ordered]@{ path = $zip; files = ($files.Count + 1); problems = $problems }
    } finally {
        # only ever delete our own temporary folder
        if ((Test-Path $tmp) -and ((Split-Path -Leaf $tmp) -like 'bundle_tmp_*')) { Remove-Item -Path $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

# ---------------------------------------------------------------- dispatcher + console output
function Invoke-Tool([string]$name, $q) {
    switch ($name) {
        'events' { $h = 24; [void][int]::TryParse([string]$q['hours'], [ref]$h); return (Get-EventHistory $h) }
        'monitor' { $d = 60; $i = 2; [void][int]::TryParse([string]$q['duration'], [ref]$d); [void][int]::TryParse([string]$q['interval'], [ref]$i); return (Invoke-Monitor $d $i $false 120) }
        'mtu' { return (Get-MtuReport ([string]$q['host']).Trim()) }
        'dnscheck' { return (Get-DnsIntegrity) }
        'firewall' { $p = 443; [void][int]::TryParse([string]$q['port'], [ref]$p); return (Get-FirewallFinder ([string]$q['host']).Trim() $p) }
        'dhcp' { return (Get-RogueDhcp @(([string]$q['allowed']) -split '[,\s;]+' | Where-Object { $_ })) }
        'vpn' { return (Get-VpnReport) }
        'ad' { return (Get-AdReport) }
        'speed' { $e = 0.0; [void][double]::TryParse([string]$q['expected'], [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$e); return (Get-SpeedTest $e) }
        default { throw (New-Object System.Management.Automation.ItemNotFoundException('Unknown endpoint')) }
    }
}

function Show-ToolResult($r) {
    $line = '=' * 72
    Write-Host $line
    Write-Host " NetPulse $script:Version | $($r.title)"
    Write-Host $line
    foreach ($f in $r.findings) {
        $color = 'Gray'
        if ($f.status -eq 'GOOD') { $color = 'Green' } elseif ($f.status -eq 'WARN') { $color = 'Yellow' } elseif ($f.status -eq 'ISSUE') { $color = 'Red' }
        Write-Host (" [{0,-5}] {1}  (confidence: {2})" -f $f.status, $f.code, $f.confidence) -ForegroundColor $color
        foreach ($e in $f.evidence) { Write-Host "         Evidence: $e" }
        foreach ($a in $f.advice) { Write-Host "         Advice  : $a" }
        if ($f.escalate_to) { Write-Host "         Escalate: $($f.escalate_to)" }
    }
}

# ------------------------------------------------------------------ web interface
function ConvertTo-JsonText($obj) { return (ConvertTo-Json -InputObject $obj -Depth 8 -Compress) }

function Get-ReportBundle {
    $diag = Invoke-Diagnosis
    $health = Get-HealthInfo
    $bundle = @{ diagnosis = $diag; health = $health; ticket = (Build-Ticket $diag $health) }
    if (-not $script:SimFault) {
        $noNet = @('NO_LINK', 'DHCP_FAILED', 'IP_CONFLICT', 'BAD_IP_CONFIG', 'GATEWAY_DOWN', 'NO_INTERNET')
        if ($diag.adapter -and $diag.adapter.gateway) { $bundle.latency_gateway = Get-PingStats $diag.adapter.gateway 10 }
        if ($noNet -notcontains $diag.verdict.code) {
            $bundle.latency_internet = Get-PingStats '1.1.1.1' 10
            $bundle.trace = Invoke-Trace '1.1.1.1'
        }
        $bundle.wifi = Get-WifiReport
    }
    return $bundle
}

function Save-Report {
    $bundle = Get-ReportBundle
    $folder = Get-ReportsDir
    if (-not (Test-Path $folder)) { [void](New-Item -ItemType Directory -Path $folder) }
    $hostName = ([Environment]::MachineName -replace '[^A-Za-z0-9_-]', '')
    if (-not $hostName) { $hostName = 'pc' }
    $path = Join-Path $folder ("NetPulse_{0}_{1}.html" -f $hostName, (Get-Date -Format 'yyyyMMdd_HHmmss'))
    [System.IO.File]::WriteAllText($path, (Build-HtmlReport $bundle), (New-Object System.Text.UTF8Encoding($false)))
    if (-not $NoBrowser) { try { Start-Process $path } catch { } }
    return [ordered]@{ path = $path }
}

$script:ServerStopRequested = $false

function Test-ModeAllowed([string]$name) {
    $admin = Test-IsAdmin
    if ($name -eq 'fix') {
        if ($script:ScanMode -ne 'deep') { return @{ ok = $false; msg = 'NP_DEEP_REQUIRED: One-click fixes are hidden in Safe mode. Turn on Deep scan to use them.' } }
        if (-not $admin) { return @{ ok = $false; msg = "NP_ADMIN_REQUIRED: [SKIPPED - Requires Admin] Close NetPulse, right-click Run_NetPulse.bat and choose 'Run as administrator'." } }
    } elseif ($script:DeepOnlyTools -contains $name -and $script:ScanMode -ne 'deep') {
        return @{ ok = $false; msg = 'NP_DEEP_REQUIRED: This tool sends active probes. Turn on Deep scan to use it.' }
    }
    return @{ ok = $true; msg = '' }
}

function Invoke-Api([string]$name, $q) {
    $script:SimFault = ''
    $script:Seen = @{}
    $script:DropCount = @{}
    if ($q['simulate'] -and $script:Faults.Contains($q['simulate'])) { $script:SimFault = $q['simulate'] }
    $perm = Test-ModeAllowed $name
    if (-not $perm.ok) { throw (New-Object System.UnauthorizedAccessException($perm.msg)) }
    switch ($name) {
        'mode' {
            $wanted = [string]$q['set']
            if ($wanted) {
                if ($wanted -ne 'safe' -and $wanted -ne 'deep') { Fail-Input 'mode must be safe or deep' }
                $script:ScanMode = $wanted
            }
            $adm = Test-IsAdmin
            return (ConvertTo-JsonText ([ordered]@{
                mode = $script:ScanMode
                admin = $adm
                deep_tools = $script:DeepOnlyTools
                safe_ports = $script:SafePorts
                fixes_enabled = ($script:ScanMode -eq 'deep' -and $adm)
                idle_seconds = [int]($IdleMinutes * 60)
                version = $script:Version
            }))
        }
        'alive' { return (ConvertTo-JsonText ([ordered]@{ ok = $true; mode = $script:ScanMode })) }
        'quit' { $script:ServerStopRequested = $true; return (ConvertTo-JsonText ([ordered]@{ ok = $true })) }
        'diagnose' {
            $diag = Invoke-Diagnosis
            $diag.ticket = Build-Ticket $diag (Get-HealthInfo)
            if ($diag.verdict.actions -and @($diag.verdict.actions).Count -gt 0) {
                if ($script:ScanMode -ne 'deep') {
                    $diag.verdict.actions = @()
                    $diag.verdict.actions_hidden = 'One-click fixes are hidden in Safe mode. Turn on Deep scan and run NetPulse as administrator to use them.'
                } elseif (-not (Test-IsAdmin)) {
                    $diag.verdict.actions = @()
                    $diag.verdict.actions_hidden = "[SKIPPED - Requires Admin] One-click fixes need administrator rights. Right-click Run_NetPulse.bat and choose 'Run as administrator'."
                }
            }
            return (ConvertTo-JsonText $diag)
        }
        'ping' {
            $n = 10; [void][int]::TryParse([string]$q['count'], [ref]$n)
            return (ConvertTo-JsonText (Get-PingStats ([string]$q['host']).Trim() ([math]::Max(1, [math]::Min($n, 100)))))
        }
        'trace' { return (ConvertTo-JsonText (Invoke-Trace ([string]$q['host']).Trim())) }
        'lan' {
            if ($script:ScanMode -eq 'deep') { return (ConvertTo-JsonText (Invoke-LanSweep ([string]$q['cidr']).Trim())) }
            return (ConvertTo-JsonText (Get-ArpNeighbours))
        }
        'subnet' { return (ConvertTo-JsonText (Get-SubnetInfo ([string]$q['spec']))) }
        'vlsm' { return (ConvertTo-JsonText (Get-VlsmPlan ([string]$q['base']) ([string]$q['reqs']))) }
        'wifi' { return (ConvertTo-JsonText (Get-WifiReport)) }
        'services' { return (ConvertTo-JsonText (Get-ServiceCheck ([string]$q['host']).Trim() ([string]$q['preset']) 1500 ($script:ScanMode -ne 'deep'))) }
        'health' {
            $info = Get-HealthInfo
            return (ConvertTo-JsonText ([ordered]@{ info = $info; checks = @(Get-HealthChecks $info) }))
        }
        'report' { return (Build-HtmlReport (Get-ReportBundle)) }
        'savereport' { return (ConvertTo-JsonText (Save-Report)) }
        'fix' { return (ConvertTo-JsonText (Invoke-Fix ([string]$q['action']) ([string]$q['rule']))) }
        'bundle' {
            $incDhcp = ([string]$q['dhcp'] -eq '1') -and ($script:ScanMode -eq 'deep')
            $incSpeed = ([string]$q['speed'] -eq '1') -and ($script:ScanMode -eq 'deep')
            return (ConvertTo-JsonText (New-SupportBundle $incDhcp $incSpeed))
        }
        { @('events', 'monitor', 'mtu', 'dnscheck', 'firewall', 'dhcp', 'vpn', 'ad', 'speed') -contains $_ } { return (ConvertTo-JsonText (Invoke-Tool $name $q)) }
        default { throw (New-Object System.Management.Automation.ItemNotFoundException('Unknown endpoint')) }
    }
}

function Send-Response($ctx, [int]$code, [string]$body, [string]$ctype) {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($body)
    $res = $ctx.Response
    $res.StatusCode = $code
    $res.ContentType = "$ctype; charset=utf-8"
    $res.Headers.Add('Cache-Control', 'no-store')
    $res.Headers.Add('X-Content-Type-Options', 'nosniff')
    $res.Headers.Add('Content-Security-Policy', "default-src 'self' 'unsafe-inline' blob:")
    $res.ContentLength64 = $bytes.Length
    $res.OutputStream.Write($bytes, 0, $bytes.Length)
    $res.OutputStream.Close()
}

function Find-FreeTcpPort {
    $l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $l.Start()
    $p = $l.LocalEndpoint.Port
    $l.Stop()
    return $p
}

function Start-NetPulseServer {
    $bytes = New-Object byte[] 18
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $token = [Convert]::ToBase64String($bytes).Replace('+', '-').Replace('/', '_')
    $faultMap = [ordered]@{}
    foreach ($k in $script:Faults.Keys) { $faultMap[$k] = $script:Faults[$k][0] }
    $pagePath = Join-Path $script:Root 'ui.html'
    if (-not (Test-Path $pagePath)) { Write-Host "ui.html not found next to netpulse.ps1 ($pagePath)" -ForegroundColor Red; return }
    $page = (Get-Content -Raw -Encoding UTF8 $pagePath).Replace('__TOKEN__', $token).Replace('__VER__', $script:Version).Replace('__FAULTS__', (ConvertTo-JsonText $faultMap))

    $listener = $null
    $boundPort = $Port
    for ($try = 0; $try -lt 5; $try++) {
        $candPort = if ($Port -gt 0) { $Port } else { Find-FreeTcpPort }
        $cand = New-Object System.Net.HttpListener
        $cand.Prefixes.Add("http://127.0.0.1:$candPort/")
        try {
            $cand.Start()
            $listener = $cand
            $boundPort = $candPort
            break
        } catch {
            try { $cand.Close() } catch { }
            if ($Port -gt 0) { break }
        }
    }
    if (-not $listener) {
        Write-Host "Could not start local web server on 127.0.0.1. Close any other NetPulse window and try again." -ForegroundColor Red
        return
    }
    $url = "http://127.0.0.1:$boundPort/?t=$token"
    $modeLabel = if ($script:ScanMode -eq 'deep') { 'DEEP SCAN (active probes allowed)' } else { 'Safe mode (read-only checks)' }
    Write-Host "NetPulse $script:Version is running at: $url" -ForegroundColor Green
    Write-Host "Mode: $modeLabel. It listens on this computer only (127.0.0.1)."
    Write-Host 'Close the browser tab (auto-stops after idle timeout) or press Ctrl+C to stop.'
    if (-not $NoBrowser) { try { Start-Process $url } catch { Write-Host 'Open the link above in your browser.' } }
    $allowed = @("127.0.0.1:$boundPort", "localhost:$boundPort")
    $lastActivity = Get-Date
    $pageLoaded = $false
    $idleSeconds = [double]($IdleMinutes * 60)
    $script:ServerStopRequested = $false
    try {
        while ($listener.IsListening -and -not $script:ServerStopRequested) {
            $async = $listener.BeginGetContext($null, $null)
            while (-not $async.AsyncWaitHandle.WaitOne(400)) {
                if ($script:ServerStopRequested) { break }
                if ($idleSeconds -gt 0) {
                    $elapsed = ((Get-Date) - $lastActivity).TotalSeconds
                    if ($pageLoaded -and $elapsed -gt $idleSeconds) {
                        Write-Host "`nNetPulse stopped (browser tab closed or idle)."
                        $script:ServerStopRequested = $true
                        break
                    } elseif (-not $pageLoaded -and $elapsed -gt 600) {
                        Write-Host "`nNetPulse stopped (page was never opened)."
                        $script:ServerStopRequested = $true
                        break
                    }
                }
            }
            if ($script:ServerStopRequested) { break }
            $ctx = $listener.EndGetContext($async)
            $lastActivity = Get-Date
            try {
                $req = $ctx.Request
                if ($allowed -notcontains $req.Headers['Host']) { Send-Response $ctx 403 'Forbidden host' 'text/plain'; continue }
                $path = $req.Url.AbsolutePath
                if ($path -eq '/') {
                    if ($req.QueryString['t'] -ceq $token) {
                        $pageLoaded = $true
                        Send-Response $ctx 200 $page 'text/html'
                    }
                    else { Send-Response $ctx 403 'Open NetPulse with the link printed in the console window.' 'text/plain' }
                } elseif ($path.StartsWith('/api/')) {
                    if ($req.Headers['X-NP-Token'] -cne $token) { Send-Response $ctx 403 'Forbidden' 'text/plain'; continue }
                    $q = @{}
                    foreach ($k in $req.QueryString.AllKeys) { if ($k) { $q[$k] = $req.QueryString[$k] } }
                    try {
                        $body = Invoke-Api $path.Substring(5) $q
                        $ct = 'application/json'; if ($path -eq '/api/report') { $ct = 'text/html' }
                        Send-Response $ctx 200 $body $ct
                        $lastActivity = Get-Date
                    } catch [System.UnauthorizedAccessException] { Send-Response $ctx 403 $_.Exception.Message 'text/plain' }
                    catch [System.ArgumentException] { Send-Response $ctx 400 $_.Exception.Message 'text/plain' }
                    catch [System.Management.Automation.ItemNotFoundException] { Send-Response $ctx 404 'Unknown endpoint' 'text/plain' }
                    catch { Send-Response $ctx 500 ('Internal error: ' + (Get-RootEx $_.Exception).GetType().Name) 'text/plain' }
                } else { Send-Response $ctx 404 'Not found' 'text/plain' }
            } catch { try { $ctx.Response.Abort() } catch { } }
        }
    } finally { try { $listener.Stop(); $listener.Close() } catch { } }
}

# ------------------------------------------------------------------ console modes
function Show-Diagnosis($d) {
    $v = $d.verdict
    $line = '=' * 72
    Write-Host $line
    $f = ''; if ($d.fault) { $f = ", fault: $($d.fault)" }
    Write-Host " NetPulse $script:Version | Network diagnosis ($($d.mode)$f)"
    Write-Host $line
    foreach ($c in $d.checks) {
        $color = 'Gray'
        if ($c.status -eq 'GOOD') { $color = 'Green' } elseif ($c.status -eq 'WARN') { $color = 'Yellow' } elseif ($c.status -eq 'ISSUE') { $color = 'Red' }
        Write-Host (' [{0,-4}] {1}' -f $script:Icon[$c.status], $c.title) -ForegroundColor $color
        if ($c.detail) { Write-Host "        $($c.detail)" }
    }
    Write-Host ('-' * 72)
    Write-Host " RESULT : $($v.headline)  (confidence: $($v.confidence))"
    if ($v.message -and $v.message -ne $v.headline) { Write-Host " DETAIL : $($v.message)" }
    Write-Host " WHY    : $($v.explanation)"
    $fwEv = @($v.evidence | Where-Object { $_ -match '^(Blocked by |escalate to:|Windows Firewall|No enabled outbound|Also blocks)' })
    foreach ($x in $fwEv) { Write-Host " EVIDENCE: $x" -ForegroundColor Yellow }
    Write-Host ' FIX    :'
    $i = 1; foreach ($s in $v.fix_steps) { Write-Host "   $i. $s"; $i++ }
    Write-Host " ESCALATE TO: $($v.escalate_to)"
}

# ------------------------------------------------------------------ self tests (logic checks, no network needed)
function Invoke-SelfTests {
    $t = [ordered]@{}
    $t['rule guard: local NP-test rule is removable'] = { (Test-RuleRemovable 'Local' 'NP-test') -and (Test-RuleRemovable 'Local' 'NP-test-443') }
    $t['rule guard: policy rule is NEVER removable, even if named NP-test'] = { -not ((Test-RuleRemovable 'GroupPolicy' 'NP-test') -or (Test-RuleRemovable 'MDM' 'NP-test')) }
    $t['rule guard: other local rule is not removable'] = { -not (Test-RuleRemovable 'Local' 'Corp-Block-Web') }
    $t['port spec: list, range, any, miss'] = { (Test-PortSpec @('80', '443') 443) -and (Test-PortSpec '1000-2000' 1500) -and (Test-PortSpec 'Any' 80) -and -not (Test-PortSpec '8080' 80) }
    $t['address spec: any, cidr, range, miss'] = { (Test-AddrSpec 'Any' '1.1.1.1') -and (Test-AddrSpec '1.1.1.0/24' '1.1.1.1') -and (Test-AddrSpec '1.1.1.1-1.1.1.9' '1.1.1.5') -and -not (Test-AddrSpec '10.0.0.0/8' '1.1.1.1') -and -not (Test-AddrSpec 'LocalSubnet' '1.1.1.1') }
    $t['local block: text, flag, and plain timeout'] = { (Test-LocalBlock @{ error = $script:LocalBlockText }) -and (Test-LocalBlock @{ local_block = $true }) -and -not (Test-LocalBlock @{ error = 'timed out' }) }
    $t['DNS parser reads the A record'] = {
        $b = [byte[]]@(0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0, 0, 1, 0, 1, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34)
        (@(Get-DnsAnswerAddrs $b) -join ',') -eq '93.184.216.34'
    }
    $t['DNS parser survives a truncated reply'] = { $b = [byte[]]@(0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 7, 101, 120); @(Get-DnsAnswerAddrs $b).Count -eq 0 }
    $t['fixes: reset DNS only on DHCP PCs, switch to DHCP only on static PCs'] = {
        ((@(Get-ContextActions 'DNS_FAILURE' $true 'Wi-Fi')).Count -eq 1) -and ((@(Get-ContextActions 'DNS_FAILURE' $false 'Wi-Fi')).Count -eq 0) -and
        ((@(Get-ContextActions 'GATEWAY_DOWN' $false 'Wi-Fi'))[0].id -eq 'set_dhcp') -and ((@(Get-ContextActions 'BAD_IP_CONFIG' $true 'Wi-Fi')).Count -eq 0) -and
        ((@(Get-ContextActions 'DNS_FAILURE' $true '')).Count -eq 0) -and ((@(Get-ContextActions 'PROXY_BROKEN' $false 'Wi-Fi')).Count -eq 0)
    }
    $t['traceroute: one-hop spike is ignored, persistent delay is reported'] = {
        function New-TestHops($a) { $i = 0; @($a | ForEach-Object { $i++; [ordered]@{ hop = $i; ip = "10.0.0.$i"; avg_ms = $_ } }) }
        ($null -eq (Find-SlowHop (New-TestHops @(14, 2.2, 8, 7, 8.4, 8.4, 65.4, 8.3, $null, 20.2, 24.5)))) -and ((Find-SlowHop (New-TestHops @(5, 6, 8, 80, 85, 90))).hop -eq 4) -and ((Find-SlowHop (New-TestHops @(5, 6, 8, 90))).hop -eq 4) -and ((Find-SlowHop (New-TestHops @(46.1, 20.2, 21.8, 31.8, 14.6, 8.3, 53, 10.5, $null, $null, $null, 107.2, 221.5))).hop -eq 12) -and ($null -eq (Find-SlowHop (New-TestHops @(126.2, 105.3, 99, 100, 93.7, 104, 51, 88.6, 94))))
    }
    $t['clock: one cached reading is not a fault'] = { ((Get-ClockJudgement 10800 $null).state -eq 'unconfirmed') -and ((Get-ClockJudgement 10800 0.4).state -eq 'not_confirmed') -and ((Get-ClockJudgement 10800 -10800).state -eq 'not_confirmed') }
    $t['clock: two agreeing readings are a fault'] = { ((Get-ClockJudgement 10800 10795).state -eq 'skew') -and ((Get-ClockJudgement 0.4 $null).state -eq 'ok') }
    $t['events: conflict + flapping found, quiet log is GOOD'] = {
        $ev = @(); for ($i = 0; $i -lt 5; $i++) { $ev += , @{ time = "2026-01-01 10:0$i`:00"; log = 'Microsoft-Windows-NetworkProfile/Operational'; id = 10001; provider = 'NetworkProfile'; level = 'Information'; text = 'Network disconnected' } }
        $ev += , @{ time = '2026-01-01 10:10:00'; log = 'System'; id = 4199; provider = 'Microsoft-Windows-Tcpip'; level = 'Error'; text = 'address conflict' }
        $f = Get-EventFindings $ev 24
        (Test-HasCode $f 'EVT_IP_CONFLICT') -and (Test-HasCode $f 'EVT_DISCONNECTS') -and (Test-HasCode (Get-EventFindings @() 24) 'EVT_CLEAN')
    }
    $t['monitor: 3 failures in a row = outage, 1 lost sample is not'] = {
        $a = @(@{ ok = $true }, @{ ok = $false }, @{ ok = $true }, @{ ok = $true })
        $b = @(@{ ok = $true }, @{ ok = $false }, @{ ok = $false }, @{ ok = $false }, @{ ok = $true })
        (@(Get-Outages $a).Count -eq 0) -and (@(Get-Outages $b).Count -eq 1)
    }
    $t['monitor: gateway outage is reported, steady log is GOOD'] = {
        $mk = { param($oks) $s = @(); $n = 0; foreach ($o in $oks) { $s += , @{ t = "00:00:0$n"; ok = $o; ms = 5.0 }; $n++ }; $s }
        $bad = [ordered]@{ gateway = @{ method = 'icmp'; samples = (& $mk @($true, $false, $false, $true)) } }
        $good = [ordered]@{ gateway = @{ method = 'icmp'; samples = (& $mk @($true, $true, $true, $true)) } }
        (Test-HasCode (Get-MonitorFindings $bad 2) 'MON_GATEWAY_OUTAGE') -and (Test-HasCode (Get-MonitorFindings $good 2) 'MON_STABLE')
    }
    $t['monitor: blocked ping target is skipped, not an outage'] = {
        $f = Get-MonitorFindings ([ordered]@{ internet = @{ method = 'none'; samples = @() } }) 2
        (Test-HasCode $f 'MON_NOT_MONITORED') -and -not (Test-HasCode $f 'MON_INTERNET_DROPS')
    }
    $t['MTU: blocked ping, normal, PPPoE, VPN, black hole'] = {
        $c = { param($sm, $pl, $tb, $am) @(Get-MtuFindings @{ target = 'x'; small_ok = $sm; payload = $pl; too_big_seen = $tb; adapter_mtu = $am })[0].code }
        ((& $c $false $null $false 1500) -eq 'MTU_UNMEASURABLE') -and ((& $c $true 1472 $false 1500) -eq 'MTU_OK') -and ((& $c $true 1464 $true 1500) -eq 'MTU_REDUCED') -and ((& $c $true 1300 $true 1500) -eq 'MTU_LOW') -and ((& $c $true 1400 $false 1500) -eq 'MTU_BLACKHOLE')
    }
    $t['DNS integrity: NXDOMAIN hijack (High with baseline), mismatch, clean, silent'] = {
        $nx = { param($rep, $rc, $an) @{ replied = $rep; rcode = $rc; answers = $an; addrs = $(if ($an -gt 0) { @('10.9.9.9') } else { @() }) } }
        $can = { param($addr) @(@{ name = 'one.one.one.one'; expect = @('1.1.1.1', '1.0.0.1'); replied = $true; ok = $true; addrs = @($addr) }) }
        $ref = @(@{ server = '1.1.1.1'; canaries = @(); nx = (& $nx $true 3 0) })
        $h = @(Get-DnsIntegrityFindings @{ servers = @(@{ server = '192.168.1.1'; canaries = @(); nx = (& $nx $true 0 1) }); refs = $ref; hosts = @() })
        $m = Get-DnsIntegrityFindings @{ servers = @(@{ server = '192.168.1.1'; canaries = (& $can '10.1.1.1'); nx = (& $nx $true 3 0) }); refs = $ref; hosts = @() }
        $ok = Get-DnsIntegrityFindings @{ servers = @(@{ server = '192.168.1.1'; canaries = (& $can '1.1.1.1'); nx = (& $nx $true 3 0) }); refs = $ref; hosts = @() }
        $si = Get-DnsIntegrityFindings @{ servers = @(@{ server = '192.168.1.1'; canaries = @(); nx = (& $nx $false $null 0) }); refs = $ref; hosts = @() }
        ($h[0].code -eq 'DNS_NXDOMAIN_HIJACK' -and $h[0].confidence -eq 'High') -and (Test-HasCode $m 'DNS_ANSWER_MISMATCH') -and (Test-HasCode $ok 'DNS_OK') -and (Test-HasCode $si 'DNS_SERVER_SILENT') -and -not (Test-HasCode $si 'DNS_OK')
    }
    $t['hosts file: override of a well-known name is flagged'] = {
        $e = @(Get-HostsEntries @('# comment', '127.0.0.1 localhost', '10.0.0.5 www.google.com  # test'))
        $f = Get-DnsIntegrityFindings @{ servers = @(); refs = @(); hosts = $e }
        ($e.Count -eq 1) -and (Test-HasCode $f 'DNS_HOSTS_OVERRIDE')
    }
    $t['DHCP: offer packet parses, odd packets are ignored'] = {
        $xid = [byte[]]@(1, 2, 3, 4)
        $p = New-Object byte[] 300
        $p[0] = 2; $p[4] = 1; $p[5] = 2; $p[6] = 3; $p[7] = 4; $p[16] = 192; $p[17] = 168; $p[18] = 1; $p[19] = 77
        $p[236] = 99; $p[237] = 130; $p[238] = 83; $p[239] = 99
        $o = [byte[]]@(53, 1, 2, 54, 4, 192, 168, 1, 1, 3, 4, 192, 168, 1, 1, 6, 4, 8, 8, 8, 8, 51, 4, 0, 1, 81, 128, 255)
        for ($i = 0; $i -lt $o.Count; $i++) { $p[240 + $i] = $o[$i] }
        $r = ConvertFrom-DhcpOffer $p $xid
        $p2 = $p.Clone(); $p2[4] = 9
        ($r.server -eq '192.168.1.1') -and ($r.offered_ip -eq '192.168.1.77') -and ($r.router -eq '192.168.1.1') -and ($r.lease_s -eq 86400) -and ($null -eq (ConvertFrom-DhcpOffer $p2 $xid)) -and ($null -eq (ConvertFrom-DhcpOffer ([byte[]]@(2, 1)) $xid))
    }
    $t['DHCP: discover packet is well-formed'] = {
        $pk = New-DhcpDiscover ([byte[]]@(1, 2, 3, 4, 5, 6)) ([byte[]]@(9, 8, 7, 6))
        ($pk[0] -eq 1) -and ($pk[28] -eq 1) -and ($pk[236] -eq 99) -and ($pk[240] -eq 53) -and ($pk[242] -eq 1) -and ($pk.Length -ge 300)
    }
    $t['DHCP: two servers, unknown server, silence, single'] = {
        $o = { param($srv) @{ server = $srv; offered_ip = '192.168.1.50'; router = $srv; dns = @($srv); lease_s = 3600 } }
        (Test-HasCode (Get-DhcpFindings @((& $o '192.168.1.1'), (& $o '192.168.1.254')) '192.168.1.1' @() '') 'DHCP_MULTIPLE') -and
        (Test-HasCode (Get-DhcpFindings @((& $o '192.168.1.254')) '192.168.1.1' @('192.168.1.1') '') 'DHCP_ROGUE') -and
        (Test-HasCode (Get-DhcpFindings @() '' @() '') 'DHCP_NO_OFFERS') -and
        (Test-HasCode (Get-DhcpFindings @((& $o '192.168.1.1')) '192.168.1.1' @() '') 'DHCP_OK') -and
        (Test-HasCode (Get-DhcpFindings @() '' @() 'port busy') 'DHCP_INCONCLUSIVE')
    }
    $t['VPN: full tunnel is information only, none is GOOD'] = {
        $f = Get-VpnFindings @{ builtin = @(@{ name = 'Office'; server = 'vpn.x.com'; status = 'Connected'; split = $false }); adapters = @(@{ name = 'Office'; up = $true; ipv4 = '10.8.0.2'; mtu = 1350 }); default_route_vpn = 'Office' }
        (Test-HasCode $f 'VPN_CONNECTED') -and (Test-HasCode $f 'VPN_FULL_TUNNEL') -and (Test-HasCode $f 'VPN_LOW_MTU') -and (@($f | Where-Object { $_.status -eq 'ISSUE' }).Count -eq 0) -and (Test-HasCode (Get-VpnFindings @{ builtin = @(); adapters = @(); default_route_vpn = $null }) 'VPN_NONE')
    }
    $t['AD: workgroup, no DC (public DNS = High), time skew, healthy'] = {
        $ports = @{ 389 = 'open'; 88 = 'open'; 445 = 'open'; 135 = 'open' }
        $base = @{ joined = $true; domain = 'corp.local'; dns_servers = @('192.168.1.1'); dns_private = $true; srv_ok = $true; dcs = @('dc1.corp.local'); dc_ip = '192.168.1.10'; ports = $ports; skew_s = 0.2; secure_channel = $true }
        $nd = @(Get-AdFindings @{ joined = $true; domain = 'corp.local'; dns_servers = @('8.8.8.8'); dns_private = $false; srv_ok = $false; dcs = @(); ports = @{}; skew_s = $null; secure_channel = $null })
        $sk = $base.Clone(); $sk.skew_s = 400.0
        $sc = $base.Clone(); $sc.secure_channel = $false
        (Test-HasCode (Get-AdFindings @{ joined = $false }) 'AD_NOT_JOINED') -and ($nd[0].code -eq 'AD_DC_NOT_FOUND' -and $nd[0].confidence -eq 'High') -and (Test-HasCode (Get-AdFindings $sk) 'AD_TIME_SKEW') -and (Test-HasCode (Get-AdFindings $sc) 'AD_SECURE_CHANNEL') -and (Test-HasCode (Get-AdFindings $base) 'AD_OK')
    }
    $t['speed: result is info, only a given target can raise a warning'] = {
        $f = Get-SpeedFindings @{ down_mbps = 20.0; up_mbps = 5.0 } 0
        $w = Get-SpeedFindings @{ down_mbps = 20.0; up_mbps = 5.0 } 100
        (Test-HasCode $f 'SPEED_RESULT') -and -not (Test-HasCode $f 'SPEED_BELOW_EXPECTED') -and (Test-HasCode $w 'SPEED_BELOW_EXPECTED') -and (Test-HasCode (Get-SpeedFindings @{ error_down = 'blocked' } 0) 'SPEED_FAILED')
    }
    $t['firewall finder: policy rule is reported as non-removable, no block is GOOD'] = {
        $pol = @{ target = '10.0.0.5'; port = 445; available = $true; error = $null; profiles = @(); active = @(); block = @{ applicable = @(@{ display = 'Corp-Block-SMB'; source = 'GroupPolicy'; program = 'Any'; removable = $false }); other = @() }; allow = @{ applicable = @() } }
        $none = @{ target = '10.0.0.5'; port = 445; available = $true; error = $null; profiles = @(); active = @(); block = @{ applicable = @(); other = @() }; allow = @{ applicable = @() } }
        $a = @(Get-FirewallFinderFindings $pol)
        ($a[0].code -eq 'FW_BLOCK_RULE') -and ($a[0].escalate_to -match 'security') -and (Test-HasCode (Get-FirewallFinderFindings $none) 'FW_NO_BLOCK') -and (Test-HasCode (Get-FirewallFinderFindings @{ available = $false; error = 'x'; target = 'a'; port = 1 }) 'FW_UNAVAILABLE')
    }
    $t['safe mode: active tools and fixes are locked by default'] = {
        $prev = $script:ScanMode
        try {
            $script:ScanMode = 'safe'
            (-not (Test-ModeAllowed 'mtu').ok) -and (-not (Test-ModeAllowed 'dhcp').ok) -and (-not (Test-ModeAllowed 'fix').ok) -and (Test-ModeAllowed 'diagnose').ok
        } finally { $script:ScanMode = $prev }
    }
    $t['retries: 3-attempt adaptive timeouts rescue flaky_twice and slow_vpn_replies'] = {
        $prevFault = $script:SimFault
        try {
            $script:SimFault = 'flaky_twice'; $script:Seen = @{}; $script:DropCount = @{}
            $d1 = Invoke-Diagnosis
            $script:SimFault = 'slow_vpn_replies'; $script:Seen = @{}; $script:DropCount = @{}
            $d2 = Invoke-Diagnosis
            ($d1.verdict.code -eq 'HEALTHY') -and ($d2.verdict.code -eq 'HEALTHY')
        } finally { $script:SimFault = $prevFault; $script:SimFault = '' }
    }
    $t['VPN awareness: full-tunnel VPN lowers NO_INTERNET confidence to Medium'] = {
        $prevFault = $script:SimFault
        try {
            $script:SimFault = 'vpn_full_no_internet'; $script:Seen = @{}; $script:DropCount = @{}
            $d = Invoke-Diagnosis
            ($d.verdict.code -eq 'NO_INTERNET') -and ($d.verdict.confidence -eq 'Medium') -and ($d.verdict.message -match 'VPN')
        } finally { $script:SimFault = $prevFault; $script:SimFault = '' }
    }
    $t['reports dir: resolves to Documents or Temp, never next to script'] = {
        $dir = Get-ReportsDir
        ($dir -like '*NetPulse*reports') -and (-not $dir.StartsWith((Split-Path -Parent $script:Root)))
    }
    $results = @()
    foreach ($k in $t.Keys) {
        $ok = $false; $err = ''
        try { $ok = [bool](& $t[$k]) } catch { $err = $_.Exception.Message }
        $results += , @{ name = $k; ok = $ok; error = $err }
    }
    return $results
}

if ($Mode -eq 'selftest') {
    $allOk = $true
    foreach ($r in (Invoke-SelfTests)) {
        $m = 'PASS'; if (-not $r.ok) { $m = 'FAIL'; $allOk = $false }
        $note = ''; if ($r.error) { $note = '  ERROR: ' + $r.error }
        '{0,-95}{1}{2}' -f $r.name, $m, $note
    }
    if ($allOk) { exit 0 } else { exit 1 }
}
elseif ($Mode -eq 'demo') {
    '{0,-72}{1,-16}{2,-16}{3,-8}{4}' -f 'Scenario', 'Expected', 'Diagnosed', 'Conf.', 'Match'
    '-' * 125
    $allOk = $true
    foreach ($k in $script:Faults.Keys) {
        $script:SimFault = $k
        $script:Seen = @{}
        $d = Invoke-Diagnosis
        $v = $d.verdict
        $spec = $script:Faults[$k]
        $joined = ((@($v.evidence) -join ' | ') + ' | ' + $v.message + ' | ' + $v.headline)
        $ok = ($v.code -eq $spec[1])
        if ($spec[2] -and $v.confidence -ne $spec[2]) { $ok = $false }
        if ($spec[3] -and -not $joined.Contains($spec[3])) { $ok = $false }
        $m = 'yes'; if (-not $ok) { $m = 'NO'; $allOk = $false }
        '{0,-72}{1,-16}{2,-16}{3,-8}{4}' -f $spec[0], $spec[1], $v.code, $v.confidence, $m
    }
    # Fix 5 guard: the test rule is removable, a policy rule is reported but never removable
    $script:SimFault = 'np_test_rule'; $script:Seen = @{}
    $a = (Invoke-Diagnosis).verdict
    $script:SimFault = 'policy_rule'; $script:Seen = @{}
    $b = (Invoke-Diagnosis).verdict
    $script:SimFault = ''
    $rm = (@($a.actions | Where-Object { $_.id -eq 'remove_np_rule' }).Count -eq 1) -and (@($b.actions | Where-Object { $_.id -eq 'remove_np_rule' }).Count -eq 0)
    $m = 'yes'; if (-not $rm) { $m = 'NO'; $allOk = $false }
    '{0,-72}{1,-16}{2,-16}{3,-8}{4}' -f 'NP-test rule offers a remove button, policy rule does not', '-', '-', '-', $m
    ''
    'Logic self-tests'
    '-' * 125
    foreach ($r in (Invoke-SelfTests)) {
        $m = 'yes'; if (-not $r.ok) { $m = 'NO'; $allOk = $false }
        $note = ''; if ($r.error) { $note = '  ERROR: ' + $r.error }
        '{0,-110}{1}{2}' -f $r.name, $m, $note
    }
    if ($allOk) { exit 0 } else { exit 1 }
}
elseif ($Mode -eq 'soak') {
    # Repeat the real diagnosis N times on one network and count verdicts. On a network you know is fine, anything but HEALTHY is a false-alarm candidate.
    if ($Simulate) {
        if (-not $script:Faults.Contains($Simulate)) { Write-Host "Unknown fault. Choose: $($script:Faults.Keys -join ', ')" -ForegroundColor Red; exit 2 }
        $script:SimFault = $Simulate
    }
    if ($Count -lt 1 -or $Count -gt 500) { Write-Host 'Use -Count between 1 and 500.' -ForegroundColor Red; exit 2 }
    $tally = [ordered]@{}; $bad = 0
    Write-Host "Soak test: $Count diagnoses, expecting $Expect, every $Interval s. Use it on a network where you know the true state." -ForegroundColor Cyan
    for ($n = 1; $n -le $Count; $n++) {
        $d = Invoke-Diagnosis
        $c = [string]$d.verdict.code
        if ($tally.Contains($c)) { $tally[$c]++ } else { $tally[$c] = 1 }
        $flag = 'ok'; if ($c -ne $Expect) { $flag = 'DIFFERENT'; $bad++ }
        '{0,3}/{1}  {2}  {3,-14} {4,-7} {5}' -f $n, $Count, (Get-Date -Format 'HH:mm:ss'), $c, $d.verdict.confidence, $flag
        if ($flag -eq 'DIFFERENT') { Write-Host ('       ' + $d.verdict.message) -ForegroundColor Yellow }
        if ($n -lt $Count) { Start-Sleep -Seconds $Interval }
    }
    ''
    'Summary (verdict: runs)'
    foreach ($k in $tally.Keys) { '  {0,-14} {1}' -f $k, $tally[$k] }
    $ok = $Count - $bad
    ('Expected {0}: {1}/{2} runs ({3}%).' -f $Expect, $ok, $Count, [math]::Round(100.0 * $ok / $Count, 1))
    if ($bad -eq 0) { exit 0 } else { exit 1 }
}
elseif ($Mode -eq 'diagnose') {
    if ($Simulate) {
        if (-not $script:Faults.Contains($Simulate)) { Write-Host "Unknown fault. Choose: $($script:Faults.Keys -join ', ')" -ForegroundColor Red; exit 2 }
        $script:SimFault = $Simulate
    }
    $d = Invoke-Diagnosis
    Show-Diagnosis $d
    if ($d.verdict.code -eq 'HEALTHY') { exit 0 } else { exit 1 }
}
elseif ($Mode -eq 'monitor') {
    Write-Host "Monitoring for $Duration s (every $Interval s). Lines show ok/FAIL per target. One lost sample is not an outage; 2 in a row is." -ForegroundColor Cyan
    $r = Invoke-Monitor $Duration $Interval $true 3600
    Show-ToolResult $r
    foreach ($k in $r.data.summary.Keys) { $x = $r.data.summary[$k]; Write-Host ("   {0,-9} method {1,-7} samples {2,-4} loss {3}%  avg {4} ms  max {5} ms  outages {6}" -f $k, $x.method, $x.samples, $x.loss_pct, $x.avg_ms, $x.max_ms, $x.outages) }
    if (@($r.findings | Where-Object { $_.status -eq 'ISSUE' -or $_.status -eq 'WARN' }).Count -gt 0) { exit 1 } else { exit 0 }
}
elseif (@('events', 'mtu', 'dnscheck', 'firewall', 'dhcp', 'vpn', 'ad', 'speed') -contains $Mode) {
    if ($script:DeepOnlyTools -contains $Mode -and -not $Deep) {
        Write-Host "$Mode sends active probes, so it only runs in Deep scan. Re-run with -Deep (only on networks you are allowed to test)." -ForegroundColor Yellow
        exit 2
    }
    $q = @{ hours = [string]$Hours; host = $Target; port = [string]$TargetPort; expected = [string]$ExpectedMbps; allowed = '' }
    if ($Mode -eq 'firewall' -and -not $Target) { Write-Host 'Use -Target <host or IP> and -TargetPort <port>, e.g.  -Mode firewall -Target 10.0.0.5 -TargetPort 445' -ForegroundColor Red; exit 2 }
    $r = Invoke-Tool $Mode $q
    Show-ToolResult $r
    if (@($r.findings | Where-Object { $_.status -eq 'ISSUE' }).Count -gt 0) { exit 1 } else { exit 0 }
}
elseif ($Mode -eq 'bundle') {
    $b = New-SupportBundle ([bool]$IncludeDhcp) ([bool]$IncludeSpeed)
    Write-Host "Support bundle saved: $($b.path)  ($($b.files) files)" -ForegroundColor Green
    foreach ($x in @($b.problems)) { Write-Host "  could not collect: $x" -ForegroundColor Yellow }
    exit 0
}
else {
    Start-NetPulseServer
}
