# NetPulse Windows (PowerShell fallback) - Comprehensive Network Security & Perimeter Scanner (Windows Native)
# Zero external dependencies, async 38-port scan, PoC evidence, Wi-Fi audit, active connections, optional Nmap hook. Findings are heuristics based on open ports and responses.

$ErrorActionPreference = "SilentlyContinue"

Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host " NetPulse Windows (PowerShell fallback) - Comprehensive Network Security Scanner" -ForegroundColor Cyan
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host ""

$Target = Read-Host "Enter Target IP or Domain (Press Enter for 127.0.0.1)"
if ([string]::IsNullOrWhiteSpace($Target)) { $Target = "127.0.0.1" }
$Target = $Target.Trim() -replace '^https?://', '' -replace '/.*$', ''

Write-Host ""
Write-Host "Select Port Scan Mode:" -ForegroundColor Cyan
Write-Host "  [1] Quick Scan (38 Critical Ports - ~1 sec)"
Write-Host "  [2] Full Scan  (All 65,535 TCP Ports - ~30-60 sec)"
$scanMode = Read-Host "Choose 1 or 2 (Press Enter for 1)"
$fullScan = ($scanMode -eq "2")

$isIp = [System.Net.IPAddress]::TryParse($Target, [ref]$null)
$isLocalTarget = ($Target -eq "127.0.0.1" -or $Target.ToLower() -eq "localhost" -or $Target.ToLower() -eq $env:COMPUTERNAME.ToLower())

function HtmlEnc($val) {
    if ($null -eq $val) { return "" }
    return [System.Net.WebUtility]::HtmlEncode([string]$val)
}

$findings = New-Object System.Collections.ArrayList
$issueCounter = 1
function Add-Finding($Group, $Title, $Status, $Severity, $Proof, $Remediation, $Penalty) {
    $id = "NET-{0:D2}" -f $script:issueCounter
    $script:issueCounter++
    [void]$script:findings.Add([PSCustomObject]@{
        Id          = $id
        Group       = $Group
        Title       = $Title
        Status      = $Status
        Severity    = $Severity
        Proof       = $Proof
        Remediation = $Remediation
        Penalty     = $Penalty
    })
}

# =====================================================================
# 1. DNS, Reachability & Path Diagnostics
# =====================================================================
Write-Host "[1/9] Running DNS, Reverse PTR, and ICMP Reachability checks..." -ForegroundColor Yellow

$dnsWatch = [System.Diagnostics.Stopwatch]::StartNew()
$ipv4List = @()
$ipv6List = @()
try {
    $allAddrs = [System.Net.Dns]::GetHostAddresses($Target)
    $ipv4List = @($allAddrs | Where-Object { $_.AddressFamily -eq "InterNetwork" } | ForEach-Object { $_.IPAddressToString })
    $ipv6List = @($allAddrs | Where-Object { $_.AddressFamily -eq "InterNetworkV6" } | ForEach-Object { $_.IPAddressToString })
} catch {}
$dnsWatch.Stop()
$dnsMs = [math]::Round($dnsWatch.Elapsed.TotalMilliseconds, 2)

$primaryIp = if ($ipv4List.Count -gt 0) { $ipv4List[0] } elseif ($isIp) { $Target } else { $null }
if (-not $primaryIp) {
    Write-Host "ERROR: Could not resolve '$Target' to an IPv4 address. Check the hostname/network." -ForegroundColor Red
    exit 1
}

$reverseDns = "No PTR record"
try {
    $ptr = [System.Net.Dns]::GetHostEntry($primaryIp).HostName
    if ($ptr) { $reverseDns = $ptr }
} catch {}

$pingRtt = "Blocked / No ICMP reply"
$osGuess = "Unknown (ICMP blocked)"
try {
    $ping = Test-Connection -ComputerName $primaryIp -Count 1 -ErrorAction Stop
    if ($ping) {
        $pingRtt = "$($ping.ResponseTime) ms"
        if ($ping.ResponseTimeToLive) {
            $ttl = [int]$ping.ResponseTimeToLive
            if ($ttl -le 64) { $osGuess = "Likely Linux/Unix/macOS/Appliance (TTL=$ttl)" }
            elseif ($ttl -le 128) { $osGuess = "Likely Windows (TTL=$ttl)" }
            else { $osGuess = "Likely Network Router (TTL=$ttl)" }
        }
    }
} catch {}

# =====================================================================
# 2. Async Parallel TCP Port Scan (38 Critical IT & NetSec Ports)
# =====================================================================
Write-Host "[2/9] Scanning 38 critical TCP ports in parallel with banner verification..." -ForegroundColor Yellow

$portCatalog = @(
    @{ Port = 20;    Service = "FTP-Data";       Sev = "HIGH";     Pen = 12; Fix = "Disable FTP; use SFTP (22)." },
    @{ Port = 21;    Service = "FTP";            Sev = "HIGH";     Pen = 15; Fix = "Disable plaintext FTP; migrate to SFTP or FTPS." },
    @{ Port = 22;    Service = "SSH";            Sev = "INFO";     Pen = 0;  Fix = "Enforce SSH key authentication, disable root login, and use fail2ban." },
    @{ Port = 23;    Service = "Telnet";         Sev = "CRITICAL"; Pen = 25; Fix = "Disable Telnet immediately; credentials travel in plaintext. Use SSHv2." },
    @{ Port = 25;    Service = "SMTP";           Sev = "LOW";      Pen = 3;  Fix = "Verify SMTP is not an open relay and enforce STARTTLS." },
    @{ Port = 53;    Service = "DNS";            Sev = "LOW";      Pen = 3;  Fix = "Disable open DNS recursion and restrict zone transfers (AXFR)." },
    @{ Port = 69;    Service = "TFTP";           Sev = "HIGH";     Pen = 15; Fix = "Disable unauthenticated TFTP or restrict to isolated provisioning VLAN." },
    @{ Port = 80;    Service = "HTTP";           Sev = "MEDIUM";   Pen = 8;  Fix = "Redirect all HTTP traffic to HTTPS (443) and enable HSTS." },
    @{ Port = 110;   Service = "POP3";           Sev = "HIGH";     Pen = 12; Fix = "Disable plaintext POP3 (110); require POP3S (995) with TLS." },
    @{ Port = 111;   Service = "RPCBind";        Sev = "MEDIUM";   Pen = 8;  Fix = "Block port 111 on untrusted interfaces to prevent NFS/RPC enumeration." },
    @{ Port = 135;   Service = "MSRPC";          Sev = "HIGH";     Pen = 15; Fix = "Block MSRPC (135) at perimeter firewall; restrict to internal admin subnets." },
    @{ Port = 139;   Service = "NetBIOS";        Sev = "HIGH";     Pen = 15; Fix = "Disable NetBIOS over TCP/IP if legacy file sharing is not required." },
    @{ Port = 143;   Service = "IMAP";           Sev = "HIGH";     Pen = 12; Fix = "Disable plaintext IMAP (143); enforce IMAPS (993) with TLS." },
    @{ Port = 389;   Service = "LDAP";           Sev = "HIGH";     Pen = 12; Fix = "Migrate to LDAPS (636) or require StartTLS + channel binding." },
    @{ Port = 443;   Service = "HTTPS";          Sev = "INFO";     Pen = 0;  Fix = "Ensure TLS 1.2/1.3 only, strong ciphers, and valid certificate." },
    @{ Port = 445;   Service = "SMB";            Sev = "CRITICAL"; Pen = 25; Fix = "Block port 445 externally, disable SMBv1, and require SMB signing." },
    @{ Port = 636;   Service = "LDAPS";          Sev = "INFO";     Pen = 0;  Fix = "Restrict LDAPS access to domain-joined/authorized hosts." },
    @{ Port = 993;   Service = "IMAPS";          Sev = "INFO";     Pen = 0;  Fix = "Maintain valid TLS certificate on mail server." },
    @{ Port = 995;   Service = "POP3S";          Sev = "INFO";     Pen = 0;  Fix = "Maintain valid TLS certificate on mail server." },
    @{ Port = 1433;  Service = "MSSQL";          Sev = "HIGH";     Pen = 15; Fix = "Bind SQL Server to internal IP and block 1433 at firewall." },
    @{ Port = 1521;  Service = "Oracle-DB";      Sev = "HIGH";     Pen = 15; Fix = "Restrict Oracle listener access to application tier only." },
    @{ Port = 3306;  Service = "MySQL";          Sev = "HIGH";     Pen = 15; Fix = "Bind MySQL to 127.0.0.1 or restrict via firewall allowlist." },
    @{ Port = 3389;  Service = "RDP";            Sev = "CRITICAL"; Pen = 25; Fix = "Place RDP behind VPN/Zero-Trust gateway and enforce NLA + MFA." },
    @{ Port = 5432;  Service = "PostgreSQL";     Sev = "HIGH";     Pen = 15; Fix = "Restrict pg_hba.conf and firewall access to trusted app servers." },
    @{ Port = 5900;  Service = "VNC";            Sev = "HIGH";     Pen = 15; Fix = "Disable direct VNC exposure; tunnel over SSH or VPN." },
    @{ Port = 5985;  Service = "WinRM-HTTP";     Sev = "MEDIUM";   Pen = 8;  Fix = "Restrict WinRM (5985) to management VLAN or switch to WinRM-HTTPS (5986)." },
    @{ Port = 5986;  Service = "WinRM-HTTPS";    Sev = "INFO";     Pen = 0;  Fix = "Restrict WinRM-HTTPS to authorized admin workstations." },
    @{ Port = 6379;  Service = "Redis";          Sev = "CRITICAL"; Pen = 25; Fix = "Bind Redis to localhost, enable ACL/requirepass, and block externally." },
    @{ Port = 8000;  Service = "HTTP-Dev";       Sev = "MEDIUM";   Pen = 8;  Fix = "Ensure dev servers are not exposed on production/public interfaces." },
    @{ Port = 8080;  Service = "HTTP-Alt";       Sev = "MEDIUM";   Pen = 8;  Fix = "Enforce authentication and TLS termination on alternate web ports." },
    @{ Port = 8443;  Service = "HTTPS-Alt";      Sev = "INFO";     Pen = 0;  Fix = "Verify valid TLS certificate and strong cipher configuration." },
    @{ Port = 8888;  Service = "HTTP-Notebook";  Sev = "MEDIUM";   Pen = 8;  Fix = "Verify authentication is enabled (common Jupyter/admin port)." },
    @{ Port = 9000;  Service = "App/Sonar";      Sev = "LOW";      Pen = 3;  Fix = "Restrict management port 9000 to internal/authenticated users." },
    @{ Port = 9090;  Service = "Prometheus/Web"; Sev = "LOW";      Pen = 3;  Fix = "Protect metrics/admin console with auth and firewall rules." },
    @{ Port = 9200;  Service = "Elasticsearch";  Sev = "CRITICAL"; Pen = 25; Fix = "Enable X-Pack security/TLS and block port 9200 externally." },
    @{ Port = 11211; Service = "Memcached";      Sev = "CRITICAL"; Pen = 25; Fix = "Bind Memcached to 127.0.0.1 (amplification DDoS and data leak risk)." },
    @{ Port = 27017; Service = "MongoDB";        Sev = "CRITICAL"; Pen = 25; Fix = "Enable MongoDB authentication, bind to localhost/VLAN, block externally." }
)

$catalogMap = @{}
foreach ($item in $portCatalog) { $catalogMap[$item.Port] = $item }

$portsToScan = if ($fullScan) { 1..65535 } else { $portCatalog | ForEach-Object { $_.Port } }
$totalScannedCount = $portsToScan.Count
Write-Host "    Scanning $totalScannedCount TCP ports on $primaryIp..." -ForegroundColor DarkCyan

$openPorts = @()
$batchSize = 500
for ($idx = 0; $idx -lt $portsToScan.Count; $idx += $batchSize) {
    $end = [math]::Min($idx + $batchSize - 1, $portsToScan.Count - 1)
    $batch = $portsToScan[$idx..$end]
    $pending = @()
    foreach ($portNum in $batch) {
        $client = New-Object System.Net.Sockets.TcpClient
        try {
            $iar = $client.BeginConnect($primaryIp, $portNum, $null, $null)
            $pending += [PSCustomObject]@{ PortNum = $portNum; Client = $client; Handle = $iar }
        } catch {
            $client.Close()
        }
    }
    Start-Sleep -Milliseconds 350
    foreach ($p in $pending) {
        $c = $p.Client
        $portNum = $p.PortNum
        $it = if ($catalogMap.ContainsKey($portNum)) {
            $catalogMap[$portNum]
        } else {
            @{ Port = $portNum; Service = "TCP-$portNum"; Sev = "LOW"; Pen = 2; Fix = "Verify business need for port $portNum and restrict via firewall." }
        }
        $isOpen = $false
        try {
            if ($p.Handle.IsCompleted -and $c.Connected) {
                $c.EndConnect($p.Handle)
                $isOpen = $true
            }
        } catch {}

    $banner = ""
    if ($isOpen) {
        try {
            $c.ReceiveTimeout = 500
            $c.SendTimeout = 500
            $stream = $c.GetStream()
            if ($it.Port -in @(80, 8000, 8080, 8888, 9000, 9090)) {
                $reqBytes = [System.Text.Encoding]::ASCII.GetBytes("HEAD / HTTP/1.0`r`nHost: $Target`r`n`r`n")
                $stream.Write($reqBytes, 0, $reqBytes.Length)
            }
            Start-Sleep -Milliseconds 120
            if ($stream.DataAvailable) {
                $buf = New-Object byte[] 256
                $read = $stream.Read($buf, 0, $buf.Length)
                if ($read -gt 0) {
                    $rawTxt = [System.Text.Encoding]::ASCII.GetString($buf, 0, $read)
                    $banner = ($rawTxt -split "`r?`n")[0].Trim()
                    if ($banner.Length -gt 90) { $banner = $banner.Substring(0, 90) + "..." }
                }
            }
        } catch {}
        $openPorts += [PSCustomObject]@{
            Port    = $it.Port
            Service = $it.Service
            Sev     = $it.Sev
            Pen     = $it.Pen
            Fix     = $it.Fix
            Banner  = if ($banner) { $banner } else { "TCP 3-way handshake succeeded (no banner)" }
        }
        $statusVal = if ($it.Pen -gt 0) { "ISSUE" } else { "GOOD" }
        $sevVal = $it.Sev
        $penVal = $it.Pen
        $proofVal = "Verified open on ${primaryIp}:$($it.Port) | PoC: $(if ($banner) { $banner } else { 'TCP SYN-ACK completed' })"

        if ($it.Port -eq 80) {
            try {
                $req80 = [System.Net.HttpWebRequest]::Create("http://${Target}/")
                $req80.Method = "HEAD"
                $req80.Timeout = 2500
                $req80.AllowAutoRedirect = $false
                $req80.UserAgent = "Mozilla/5.0"
                $resp80 = $req80.GetResponse()
                $code80 = [int]$resp80.StatusCode
                $loc80 = $resp80.Headers["Location"]
                $resp80.Close()
                if ($code80 -in @(301, 302, 307, 308) -and $loc80 -match "^https://") {
                    $statusVal = "GOOD"; $sevVal = "INFO"; $penVal = 0
                    $proofVal = "Verified open on ${primaryIp}:80 | PoC: HTTP $code80 redirects to $loc80"
                } else {
                    $proofVal = "Verified open on ${primaryIp}:80 | PoC: HTTP $code80 served without HTTPS redirect"
                }
            } catch [System.Net.WebException] {
                $wResp = $_.Exception.Response
                if ($wResp) {
                    $code80 = [int]$wResp.StatusCode
                    $loc80 = $wResp.Headers["Location"]
                    $wResp.Close()
                    if ($code80 -in @(301, 302, 307, 308) -and $loc80 -match "^https://") {
                        $statusVal = "GOOD"; $sevVal = "INFO"; $penVal = 0
                        $proofVal = "Verified open on ${primaryIp}:80 | PoC: HTTP $code80 redirects to $loc80"
                    }
                }
            } catch {}
        }

        Add-Finding "Port Exposure" "Open TCP Port $($it.Port) ($($it.Service))" $statusVal $sevVal $proofVal $it.Fix $penVal
    }
    try { $c.Close() } catch {}
    }
}

# =====================================================================
# 3. SSL / TLS & Cryptography Audit
# =====================================================================
Write-Host "[3/9] Auditing SSL/TLS protocols and certificates..." -ForegroundColor Yellow

$tlsPortsToCheck = @($openPorts | Where-Object { $_.Port -in @(443, 8443) })
if ($tlsPortsToCheck.Count -eq 0) {
    Add-Finding "SSL/TLS Security" "TLS Certificate & Protocol Check" "NOT CHECKED" "INFO" "Ports 443 and 8443 are closed/filtered on $Target." "No action needed unless HTTPS is expected on this host." 0
} else {
    foreach ($tp in $tlsPortsToCheck) {
        try {
            $tcp = New-Object System.Net.Sockets.TcpClient($primaryIp, $tp.Port)
            $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, ({ $true }))
            $ssl.AuthenticateAsClient($Target)
            $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
            $proto = [string]$ssl.SslProtocol
            $daysLeft = ($cert.NotAfter - (Get-Date)).Days
            $expStr = $cert.NotAfter.ToString("yyyy-MM-dd")
            $sigAlg = $cert.SignatureAlgorithm.FriendlyName

            if ($proto -match "Ssl|Tls11|^Tls$") {
                Add-Finding "SSL/TLS Security" "Deprecated TLS Protocol on port $($tp.Port)" "ISSUE" "HIGH" "Negotiated protocol: $proto" "Disable SSLv3, TLS 1.0, and TLS 1.1; enforce TLS 1.2 and TLS 1.3." 20
            } else {
                Add-Finding "SSL/TLS Security" "Strong TLS Protocol on port $($tp.Port)" "GOOD" "INFO" "Negotiated protocol: $proto" "Keep TLS 1.2/1.3 enforced." 0
            }

            if ($daysLeft -lt 0) {
                Add-Finding "SSL/TLS Security" "Expired SSL Certificate on port $($tp.Port)" "ISSUE" "CRITICAL" "Expired on $expStr ($daysLeft days) | Subject: $($cert.Subject)" "Renew and deploy a valid TLS certificate immediately." 25
            } elseif ($daysLeft -le 30) {
                Add-Finding "SSL/TLS Security" "SSL Certificate Expiring Soon on port $($tp.Port)" "ISSUE" "MEDIUM" "Expires on $expStr ($daysLeft days left) | Issuer: $($cert.Issuer)" "Schedule certificate renewal before expiration." 10
            } else {
                Add-Finding "SSL/TLS Security" "Valid SSL Certificate on port $($tp.Port)" "GOOD" "INFO" "Expires $expStr ($daysLeft days left) | SigAlg: $sigAlg | Issuer: $($cert.Issuer)" "Certificate validity is healthy." 0
            }

            if ($sigAlg -match "sha1|md5") {
                Add-Finding "SSL/TLS Security" "Weak Certificate Signature Algorithm ($sigAlg)" "ISSUE" "HIGH" "Certificate uses $sigAlg on port $($tp.Port)" "Re-issue certificate using SHA-256 or stronger." 15
            }

            $ssl.Close()
            $tcp.Close()
        } catch {
            Add-Finding "SSL/TLS Security" "TLS Handshake on port $($tp.Port)" "NOT CHECKED" "INFO" "Port $($tp.Port) is open, but TLS handshake failed or timed out." "Verify if service on $($tp.Port) requires SNI or client certificates." 0
        }
    }
}

# =====================================================================
# 4. HTTP Security Headers & Banner Disclosure Audit
# =====================================================================
Write-Host "[4/9] Auditing HTTP/HTTPS security headers..." -ForegroundColor Yellow

$has443 = $openPorts | Where-Object { $_.Port -eq 443 }
$has80 = $openPorts | Where-Object { $_.Port -eq 80 }
$has8080 = $openPorts | Where-Object { $_.Port -eq 8080 }

if (-not ($has443 -or $has80 -or $has8080)) {
    Add-Finding "Web Security" "HTTP Security Headers Audit" "NOT CHECKED" "INFO" "No web ports (80, 443, 8080) open on $Target." "N/A" 0
} else {
    $scheme = if ($has443) { "https" } else { "http" }
    $webPort = if ($has443) { 443 } elseif ($has80) { 80 } else { 8080 }
    $webUrl = if ($webPort -in @(80, 443)) { "${scheme}://${Target}/" } else { "${scheme}://${Target}:${webPort}/" }
    try {
        $resp = Invoke-WebRequest -Uri $webUrl -Method Get -TimeoutSec 4 -UseBasicParsing -MaximumRedirection 3 -Headers @{"User-Agent"="Mozilla/5.0"}
        $hdrs = $resp.Headers
        $recHeaders = @(
            @{ Name = "Strict-Transport-Security"; Pen = 4 },
            @{ Name = "Content-Security-Policy";   Pen = 4 },
            @{ Name = "X-Frame-Options";           Pen = 2 },
            @{ Name = "X-Content-Type-Options";    Pen = 2 },
            @{ Name = "Referrer-Policy";           Pen = 1 },
            @{ Name = "Permissions-Policy";        Pen = 1 }
        )
        $missingList = @()
        $presentList = @()
        $hdrPen = 0
        foreach ($rh in $recHeaders) {
            if ($hdrs[$rh.Name]) {
                $presentList += $rh.Name
            } else {
                $missingList += $rh.Name
                $hdrPen += $rh.Pen
            }
        }
        if ($missingList.Count -gt 0) {
            Add-Finding "Web Security" "Missing HTTP Security Headers ($($missingList.Count)/6)" "ISSUE" "MEDIUM" "URL: $webUrl (HTTP $($resp.StatusCode)) | Missing: $($missingList -join ', ')" "Configure web server to send HSTS, CSP, X-Frame-Options, and X-Content-Type-Options." ([math]::Min(12, $hdrPen))
        } else {
            Add-Finding "Web Security" "All 6 OWASP HTTP Security Headers Present" "GOOD" "INFO" "URL: $webUrl | Present: $($presentList -join ', ')" "Maintain security header policy." 0
        }

        if ($hdrs["Server"] -or $hdrs["X-Powered-By"]) {
            $leak = @()
            if ($hdrs["Server"]) { $leak += "Server=$($hdrs['Server'])" }
            if ($hdrs["X-Powered-By"]) { $leak += "X-Powered-By=$($hdrs['X-Powered-By'])" }
            Add-Finding "Web Security" "Server Technology Banner Disclosure" "ISSUE" "LOW" "Header(s) exposed: $($leak -join '; ')" "Suppress Server and X-Powered-By version headers in production." 2
        }
    } catch {
        Add-Finding "Web Security" "HTTP Header Retrieval" "NOT CHECKED" "INFO" "Could not retrieve HTTP headers from $webUrl (timeout, auth required, or connection reset)." "Verify manually if web application requires login or specific Host header." 0
    }
}

# =====================================================================
# 5. Email & Domain DNS Security (SPF & DMARC - Domains Only)
# =====================================================================
Write-Host "[5/9] Checking Domain Email Security (SPF / DMARC)..." -ForegroundColor Yellow

if ($isIp -or $isLocalTarget) {
    Add-Finding "DNS & Email Security" "SPF & DMARC Domain Policy" "NOT CHECKED" "INFO" "Target '$Target' is an IP address / localhost (SPF & DMARC apply to domain names only)." "N/A for raw IP targets." 0
} else {
    $spfTxt = $null
    try {
        $txtRecords = Resolve-DnsName -Name $Target -Type TXT -ErrorAction Stop | Select-Object -ExpandProperty Strings
        $spfTxt = $txtRecords | Where-Object { $_ -match "^v=spf1" } | Select-Object -First 1
    } catch {}

    if ($spfTxt) {
        Add-Finding "DNS & Email Security" "SPF Record Configured" "GOOD" "INFO" "TXT: $spfTxt" "Keep SPF record updated with authorized mail senders." 0
    } else {
        Add-Finding "DNS & Email Security" "Missing or Unverified SPF Record" "ISSUE" "LOW" "No v=spf1 TXT record found for $Target." "Publish an SPF TXT record to prevent email spoofing." 3
    }

    $dmarcTxt = $null
    try {
        $dmarcRecords = Resolve-DnsName -Name "_dmarc.$Target" -Type TXT -ErrorAction Stop | Select-Object -ExpandProperty Strings
        $dmarcTxt = $dmarcRecords | Where-Object { $_ -match "^v=DMARC1" } | Select-Object -First 1
    } catch {}

    if ($dmarcTxt) {
        Add-Finding "DNS & Email Security" "DMARC Record Configured" "GOOD" "INFO" "_dmarc.${Target}: $dmarcTxt" "Maintain DMARC monitoring and enforcement." 0
    } else {
        Add-Finding "DNS & Email Security" "Missing DMARC Record" "ISSUE" "LOW" "No v=DMARC1 TXT record found at _dmarc.$Target." "Publish a DMARC record (start with p=none, move to p=quarantine/reject)." 3
    }
}

# =====================================================================
# 6. Wi-Fi Security Audit (Windows netsh wlan)
# =====================================================================
Write-Host "[6/9] Auditing Wi-Fi Encryption & Nearby Open Networks..." -ForegroundColor Yellow

$wlanInt = netsh wlan show interfaces 2>$null
$wlanText = ($wlanInt | Out-String)
if ($wlanText -match "State\s*:\s*connected") {
    $ssid = if ($wlanText -match "(?m)^\s*SSID\s*:\s*(.+)$") { $matches[1].Trim() } else { "Unknown" }
    $auth = if ($wlanText -match "(?m)^\s*Authentication\s*:\s*(.+)$") { $matches[1].Trim() } else { "Unknown" }
    $cipher = if ($wlanText -match "(?m)^\s*Cipher\s*:\s*(.+)$") { $matches[1].Trim() } else { "Unknown" }
    $signal = if ($wlanText -match "(?m)^\s*Signal\s*:\s*(.+)$") { $matches[1].Trim() } else { "Unknown" }

    if ($auth -match "Open|WEP" -or $cipher -match "None|WEP|TKIP") {
        Add-Finding "Wi-Fi Security" "Weak Wi-Fi Encryption ($auth / $cipher)" "ISSUE" "HIGH" "Connected SSID: $ssid | Auth: $auth | Cipher: $cipher | Signal: $signal" "Switch to WPA2-Personal (AES/CCMP) or WPA3; avoid Open/WEP/TKIP networks." 15
    } else {
        Add-Finding "Wi-Fi Security" "Strong Wi-Fi Encryption ($auth / $cipher)" "GOOD" "INFO" "Connected SSID: $ssid | Auth: $auth | Cipher: $cipher | Signal: $signal" "Maintain WPA2/WPA3 encryption." 0
    }

    $wlanNets = netsh wlan show networks mode=bssid 2>$null
    $openSsids = @()
    $curSsid = ""
    foreach ($line in $wlanNets) {
        if ($line -match "^SSID\s+\d+\s*:\s*(.*)$") { $curSsid = $matches[1].Trim() }
        elseif ($line -match "Authentication\s*:\s*Open" -and $curSsid) {
            $openSsids += $curSsid
        }
    }
    $openSsids = @($openSsids | Select-Object -Unique)
    if ($openSsids.Count -gt 0) {
        Add-Finding "Wi-Fi Security" "Nearby Unencrypted (Open) Wi-Fi Networks Detected" "GOOD" "INFO" "Advisory only - Open SSIDs visible: $($openSsids -join ', ')" "Ensure auto-connect is disabled for open/public Wi-Fi networks." 0
    }
} else {
    Add-Finding "Wi-Fi Security" "Wi-Fi Interface Security Audit" "NOT CHECKED" "INFO" "No active Wi-Fi connection (Ethernet/VM or Wi-Fi disconnected)." "N/A when not connected via Wi-Fi." 0
}

# =====================================================================
# 7. Live Active Connections Monitor (Traffic Visibility)
# =====================================================================
Write-Host "[7/9] Inspecting Live Established TCP Connections..." -ForegroundColor Yellow

$estConns = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object { $_.RemoteAddress -ne "127.0.0.1" -and $_.RemoteAddress -ne "::1" } | Select-Object -First 15)
$connRowsHtml = ""
$riskyOutbound = @()
foreach ($ec in $estConns) {
    $procName = "System"
    try {
        $proc = Get-Process -Id $ec.OwningProcess -ErrorAction Stop
        if ($proc) { $procName = $proc.ProcessName }
    } catch {}
    $connRowsHtml += "<tr><td>$(HtmlEnc $procName)</td><td>$($ec.LocalPort)</td><td>$(HtmlEnc $ec.RemoteAddress):$($ec.RemotePort)</td></tr>`n"
    if ($ec.RemotePort -in @(21, 23)) {
        $riskyOutbound += "$procName -> $($ec.RemoteAddress):$($ec.RemotePort)"
    }
}
if (-not $connRowsHtml) {
    $connRowsHtml = "<tr><td colspan='3'>No active external TCP connections detected.</td></tr>"
}

if ($riskyOutbound.Count -gt 0) {
    Add-Finding "Live Traffic" "Plaintext Outbound Connection Detected" "ISSUE" "HIGH" "Active plaintext session(s): $($riskyOutbound -join '; ')" "Terminate unencrypted FTP/Telnet sessions and switch to SSH/SFTP." 15
} else {
    Add-Finding "Live Traffic" "Active Established TCP Connections Check" "GOOD" "INFO" "Inspected $($estConns.Count) active external connections; no plaintext Telnet/FTP sessions found." "Continue monitoring unfamiliar outbound connections." 0
}

# =====================================================================
# 8. Optional Nmap Deep Service Detection Hook
# =====================================================================
Write-Host "[8/9] Checking for optional Nmap integration..." -ForegroundColor Yellow

$nmapCmd = Get-Command nmap -ErrorAction SilentlyContinue
if ($nmapCmd) {
    try {
        $nmapOut = & nmap -sV --top-ports 20 -T4 --open $primaryIp 2>&1 | Out-String
        $nmapSummary = (($nmapOut -split "`r?`n") | Where-Object { $_ -match "/tcp\s+open" }) -join " | "
        if (-not $nmapSummary) { $nmapSummary = "Nmap completed; no open ports in top 20." }
        Add-Finding "Nmap Integration" "Nmap Service Version Detection (-sV)" "GOOD" "INFO" $nmapSummary "Review detected service versions for outdated software." 0
    } catch {
        Add-Finding "Nmap Integration" "Nmap Service Version Detection" "NOT CHECKED" "INFO" "Nmap execution failed or lacked permissions." "Run with sufficient privileges if Nmap SYN scan is required." 0
    }
} else {
    Add-Finding "Nmap Integration" "Optional Nmap Deep Scan" "NOT CHECKED" "INFO" "Nmap is not installed in PATH (built-in 38-port scanner used instead)." "Install Nmap (nmap.org) if you want full OS/CVE script scanning." 0
}


# =====================================================================
# 9. IT Support Network & System Auto-Diagnosis (Local Host Only)
# =====================================================================
if ($isLocalTarget) {
    Write-Host "[9/9] Running IT Support Auto-Diagnosis (DHCP, Gateway, DNS, Disk, Reboot)..." -ForegroundColor Yellow

    $configs = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" -ErrorAction SilentlyContinue)
    $primaryCfg = $configs | Where-Object { $_.DefaultIPGateway } | Select-Object -First 1
    if (-not $primaryCfg) { $primaryCfg = $configs | Select-Object -First 1 }

    if (-not $primaryCfg) {
        Add-Finding "IT Support Triage" "Network Adapter & IP Configuration" "ISSUE" "CRITICAL" "No active IP-enabled network adapter found." "Check Wi-Fi toggle / Ethernet cable, open ncpa.cpl to enable adapter, or reinstall network driver." 20
    } else {
        $ipList = @($primaryCfg.IPAddress | Where-Object { $_ -match "^\d+\.\d+\.\d+\.\d+$" })
        $curIp = if ($ipList.Count -gt 0) { $ipList[0] } else { "None" }
        $dhcpOn = [bool]$primaryCfg.DHCPEnabled
        $dhcpSrv = if ($primaryCfg.DHCPServer) { $primaryCfg.DHCPServer } else { "N/A" }

        if ($curIp -match "^169\.254\.") {
            Add-Finding "IT Support Triage" "DHCP Lease Failed (APIPA 169.254.x.x)" "ISSUE" "HIGH" "Assigned fallback APIPA IP: $curIp (DHCP Server unreachable)" "Run 'ipconfig /release' then 'ipconfig /renew' in CMD, check LAN/Wi-Fi connection, and verify router DHCP pool." 15
        } else {
            Add-Finding "IT Support Triage" "IP & DHCP Configuration" "GOOD" "INFO" "IP: $curIp | DHCP Enabled: $dhcpOn | DHCP Server: $dhcpSrv" "IP addressing is healthy." 0
        }

        $gwList = @($primaryCfg.DefaultIPGateway)
        if ($gwList.Count -gt 0 -and $gwList[0]) {
            $gw = $gwList[0]
            $gwOk = $false
            $gwRtt = "Timeout"
            try {
                $gwPing = Test-Connection -ComputerName $gw -Count 1 -ErrorAction Stop
                if ($gwPing) { $gwOk = $true; $gwRtt = "$($gwPing.ResponseTime) ms" }
            } catch {}
            if ($gwOk) {
                Add-Finding "IT Support Triage" "Default Gateway (Router) Reachable" "GOOD" "INFO" "Gateway $gw replied in $gwRtt" "Local router/gateway link is healthy." 0
            } else {
                Add-Finding "IT Support Triage" "Default Gateway (Router) Unreachable" "ISSUE" "HIGH" "No ping reply from Default Gateway $gw" "Check Ethernet cable/Wi-Fi signal, reboot router/switch, and verify IP/subnet mask." 15
            }
        } else {
            Add-Finding "IT Support Triage" "Default Gateway Missing" "ISSUE" "HIGH" "No Default Gateway configured on active adapter." "Enable DHCP ('Obtain IP automatically') or configure static Gateway IP." 15
        }

        $dnsServers = if ($primaryCfg.DNSServerSearchOrder) { ($primaryCfg.DNSServerSearchOrder -join ", ") } else { "None" }
        $inetOk = $false
        try {
            $p8 = Test-Connection -ComputerName "8.8.8.8" -Count 1 -ErrorAction Stop
            if ($p8) { $inetOk = $true }
        } catch {}

        $dnsResolveOk = $false
        try {
            $dTest = [System.Net.Dns]::GetHostAddresses("google.com")
            if ($dTest) { $dnsResolveOk = $true }
        } catch {}

        if ($inetOk -and $dnsResolveOk) {
            Add-Finding "IT Support Triage" "Internet & DNS Resolution Healthy" "GOOD" "INFO" "8.8.8.8 reachable and google.com resolved | DNS Servers: $dnsServers" "Internet and DNS are working normally." 0
        } elseif ($inetOk -and -not $dnsResolveOk) {
            Add-Finding "IT Support Triage" "Internet OK but DNS Resolution Failing" "ISSUE" "HIGH" "8.8.8.8 is reachable, but domain lookup failed | DNS Servers: $dnsServers" "Run 'ipconfig /flushdns' in CMD or change DNS server to 8.8.8.8 / 1.1.1.1." 15
        } else {
            Add-Finding "IT Support Triage" "No External Internet Connectivity" "ISSUE" "HIGH" "Cannot reach 8.8.8.8 | DNS Servers: $dnsServers" "Check ISP modem/WAN link, disable VPN/proxy if misconfigured, or run 'netsh winsock reset'." 15
        }
    }

    $diskCheck = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
    if ($diskCheck -and $diskCheck.Size -gt 0) {
        $dPct = [math]::Round((($diskCheck.Size - $diskCheck.FreeSpace) / $diskCheck.Size) * 100, 1)
        if ($dPct -ge 90) {
            Add-Finding "IT Support Triage" "Critical Disk Space on C: ($dPct% used)" "ISSUE" "HIGH" "C: drive is $dPct% full" "Run Disk Cleanup (cleanmgr), delete %TEMP% files, or move large files off C:." 10
        }
    }

    $rebootKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"
    if (Test-Path $rebootKey) {
        Add-Finding "IT Support Triage" "Windows Update Reboot Pending" "ISSUE" "LOW" "Registry key RebootRequired exists." "Restart Windows to finish pending updates (resolves many driver and network issues)." 2
    } else {
        Add-Finding "IT Support Triage" "Windows Update Reboot Status" "GOOD" "INFO" "No pending Windows Update reboot required." "System update state is clean." 0
    }
}

# =====================================================================
# Context Section & Report Generation
# =====================================================================
$contextHtml = ""
if ($isLocalTarget) {
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
    $disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
    $totalRamGB = [math]::Round($cs.TotalPhysicalMemory / 1GB, 2)
    $freeRamGB = [math]::Round(($os.FreePhysicalMemory * 1KB) / 1GB, 2)
    $usedRamGB = [math]::Round($totalRamGB - $freeRamGB, 2)
    $ramPct = if ($totalRamGB -gt 0) { [math]::Round(($usedRamGB / $totalRamGB) * 100, 1) } else { 0 }
    $diskTotalGB = [math]::Round($disk.Size / 1GB, 2)
    $diskFreeGB = [math]::Round($disk.FreeSpace / 1GB, 2)
    $diskUsedGB = [math]::Round($diskTotalGB - $diskFreeGB, 2)
    $diskPct = if ($diskTotalGB -gt 0) { [math]::Round(($diskUsedGB / $diskTotalGB) * 100, 1) } else { 0 }
    $netAdapter = Get-NetAdapter | Where-Object { $_.Status -eq "Up" } | Select-Object -First 1
    $ipObj = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -eq $netAdapter.Name -and $_.IPAddress -ne "127.0.0.1" } | Select-Object -First 1
    $lanNeighbors = @(Get-NetNeighbor -AddressFamily IPv4 | Where-Object { $_.State -in @("Reachable", "Stale") -and $_.IPAddress -notmatch "^(224\.|239\.|255\.)" } | Select-Object -First 12 | ForEach-Object { "$($_.IPAddress) ($($_.LinkLayerAddress))" })
    $lanStr = if ($lanNeighbors.Count -gt 0) { $lanNeighbors -join ", " } else { "None cached" }

    $contextHtml = @"
    <section class="card">
      <h2>Local IT Support Diagnostics ($(HtmlEnc $cs.Name))</h2>
      <div class="grid">
        <div><strong>Computer Name:</strong> $(HtmlEnc $cs.Name)</div>
        <div><strong>OS:</strong> $(HtmlEnc $os.Caption) ($(HtmlEnc $os.OSArchitecture))</div>
        <div><strong>CPU:</strong> $(HtmlEnc $cpu.Name) ($($cpu.NumberOfLogicalProcessors) cores, Load: $($cpu.LoadPercentage)%)</div>
        <div><strong>Exact RAM:</strong> $usedRamGB GB / $totalRamGB GB ($ramPct% used)</div>
        <div><strong>Disk (C:):</strong> $diskUsedGB GB / $diskTotalGB GB ($diskPct% used, $diskFreeGB GB free)</div>
        <div><strong>Active Adapter:</strong> $(HtmlEnc $netAdapter.Name) ($(HtmlEnc $netAdapter.LinkSpeed)) &bull; IP: $(HtmlEnc $ipObj.IPAddress)</div>
      </div>
      <p style="margin-top:12px;font-size:12px;color:#94a3b8;"><strong>Active LAN ARP Neighbors:</strong> $(HtmlEnc $lanStr)</p>
    </section>
"@
} else {
    $contextHtml = @"
    <section class="card">
      <h2>Remote Target Overview ($(HtmlEnc $Target))</h2>
      <div class="grid">
        <div><strong>Target Input:</strong> $(HtmlEnc $Target)</div>
        <div><strong>Resolved IPv4:</strong> $(HtmlEnc $primaryIp)</div>
        <div><strong>IPv6 Addresses:</strong> $(if ($ipv6List.Count -gt 0) { HtmlEnc ($ipv6List -join ', ') } else { 'None' })</div>
        <div><strong>Reverse DNS (PTR):</strong> $(HtmlEnc $reverseDns)</div>
        <div><strong>DNS Latency:</strong> $dnsMs ms</div>
        <div><strong>ICMP Ping / OS Hint:</strong> $(HtmlEnc $pingRtt) &bull; $(HtmlEnc $osGuess)</div>
      </div>
    </section>
"@
}

$totalPenalty = ($findings | Where-Object { $_.Status -eq "ISSUE" } | Measure-Object -Property Penalty -Sum).Sum
if ($null -eq $totalPenalty) { $totalPenalty = 0 }
$score = [math]::Max(0, [math]::Min(100, (100 - [int]$totalPenalty)))
$grade = if ($score -ge 85) { "LOW RISK" } elseif ($score -ge 65) { "MODERATE RISK" } elseif ($score -ge 40) { "HIGH RISK" } else { "CRITICAL RISK" }
$badgeColor = if ($score -ge 85) { "#16a34a" } elseif ($score -ge 65) { "#d97706" } else { "#dc2626" }

$issueCount = @($findings | Where-Object { $_.Status -eq "ISSUE" }).Count
$goodCount = @($findings | Where-Object { $_.Status -eq "GOOD" }).Count
$ncCount = @($findings | Where-Object { $_.Status -eq "NOT CHECKED" }).Count

$findingRows = ""
foreach ($f in $findings) {
    $sevLower = $f.Severity.ToLower()
    $stLower = ($f.Status -replace ' ', '').ToLower()
    $findingRows += "<tr>" +
        "<td><code>$($f.Id)</code></td>" +
        "<td>$(HtmlEnc $f.Group)</td>" +
        "<td><strong>$(HtmlEnc $f.Title)</strong></td>" +
        "<td><span class='st st-$stLower'>$(HtmlEnc $f.Status)</span></td>" +
        "<td><span class='sev sev-$sevLower'>$(HtmlEnc $f.Severity)</span></td>" +
        "<td><code>$(HtmlEnc $f.Proof)</code></td>" +
        "<td>$(HtmlEnc $f.Remediation)</td>" +
        "</tr>`n"
}

$nowUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss UTC")
$reportPath = Join-Path $PSScriptRoot "netpulse_windows_report.html"

$html = @"
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>NetPulse Windows (PowerShell fallback) - Network Security Report ($(HtmlEnc $Target))</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }
    .container { max-width: 1180px; margin: 0 auto; }
    header { display: flex; justify-content: space-between; align-items: center; background: #1e293b; padding: 20px 24px; border-radius: 10px; border: 1px solid #334155; margin-bottom: 18px; }
    .score { font-size: 32px; font-weight: 700; color: $badgeColor; text-align: right; }
    .grade { font-size: 13px; font-weight: 700; color: $badgeColor; text-align: right; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 20px 24px; margin-bottom: 18px; }
    h1 { margin: 0 0 6px 0; font-size: 22px; }
    h2 { margin: 0 0 12px 0; font-size: 16px; color: #93c5fd; }
    .meta { color: #94a3b8; font-size: 13px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 10px 18px; font-size: 14px; }
    .stats { display: flex; gap: 14px; margin-bottom: 18px; flex-wrap: wrap; }
    .stat-box { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 12px 18px; font-size: 13px; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { text-align: left; padding: 10px; border-bottom: 1px solid #334155; vertical-align: top; }
    th { color: #94a3b8; font-weight: 600; }
    code { background: #0f172a; padding: 2px 5px; border-radius: 4px; color: #fbbf24; word-break: break-word; }
    .sev, .st { padding: 2px 8px; border-radius: 999px; font-size: 10px; font-weight: 700; white-space: nowrap; }
    .sev-critical { background: #7f1d1d; color: #fecaca; }
    .sev-high { background: #7c2d12; color: #fed7aa; }
    .sev-medium { background: #78350f; color: #fde68a; }
    .sev-low { background: #1e3a8a; color: #bfdbfe; }
    .sev-info { background: #14532d; color: #bbf7d0; }
    .st-issue { background: #991b1b; color: #fecaca; }
    .st-good { background: #166534; color: #bbf7d0; }
    .st-notchecked { background: #334155; color: #cbd5e1; }
    .print-btn { background: #2563eb; color: #fff; border: none; padding: 8px 14px; border-radius: 6px; font-size: 12px; font-weight: 600; cursor: pointer; margin-top: 8px; }
    @media print { body { background: #fff; color: #000; } .card, header, .stat-box { background: #fff; border-color: #ccc; } .print-btn { display: none; } code { background: #f1f5f9; color: #0f172a; } }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>NetPulse Windows (PowerShell fallback) - Comprehensive Network Security Report</h1>
        <div class="meta">Target: <strong>$(HtmlEnc $Target)</strong> ($primaryIp) &bull; $totalScannedCount Ports + TLS + HTTP + DNS + Wi-Fi + Live Traffic &bull; $nowUtc</div>
        <button class="print-btn" onclick="window.print()">Print / Save as PDF</button>
      </div>
      <div>
        <div class="score">$score/100</div>
        <div class="grade">$grade</div>
      </div>
    </header>

    <div class="stats">
      <div class="stat-box"><strong>Verified Issues:</strong> $issueCount</div>
      <div class="stat-box"><strong>Passed / Good:</strong> $goodCount</div>
      <div class="stat-box"><strong>Not Checked (No False Positives):</strong> $ncCount</div>
      <div class="stat-box"><strong>Open Ports Found:</strong> $($openPorts.Count) / $totalScannedCount</div>
    </div>

    $contextHtml

    <section class="card">
      <h2>Verified Findings &amp; Proof (PoC)</h2>
      <table>
        <thead>
          <tr><th>ID</th><th>Category</th><th>Check / Finding</th><th>Status</th><th>Severity</th><th>Proof (PoC)</th><th>Recommended Remediation</th></tr>
        </thead>
        <tbody>$findingRows</tbody>
      </table>
    </section>

    <section class="card">
      <h2>Live Active Outbound Connections (Local Host)</h2>
      <table>
        <thead><tr><th>Process</th><th>Local Port</th><th>Remote Destination</th></tr></thead>
        <tbody>$connRowsHtml</tbody>
      </table>
    </section>
  </div>
</body>
</html>
"@

$html | Out-File -FilePath $reportPath -Encoding UTF8
Write-Host ""
Write-Host "Scan complete! Score: $score/100 ($grade) | Issues: $issueCount | Good: $goodCount | Not Checked: $ncCount" -ForegroundColor Green
Write-Host "Opening report in your browser: $reportPath" -ForegroundColor Cyan
Start-Process $reportPath
