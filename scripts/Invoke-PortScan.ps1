# CLM-Compatible Internal Port Scanner
# Pulls host list from AD, scans top 30 ports per host
# Output saved to C:\Users\Public\portscan-out.txt

$outfile = "C:\Users\Public\portscan-out.txt"
$o = ""
function w($s) { $global:o += $s + "`r`n"; Write-Host $s }

# -----------------------------------------------
# TOP 30 MOST COMMON PORTS
# -----------------------------------------------
$ports = @(
    21,    # FTP
    22,    # SSH
    23,    # Telnet
    25,    # SMTP
    53,    # DNS
    80,    # HTTP
    88,    # Kerberos
    110,   # POP3
    111,   # RPC
    135,   # MSRPC
    139,   # NetBIOS
    143,   # IMAP
    389,   # LDAP
    443,   # HTTPS
    445,   # SMB
    464,   # Kerberos PW
    593,   # HTTP RPC
    636,   # LDAPS
    1433,  # MSSQL
    1521,  # Oracle
    3268,  # GC LDAP
    3269,  # GC LDAPS
    3306,  # MySQL
    3389,  # RDP
    5985,  # WinRM HTTP
    5986,  # WinRM HTTPS
    8080,  # HTTP Alt
    8443,  # HTTPS Alt
    9389,  # AD Web Services
    49152  # RPC Dynamic
)

$timeout = 200  # ms per port

# -----------------------------------------------
# SERVICE NAME LOOKUP
# -----------------------------------------------
function Get-ServiceName {
    param($port)
    $services = @{
        21    = "FTP"
        22    = "SSH"
        23    = "Telnet"
        25    = "SMTP"
        53    = "DNS"
        80    = "HTTP"
        88    = "Kerberos"
        110   = "POP3"
        111   = "RPC"
        135   = "MSRPC"
        139   = "NetBIOS"
        143   = "IMAP"
        389   = "LDAP"
        443   = "HTTPS"
        445   = "SMB"
        464   = "Kerberos-PW"
        593   = "HTTP-RPC"
        636   = "LDAPS"
        1433  = "MSSQL"
        1521  = "Oracle"
        3268  = "GC-LDAP"
        3269  = "GC-LDAPS"
        3306  = "MySQL"
        3389  = "RDP"
        5985  = "WinRM-HTTP"
        5986  = "WinRM-HTTPS"
        8080  = "HTTP-Alt"
        8443  = "HTTPS-Alt"
        9389  = "AD-WebSvc"
        49152 = "RPC-Dynamic"
    }
    if ($services.ContainsKey($port)) { return $services[$port] }
    return "Unknown"
}

# -----------------------------------------------
# SCAN FUNCTION
# -----------------------------------------------
function Scan-Host {
    param($target)
    $openPorts = @()
    foreach ($port in $ports) {
        try {
            $tcp = New-Object System.Net.Sockets.TcpClient
            $conn = $tcp.BeginConnect($target, $port, $null, $null)
            $wait = $conn.AsyncWaitHandle.WaitOne($timeout, $false)
            if ($wait -and $tcp.Connected) {
                $openPorts += $port
                $tcp.EndConnect($conn)
            }
            $tcp.Close()
        } catch { }
    }
    return $openPorts
}

w "============================================================"
w " CLM PORT SCANNER - $(Get-Date)"
w "============================================================"
w "Scanning top $($ports.Count) ports | Timeout: $timeout ms"
w ""

# -----------------------------------------------
# METHOD 1 - AD HOST LIST
# -----------------------------------------------
w "[*] PULLING HOSTS FROM AD"
w ("-" * 60)
$searcher = [adsisearcher]"(objectCategory=computer)"
$searcher.PageSize = 1000
$computers = $searcher.FindAll()
w "Found $($computers.Count) hosts in AD"
w ""

w "[*] SCANNING AD HOSTS"
w ("-" * 60)

foreach ($comp in $computers) {
    $name = $comp.Properties["name"]
    $dns  = $comp.Properties["dnshostname"]
    $os   = $comp.Properties["operatingSystem"]
    if ($name) {
        $target = if ($dns) { "$dns" } else { "$name" }
        w ""
        w "[*] $target | $os"
        $alive = Test-Connection -ComputerName $target -Count 1 -Quiet -EA SilentlyContinue
        if (-not $alive) { w "    [-] No ping response - scanning anyway" }
        $open = Scan-Host -target $target
        if ($open.Count -gt 0) {
            w "    [+] OPEN PORTS:"
            foreach ($p in $open) {
                $svc = Get-ServiceName -port $p
                w "        $p  $svc"
            }
        } else {
            w "    [-] No open ports / host unreachable"
        }
    }
}

# -----------------------------------------------
# METHOD 2 - AUTO-DETECT SUBNET + SWEEP
# -----------------------------------------------
w ""
w "[*] SUBNET SWEEP"
w ("-" * 60)

$localIP = $null
try {
    $localIP = (Get-NetIPAddress -AddressFamily IPv4 -EA SilentlyContinue | Where-Object { $_.IPAddress -notmatch "^127" } | Select-Object -First 1).IPAddress
} catch {
    # fallback for CLM
    $localIP = (ipconfig | Select-String "IPv4" | Select-Object -First 1) -replace ".*:\s*",""
    $localIP = $localIP.Trim()
}

if ($localIP) {
    $parts = $localIP -split "\."
    $subnetBase = "$($parts[0]).$($parts[1]).$($parts[2])"
    w "Local IP: $localIP"
    w "Sweeping: $subnetBase.1-254"
    w ""

    for ($i = 1; $i -le 254; $i++) {
        $ip = "$subnetBase.$i"
        $alive = Test-Connection -ComputerName $ip -Count 1 -Quiet -EA SilentlyContinue
        if ($alive) {
            $hostname = $ip
            try { $hostname = [System.Net.Dns]::GetHostEntry($ip).HostName } catch { }
            w ""
            w "[+] UP: $ip | $hostname"
            $open = Scan-Host -target $ip
            if ($open.Count -gt 0) {
                w "    [+] OPEN PORTS:"
                foreach ($p in $open) {
                    $svc = Get-ServiceName -port $p
                    w "        $p  $svc"
                }
            } else {
                w "    [-] No open ports"
            }
        }
    }
} else {
    w "Could not detect local IP - skipping subnet sweep"
}

w ""
w "============================================================"
w " COMPLETE - $(Get-Date)"
w "============================================================"

$o | Out-File -FilePath $outfile -Encoding UTF8
Write-Host "[+] Done. Output saved to $outfile"