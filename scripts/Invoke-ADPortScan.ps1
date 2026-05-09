# Domain Port Scanner - Pulls hosts from AD, scans ports, enumerates SMB shares
# Only outputs open ports - no clutter
# Progressive output + saves to file
#
# USAGE:
#   .\portscan.ps1                          # All domain computers, default ports
#   .\portscan.ps1 -Ports 80,443,8080      # Custom ports
#   .\portscan.ps1 -MaxHosts 50            # Limit hosts scanned
#   .\portscan.ps1 -Threads 50             # Adjust thread count
#   .\portscan.ps1 -TimeoutMs 500          # Faster timeout (less accurate)

param(
    [int[]]$Ports = @(21,22,23,25,53,80,88,110,111,135,139,143,389,443,445,
                      464,587,636,993,995,1433,1521,2049,3306,3389,
                      5432,5900,5985,5986,8080,8443,8888,9090,9200,9443),
    [int]$MaxHosts = 0,
    [int]$Threads = 30,
    [int]$TimeoutMs = 1000,
    [switch]$ServersOnly
)

$outfile = "C:\Users\Public\portscan-out.txt"

# --- Banner ---
$banner = @"
============================================
 DOMAIN PORT SCANNER - $(Get-Date)
 Host: $env:COMPUTERNAME | User: $env:USERNAME
 Threads: $Threads | Timeout: ${TimeoutMs}ms
 Ports: $($Ports.Count) ports per host
============================================
"@
Write-Host $banner -ForegroundColor Cyan
$banner | Out-File $outfile -Encoding UTF8

# --- Pull hosts from AD ---
Write-Host "`n[*] Querying AD for domain computers..." -ForegroundColor Yellow

$searcher = New-Object DirectoryServices.DirectorySearcher
$rootDSE = [ADSI]"LDAP://RootDSE"
$searcher.SearchRoot = [ADSI]"LDAP://$($rootDSE.defaultNamingContext)"
$searcher.PageSize = 1000

if ($ServersOnly) {
    $searcher.Filter = "(&(objectCategory=computer)(operatingSystem=*Server*))"
} else {
    $searcher.Filter = "(objectCategory=computer)"
}

$searcher.PropertiesToLoad.AddRange(@("name","dnshostname","operatingSystem"))
$results = $searcher.FindAll()

$hosts = @()
foreach ($r in $results) {
    $dns = [string]$r.Properties["dnshostname"]
    $name = [string]$r.Properties["name"]
    $os = [string]$r.Properties["operatingsystem"]
    if ($dns) {
        $hosts += @{ Name = $name; DNS = $dns; OS = $os }
    }
}

if ($MaxHosts -gt 0 -and $hosts.Count -gt $MaxHosts) {
    $hosts = $hosts | Get-Random -Count $MaxHosts
}

$totalHosts = $hosts.Count
Write-Host "[+] Found $totalHosts hosts to scan" -ForegroundColor Green
Write-Host "[*] Starting scan...`n" -ForegroundColor Yellow

# --- Port label lookup ---
$portLabels = @{
    21="FTP"; 22="SSH"; 23="Telnet"; 25="SMTP"; 53="DNS";
    80="HTTP"; 88="Kerberos"; 110="POP3"; 111="RPC"; 135="MSRPC";
    139="NetBIOS"; 143="IMAP"; 389="LDAP"; 443="HTTPS"; 445="SMB";
    464="Kpasswd"; 587="SMTP-TLS"; 636="LDAPS"; 993="IMAPS"; 995="POP3S";
    1433="MSSQL"; 1521="Oracle"; 2049="NFS"; 3306="MySQL"; 3389="RDP";
    5432="PostgreSQL"; 5900="VNC"; 5985="WinRM-HTTP"; 5986="WinRM-HTTPS";
    8080="HTTP-Proxy"; 8443="HTTPS-Alt"; 8888="HTTP-Alt"; 9090="WebConsole";
    9200="Elasticsearch"; 9443="HTTPS-Alt2"
}

# --- Runspace pool for parallel scanning ---
$runspacePool = [runspacefactory]::CreateRunspacePool(1, $Threads)
$runspacePool.Open()

$scanScript = {
    param($TargetIP, $Port, $TimeoutMs)
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $connect = $tcp.BeginConnect($TargetIP, $Port, $null, $null)
        $wait = $connect.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
        if ($wait -and $tcp.Connected) {
            $tcp.EndConnect($connect)
            $tcp.Close()
            return $true
        }
        $tcp.Close()
        return $false
    } catch {
        return $false
    }
}

# --- Scan each host ---
$scannedCount = 0
$hostsWithOpenPorts = 0
$totalOpenPorts = 0
$startTime = Get-Date

foreach ($target in $hosts) {
    $scannedCount++
    $targetDNS = $target.DNS
    $targetName = $target.Name
    $targetOS = $target.OS

    # Progress update every 10 hosts
    if ($scannedCount % 10 -eq 0 -or $scannedCount -eq 1) {
        $elapsed = (Get-Date) - $startTime
        $rate = if ($elapsed.TotalSeconds -gt 0) { [math]::Round($scannedCount / $elapsed.TotalMinutes, 1) } else { 0 }
        Write-Host "`r[*] Progress: $scannedCount/$totalHosts hosts | $hostsWithOpenPorts with open ports | $totalOpenPorts total ports | ${rate}/min" -ForegroundColor DarkGray -NoNewline
    }

    # Quick alive check (try DNS resolve + port 445 or 135)
    try {
        $ip = [System.Net.Dns]::GetHostAddresses($targetDNS) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1
        if (!$ip) { continue }
        $ipStr = $ip.IPAddressToString
    } catch {
        continue
    }

    # Launch all port scans in parallel
    $jobs = @()
    foreach ($port in $Ports) {
        $ps = [powershell]::Create().AddScript($scanScript).AddArgument($ipStr).AddArgument($port).AddArgument($TimeoutMs)
        $ps.RunspacePool = $runspacePool
        $jobs += @{
            Pipe = $ps
            Handle = $ps.BeginInvoke()
            Port = $port
        }
    }

    # Collect results
    $openPorts = @()
    foreach ($job in $jobs) {
        try {
            $result = $job.Pipe.EndInvoke($job.Handle)
            if ($result -eq $true) {
                $openPorts += $job.Port
            }
        } catch {}
        $job.Pipe.Dispose()
    }

    # Only output if we found open ports
    if ($openPorts.Count -gt 0) {
        $hostsWithOpenPorts++
        $totalOpenPorts += $openPorts.Count

        # Build clean output line
        $portList = ($openPorts | Sort-Object | ForEach-Object {
            $label = $portLabels[$_]
            if ($label) { "$_/$label" } else { "$_" }
        }) -join ", "

        # Format and output
        Write-Host "`r" -NoNewline
        $line = "[+] $targetName ($ipStr) | $targetOS"
        Write-Host $line -ForegroundColor Green
        $portLine = "    Ports: $portList"
        Write-Host $portLine -ForegroundColor White

        # Save to file
        "$line`r`n$portLine" | Out-File $outfile -Append -Encoding UTF8

        # If SMB (445) is open, enumerate shares
        if ($openPorts -contains 445) {
            try {
                $shares = net view "\\$targetDNS" /all 2>&1 | Out-String
                if ($shares -notmatch "error" -and $shares -notmatch "denied") {
                    $shareLines = $shares -split "`n" | Where-Object {
                        $_ -match "Disk|IPC|Print" -and $_ -notmatch "^-" -and $_.Trim()
                    }
                    if ($shareLines.Count -gt 0) {
                        Write-Host "    SMB Shares:" -ForegroundColor Magenta
                        "    SMB Shares:" | Out-File $outfile -Append -Encoding UTF8

                        foreach ($share in $shareLines) {
                            $shareName = ($share.Trim() -split '\s{2,}')[0]
                            if ($shareName -and $shareName -ne "Share name") {
                                # Try to list the share to check access
                                $accessible = $false
                                try {
                                    $null = Get-ChildItem "\\$targetDNS\$shareName" -ErrorAction Stop | Select-Object -First 1
                                    $accessible = $true
                                } catch {}

                                $accessTag = if ($accessible) { "[READ]" } else { "[NO ACCESS]" }
                                $shareLine = "      $shareName $accessTag"
                                Write-Host $shareLine -ForegroundColor $(if ($accessible) { "Yellow" } else { "DarkGray" })
                                $shareLine | Out-File $outfile -Append -Encoding UTF8
                            }
                        }
                    }
                } else {
                    # Try alternative share enum
                    $altShares = @("C$","ADMIN$","IPC$","SYSVOL","NETLOGON")
                    $foundShares = @()
                    foreach ($sh in $altShares) {
                        try {
                            $null = Get-ChildItem "\\$targetDNS\$sh" -ErrorAction Stop | Select-Object -First 1
                            $foundShares += "$sh [READ]"
                        } catch [System.UnauthorizedAccessException] {
                            $foundShares += "$sh [EXISTS-NO READ]"
                        } catch {}
                    }
                    if ($foundShares.Count -gt 0) {
                        Write-Host "    SMB Shares:" -ForegroundColor Magenta
                        "    SMB Shares:" | Out-File $outfile -Append -Encoding UTF8
                        foreach ($fs in $foundShares) {
                            Write-Host "      $fs" -ForegroundColor $(if ($fs -match "READ\]$") { "Yellow" } else { "DarkGray" })
                            "      $fs" | Out-File $outfile -Append -Encoding UTF8
                        }
                    }
                }
            } catch {}
        }

        # Blank line between hosts
        Write-Host ""
        "" | Out-File $outfile -Append -Encoding UTF8
    }
}

# --- Final Summary ---
$elapsed = (Get-Date) - $startTime
$summary = @"

============================================
 SCAN COMPLETE - $(Get-Date)
 Duration     : $([math]::Round($elapsed.TotalMinutes, 1)) minutes
 Hosts scanned: $totalHosts
 Hosts alive  : $hostsWithOpenPorts
 Open ports   : $totalOpenPorts
 Output saved : $outfile
============================================
"@

Write-Host $summary -ForegroundColor Cyan
$summary | Out-File $outfile -Append -Encoding UTF8

$runspacePool.Close()
$runspacePool.Dispose()