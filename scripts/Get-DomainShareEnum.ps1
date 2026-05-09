# CLM-Compatible Domain Share Enumerator
# Usage: Edit $subnet below to match your target e.g. "192.168.1"
# Output saved to C:\Users\Public\shares-out.txt

$outfile = "C:\Users\Public\shares-out.txt"
$o = ""
function w($s) { $global:o += $s + "`r`n"; Write-Host $s }

# -----------------------------------------------
# CONFIG - change subnet to match your environment
# -----------------------------------------------
$subnet = "192.168.1"   # <-- edit this
$startIP = 1
$endIP = 254
$timeout = 100          # ms ping timeout - keep low for speed

w "============================================================"
w " DOMAIN SHARE ENUMERATOR - $(Get-Date)"
w "============================================================"
w "Subnet: $subnet.0/24"
w ""

# -----------------------------------------------
# METHOD 1 - Get shares from AD computer objects
# (no scanning needed, uses ADSI)
# -----------------------------------------------
w "`n[*] METHOD 1 - AD COMPUTER SHARE ENUMERATION"
w ("-" * 60)
w "Pulling computer list from AD..."

$searcher = [adsisearcher]"(objectCategory=computer)"
$searcher.PageSize = 1000
$computers = $searcher.FindAll()

w "Found $($computers.Count) computers in AD"
w ""

foreach ($comp in $computers) {
    $name = $comp.Properties["name"]
    if ($name) {
        $hostname = "$name"
        w "[*] Checking: $hostname"
        try {
            $shares = net view "\\$hostname" 2>&1
            if ($shares -notmatch "error|could not|access denied|not found") {
                w "  [+] SHARES ON $hostname :"
                $shares | ForEach-Object { w "      $_" }
            } else {
                w "  [-] No accessible shares or host unreachable"
            }
        } catch {
            w "  [!] Error: $_"
        }
    }
}

# -----------------------------------------------
# METHOD 2 - Subnet ping sweep + share check
# -----------------------------------------------
w "`n[*] METHOD 2 - SUBNET SWEEP ($subnet.0/24)"
w ("-" * 60)

for ($i = $startIP; $i -le $endIP; $i++) {
    $ip = "$subnet.$i"
    $ping = Test-Connection -ComputerName $ip -Count 1 -Quiet -ErrorAction SilentlyContinue
    if ($ping) {
        w "[+] HOST UP: $ip"
        try {
            # Try to resolve hostname
            $hostname = [System.Net.Dns]::GetHostEntry($ip).HostName
            w "    Hostname: $hostname"
        } catch {
            $hostname = $ip
            w "    Hostname: (no reverse DNS)"
        }
        # Check shares
        try {
            $shares = net view "\\$ip" 2>&1
            if ($shares -notmatch "error|could not|access denied|not found") {
                w "    [+] SHARES:"
                $shares | ForEach-Object { w "        $_" }
            } else {
                w "    [-] No accessible shares"
            }
        } catch {
            w "    [!] Share check failed"
        }
        w ""
    }
}

# -----------------------------------------------
# METHOD 3 - net view domain shares (quick)
# -----------------------------------------------
w "`n[*] METHOD 3 - NET VIEW DOMAIN"
w ("-" * 60)
w (net view /domain 2>&1 | Out-String)
w (net view 2>&1 | Out-String)

# -----------------------------------------------
# METHOD 4 - Check current mapped/accessible shares
# -----------------------------------------------
w "`n[*] METHOD 4 - CURRENTLY MAPPED SHARES"
w ("-" * 60)
w (net use | Out-String)
w (Get-PSDrive -PSProvider FileSystem | Out-String)

# -----------------------------------------------
# METHOD 5 - SYSVOL and NETLOGON (always worth checking)
# -----------------------------------------------
w "`n[*] METHOD 5 - SYSVOL / NETLOGON CHECK"
w ("-" * 60)
$dc = $env:LOGONSERVER -replace "\\",""
if ($dc) {
    w "DC: $dc"
    try {
        $sysvol = Get-ChildItem "\\$dc\SYSVOL" -EA SilentlyContinue
        w "SYSVOL contents:"
        w ($sysvol | Select-Object Name,FullName | Out-String)
    } catch { w "SYSVOL not accessible" }
    try {
        $netlogon = Get-ChildItem "\\$dc\NETLOGON" -EA SilentlyContinue
        w "NETLOGON contents:"
        w ($netlogon | Select-Object Name,FullName | Out-String)
        # Look for interesting files in netlogon
        $interesting = Get-ChildItem "\\$dc\NETLOGON" -Recurse -Include *.ps1,*.bat,*.cmd,*.xml,*.txt,*.ini -EA SilentlyContinue
        if ($interesting) {
            w "INTERESTING FILES IN NETLOGON:"
            $interesting | ForEach-Object { w "  $($_.FullName)" }
        }
    } catch { w "NETLOGON not accessible" }
}

w "`n============================================================"
w " COMPLETE - $(Get-Date)"
w "============================================================"

$o | Out-File -FilePath $outfile -Encoding UTF8
Write-Host "[+] Done. Output saved to $outfile"