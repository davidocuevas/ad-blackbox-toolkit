# Kerberos Ticket Enumerator
# Uses built-in klist.exe to enumerate all sessions and their tickets
# Requires local admin for cross-session enumeration
# Output: screen + C:\Users\Public\kerb-tickets-out.txt

$outfile = "C:\Users\Public\kerb-tickets-out.txt"
$o = ""
function w($s) { $global:o += $s + "`r`n"; Write-Host $s }

w "============================================"
w " KERBEROS TICKET ENUMERATOR - $(Get-Date)"
w " Host: $env:COMPUTERNAME | User: $env:USERNAME"
w "============================================"
w ""

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($isAdmin) {
    w "[+] Running elevated - can enumerate all sessions"
} else {
    w "[!] Not elevated - can only see current user's tickets"
}
w ""

# ===========================================
# STEP 1 - CURRENT USER TICKETS
# ===========================================
w "[*] STEP 1 - CURRENT USER TICKETS"
w ("-" * 60)

$myTickets = klist 2>&1 | Out-String
w $myTickets
w ""

# ===========================================
# STEP 2 - ALL LOGON SESSIONS
# ===========================================
w "[*] STEP 2 - ALL LOGON SESSIONS"
w ("-" * 60)

$sessions = klist sessions 2>&1 | Out-String
w $sessions

# Parse session IDs
$sessionIds = @()
$sessions -split "`n" | ForEach-Object {
    if ($_ -match "LogonId.*0:0x([0-9a-fA-F]+)") {
        $sessionIds += "0x$($Matches[1])"
    } elseif ($_ -match "\[0\]\s+Session\s+\d+\s+0:0x([0-9a-fA-F]+)") {
        $sessionIds += "0x$($Matches[1])"
    } elseif ($_ -match "0:0x([0-9a-fA-F]+)") {
        $sessionIds += "0x$($Matches[1])"
    }
}

# Deduplicate
$sessionIds = $sessionIds | Sort-Object -Unique
w "[*] Found $($sessionIds.Count) unique session(s)"
w ""

# ===========================================
# STEP 3 - ENUMERATE TICKETS PER SESSION
# ===========================================
w "[*] STEP 3 - TICKETS PER SESSION"
w ("-" * 60)
w ""

$tgtCount = 0
$tgsCount = 0
$interestingSessions = @()

foreach ($sid in $sessionIds) {
    w "--- Session: $sid ---"

    $ticketOutput = klist -li $sid 2>&1 | Out-String

    if ($ticketOutput -match "0 tickets" -or $ticketOutput -match "no tickets") {
        w "  (no tickets)"
        w ""
        continue
    }

    # Parse and display tickets
    $ticketOutput -split "`n" | ForEach-Object {
        $line = $_.Trim()
        if ($line) { w "  $line" }
    }
    w ""

    # Count TGTs and TGSs
    $tgtMatches = [regex]::Matches($ticketOutput, "krbtgt/")
    $tgsMatches = [regex]::Matches($ticketOutput, "Server:\s+(?!krbtgt)")
    $tgtCount += $tgtMatches.Count
    $tgsCount += $tgsMatches.Count

    # Flag interesting sessions
    if ($ticketOutput -match "krbtgt/") {
        # Session has a TGT - note the client
        if ($ticketOutput -match "Client:\s+(.+?)\s*@\s*(.+)") {
            $client = "$($Matches[1])@$($Matches[2])"
            $interestingSessions += @{
                Session = $sid
                Client = $client
                HasTGT = $true
            }
        }
    }
}

# ===========================================
# STEP 4 - SYSTEM SESSION (0x3e7)
# ===========================================
w "[*] STEP 4 - SYSTEM SESSION (0x3e7)"
w ("-" * 60)

$systemTickets = klist -li 0x3e7 2>&1 | Out-String
w $systemTickets
w ""

# Check for machine TGT
if ($systemTickets -match "krbtgt/") {
    w "[+] SYSTEM session has a TGT (machine account ticket)"
    $tgtCount++
}

# ===========================================
# STEP 5 - NETWORK SERVICE SESSION (0x3e4)
# ===========================================
w "[*] STEP 5 - NETWORK SERVICE SESSION (0x3e4)"
w ("-" * 60)

$netSvcTickets = klist -li 0x3e4 2>&1 | Out-String
w $netSvcTickets
w ""

# ===========================================
# STEP 6 - LOOK FOR HIGH-VALUE TICKETS
# ===========================================
w "[*] STEP 6 - HIGH-VALUE TICKET ANALYSIS"
w ("-" * 60)

# Gather all ticket output for analysis
$allTicketData = ""
foreach ($sid in $sessionIds) {
    $allTicketData += klist -li $sid 2>&1 | Out-String
}
$allTicketData += $systemTickets
$allTicketData += $netSvcTickets

# Check for interesting service tickets
$highValueServices = @(
    @{ Pattern = "krbtgt/";       Desc = "TGT (Ticket Granting Ticket)" },
    @{ Pattern = "cifs/";         Desc = "SMB/File Share access" },
    @{ Pattern = "ldap/";         Desc = "LDAP (AD queries, DCSync)" },
    @{ Pattern = "HOST/";         Desc = "Host service (RPC, WMI)" },
    @{ Pattern = "HTTP/";         Desc = "HTTP service (web apps, ADFS)" },
    @{ Pattern = "MSSQLSvc/";     Desc = "SQL Server access" },
    @{ Pattern = "TERMSRV/";      Desc = "RDP access" },
    @{ Pattern = "GC/";           Desc = "Global Catalog (AD)" },
    @{ Pattern = "exchangeMDB/";  Desc = "Exchange mailbox" },
    @{ Pattern = "DNS/";          Desc = "DNS service" },
    @{ Pattern = "RPCSS/";        Desc = "RPC service" },
    @{ Pattern = "WSMAN/";        Desc = "WinRM/PowerShell Remoting" }
)

$foundServices = @()
foreach ($svc in $highValueServices) {
    $matches = [regex]::Matches($allTicketData, "$($svc.Pattern)([^\s]+)")
    foreach ($m in $matches) {
        $foundServices += "  [+] $($svc.Desc): $($m.Value)"
    }
}

if ($foundServices.Count -gt 0) {
    w "[+] High-value service tickets found:"
    $foundServices | Sort-Object -Unique | ForEach-Object { w $_ }
} else {
    w "[INFO] No high-value service tickets in current sessions"
}
w ""

# Check if any tickets target DCs
$dcSearcher = [adsisearcher]"(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))"
$dcSearcher.PropertiesToLoad.AddRange(@("dnshostname"))
$dcs = $dcSearcher.FindAll() | ForEach-Object { [string]$_.Properties["dnshostname"] }

$dcTickets = @()
foreach ($dc in $dcs) {
    $dcShort = $dc.Split('.')[0]
    if ($allTicketData -match $dcShort) {
        $dcTickets += $dc
    }
}

if ($dcTickets.Count -gt 0) {
    w "[+] Tickets targeting Domain Controllers:"
    $dcTickets | ForEach-Object { w "  $_" }
    w "[+] These indicate active communication with DCs"
} else {
    w "[INFO] No tickets targeting DCs found"
}
w ""

# ===========================================
# STEP 7 - CHECK FOR OTHER USERS' SESSIONS
# ===========================================
w "[*] STEP 7 - OTHER USER SESSIONS"
w ("-" * 60)

$quser = quser 2>&1 | Out-String
w $quser

$loggedOn = query user 2>&1 | Out-String
if ($loggedOn -notmatch "No User exists") {
    w "[*] Active user sessions:"
    w $loggedOn
}
w ""

# ===========================================
# SUMMARY
# ===========================================
w "============================================"
w " SUMMARY"
w "============================================"
w " Total TGTs found     : $tgtCount"
w " Total TGSs found     : $tgsCount"
w " Sessions with tickets: $($interestingSessions.Count)"

if ($interestingSessions.Count -gt 0) {
    w ""
    w " Sessions holding TGTs:"
    foreach ($s in $interestingSessions) {
        w "   $($s.Session) - $($s.Client)"
    }
}

w ""
w " WHAT THIS MEANS:"
w "  - TGTs can be used for pass-the-ticket attacks"
w "  - TGSs show what services this machine is accessing"
w "  - Other user sessions = potential token impersonation"
w "  - DC-targeted tickets confirm AD communication paths"
w ""
w " NOTE: klist shows ticket metadata only (not extractable"
w " keys). Actual ticket extraction requires tools like"
w " Rubeus or Mimikatz. This script proves what's in memory"
w " and who has active sessions."
w "============================================"
w " DONE - $(Get-Date)"
w "============================================"

$o | Out-File -FilePath $outfile -Encoding UTF8
Write-Host "[+] Saved to $outfile"