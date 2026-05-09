# Windows Local Privilege Escalation Enumerator
# Pure PowerShell, no imports, no tools needed
# Output: screen + C:\Users\Public\privesc-out.txt

$outfile = "C:\Users\Public\privesc-out.txt"
$o = ""
function w($s) { $global:o += $s + "`r`n"; Write-Host $s }

w "============================================"
w " WINDOWS PRIVESC ENUMERATOR - $(Get-Date)"
w " Host: $env:COMPUTERNAME | User: $env:USERNAME"
w "============================================"
w ""

# ===========================================
# STEP 1 - SYSTEM INFO
# ===========================================
w "[*] STEP 1 - SYSTEM INFORMATION"
w ("-" * 60)

$os = Get-WmiObject Win32_OperatingSystem
$arch = $env:PROCESSOR_ARCHITECTURE
$hotfixes = Get-WmiObject Win32_QuickFixEngineering | Sort-Object InstalledOn -Descending

w "OS         : $($os.Caption) $($os.Version)"
w "Build      : $($os.BuildNumber)"
w "Arch       : $arch"
w "Install    : $($os.InstallDate)"
w "Last Boot  : $($os.LastBootUpTime)"
w "Hotfixes   : $($hotfixes.Count) installed"

if ($hotfixes.Count -gt 0) {
    $latest = $hotfixes | Select-Object -First 3
    foreach ($hf in $latest) {
        w "  Latest: $($hf.HotFixID) - $($hf.InstalledOn)"
    }
    # Check for age of last patch
    try {
        $lastPatch = ($hotfixes | Where-Object { $_.InstalledOn } | Select-Object -First 1).InstalledOn
        if ($lastPatch) {
            $daysSince = (New-TimeSpan -Start ([datetime]$lastPatch) -End (Get-Date)).Days
            if ($daysSince -gt 90) {
                w "[PASS] Last patch was $daysSince days ago - may be missing critical updates"
            } else {
                w "[INFO] Patched within last $daysSince days"
            }
        }
    } catch {}
}
w ""

# ===========================================
# STEP 2 - CURRENT USER PRIVILEGES
# ===========================================
w "[*] STEP 2 - DANGEROUS PRIVILEGES"
w ("-" * 60)

$privs = whoami /priv 2>&1 | Out-String
$dangerousPrivs = @(
    @{ Name = "SeImpersonatePrivilege";        Risk = "Potato attacks -> SYSTEM" },
    @{ Name = "SeAssignPrimaryTokenPrivilege"; Risk = "Token manipulation -> SYSTEM" },
    @{ Name = "SeDebugPrivilege";              Risk = "Inject into SYSTEM processes" },
    @{ Name = "SeBackupPrivilege";             Risk = "Read any file (SAM, SYSTEM hive)" },
    @{ Name = "SeRestorePrivilege";            Risk = "Write any file / DLL hijack" },
    @{ Name = "SeTakeOwnershipPrivilege";      Risk = "Own any object -> full control" },
    @{ Name = "SeLoadDriverPrivilege";         Risk = "Load vulnerable kernel driver" },
    @{ Name = "SeTcbPrivilege";                Risk = "Act as part of the OS" },
    @{ Name = "SeCreateTokenPrivilege";        Risk = "Forge tokens" },
    @{ Name = "SeMachineAccountPrivilege";     Risk = "Add machines to domain" }
)

$foundPrivs = @()
foreach ($p in $dangerousPrivs) {
    if ($privs -match $p.Name) {
        $foundPrivs += $p
        w "[PASS] $($p.Name) -> $($p.Risk)"
    }
}
if ($foundPrivs.Count -eq 0) {
    w "[INFO] No dangerous privileges found"
}
w ""

# ===========================================
# STEP 3 - UAC SETTINGS
# ===========================================
w "[*] STEP 3 - UAC CONFIGURATION"
w ("-" * 60)

try {
    $uacKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    $enableLUA = (Get-ItemProperty -Path $uacKey -Name "EnableLUA" -ErrorAction SilentlyContinue).EnableLUA
    $consentAdmin = (Get-ItemProperty -Path $uacKey -Name "ConsentPromptBehaviorAdmin" -ErrorAction SilentlyContinue).ConsentPromptBehaviorAdmin
    $filterToken = (Get-ItemProperty -Path $uacKey -Name "LocalAccountTokenFilterPolicy" -ErrorAction SilentlyContinue).LocalAccountTokenFilterPolicy

    if ($enableLUA -eq 0) {
        w "[PASS] UAC is DISABLED"
    } else {
        w "[INFO] UAC is enabled"
    }

    if ($consentAdmin -eq 0) {
        w "[PASS] Admin auto-elevates without prompting"
    } elseif ($consentAdmin -eq 1) {
        w "[INFO] Admin prompted on secure desktop"
    }

    if ($filterToken -eq 1) {
        w "[PASS] LocalAccountTokenFilterPolicy = 1 (remote local admin access unrestricted)"
    }
} catch {
    w "[INFO] Could not read UAC settings"
}
w ""

# ===========================================
# STEP 4 - ALWAYSINSTALLELEVATED
# ===========================================
w "[*] STEP 4 - AlwaysInstallElevated"
w ("-" * 60)

$aieHKLM = $null
$aieHKCU = $null
try { $aieHKLM = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer" -Name "AlwaysInstallElevated" -ErrorAction SilentlyContinue).AlwaysInstallElevated } catch {}
try { $aieHKCU = (Get-ItemProperty "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer" -Name "AlwaysInstallElevated" -ErrorAction SilentlyContinue).AlwaysInstallElevated } catch {}

if ($aieHKLM -eq 1 -and $aieHKCU -eq 1) {
    w "[PASS] AlwaysInstallElevated is SET in BOTH HKLM and HKCU"
    w "       Any user can install MSI as SYSTEM -> instant privesc"
} else {
    w "[INFO] AlwaysInstallElevated not set (HKLM=$aieHKLM HKCU=$aieHKCU)"
}
w ""

# ===========================================
# STEP 5 - UNQUOTED SERVICE PATHS
# ===========================================
w "[*] STEP 5 - UNQUOTED SERVICE PATHS"
w ("-" * 60)

$services = Get-WmiObject Win32_Service | Where-Object {
    $_.PathName -and
    $_.PathName -notmatch '^"' -and
    $_.PathName -notmatch '^\\\?\?' -and
    $_.PathName -match ' ' -and
    $_.PathName -notmatch '^C:\\Windows\\' -and
    $_.PathName -notmatch '^C:\\WINDOWS\\'
}

if ($services) {
    foreach ($svc in $services) {
        $svcPath = $svc.PathName
        $svcName = $svc.Name
        $svcStart = $svc.StartMode
        $svcUser = $svc.StartName

        # Check if we can write to any of the intermediate directories
        $parts = $svcPath.Split(' ')[0].Split('\')
        $writable = $false
        $writablePath = ""
        for ($i = 1; $i -lt ($parts.Count - 1); $i++) {
            $checkPath = ($parts[0..$i] -join '\')
            $parentDir = Split-Path $checkPath -Parent
            if ($parentDir -and (Test-Path $parentDir)) {
                try {
                    $acl = Get-Acl $parentDir -ErrorAction SilentlyContinue
                    foreach ($ace in $acl.Access) {
                        if (($ace.IdentityReference -match "Users" -or
                             $ace.IdentityReference -match "Everyone" -or
                             $ace.IdentityReference -match "Authenticated Users" -or
                             $ace.IdentityReference -match $env:USERNAME) -and
                            ($ace.FileSystemRights -match "Write" -or
                             $ace.FileSystemRights -match "FullControl" -or
                             $ace.FileSystemRights -match "Modify") -and
                            $ace.AccessControlType -eq "Allow") {
                            $writable = $true
                            $writablePath = $parentDir
                        }
                    }
                } catch {}
            }
        }

        if ($writable) {
            w "[PASS] $svcName (runs as: $svcUser)"
            w "       Path: $svcPath"
            w "       Writable dir: $writablePath"
            w "       -> Drop binary in writable path for execution as $svcUser"
        } else {
            w "[INFO] $svcName (unquoted but dirs not writable)"
            w "       Path: $svcPath"
        }
    }
} else {
    w "[INFO] No unquoted service paths found"
}
w ""

# ===========================================
# STEP 6 - WEAK SERVICE PERMISSIONS
# ===========================================
w "[*] STEP 6 - MODIFIABLE SERVICES"
w ("-" * 60)
w "Checking if current user can modify service configs..."
w ""

$allServices = Get-WmiObject Win32_Service
$modifiableServices = @()

foreach ($svc in $allServices) {
    $svcName = $svc.Name
    try {
        $svcSDDL = sc.exe sdshow $svcName 2>&1 | Out-String
        # Check for common write SIDs: BU=Builtin Users, WD=Everyone, AU=Authenticated Users
        if ($svcSDDL -match "\(A;[^;]*;[^;]*(?:RP|WP|DC|WD|WO|GA|GW|GX)[^;]*;[^;]*;[^;]*;(?:BU|WD|AU|IU)\)") {
            $modifiableServices += @{
                Name = $svcName
                User = $svc.StartName
                State = $svc.State
                Path = $svc.PathName
            }
        }
    } catch {}
}

if ($modifiableServices.Count -gt 0) {
    w "[PASS] $($modifiableServices.Count) potentially modifiable service(s):"
    foreach ($ms in $modifiableServices) {
        w "  $($ms.Name) | Runs as: $($ms.User) | State: $($ms.State)"
        w "    Path: $($ms.Path)"
    }
} else {
    w "[INFO] No modifiable services found via SDDL check"
}
w ""

# ===========================================
# STEP 7 - WRITABLE SERVICE BINARIES
# ===========================================
w "[*] STEP 7 - WRITABLE SERVICE BINARIES"
w ("-" * 60)

$writableBins = @()
foreach ($svc in $allServices) {
    if (!$svc.PathName) { continue }

    # Extract the actual binary path (handle quotes and arguments)
    $binPath = $svc.PathName
    if ($binPath.StartsWith('"')) {
        $binPath = $binPath.Split('"')[1]
    } else {
        $binPath = $binPath.Split(' ')[0]
    }

    if (!(Test-Path $binPath -ErrorAction SilentlyContinue)) { continue }

    try {
        $acl = Get-Acl $binPath -ErrorAction SilentlyContinue
        foreach ($ace in $acl.Access) {
            if (($ace.IdentityReference -match "Users" -or
                 $ace.IdentityReference -match "Everyone" -or
                 $ace.IdentityReference -match "Authenticated Users" -or
                 $ace.IdentityReference -match $env:USERNAME) -and
                ($ace.FileSystemRights -match "Write" -or
                 $ace.FileSystemRights -match "FullControl" -or
                 $ace.FileSystemRights -match "Modify") -and
                $ace.AccessControlType -eq "Allow") {
                $writableBins += "  $($svc.Name) | Runs as: $($svc.StartName) | Binary: $binPath"
            }
        }
    } catch {}
}

if ($writableBins.Count -gt 0) {
    w "[PASS] Writable service binaries found!"
    $writableBins | Sort-Object -Unique | ForEach-Object { w $_ }
} else {
    w "[INFO] No writable service binaries"
}
w ""

# ===========================================
# STEP 8 - SCHEDULED TASKS AS SYSTEM
# ===========================================
w "[*] STEP 8 - SCHEDULED TASKS RUNNING AS SYSTEM"
w ("-" * 60)

$tasks = schtasks /query /fo CSV /v 2>&1 | ConvertFrom-Csv -ErrorAction SilentlyContinue
$systemTasks = @()

if ($tasks) {
    foreach ($task in $tasks) {
        $taskUser = $task."Run As User"
        $taskAction = $task."Task To Run"
        $taskName = $task.TaskName

        if ($taskUser -match "SYSTEM" -and $taskAction -and $taskAction -ne "N/A") {
            # Check if the binary or its directory is writable
            $taskBin = $taskAction.Split(' ')[0].Trim('"')
            $taskDir = Split-Path $taskBin -Parent -ErrorAction SilentlyContinue

            $writable = $false
            if ($taskBin -and (Test-Path $taskBin -ErrorAction SilentlyContinue)) {
                try {
                    $acl = Get-Acl $taskBin -ErrorAction SilentlyContinue
                    foreach ($ace in $acl.Access) {
                        if (($ace.IdentityReference -match "Users" -or
                             $ace.IdentityReference -match "Everyone" -or
                             $ace.IdentityReference -match $env:USERNAME) -and
                            ($ace.FileSystemRights -match "Write" -or
                             $ace.FileSystemRights -match "FullControl")) {
                            $writable = $true
                        }
                    }
                } catch {}
            }

            if ($writable) {
                $systemTasks += "[PASS] $taskName -> $taskAction [WRITABLE!]"
            }
        }
    }
}

if ($systemTasks.Count -gt 0) {
    w "[PASS] Writable SYSTEM scheduled tasks:"
    $systemTasks | ForEach-Object { w "  $_" }
} else {
    w "[INFO] No writable SYSTEM scheduled tasks found"
}
w ""

# ===========================================
# STEP 9 - STORED CREDENTIALS
# ===========================================
w "[*] STEP 9 - STORED CREDENTIALS"
w ("-" * 60)

# cmdkey stored creds
$cmdkey = cmdkey /list 2>&1 | Out-String
if ($cmdkey -match "Target:" -and $cmdkey -notmatch "Currently no credentials") {
    w "[PASS] Stored credentials found (cmdkey):"
    $cmdkey -split "`n" | Where-Object { $_ -match "Target:|Type:|User:" } | ForEach-Object { w "  $($_.Trim())" }
} else {
    w "[INFO] No stored credentials in cmdkey"
}
w ""

# Saved RDP connections
try {
    $rdpServers = Get-ChildItem "HKCU:\Software\Microsoft\Terminal Server Client\Servers" -ErrorAction SilentlyContinue
    if ($rdpServers) {
        w "[PASS] Saved RDP connections:"
        foreach ($srv in $rdpServers) {
            $srvName = $srv.PSChildName
            $srvUser = (Get-ItemProperty $srv.PSPath -Name "UsernameHint" -ErrorAction SilentlyContinue).UsernameHint
            w "  $srvName (User: $srvUser)"
        }
    }
} catch {}
w ""

# ===========================================
# STEP 10 - CREDENTIAL FILES ON DISK
# ===========================================
w "[*] STEP 10 - CREDENTIAL FILES ON DISK"
w ("-" * 60)

$credFiles = @(
    "C:\Windows\Panther\Unattend.xml",
    "C:\Windows\Panther\unattend.xml",
    "C:\Windows\Panther\Unattended.xml",
    "C:\Windows\Panther\unattend\Unattend.xml",
    "C:\Windows\System32\Sysprep\sysprep.xml",
    "C:\Windows\System32\Sysprep\sysprep.inf",
    "C:\Windows\System32\Sysprep\Panther\Unattend.xml",
    "C:\unattend.xml",
    "C:\Windows\system32\config\SAM",
    "$env:APPDATA\Microsoft\Credentials",
    "$env:LOCALAPPDATA\Microsoft\Credentials",
    "$env:USERPROFILE\.aws\credentials",
    "$env:USERPROFILE\.azure\accessTokens.json",
    "$env:USERPROFILE\.azure\azureProfile.json",
    "$env:USERPROFILE\.gcp\credentials.json",
    "$env:USERPROFILE\.config\gcloud\credentials.db",
    "$env:APPDATA\gcloud\credentials.db",
    "$env:APPDATA\gcloud\access_tokens.db",
    "$env:USERPROFILE\.kube\config"
)

$foundCreds = @()
foreach ($f in $credFiles) {
    if (Test-Path $f -ErrorAction SilentlyContinue) {
        $foundCreds += $f
    }
}

if ($foundCreds.Count -gt 0) {
    w "[PASS] Credential files found on disk:"
    $foundCreds | ForEach-Object { w "  $_" }
} else {
    w "[INFO] No common credential files found"
}
w ""

# ===========================================
# STEP 11 - POWERSHELL HISTORY
# ===========================================
w "[*] STEP 11 - POWERSHELL HISTORY"
w ("-" * 60)

$histFile = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
if (Test-Path $histFile) {
    $histSize = (Get-Item $histFile).Length
    w "[PASS] PowerShell history file exists ($histSize bytes)"
    w "       Path: $histFile"

    # Look for passwords/secrets in history
    $histContent = Get-Content $histFile -ErrorAction SilentlyContinue
    $sensitiveLines = $histContent | Where-Object {
        $_ -match "password|passwd|pwd|secret|credential|key|token|apikey|api_key|ConvertTo-SecureString|Net\.NetworkCredential"
    }
    if ($sensitiveLines) {
        w "[PASS] Sensitive keywords found in PS history:"
        $sensitiveLines | Select-Object -First 20 | ForEach-Object { w "  $_" }
    }
} else {
    w "[INFO] No PowerShell history file"
}
w ""

# ===========================================
# STEP 12 - WRITABLE PATH DIRECTORIES
# ===========================================
w "[*] STEP 12 - WRITABLE PATH DIRECTORIES"
w ("-" * 60)
w "Checking for DLL hijack via writable dirs in system PATH..."
w ""

$pathDirs = $env:PATH -split ';'
$writablePaths = @()

foreach ($dir in $pathDirs) {
    if ([string]::IsNullOrWhiteSpace($dir)) { continue }
    if (!(Test-Path $dir -ErrorAction SilentlyContinue)) { continue }

    try {
        $acl = Get-Acl $dir -ErrorAction SilentlyContinue
        foreach ($ace in $acl.Access) {
            if (($ace.IdentityReference -match "Users" -or
                 $ace.IdentityReference -match "Everyone" -or
                 $ace.IdentityReference -match "Authenticated Users" -or
                 $ace.IdentityReference -match $env:USERNAME) -and
                ($ace.FileSystemRights -match "Write" -or
                 $ace.FileSystemRights -match "FullControl" -or
                 $ace.FileSystemRights -match "Modify" -or
                 $ace.FileSystemRights -match "CreateFiles") -and
                $ace.AccessControlType -eq "Allow") {
                $writablePaths += "  $dir ($($ace.IdentityReference): $($ace.FileSystemRights))"
            }
        }
    } catch {}
}

if ($writablePaths.Count -gt 0) {
    w "[PASS] Writable directories in PATH (DLL hijack!):"
    $writablePaths | Sort-Object -Unique | ForEach-Object { w $_ }
} else {
    w "[INFO] No writable directories in system PATH"
}
w ""

# ===========================================
# STEP 13 - ANTIVIRUS / EDR
# ===========================================
w "[*] STEP 13 - SECURITY PRODUCTS"
w ("-" * 60)

# WMI AV detection
try {
    $av = Get-WmiObject -Namespace "root\SecurityCenter2" -Class "AntiVirusProduct" -ErrorAction SilentlyContinue
    if ($av) {
        foreach ($product in $av) {
            w "[INFO] AV: $($product.displayName) (State: $($product.productState))"
        }
    }
} catch {
    w "[INFO] Could not query SecurityCenter2"
}

# Check common EDR processes
$edrProcesses = @{
    "MsSense"          = "Microsoft Defender for Endpoint"
    "SenseIR"          = "Microsoft Defender for Endpoint (IR)"
    "MsMpEng"          = "Windows Defender"
    "CrowdStrike"      = "CrowdStrike Falcon"
    "CSFalcon"         = "CrowdStrike Falcon"
    "csagent"          = "CrowdStrike Agent"
    "cb"               = "Carbon Black"
    "CbDefense"        = "Carbon Black Defense"
    "RepMgr"           = "Carbon Black"
    "SentinelOne"      = "SentinelOne"
    "SentinelAgent"    = "SentinelOne Agent"
    "CylanceSvc"       = "Cylance"
    "TaniumClient"     = "Tanium"
    "qualys"           = "Qualys"
    "SEPMasterService" = "Symantec Endpoint Protection"
    "ccSvcHst"         = "Symantec"
    "xagt"             = "FireEye/Trellix"
    "WinDefend"        = "Windows Defender Service"
    "AMSI"             = "Anti-Malware Scan Interface"
    "elastic-agent"    = "Elastic Security"
    "elastic-endpoint" = "Elastic Endpoint"
    "cortex"           = "Palo Alto Cortex XDR"
    "traps"            = "Palo Alto Traps"
    "cyserver"         = "Cylance"
}

$runningProcs = Get-Process -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ProcessName
$foundEDR = @()

foreach ($edr in $edrProcesses.GetEnumerator()) {
    $match = $runningProcs | Where-Object { $_ -match $edr.Key }
    if ($match) {
        $foundEDR += "$($edr.Value) ($($edr.Key))"
    }
}

if ($foundEDR.Count -gt 0) {
    w "[INFO] Security products detected:"
    $foundEDR | ForEach-Object { w "  $_" }
} else {
    w "[PASS] No common EDR processes detected"
}

# Check if Defender is disabled
try {
    $defenderStatus = Get-MpPreference -ErrorAction SilentlyContinue
    if ($defenderStatus) {
        if ($defenderStatus.DisableRealtimeMonitoring) {
            w "[PASS] Windows Defender Real-Time Protection is DISABLED"
        }
        if ($defenderStatus.ExclusionPath) {
            w "[PASS] Defender exclusion paths:"
            $defenderStatus.ExclusionPath | ForEach-Object { w "  $_" }
        }
    }
} catch {}

# Check AppLocker
try {
    $applocker = Get-AppLockerPolicy -Effective -ErrorAction SilentlyContinue
    if ($applocker -and $applocker.RuleCollections.Count -gt 0) {
        w "[INFO] AppLocker is configured"
        foreach ($rc in $applocker.RuleCollections) {
            w "  $($rc.RuleCollectionType): $($rc.Count) rules"
        }
    }
} catch {}

# Check WDAC/CI
try {
    $ci = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace "root\Microsoft\Windows\DeviceGuard" -ErrorAction SilentlyContinue
    if ($ci -and $ci.CodeIntegrityPolicyEnforcementStatus -gt 0) {
        w "[INFO] WDAC/Code Integrity policy is ENFORCED"
    }
} catch {}
w ""

# ===========================================
# STEP 14 - RUNNING PROCESSES AS SYSTEM/ADMIN
# ===========================================
w "[*] STEP 14 - INTERESTING PROCESSES"
w ("-" * 60)

$procs = Get-WmiObject Win32_Process -ErrorAction SilentlyContinue
$interestingProcs = @()
foreach ($proc in $procs) {
    try {
        $owner = $proc.GetOwner()
        $ownerStr = "$($owner.Domain)\$($owner.User)"
        $procName = $proc.Name
        $procPath = $proc.ExecutablePath

        # Flag non-standard SYSTEM processes and admin processes
        if ($ownerStr -match "SYSTEM" -and
            $procPath -and
            $procPath -notmatch "C:\\Windows\\System32" -and
            $procPath -notmatch "C:\\Windows\\SysWOW64" -and
            $procPath -notmatch "C:\\Windows\\servicing") {
            $interestingProcs += "  $procName | $ownerStr | $procPath"
        }
    } catch {}
}

if ($interestingProcs.Count -gt 0) {
    w "[PASS] Non-standard SYSTEM processes (check for DLL hijack / writable paths):"
    $interestingProcs | Sort-Object -Unique | ForEach-Object { w $_ }
} else {
    w "[INFO] All SYSTEM processes running from standard locations"
}
w ""

# ===========================================
# STEP 15 - AUTOLOGON CREDENTIALS
# ===========================================
w "[*] STEP 15 - AUTOLOGON CREDENTIALS"
w ("-" * 60)

$autoLogonKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
$autoUser = (Get-ItemProperty $autoLogonKey -Name "DefaultUserName" -ErrorAction SilentlyContinue).DefaultUserName
$autoPass = (Get-ItemProperty $autoLogonKey -Name "DefaultPassword" -ErrorAction SilentlyContinue).DefaultPassword
$autoDom  = (Get-ItemProperty $autoLogonKey -Name "DefaultDomainName" -ErrorAction SilentlyContinue).DefaultDomainName

if ($autoPass) {
    w "[PASS] AUTOLOGON CREDENTIALS FOUND!"
    w "       Domain  : $autoDom"
    w "       User    : $autoUser"
    w "       Password: $autoPass"
} elseif ($autoUser) {
    w "[INFO] AutoLogon user set ($autoDom\$autoUser) but no cleartext password in registry"
} else {
    w "[INFO] No AutoLogon configured"
}
w ""

# ===========================================
# STEP 16 - DPAPI CREDENTIAL BLOBS
# ===========================================
w "[*] STEP 16 - DPAPI CREDENTIAL BLOBS"
w ("-" * 60)

$credDirs = @(
    "$env:APPDATA\Microsoft\Credentials",
    "$env:LOCALAPPDATA\Microsoft\Credentials"
)

$credBlobs = @()
foreach ($dir in $credDirs) {
    if (Test-Path $dir) {
        $files = Get-ChildItem $dir -Force -ErrorAction SilentlyContinue
        foreach ($f in $files) {
            $credBlobs += "  $($f.FullName) ($($f.Length) bytes)"
        }
    }
}

if ($credBlobs.Count -gt 0) {
    w "[PASS] DPAPI credential blobs found (decryptable with user's password or DPAPI key):"
    $credBlobs | ForEach-Object { w $_ }
} else {
    w "[INFO] No DPAPI credential blobs"
}
w ""

# ===========================================
# STEP 17 - WIFI PASSWORDS
# ===========================================
w "[*] STEP 17 - SAVED WIFI PASSWORDS"
w ("-" * 60)

$profiles = netsh wlan show profiles 2>&1
if ($profiles -notmatch "not running" -and $profiles -match "All User Profile") {
    $profileNames = $profiles | Select-String "All User Profile" | ForEach-Object {
        ($_ -split ":")[-1].Trim()
    }
    foreach ($pn in $profileNames) {
        $detail = netsh wlan show profile name="$pn" key=clear 2>&1 | Out-String
        $keyContent = ($detail | Select-String "Key Content").ToString().Split(":")[-1].Trim() -replace "^\s+", ""
        if ($keyContent -and $keyContent -ne "") {
            w "[PASS] WiFi: $pn -> Password: $keyContent"
        }
    }
} else {
    w "[INFO] No WiFi profiles or WLAN service not running"
}
w ""

# ===========================================
# STEP 18 - LOCAL USERS AND GROUPS
# ===========================================
w "[*] STEP 18 - LOCAL ADMINISTRATORS"
w ("-" * 60)

try {
    $localAdmins = net localgroup Administrators 2>&1
    $localAdmins | ForEach-Object { w "  $_" }
} catch {
    w "[INFO] Could not enumerate local admins"
}
w ""

# ===========================================
# STEP 19 - NETWORK INFORMATION
# ===========================================
w "[*] STEP 19 - NETWORK CONNECTIONS"
w ("-" * 60)

$listening = netstat -ano 2>&1 | Select-String "LISTENING"
$nonStandard = $listening | Where-Object {
    $_ -notmatch ":135 " -and $_ -notmatch ":445 " -and $_ -notmatch ":139 " -and
    $_ -notmatch ":49[0-9]{3} " -and $_ -notmatch "127\.0\.0\.1" -and
    $_ -notmatch "\[::1\]"
}

if ($nonStandard) {
    w "[INFO] Non-standard listening ports:"
    $nonStandard | Select-Object -First 20 | ForEach-Object { w "  $($_.ToString().Trim())" }
}
w ""

# --- DONE ---
w "============================================"
w " PRIVESC SCAN COMPLETE - $(Get-Date)"
w "============================================"
w ""
w " KEY WINS TO LOOK FOR:"
w "  [PASS] Dangerous privileges    -> Potato/token attacks"
w "  [PASS] AlwaysInstallElevated   -> MSI installer as SYSTEM"
w "  [PASS] Unquoted + writable     -> Binary planting"
w "  [PASS] Writable service binary -> Replace binary, restart svc"
w "  [PASS] Writable SYSTEM task    -> Replace binary, wait for trigger"
w "  [PASS] Stored credentials      -> Reuse for lateral movement"
w "  [PASS] AutoLogon password      -> Cleartext creds in registry"
w "  [PASS] PS history with secrets -> Credential harvest"
w "  [PASS] Writable PATH dirs      -> DLL hijack"
w "  [PASS] No EDR                  -> Easier exploitation"
w "  [PASS] Defender exclusions     -> Drop payloads in excluded paths"
w "  [PASS] WiFi passwords          -> Network access / password reuse"
w "============================================"

$o | Out-File -FilePath $outfile -Encoding UTF8
Write-Host "[+] Saved to $outfile"