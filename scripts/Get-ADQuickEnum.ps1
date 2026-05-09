# CLM-Compatible Enumeration Script
# Works under PowerShell Constrained Language Mode
# Output saved to C:\Users\Public\enum-out.txt
$outfile = "C:\Users\Public\enum-out.txt"
$o = ""

function w($s) { $global:o += $s + "`r`n" }

w "============================================================"
w " CLM ENUM - $(Get-Date)"
w "============================================================"

w "`n[*] SYSTEM"
w ("-" * 60)
w "Hostname     : $env:COMPUTERNAME"
w "Domain       : $env:USERDOMAIN"
w "User         : $env:USERNAME"
w "Logon Server : $env:LOGONSERVER"
w "OS           : $([System.Environment]::OSVersion.VersionString)"
w "Arch         : $env:PROCESSOR_ARCHITECTURE"
w "PS Version   : $($PSVersionTable.PSVersion)"
w "Lang Mode    : $($ExecutionContext.SessionState.LanguageMode)"
w "Path         : $env:PATH"

w "`n[*] CURRENT USER IDENTITY"
w ("-" * 60)
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
w "Identity     : $($id.Name)"
w "Auth Type    : $($id.AuthenticationType)"
w (whoami /priv | Out-String)
w (whoami /groups | Out-String)

w "`n[*] LOCAL USERS AND GROUPS"
w ("-" * 60)
w (net user | Out-String)
w (net localgroup administrators | Out-String)
w (net localgroup | Out-String)

w "`n[*] DOMAIN ENUMERATION"
w ("-" * 60)
w (nltest /domain_trusts 2>&1 | Out-String)
w (nltest /dclist:$env:USERDOMAIN 2>&1 | Out-String)
w (net user /domain 2>&1 | Out-String)
w (net group "Domain Admins" /domain 2>&1 | Out-String)
w (net group "Enterprise Admins" /domain 2>&1 | Out-String)
w (net view /domain 2>&1 | Out-String)
w (gpresult /r 2>&1 | Out-String)

w "`n[*] AD COMPUTERS - ALL"
w ("-" * 60)
$searcher = [adsisearcher]"(objectCategory=computer)"
$searcher.PageSize = 1000
$searcher.FindAll() | ForEach-Object {
    $name = $_.Properties["name"]
    $os = $_.Properties["operatingSystem"]
    $osv = $_.Properties["operatingSystemVersion"]
    $dns = $_.Properties["dnshostname"]
    $desc = $_.Properties["description"]
    w "$name | $os | $osv | $dns | $desc"
}

w "`n[*] AD COMPUTERS - WORKSTATIONS ONLY"
w ("-" * 60)
$wsearcher = [adsisearcher]"(&(objectCategory=computer)(!(operatingSystem=*server*)))"
$wsearcher.PageSize = 1000
$wsearcher.FindAll() | ForEach-Object {
    $name = $_.Properties["name"]
    $os = $_.Properties["operatingSystem"]
    $dns = $_.Properties["dnshostname"]
    w "$name | $os | $dns"
}

w "`n[*] AD COMPUTERS - SERVERS ONLY"
w ("-" * 60)
$ssearcher = [adsisearcher]"(&(objectCategory=computer)(operatingSystem=*server*))"
$ssearcher.PageSize = 1000
$ssearcher.FindAll() | ForEach-Object {
    $name = $_.Properties["name"]
    $os = $_.Properties["operatingSystem"]
    $dns = $_.Properties["dnshostname"]
    w "$name | $os | $dns"
}

w "`n[*] NETWORK"
w ("-" * 60)
w (ipconfig /all | Out-String)
w (route print | Out-String)
w (arp -a | Out-String)
w (netstat -ano | Out-String)
w (net share | Out-String)
w (net use | Out-String)
w (net view 2>&1 | Out-String)
w (ipconfig /displaydns | Out-String)
w (Get-Content "$env:windir\System32\drivers\etc\hosts" | Out-String)
w (netsh advfirewall show allprofiles | Out-String)

w "`n[*] PROCESSES"
w ("-" * 60)
w (Get-Process | Select-Object Name,Id,CPU,Path | Sort-Object Name | Out-String)

w "`n[*] SERVICES"
w ("-" * 60)
w (Get-Service | Select-Object Name,DisplayName,Status | Sort-Object Status | Out-String)

w "`n[*] SCHEDULED TASKS"
w ("-" * 60)
w (schtasks /query /FO LIST /v 2>&1 | Out-String)

w "`n[*] INSTALLED SOFTWARE (registry)"
w ("-" * 60)
$paths = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
)
$paths | ForEach-Object {
    Get-ItemProperty $_ -EA SilentlyContinue |
    Select-Object DisplayName,DisplayVersion,Publisher |
    Where-Object { $_.DisplayName } |
    ForEach-Object { w "$($_.DisplayName) | $($_.DisplayVersion) | $($_.Publisher)" }
}

w "`n[*] PATCHES"
w ("-" * 60)
w (Get-HotFix | Select-Object HotFixID,InstalledOn | Sort-Object InstalledOn | Out-String)

w "`n[*] AUTOLOGON REGISTRY"
w ("-" * 60)
w (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" | Select-Object AutoAdminLogon,DefaultUsername,DefaultPassword,DefaultDomainName | Out-String)

w "`n[*] ALWAYSINSTALLELEVATED"
w ("-" * 60)
$aie1 = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer" -Name AlwaysInstallElevated -EA SilentlyContinue
$aie2 = Get-ItemProperty "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer" -Name AlwaysInstallElevated -EA SilentlyContinue
if ($aie1.AlwaysInstallElevated -eq 1 -or $aie2.AlwaysInstallElevated -eq 1) {
    w "*** AlwaysInstallElevated ENABLED - PRIVESC POSSIBLE ***"
} else { w "Not set" }

w "`n[*] STORED CREDENTIALS"
w ("-" * 60)
w (cmdkey /list | Out-String)

w "`n[*] UNQUOTED SERVICE PATHS"
w ("-" * 60)
Get-WmiObject Win32_Service -EA SilentlyContinue |
Where-Object { $_.PathName -notmatch '^"' -and $_.PathName -match " " -and $_.PathName -notmatch "^C:\\Windows" } |
ForEach-Object { w "UNQUOTED: $($_.Name) | $($_.PathName) | $($_.StartMode)" }

w "`n[*] MAPPED DRIVES"
w ("-" * 60)
w (Get-PSDrive -PSProvider FileSystem | Out-String)

w "`n[*] POWERSHELL HISTORY"
w ("-" * 60)
$histpath = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
if (Test-Path $histpath) { w (Get-Content $histpath | Out-String) }
else { w "No history file found" }

w "`n[*] INTERESTING FILES"
w ("-" * 60)
$exts = "*.txt","*.xml","*.ini","*.config","*.ps1","*.bat","*.cmd","*.rdp","*.kdbx","*.ppk","*.pem","*.key"
Get-ChildItem "C:\Users\" -Recurse -Include $exts -EA SilentlyContinue | ForEach-Object { w $_.FullName }

w "`n[*] APPLOCKER POLICY"
w ("-" * 60)
w (Get-AppLockerPolicy -Effective 2>&1 | Out-String)

w "`n[*] DEFENDER STATUS"
w ("-" * 60)
w (Get-MpComputerStatus 2>&1 | Out-String)
w (Get-MpPreference 2>&1 | Select-Object ExclusionPath,ExclusionProcess | Out-String)

w "`n[*] RECENT FILES"
w ("-" * 60)
w (Get-ChildItem "C:\Users\$env:USERNAME\AppData\Roaming\Microsoft\Windows\Recent" -EA SilentlyContinue | Select-Object Name | Out-String)

w "`n============================================================"
w " COMPLETE - $(Get-Date)"
w "============================================================"

$o | Out-File -FilePath $outfile -Encoding UTF8
Write-Host "[+] Done. Output at $outfile"