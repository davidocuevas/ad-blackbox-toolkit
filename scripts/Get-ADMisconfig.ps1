# AD Misconfiguration Scanner - Commonly Overlooked Findings
# Pure ADSI, no imports, works as a normal domain user over VPN
# Output: screen + C:\Users\Public\ad-misc-out.txt

$outfile = "C:\Users\Public\ad-misc-out.txt"
$o = ""
function w($s) { $global:o += $s + "`r`n"; Write-Host $s }

w "============================================"
w " AD MISCONFIGURATION SCANNER - $(Get-Date)"
w " Host: $env:COMPUTERNAME | User: $env:USERNAME | Domain: $env:USERDOMAIN"
w "============================================"
w ""

$rootDSE = [ADSI]"LDAP://RootDSE"
$configDN = $rootDSE.configurationNamingContext
$defaultNC = $rootDSE.defaultNamingContext
w "[*] Domain DN: $defaultNC"
w "[*] Config DN: $configDN"
w ""

# ===========================================
# STEP 1 - LAPS PASSWORD READBACK
# ===========================================
w "[*] STEP 1 - LAPS PASSWORD READBACK"
w ("-" * 60)
w "Checking if you can read local admin passwords from computer objects..."
w "(ms-Mcs-AdmPwd for legacy LAPS, msLAPS-Password for Windows LAPS)"
w ""

$lapsSearcher = New-Object DirectoryServices.DirectorySearcher
$lapsSearcher.SearchRoot = [ADSI]"LDAP://$defaultNC"
$lapsSearcher.PageSize = 1000

# Check for Legacy LAPS
$lapsSearcher.Filter = "(ms-Mcs-AdmPwd=*)"
$lapsSearcher.PropertiesToLoad.AddRange(@("name","ms-Mcs-AdmPwd","ms-Mcs-AdmPwdExpirationTime"))
$lapsResults = $lapsSearcher.FindAll()

$lapsFindings = @()
foreach ($r in $lapsResults) {
    $cname = $r.Properties["name"]
    $cpwd  = $r.Properties["ms-mcs-admpwd"]
    if ($cpwd) {
        $lapsFindings += "  $cname : $cpwd"
    }
}

# Check for Windows LAPS (new)
$wlapsSearcher = New-Object DirectoryServices.DirectorySearcher
$wlapsSearcher.SearchRoot = [ADSI]"LDAP://$defaultNC"
$wlapsSearcher.PageSize = 1000
$wlapsSearcher.Filter = "(msLAPS-Password=*)"
$wlapsSearcher.PropertiesToLoad.AddRange(@("name","msLAPS-Password"))
$wlapsResults = $wlapsSearcher.FindAll()

foreach ($r in $wlapsResults) {
    $cname = $r.Properties["name"]
    $cpwd  = $r.Properties["mslaps-password"]
    if ($cpwd) {
        $lapsFindings += "  $cname : $cpwd (Windows LAPS)"
    }
}

# Also check for encrypted Windows LAPS
$wlapsEncSearcher = New-Object DirectoryServices.DirectorySearcher
$wlapsEncSearcher.SearchRoot = [ADSI]"LDAP://$defaultNC"
$wlapsEncSearcher.PageSize = 1000
$wlapsEncSearcher.Filter = "(msLAPS-EncryptedPassword=*)"
$wlapsEncSearcher.PropertiesToLoad.AddRange(@("name","msLAPS-EncryptedPassword"))
$wlapsEncResults = $wlapsEncSearcher.FindAll()

foreach ($r in $wlapsEncResults) {
    $cname = $r.Properties["name"]
    $cpwd  = $r.Properties["mslaps-encryptedpassword"]
    if ($cpwd) {
        $lapsFindings += "  $cname : [ENCRYPTED BLOB READABLE] (Windows LAPS encrypted)"
    }
}

if ($lapsFindings.Count -gt 0) {
    w "[PASS] LAPS passwords readable by $env:USERNAME!!"
    $lapsFindings | ForEach-Object { w $_ }
} else {
    w "[INFO] Step 1 - No LAPS passwords readable (either not deployed or ACLs are correct)"
}
w ""

# ===========================================
# STEP 2 - gMSA PASSWORD READBACK
# ===========================================
w "[*] STEP 2 - gMSA (Group Managed Service Account) PASSWORDS"
w ("-" * 60)
w "Checking if you can read msDS-ManagedPassword on gMSA accounts..."
w ""

$gmsaSearcher = New-Object DirectoryServices.DirectorySearcher
$gmsaSearcher.SearchRoot = [ADSI]"LDAP://$defaultNC"
$gmsaSearcher.Filter = "(objectClass=msDS-GroupManagedServiceAccount)"
$gmsaSearcher.PageSize = 1000
$gmsaSearcher.PropertiesToLoad.AddRange(@("name","samaccountname","msDS-ManagedPassword","msDS-GroupMSAMembership","serviceprincipalname","memberof"))
$gmsaResults = $gmsaSearcher.FindAll()

if ($gmsaResults.Count -gt 0) {
    w "[INFO] Found $($gmsaResults.Count) gMSA account(s):"
    foreach ($g in $gmsaResults) {
        $gname = $g.Properties["samaccountname"]
        $gpwd  = $g.Properties["msds-managedpassword"]
        $gspns = $g.Properties["serviceprincipalname"]
        $gmem  = $g.Properties["memberof"]

        w ""
        w "  Account: $gname"
        if ($gspns) { w "  SPNs   : $($gspns -join ', ')" }
        if ($gmem)  { w "  MemberOf: $($gmem -join ', ')" }

        if ($gpwd) {
            w "  [PASS] msDS-ManagedPassword IS READABLE - you can extract the hash!"
        } else {
            w "  [FAIL] msDS-ManagedPassword not readable (ACL is correct)"
        }
    }
} else {
    w "[INFO] Step 2 - No gMSA accounts found in domain"
}
w ""

# ===========================================
# STEP 3 - PASSWORDS IN AD ATTRIBUTES
# ===========================================
w "[*] STEP 3 - PASSWORDS IN AD OBJECT DESCRIPTIONS / INFO FIELDS"
w ("-" * 60)
w "Searching user and computer descriptions for password-like strings..."
w ""

$pwdKeywords = @("pass","pwd","cred","secret","password","passwd","p@ss","admin","login")
$pwdRegex = ($pwdKeywords | ForEach-Object { [regex]::Escape($_) }) -join "|"

$pwdFindings = @()

# Search users
$userPwdSearcher = New-Object DirectoryServices.DirectorySearcher
$userPwdSearcher.SearchRoot = [ADSI]"LDAP://$defaultNC"
$userPwdSearcher.Filter = "(&(objectCategory=user)(|(description=*pass*)(description=*pwd*)(description=*cred*)(description=*secret*)(info=*pass*)(info=*pwd*)(comment=*pass*)(comment=*pwd*)))"
$userPwdSearcher.PageSize = 1000
$userPwdSearcher.PropertiesToLoad.AddRange(@("samaccountname","description","info","comment","distinguishedname"))
$userPwdResults = $userPwdSearcher.FindAll()

foreach ($u in $userPwdResults) {
    $uname = $u.Properties["samaccountname"]
    $udesc = $u.Properties["description"]
    $uinfo = $u.Properties["info"]
    $ucomm = $u.Properties["comment"]
    $entry = "  [USER] $uname"
    if ($udesc) { $entry += " | Description: $udesc" }
    if ($uinfo) { $entry += " | Info: $uinfo" }
    if ($ucomm) { $entry += " | Comment: $ucomm" }
    $pwdFindings += $entry
}

# Search computers
$compPwdSearcher = New-Object DirectoryServices.DirectorySearcher
$compPwdSearcher.SearchRoot = [ADSI]"LDAP://$defaultNC"
$compPwdSearcher.Filter = "(&(objectCategory=computer)(|(description=*pass*)(description=*pwd*)(description=*cred*)(description=*secret*)))"
$compPwdSearcher.PageSize = 1000
$compPwdSearcher.PropertiesToLoad.AddRange(@("name","description"))
$compPwdResults = $compPwdSearcher.FindAll()

foreach ($c in $compPwdResults) {
    $cname = $c.Properties["name"]
    $cdesc = $c.Properties["description"]
    $pwdFindings += "  [COMP] $cname | Description: $cdesc"
}

# Search Groups too
$grpPwdSearcher = New-Object DirectoryServices.DirectorySearcher
$grpPwdSearcher.SearchRoot = [ADSI]"LDAP://$defaultNC"
$grpPwdSearcher.Filter = "(&(objectCategory=group)(|(description=*pass*)(description=*pwd*)(description=*cred*)(description=*secret*)))"
$grpPwdSearcher.PageSize = 1000
$grpPwdSearcher.PropertiesToLoad.AddRange(@("name","description"))
$grpPwdResults = $grpPwdSearcher.FindAll()

foreach ($g in $grpPwdResults) {
    $gname = $g.Properties["name"]
    $gdesc = $g.Properties["description"]
    $pwdFindings += "  [GROUP] $gname | Description: $gdesc"
}

if ($pwdFindings.Count -gt 0) {
    w "[PASS] Found $($pwdFindings.Count) objects with password-like strings:"
    $pwdFindings | ForEach-Object { w $_ }
} else {
    w "[INFO] Step 3 - No obvious passwords in description/info/comment fields"
}
w ""

# ===========================================
# STEP 4 - GPO PERMISSIONS
# ===========================================
w "[*] STEP 4 - GPO PERMISSIONS (Low-Priv Writable GPOs)"
w ("-" * 60)
w "Checking if low-priv users can modify any Group Policy Objects..."
w ""

$gpoSearcher = New-Object DirectoryServices.DirectorySearcher
$gpoSearcher.SearchRoot = [ADSI]"LDAP://CN=Policies,CN=System,$defaultNC"
$gpoSearcher.Filter = "(objectClass=groupPolicyContainer)"
$gpoSearcher.PageSize = 1000
$gpoSearcher.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl
$gpoSearcher.PropertiesToLoad.AddRange(@("displayname","name","gpcfilesyspath","ntsecuritydescriptor"))
$gpoResults = $gpoSearcher.FindAll()

$gpoFindings = @()
foreach ($gpo in $gpoResults) {
    $gpoName = $gpo.Properties["displayname"]
    $gpoGUID = $gpo.Properties["name"]
    $gpoPath = $gpo.Properties["gpcfilesyspath"]

    try {
        $gpoDE = $gpo.GetDirectoryEntry()
        $acl = $gpoDE.ObjectSecurity

        foreach ($ace in $acl.Access) {
            $identity = $ace.IdentityReference.Value
            $isLowPriv = ($identity -match "Domain Users" -or
                          $identity -match "Authenticated Users" -or
                          $identity -match "Everyone" -or
                          $identity -match "Domain Computers")
            $canModify = ($ace.ActiveDirectoryRights -match "GenericAll" -or
                          $ace.ActiveDirectoryRights -match "GenericWrite" -or
                          $ace.ActiveDirectoryRights -match "WriteDacl" -or
                          $ace.ActiveDirectoryRights -match "WriteOwner" -or
                          $ace.ActiveDirectoryRights -match "WriteProperty")

            if ($isLowPriv -and $canModify -and $ace.AccessControlType -eq "Allow") {
                $gpoFindings += "  [GPO] $gpoName ($gpoGUID)"
                $gpoFindings += "        $identity has $($ace.ActiveDirectoryRights)"
                $gpoFindings += "        SYSVOL: $gpoPath"
            }
        }
    } catch {}
}

if ($gpoFindings.Count -gt 0) {
    w "[PASS] Writable GPOs found!"
    $gpoFindings | Sort-Object -Unique | ForEach-Object { w $_ }
} else {
    w "[INFO] Step 4 - No GPOs writable by low-priv users"
}
w ""

# ===========================================
# STEP 5 - SHADOW CREDENTIALS (msDS-KeyCredentialLink)
# ===========================================
w "[*] STEP 5 - SHADOW CREDENTIALS (msDS-KeyCredentialLink Write Access)"
w ("-" * 60)
w "Checking if low-priv users can write msDS-KeyCredentialLink on high-value targets..."
w ""

# Check DAs and DCs for writable KeyCredentialLink
$shadowFindings = @()

# Check Domain Admins
$daSearcher2 = [adsisearcher]"(&(objectCategory=user)(memberOf=CN=Domain Admins,CN=Users,$defaultNC))"
$daSearcher2.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl
$daSearcher2.PropertiesToLoad.AddRange(@("samaccountname","ntsecuritydescriptor"))
$daResults2 = $daSearcher2.FindAll()

# KeyCredentialLink write GUID: 5b47d60f-6090-40b2-9f37-2a4de88f3063
$keyCredGUID = "5b47d60f-6090-40b2-9f37-2a4de88f3063"

foreach ($da in $daResults2) {
    try {
        $daDE = $da.GetDirectoryEntry()
        $acl = $daDE.ObjectSecurity
        $daName = $da.Properties["samaccountname"]

        foreach ($ace in $acl.Access) {
            $identity = $ace.IdentityReference.Value
            $isLowPriv = ($identity -match "Domain Users" -or
                          $identity -match "Authenticated Users" -or
                          $identity -match "Everyone")

            $canShadow = ($ace.ActiveDirectoryRights -match "GenericAll" -or
                          $ace.ActiveDirectoryRights -match "GenericWrite" -or
                          ($ace.ActiveDirectoryRights -match "WriteProperty" -and
                           ($ace.ObjectType -eq $keyCredGUID -or $ace.ObjectType -eq [guid]::Empty)))

            if ($isLowPriv -and $canShadow -and $ace.AccessControlType -eq "Allow") {
                $shadowFindings += "  [USER] $daName - $identity can write KeyCredentialLink ($($ace.ActiveDirectoryRights))"
            }
        }
    } catch {}
}

# Check computer objects (DCs specifically)
$dcSearcher2 = [adsisearcher]"(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))"
$dcSearcher2.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl
$dcSearcher2.PropertiesToLoad.AddRange(@("name","ntsecuritydescriptor"))
$dcResults2 = $dcSearcher2.FindAll()

foreach ($dc in $dcResults2) {
    try {
        $dcDE = $dc.GetDirectoryEntry()
        $acl = $dcDE.ObjectSecurity
        $dcName = $dc.Properties["name"]

        foreach ($ace in $acl.Access) {
            $identity = $ace.IdentityReference.Value
            $isLowPriv = ($identity -match "Domain Users" -or
                          $identity -match "Authenticated Users" -or
                          $identity -match "Everyone")

            $canShadow = ($ace.ActiveDirectoryRights -match "GenericAll" -or
                          $ace.ActiveDirectoryRights -match "GenericWrite" -or
                          ($ace.ActiveDirectoryRights -match "WriteProperty" -and
                           ($ace.ObjectType -eq $keyCredGUID -or $ace.ObjectType -eq [guid]::Empty)))

            if ($isLowPriv -and $canShadow -and $ace.AccessControlType -eq "Allow") {
                $shadowFindings += "  [DC] $dcName - $identity can write KeyCredentialLink ($($ace.ActiveDirectoryRights))"
            }
        }
    } catch {}
}

if ($shadowFindings.Count -gt 0) {
    w "[PASS] Shadow Credential targets found!"
    $shadowFindings | ForEach-Object { w $_ }
} else {
    w "[INFO] Step 5 - No low-priv KeyCredentialLink write access on high-value targets"
}
w ""

# ===========================================
# STEP 6 - AD OBJECT OWNERSHIP
# ===========================================
w "[*] STEP 6 - AD OBJECT OWNERSHIP BY LOW-PRIV USERS"
w ("-" * 60)
w "Checking if low-priv users/groups own high-value objects..."
w ""

$ownerFindings = @()

# Check ownership on high-value groups
$hvGroups = @("Domain Admins","Enterprise Admins","Administrators","Account Operators","Backup Operators","DnsAdmins","Schema Admins")
foreach ($grp in $hvGroups) {
    try {
        $grpSearcher = [adsisearcher]"(&(objectCategory=group)(cn=$grp))"
        $grpSearcher.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Owner
        $grpResult = $grpSearcher.FindOne()
        if ($grpResult) {
            $grpDE = $grpResult.GetDirectoryEntry()
            $owner = $grpDE.ObjectSecurity.Owner
            # Flag if owner is NOT a typical admin group
            if ($owner -notmatch "Domain Admins" -and $owner -notmatch "Enterprise Admins" -and
                $owner -notmatch "Administrators" -and $owner -notmatch "BUILTIN" -and
                $owner -notmatch "S-1-5-32" -and $owner -notmatch "BA$" -and $owner -notmatch "DA$" -and
                $owner -notmatch "EA$") {
                $ownerFindings += "  [GROUP] $grp - Owned by: $owner"
            }
        }
    } catch {}
}

# Check ownership on DCs
foreach ($dc in $dcResults2) {
    try {
        $dcDE = $dc.GetDirectoryEntry()
        $owner = $dcDE.ObjectSecurity.Owner
        $dcName = $dc.Properties["name"]
        if ($owner -notmatch "Domain Admins" -and $owner -notmatch "Enterprise Admins" -and
            $owner -notmatch "Administrators" -and $owner -notmatch "BUILTIN" -and
            $owner -notmatch "SYSTEM" -and $owner -notmatch "S-1-5-32") {
            $ownerFindings += "  [DC] $dcName - Owned by: $owner"
        }
    } catch {}
}

# Check ownership on GPOs
foreach ($gpo in $gpoResults) {
    try {
        $gpoDE = $gpo.GetDirectoryEntry()
        $owner = $gpoDE.ObjectSecurity.Owner
        $gpoName = $gpo.Properties["displayname"]
        if ($owner -notmatch "Domain Admins" -and $owner -notmatch "Enterprise Admins" -and
            $owner -notmatch "Administrators" -and $owner -notmatch "BUILTIN" -and
            $owner -notmatch "SYSTEM" -and $owner -notmatch "S-1-5-32" -and
            $owner -notmatch "Group Policy Creator") {
            $ownerFindings += "  [GPO] $gpoName - Owned by: $owner"
        }
    } catch {}
}

if ($ownerFindings.Count -gt 0) {
    w "[PASS] Non-standard ownership found on high-value objects!"
    $ownerFindings | ForEach-Object { w $_ }
} else {
    w "[INFO] Step 6 - All high-value objects have standard admin ownership"
}
w ""

# ===========================================
# STEP 7 - BONUS: STALE/DISABLED PRIVILEGED ACCOUNTS
# ===========================================
w "[*] STEP 7 - STALE PRIVILEGED ACCOUNTS"
w ("-" * 60)
w "Checking for privileged accounts that haven't logged in recently..."
w ""

$staleFindings = @()
$staleDays = 90
$staleDate = (Get-Date).AddDays(-$staleDays)
$staleFileTime = $staleDate.ToFileTime()

$privGroups = @(
    "CN=Domain Admins,CN=Users,$defaultNC",
    "CN=Enterprise Admins,CN=Users,$defaultNC",
    "CN=Administrators,CN=Builtin,$defaultNC"
)

foreach ($privGroup in $privGroups) {
    $privSearcher = [adsisearcher]"(&(objectCategory=user)(memberOf=$privGroup))"
    $privSearcher.PropertiesToLoad.AddRange(@("samaccountname","lastlogontimestamp","useraccountcontrol","pwdlastset"))
    $privSearcher.FindAll() | ForEach-Object {
        $pname = $_.Properties["samaccountname"]
        $plastlog = $_.Properties["lastlogontimestamp"]
        $puac = [int]$_.Properties["useraccountcontrol"][0]
        $ppwdset = $_.Properties["pwdlastset"]
        $disabled = ($puac -band 2) -ne 0

        $lastLogDate = "Never"
        if ($plastlog -and [long]$plastlog[0] -gt 0) {
            $lastLogDate = [datetime]::FromFileTime([long]$plastlog[0]).ToString("yyyy-MM-dd")
        }

        $pwdDate = "Unknown"
        if ($ppwdset -and [long]$ppwdset[0] -gt 0) {
            $pwdDate = [datetime]::FromFileTime([long]$ppwdset[0]).ToString("yyyy-MM-dd")
        }

        $flags = @()
        if ($disabled) { $flags += "DISABLED" }
        if ($plastlog -and [long]$plastlog[0] -lt $staleFileTime) { $flags += "STALE(>90d)" }
        if ($lastLogDate -eq "Never") { $flags += "NEVER-LOGGED-IN" }
        if ($puac -band 65536) { $flags += "PWD-NEVER-EXPIRES" }
        if ($puac -band 4194304) { $flags += "NO-PREAUTH(ASREP!)" }

        if ($flags.Count -gt 0) {
            $staleFindings += "  $pname | LastLogin: $lastLogDate | PwdSet: $pwdDate | $($flags -join ', ')"
        }
    }
}

if ($staleFindings.Count -gt 0) {
    w "[PASS] Stale/misconfigured privileged accounts:"
    $staleFindings | Sort-Object -Unique | ForEach-Object { w $_ }
} else {
    w "[INFO] Step 7 - All privileged accounts look active and current"
}
w ""

# ===========================================
# STEP 8 - ADMINCOUNT=1 NON-PRIVILEGED USERS
# ===========================================
w "[*] STEP 8 - ORPHANED ADMINCOUNT USERS"
w ("-" * 60)
w "Checking for users with adminCount=1 who are NOT in privileged groups..."
w "(Indicates they WERE privileged - may have residual permissions)"
w ""

$adminCountSearcher = New-Object DirectoryServices.DirectorySearcher
$adminCountSearcher.SearchRoot = [ADSI]"LDAP://$defaultNC"
$adminCountSearcher.Filter = "(&(objectCategory=user)(adminCount=1))"
$adminCountSearcher.PageSize = 1000
$adminCountSearcher.PropertiesToLoad.AddRange(@("samaccountname","memberof","lastlogontimestamp","useraccountcontrol"))
$adminCountResults = $adminCountSearcher.FindAll()

$orphanFindings = @()
foreach ($ac in $adminCountResults) {
    $acName = $ac.Properties["samaccountname"]
    $acGroups = @($ac.Properties["memberof"])
    $acUAC = [int]$ac.Properties["useraccountcontrol"][0]

    $isPriv = $false
    foreach ($g in $acGroups) {
        if ($g -match "Domain Admins|Enterprise Admins|Schema Admins|Administrators|Account Operators|Backup Operators|Server Operators") {
            $isPriv = $true
            break
        }
    }

    if (-not $isPriv) {
        $disabled = ($acUAC -band 2) -ne 0
        $status = if ($disabled) { "DISABLED" } else { "ENABLED" }
        $orphanFindings += "  $acName [$status] - adminCount=1 but NOT in any privileged group"
    }
}

if ($orphanFindings.Count -gt 0) {
    w "[PASS] $($orphanFindings.Count) orphaned adminCount users (residual permissions likely):"
    $orphanFindings | ForEach-Object { w $_ }
} else {
    w "[INFO] Step 8 - No orphaned adminCount users found"
}
w ""

# --- DONE ---
w "============================================"
w " SCAN COMPLETE - $(Get-Date)"
w "============================================"
w ""
w " Review all [PASS] findings above."
w " LAPS readable      = instant local admin on those machines"
w " gMSA readable      = service account compromise"
w " Passwords in attrs  = credential harvest"
w " Writable GPOs       = code execution on linked OUs"
w " Shadow Credentials  = impersonate targets via PKINIT"
w " Bad ownership       = implicit full control on objects"
w " Stale priv accounts = easier targets for password attacks"
w " Orphaned adminCount = residual permissions from old roles"
w "============================================"

$o | Out-File -FilePath $outfile -Encoding UTF8
Write-Host "[+] Saved to $outfile"