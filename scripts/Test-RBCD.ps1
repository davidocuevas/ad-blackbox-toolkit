# RBCD (Resource Based Constrained Delegation) Attack Surface Tester
# Checks only the conditions needed for RBCD abuse
# Output: screen + C:\Users\Public\rbcd-out.txt

$outfile = "C:\Users\Public\rbcd-out.txt"
$o = ""
function w($s) { $global:o += $s + "`r`n"; Write-Host $s }

w "============================================"
w " RBCD ATTACK SURFACE CHECK - $(Get-Date)"
w " Host: $env:COMPUTERNAME | User: $env:USERNAME | Domain: $env:USERDOMAIN"
w "============================================"
w ""

# --- STEP 1: Language Mode ---
$lm = $ExecutionContext.SessionState.LanguageMode
if ($lm -eq "FullLanguage") {
    w "[PASS] Step 1 - FullLanguage mode (all checks will work)"
} else {
    w "[WARN] Step 1 - $lm mode (ADSI queries may be blocked)"
}

# --- STEP 2: Impersonation Privileges ---
# SeImpersonate/SeAssignPrimaryToken let you act as SYSTEM -> use machine account identity
$privs = whoami /priv 2>&1 | Out-String
$found = @()
@("SeImpersonatePrivilege","SeAssignPrimaryTokenPrivilege") | ForEach-Object {
    if ($privs -match $_) { $found += $_ }
}
if ($found.Count -gt 0) {
    w "[PASS] Step 2 - Impersonation privileges: $($found -join ', ')"
} else {
    w "[FAIL] Step 2 - No impersonation privileges (cannot abuse machine account via potato)"
}

# --- STEP 3: Machine Account Quota ---
# MAQ > 0 means any domain user can add a fake machine account for RBCD
$domSearcher = [adsisearcher]"(objectClass=domain)"
$domResult = $domSearcher.FindOne()
if ($domResult) {
    $quota = $domResult.Properties["ms-ds-machineaccountquota"]
    if ($quota -gt 0) {
        w "[PASS] Step 3 - MachineAccountQuota = $quota (can create fake machine account)"
    } else {
        w "[FAIL] Step 3 - MachineAccountQuota = 0 (need existing machine account you control)"
    }
} else {
    w "[ERR]  Step 3 - Could not query domain object"
}

# --- STEP 4: RBCD Already Set on Current Machine ---
# Check if msDS-AllowedToActOnBehalfOfOtherIdentity is already configured
$compSearcher = [adsisearcher]"(&(objectCategory=computer)(cn=$env:COMPUTERNAME))"
$compResult = $compSearcher.FindOne()
if ($compResult) {
    $rbcd = $compResult.Properties["msds-allowedtoactonbehalfofotheridentity"]
    if ($rbcd) {
        w "[PASS] Step 4 - RBCD is ALREADY SET on $env:COMPUTERNAME (someone configured it)"
    } else {
        w "[INFO] Step 4 - RBCD not currently set on $env:COMPUTERNAME"
    }
} else {
    w "[ERR]  Step 4 - Could not find $env:COMPUTERNAME in AD"
}

# --- STEP 5: Write Permissions on Machine Object ---
# GenericWrite or GenericAll on the computer object = can set the RBCD attribute
if ($compResult) {
    $dn = $compResult.Properties["distinguishedname"]
    $acl = dsacls "AD:\$dn" 2>&1 | Out-String
    $hasWrite = $false
    if ($acl -match "$env:USERDOMAIN\\$env:USERNAME" -and ($acl -match "FULL CONTROL" -or $acl -match "WRITE" -or $acl -match "GenericAll" -or $acl -match "GenericWrite")) {
        $hasWrite = $true
    }
    if ($hasWrite) {
        w "[PASS] Step 5 - You have WRITE access on $env:COMPUTERNAME AD object (can set RBCD)"
    } else {
        w "[FAIL] Step 5 - No direct write access detected (check ACLs manually for nested permissions)"
    }
} else {
    w "[ERR]  Step 5 - Skipped (no computer object)"
}

# --- STEP 6: Scan Domain for Machines with RBCD Set ---
# Find any computer in the domain that already has RBCD configured
$allComps = [adsisearcher]"(objectCategory=computer)"
$allComps.PageSize = 1000
$allComps.PropertiesToLoad.AddRange(@("name","msds-allowedtoactonbehalfofotheridentity"))
$rbcdHosts = @()
$allComps.FindAll() | ForEach-Object {
    if ($_.Properties["msds-allowedtoactonbehalfofotheridentity"]) {
        $rbcdHosts += "$($_.Properties['name'])"
    }
}
if ($rbcdHosts.Count -gt 0) {
    w "[PASS] Step 6 - $($rbcdHosts.Count) machine(s) with RBCD already set: $($rbcdHosts -join ', ')"
} else {
    w "[INFO] Step 6 - No machines in domain have RBCD configured"
}

# --- STEP 7: Domain Controllers (Targets) ---
# DCs are the high-value RBCD targets
$dcSearcher = [adsisearcher]"(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))"
$dcSearcher.PageSize = 1000
$dcs = @()
$dcSearcher.FindAll() | ForEach-Object { $dcs += "$($_.Properties['name'])" }
if ($dcs.Count -gt 0) {
    w "[INFO] Step 7 - Domain Controllers (high-value targets): $($dcs -join ', ')"
} else {
    w "[ERR]  Step 7 - Could not enumerate DCs"
}

# --- VERDICT ---
w ""
w "============================================"
w " RBCD ATTACK REQUIREMENTS"
w "============================================"
w " 1. Machine account you control  -> Step 3 (MAQ) or Step 2 (impersonate existing)"
w " 2. Write access on target       -> Step 5 (GenericWrite/GenericAll)"
w " 3. Normal domain user TGT       -> You have this if you're authenticated"
w "============================================"
w " DONE - $(Get-Date)"
w "============================================"

$o | Out-File -FilePath $outfile -Encoding UTF8
Write-Host "[+] Saved to $outfile"