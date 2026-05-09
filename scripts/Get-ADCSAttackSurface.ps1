# AD CS (Active Directory Certificate Services) Attack Surface Tester
# Checks for ESC1-ESC8 misconfigurations using ADSI (no tools needed)
# Works as a normal domain user over VPN
# Output: screen + C:\Users\Public\adcs-out.txt

$outfile = "C:\Users\Public\adcs-out.txt"
$o = ""
function w($s) { $global:o += $s + "`r`n"; Write-Host $s }

w "============================================"
w " ADCS ATTACK SURFACE CHECK - $(Get-Date)"
w " Host: $env:COMPUTERNAME | User: $env:USERNAME | Domain: $env:USERDOMAIN"
w "============================================"
w ""

# Get config naming context
$rootDSE = [ADSI]"LDAP://RootDSE"
$configDN = $rootDSE.configurationNamingContext
$defaultNC = $rootDSE.defaultNamingContext
w "[*] Config DN : $configDN"
w "[*] Domain DN : $defaultNC"
w ""

# ===========================================
# STEP 1 - FIND CERTIFICATE AUTHORITIES
# ===========================================
w "[*] STEP 1 - CERTIFICATE AUTHORITIES (Enrollment Services)"
w ("-" * 60)

$caSearcher = New-Object DirectoryServices.DirectorySearcher
$caSearcher.SearchRoot = [ADSI]"LDAP://CN=Enrollment Services,CN=Public Key Services,CN=Services,$configDN"
$caSearcher.Filter = "(objectClass=pKIEnrollmentService)"
$caSearcher.PropertiesToLoad.AddRange(@("name","dnshostname","certificateTemplates","displayName","dNSHostName"))
$cas = $caSearcher.FindAll()

if ($cas.Count -gt 0) {
    w "[PASS] Step 1 - Found $($cas.Count) Certificate Authority(s):"
    foreach ($ca in $cas) {
        $caName = $ca.Properties["name"]
        $caHost = $ca.Properties["dnshostname"]
        $caTemplates = $ca.Properties["certificatetemplates"]
        w "  CA: $caName on $caHost ($($caTemplates.Count) templates enrolled)"
    }
} else {
    w "[FAIL] Step 1 - No Certificate Authorities found (ADCS not deployed - no point continuing)"
    $o | Out-File -FilePath $outfile -Encoding UTF8
    return
}
w ""

# ===========================================
# STEP 2 - ENUMERATE ALL CERTIFICATE TEMPLATES
# ===========================================
w "[*] STEP 2 - CERTIFICATE TEMPLATES"
w ("-" * 60)

$tplSearcher = New-Object DirectoryServices.DirectorySearcher
$tplSearcher.SearchRoot = [ADSI]"LDAP://CN=Certificate Templates,CN=Public Key Services,CN=Services,$configDN"
$tplSearcher.Filter = "(objectClass=pKICertificateTemplate)"
$tplSearcher.PageSize = 1000
$tplSearcher.PropertiesToLoad.AddRange(@(
    "name",
    "displayName",
    "msPKI-Certificate-Name-Flag",
    "msPKI-Enrollment-Flag",
    "msPKI-RA-Signature",
    "msPKI-Private-Key-Flag",
    "pKIExtendedKeyUsage",
    "msPKI-Certificate-Application-Policy",
    "nTSecurityDescriptor",
    "objectGUID"
))
$tplSearcher.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl
$templates = $tplSearcher.FindAll()

w "[INFO] Step 2 - Found $($templates.Count) certificate templates total"
w ""

# Interesting EKU OIDs
$clientAuthOID    = "1.3.6.1.5.5.7.3.2"   # Client Authentication
$smartcardOID     = "1.3.6.1.4.1.311.20.2.2" # Smart Card Logon
$anyPurposeOID    = "2.5.29.37.0"          # Any Purpose
$subCAOID         = ""                      # No EKU = SubCA
$certRequestAgent = "1.3.6.1.4.1.311.20.2.1" # Certificate Request Agent

# CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT = 0x1
$CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT = 1

# Flags
$escFindings = @()

# ===========================================
# STEP 3 - CHECK EACH TEMPLATE FOR ESC1-ESC4
# ===========================================
w "[*] STEP 3 - SCANNING TEMPLATES FOR MISCONFIGURATIONS"
w ("-" * 60)
w ""

foreach ($tpl in $templates) {
    $tplName    = [string]$tpl.Properties["name"]
    $dispName   = [string]$tpl.Properties["displayname"]
    $nameFlag   = [int]$tpl.Properties["mspki-certificate-name-flag"][0]
    $enrollFlag = [int]$tpl.Properties["mspki-enrollment-flag"][0]
    $raSignature= [int]$tpl.Properties["mspki-ra-signature"][0]
    $ekus       = @($tpl.Properties["pkiextendedkeyusage"])
    $appPolicy  = @($tpl.Properties["mspki-certificate-application-policy"])

    # Combine EKUs
    $allEKUs = @()
    if ($ekus)      { $allEKUs += $ekus }
    if ($appPolicy) { $allEKUs += $appPolicy }

    # Determine if template allows client auth
    $hasClientAuth = $false
    $hasAnyPurpose = $false
    $hasCertAgent  = $false
    $noEKU         = ($ekus.Count -eq 0)

    foreach ($eku in $allEKUs) {
        if ($eku -eq $clientAuthOID -or $eku -eq $smartcardOID) { $hasClientAuth = $true }
        if ($eku -eq $anyPurposeOID)    { $hasAnyPurpose = $true }
        if ($eku -eq $certRequestAgent) { $hasCertAgent = $true }
    }

    # Enrollee supplies subject name?
    $suppliesSubject = ($nameFlag -band $CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT) -ne 0

    # Manager approval / authorized signatures required?
    $noApproval = ($raSignature -eq 0)

    # --- Check ACLs for low-priv enrollment ---
    $hasLowPrivEnroll = $false
    $enrollPrincipals = @()
    try {
        $tplDE = $tpl.GetDirectoryEntry()
        $acl = $tplDE.ObjectSecurity
        foreach ($ace in $acl.Access) {
            $identity = $ace.IdentityReference.Value
            # Enroll GUID: 0e10c968-78fb-11d2-90d4-00c04f79dc55
            # AutoEnroll GUID: a05b8cc2-17bc-4802-a710-e7c15ab866a2
            $isEnroll = ($ace.ObjectType -eq "0e10c968-78fb-11d2-90d4-00c04f79dc55") -or
                        ($ace.ActiveDirectoryRights -match "GenericAll") -or
                        ($ace.ActiveDirectoryRights -match "WriteDacl") -or
                        ($ace.ActiveDirectoryRights -match "WriteOwner") -or
                        ($ace.ActiveDirectoryRights -match "WriteProperty")
            $isLowPriv = ($identity -match "Domain Users" -or
                          $identity -match "Authenticated Users" -or
                          $identity -match "Everyone" -or
                          $identity -match "Domain Computers")

            if ($isEnroll -and $isLowPriv -and $ace.AccessControlType -eq "Allow") {
                $hasLowPrivEnroll = $true
                if ($identity -notin $enrollPrincipals) { $enrollPrincipals += $identity }
            }

            # ESC4 - Low-priv user can MODIFY the template itself
            $canModify = ($ace.ActiveDirectoryRights -match "GenericAll") -or
                         ($ace.ActiveDirectoryRights -match "WriteDacl") -or
                         ($ace.ActiveDirectoryRights -match "WriteOwner") -or
                         ($ace.ActiveDirectoryRights -match "WriteProperty")
            if ($canModify -and $isLowPriv -and $ace.AccessControlType -eq "Allow") {
                $escFindings += "[ESC4] $tplName - LOW-PRIV USER CAN MODIFY TEMPLATE ($identity has $($ace.ActiveDirectoryRights))"
            }
        }
    } catch {
        # ACL read failed - note and move on
    }

    # --- ESC1: Enrollee supplies SAN + Client Auth + low-priv can enroll + no approval ---
    if ($suppliesSubject -and ($hasClientAuth -or $noEKU -or $hasAnyPurpose) -and $hasLowPrivEnroll -and $noApproval) {
        $escFindings += "[ESC1] $tplName - ENROLLEE SUPPLIES SAN + CLIENT AUTH + LOW-PRIV ENROLL (enroll as anyone!) [$($enrollPrincipals -join ', ')]"
    }

    # --- ESC2: Any Purpose or No EKU + low-priv enroll ---
    if (($hasAnyPurpose -or $noEKU) -and $hasLowPrivEnroll -and $noApproval) {
        $escFindings += "[ESC2] $tplName - ANY PURPOSE / NO EKU + LOW-PRIV ENROLL (cert usable for anything) [$($enrollPrincipals -join ', ')]"
    }

    # --- ESC3: Certificate Request Agent + low-priv enroll ---
    if ($hasCertAgent -and $hasLowPrivEnroll -and $noApproval) {
        $escFindings += "[ESC3] $tplName - CERT REQUEST AGENT + LOW-PRIV ENROLL (enroll on behalf of others) [$($enrollPrincipals -join ', ')]"
    }
}

if ($escFindings.Count -gt 0) {
    $escFindings | Sort-Object -Unique | ForEach-Object { w "[PASS] $_" }
} else {
    w "[INFO] No ESC1-ESC4 template misconfigurations found"
}
w ""

# ===========================================
# STEP 4 - ESC5: PKI OBJECT ACL CHECK
# ===========================================
w "[*] STEP 4 - PKI OBJECT PERMISSIONS (ESC5)"
w ("-" * 60)
w "Checking if low-priv users have write access to PKI objects..."

$pkiContainers = @(
    "CN=Public Key Services,CN=Services,$configDN",
    "CN=AIA,CN=Public Key Services,CN=Services,$configDN",
    "CN=CDP,CN=Public Key Services,CN=Services,$configDN",
    "CN=Certificate Templates,CN=Public Key Services,CN=Services,$configDN",
    "CN=Enrollment Services,CN=Public Key Services,CN=Services,$configDN"
)

$esc5Findings = @()
foreach ($container in $pkiContainers) {
    try {
        $entry = [ADSI]"LDAP://$container"
        $acl = $entry.ObjectSecurity
        foreach ($ace in $acl.Access) {
            $identity = $ace.IdentityReference.Value
            $canModify = ($ace.ActiveDirectoryRights -match "GenericAll") -or
                         ($ace.ActiveDirectoryRights -match "WriteDacl") -or
                         ($ace.ActiveDirectoryRights -match "WriteOwner")
            $isLowPriv = ($identity -match "Domain Users" -or
                          $identity -match "Authenticated Users" -or
                          $identity -match "Everyone")
            if ($canModify -and $isLowPriv -and $ace.AccessControlType -eq "Allow") {
                $esc5Findings += "[ESC5] $container - $identity has $($ace.ActiveDirectoryRights)"
            }
        }
    } catch {}
}

if ($esc5Findings.Count -gt 0) {
    $esc5Findings | ForEach-Object { w "[PASS] $_" }
} else {
    w "[INFO] Step 4 - No low-priv write access to PKI objects"
}
w ""

# ===========================================
# STEP 5 - ESC6: EDITF_ATTRIBUTESUBJECTALTNAME2
# ===========================================
w "[*] STEP 5 - CA FLAGS / ESC6 CHECK"
w ("-" * 60)
w "Checking for EDITF_ATTRIBUTESUBJECTALTNAME2 on CAs..."
w "(Note: This flag is best checked with certutil -getreg if you have access to the CA)"
w ""

foreach ($ca in $cas) {
    $caName = [string]$ca.Properties["name"]
    $caHost = [string]$ca.Properties["dnshostname"]
    w "[INFO] CA: $caName ($caHost)"
    w "  Run on CA or remotely: certutil -config `"$caHost\$caName`" -getreg policy\EditFlags"
    w "  If EDITF_ATTRIBUTESUBJECTALTNAME2 (0x00040000) is set -> ESC6 vulnerable"
}
w ""

# ===========================================
# STEP 6 - ESC7: CA ACL CHECK
# ===========================================
w "[*] STEP 6 - CA OBJECT PERMISSIONS (ESC7)"
w ("-" * 60)
w "Checking if low-priv users have ManageCA or ManageCertificates rights..."

foreach ($ca in $cas) {
    try {
        $caDE = $ca.GetDirectoryEntry()
        $acl = $caDE.ObjectSecurity
        foreach ($ace in $acl.Access) {
            $identity = $ace.IdentityReference.Value
            $isLowPriv = ($identity -match "Domain Users" -or
                          $identity -match "Authenticated Users" -or
                          $identity -match "Everyone")
            if ($isLowPriv -and $ace.AccessControlType -eq "Allow") {
                $rights = $ace.ActiveDirectoryRights.ToString()
                if ($rights -match "GenericAll" -or $rights -match "WriteDacl" -or $rights -match "WriteOwner") {
                    w "[PASS] [ESC7] $($ca.Properties['name']) - $identity has $rights (ManageCA equivalent!)"
                }
            }
        }
    } catch {
        w "[WARN] Could not read ACL on CA object $($ca.Properties['name'])"
    }
}
w ""

# ===========================================
# STEP 7 - ESC8: HTTP ENROLLMENT ENDPOINTS
# ===========================================
w "[*] STEP 7 - WEB ENROLLMENT ENDPOINTS (ESC8)"
w ("-" * 60)
w "Checking for HTTP-based enrollment (NTLM relay target)..."
w ""

foreach ($ca in $cas) {
    $caHost = [string]$ca.Properties["dnshostname"]
    $endpoints = @(
        "http://$caHost/certsrv/",
        "https://$caHost/certsrv/",
        "http://$caHost/ADPolicyProvider_CEP_Kerberos/service.svc",
        "http://$caHost/CES_Kerberos/service.svc"
    )
    foreach ($url in $endpoints) {
        try {
            $req = [System.Net.WebRequest]::Create($url)
            $req.Timeout = 5000
            $req.Method = "HEAD"
            $resp = $req.GetResponse()
            $code = [int]$resp.StatusCode
            $resp.Close()
            w "[PASS] [ESC8] $url -> HTTP $code (NTLM relay target!)"
        } catch [System.Net.WebException] {
            $resp = $_.Exception.Response
            if ($resp) {
                $code = [int]$resp.StatusCode
                if ($code -eq 401) {
                    w "[PASS] [ESC8] $url -> HTTP 401 (exists, wants auth - NTLM relay target!)"
                } else {
                    w "[INFO] $url -> HTTP $code"
                }
            } else {
                w "[FAIL] $url -> Not reachable"
            }
        } catch {
            w "[FAIL] $url -> Not reachable"
        }
    }
}
w ""

# --- VERDICT ---
w "============================================"
w " ADCS ATTACK PATHS"
w "============================================"
w " ESC1: Template lets you supply SAN + client auth = impersonate anyone"
w " ESC2: Template with Any Purpose/No EKU = cert usable for anything"
w " ESC3: Certificate Request Agent = enroll on behalf of others"
w " ESC4: Low-priv can modify template = turn any template into ESC1"
w " ESC5: Low-priv can modify PKI objects = backdoor the CA config"
w " ESC6: CA has EDITF_ATTRIBUTESUBJECTALTNAME2 = any cert request can add SAN"
w " ESC7: Low-priv has ManageCA = approve pending requests / change config"
w " ESC8: HTTP enrollment exposed = NTLM relay to get certs"
w "============================================"
w " DONE - $(Get-Date)"
w "============================================"

$o | Out-File -FilePath $outfile -Encoding UTF8
Write-Host "[+] Saved to $outfile"