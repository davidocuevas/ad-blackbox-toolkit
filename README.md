# ad-blackbox-toolkit

**PowerShell-only Active Directory blackbox testing toolkit.**

A collection of self-contained `.ps1` scripts for assessing AD environments from a
domain-joined Windows host. No external dependencies, no PowerShell modules, no
binaries — every script runs on a stock Windows box using only built-in cmdlets,
ADSI, and `certreq` / `certutil` / `nltest`.

Built and refined during real blackbox AD engagements. Useful when:
- You're constrained to "PowerShell on the box" (no internet, no Impacket, no Mimikatz)
- You need fast read-only reconnaissance over a low-priv VPN session
- You want PoCs that don't require uploading suspicious binaries

---

## ⚠️ Disclaimer

These scripts are for **authorized security testing and educational use only**. You
must have **explicit written permission** to assess any environment you point them
at. Running these against systems you don't own or aren't authorized to test is
illegal in most jurisdictions.

The author accepts no liability for misuse. Use them on your own lab, on
intentionally-vulnerable training environments, or under the scope of a sanctioned
penetration test.

---

## What's included

### Recon / enumeration

| Script | What it does |
|---|---|
| `Get-ADQuickEnum.ps1` | Fast first-look AD enum — domain info, DCs, users, groups, computers |
| `Get-ADCSAttackSurface.ps1` | Walks ADCS configuration looking for ESC1–ESC8 misconfigurations |
| `Get-ADMisconfig.ps1` | Common AD misconfig audit (delegation, ACLs, password policy, weak settings) |
| `Get-DomainShareEnum.ps1` | Enumerate accessible SMB shares across domain hosts |
| `Get-KerberosEnum.ps1` | SPN enum, kerberoastable accounts, AS-REP roastable accounts |
| `Get-PrivEscEnum.ps1` | Local privilege-escalation surface check |
| `Get-CLMState.ps1` | Detect Constrained Language Mode + AppLocker / WDAC posture |

### Active checks / scanners

| Script | What it does |
|---|---|
| `Invoke-PortScan.ps1` | Generic TCP port scanner (PowerShell-native) |
| `Invoke-ADPortScan.ps1` | AD-aware port scanner (DC/CA/MSSQL service ports across discovered hosts) |
| `Test-CoercionVectors.ps1` | Probes coercion endpoints (PetitPotam / PrinterBug / DFSCoerce / EFSRPC) |
| `Test-RBCD.ps1` | RBCD (Resource-Based Constrained Delegation) attack-surface check — low-priv |
| `Test-CLMBypasses.ps1` | Actively tests known CLM bypass techniques to see which ones work in your env |

### Exploitation PoCs

| Script | What it does |
|---|---|
| `Invoke-ESC1Exploit.ps1` | ESC1 cert template abuse — requests a cert with arbitrary SAN + smart validity calc |
| `Invoke-ESC4Exploit.ps1` | ESC4 — temporarily modify a writable cert template, enroll, restore (try/finally safe) |
| `Invoke-CLMBypass.ps1` | CLM → FullLanguage bypass via `MSBuild` + `certutil` (no internet needed) |
| `Get-gMSAPasswords.ps1` | Retrieve gMSA passwords for accounts the current user can read |
| `Get-RBCDFromAdmin.ps1` | Post-admin RBCD inventory — decodes `msDS-AllowedToActOnBehalfOfOtherIdentity` across the domain |

---

## Requirements

- Windows host joined to the target domain (or with line-of-sight + creds)
- PowerShell 5.1+ (most scripts work in CLM-aware modes; a few need FullLanguage)
- Some scripts (`Invoke-ESC1Exploit`, `Invoke-ESC4Exploit`, `Get-RBCDFromAdmin`)
  require **elevated PowerShell** — they check and bail out cleanly if not
- No external modules. No internet. No binaries dropped on disk except the script you run.

## Running

Most scripts work like this:

```powershell
# Bypass execution policy for the session
PowerShell -ExecutionPolicy Bypass -File .\Get-ADQuickEnum.ps1

# Or load and run interactively
. .\Get-ADCSAttackSurface.ps1
```

Output is written both to the screen and to a file under `C:\Users\Public\` so
you can collect it later without needing to copy/paste the console buffer.

### ESC1 / ESC4 require parameters

```powershell
.\Invoke-ESC1Exploit.ps1 -CAConfig "CA-HOST.contoso.local\Contoso-CA" `
                         -Template "VulnerableTemplateName"

.\Invoke-ESC4Exploit.ps1 -templateName "ClientAuth"
```

The PoCs auto-discover a Domain Admin via LDAP unless you pass `-targetUPN`.

---

## License

MIT — see [`LICENSE`](LICENSE).

## Contributing

PRs welcome — especially:
- Bug fixes for edge cases (different forest functional levels, empty groups, etc.)
- Additional ADCS ESC checks
- Hardening of the CLM bypass for current AppLocker / WDAC policies
