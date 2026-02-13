# MDI Sensor Health Toolkit

PowerShell scripts for diagnosing and troubleshooting Microsoft Defender for Identity sensor health issues on domain controllers.

## Scripts

### 1. Parse-MDISensorLog.ps1 — Log Parser & Health Report

Parses MDI sensor log files (`Microsoft.Tri.Sensor*.log`) and generates a comprehensive health report. Run this from your desktop against exported sensor logs.

**What it checks (30+ known patterns):**
- gMSA password retrieval failures
- LDAP connection/authentication failures
- Name resolution (NNR) success rate issues
- Advanced auditing detection problems
- Domain mapping discrepancies (e.g., child domain showing as parent)
- DNS resolution status
- Certificate/TLS and cloud connectivity errors
- Network capture (ETW) issues
- Resource/memory/CPU warnings
- Sensor lifecycle (crashes, update failures, version mismatches)
- RADIUS/VPN integration issues
- SAM-R lateral movement path failures
- Event forwarding and queue backlog issues

**Usage:**
```powershell
# Basic - point at a folder of exported logs
.\Parse-MDISensorLog.ps1 -LogPath "C:\ExportedLogs\DC71"

# With sensor name label and text report output
.\Parse-MDISensorLog.ps1 -LogPath "C:\ExportedLogs\DC71" -SensorName "DC71" -OutputPath ".\DC71-report.txt"

# HTML report, last 48 hours only
.\Parse-MDISensorLog.ps1 -LogPath "C:\ExportedLogs\DC71" -SensorName "DC71" -OutputFormat Html -OutputPath ".\DC71-report.html" -HoursBack 48

# Single log file
.\Parse-MDISensorLog.ps1 -LogPath "C:\ExportedLogs\DC71\Microsoft.Tri.Sensor.log"
```

**Output includes:**
- Overall health status (HEALTHY / DEGRADED / UNHEALTHY / CRITICAL)
- Log level summary (errors, warnings, fatal)
- Detailed findings with severity, occurrence count, time range, and remediation steps
- gMSA status summary
- Domain detection summary (catches wrong-domain-in-portal issues)
- Top errors and warnings by frequency
- Prioritized remediation recommendations

---

### 2. Test-MDIAdvancedAudit.ps1 — Audit Policy Validator

Run on the DC to validate that all Advanced Audit Policy subcategories required by MDI are correctly configured. Catches the common issue where GPO GUI shows auditing enabled but `auditpol` backend doesn't match.

**What it checks:**
- All required DS Access, Account Logon, Account Management, Logon/Logoff, Object Access, and System audit subcategories
- `SCENoApplyLegacyAuditPolicy` registry key (Force audit policy subcategory settings)
- Success and Failure flags for each subcategory
- Optionally fixes misconfigured policies

**Usage:**
```powershell
# Validate only (run as Administrator on the DC)
.\Test-MDIAdvancedAudit.ps1

# Validate and export full auditpol dump
.\Test-MDIAdvancedAudit.ps1 -ExportPath "C:\AuditReport\DC71-audit.csv"

# Validate and auto-fix (sets correct auditpol values)
.\Test-MDIAdvancedAudit.ps1 -FixPolicy
```

---

### 3. Test-MDIGmsaHealth.ps1 — gMSA Health Check

Run on the DC to validate gMSA account configuration and password retrieval capability. Diagnoses the root cause of `GetGroupManagedServiceAccountTokenAsync IsSuccess=False` errors.

**What it checks:**
- gMSA account exists in AD
- Account is enabled
- PrincipalsAllowedToRetrieveManagedPassword includes this DC
- `Test-ADServiceAccount` password retrieval test
- KDS Root Key existence and effectiveness
- MDI sensor service status and service account
- Cross-domain gMSA accessibility (trust relationships, DNS)

**Usage:**
```powershell
# Basic check (requires ActiveDirectory PowerShell module)
.\Test-MDIGmsaHealth.ps1 -GmsaAccountName "MDISvc"

# Cross-domain gMSA with verbose output
.\Test-MDIGmsaHealth.ps1 -GmsaAccountName "MDISvc" -DomainName "corp.contoso.com" -Detailed
```

---

### 4. Test-MDINameResolution.ps1 — NNR Diagnostic

Run on the DC to diagnose why MDI reports "Low success rate of active name resolution." Determines which NNR methods are available vs blocked by DC hardening.

**What it checks:**
- DNS reverse lookup zone configuration
- NTLM availability (LmCompatibilityLevel, RestrictReceivingNTLMTraffic)
- NetBIOS over TCP/IP status
- LLMNR configuration
- SMBv1 protocol status
- RDP listener status
- Sensor log NNR-specific entries
- Optionally: firewall rules for NNR ports
- Optionally: live reverse resolution tests against target IPs

**Usage:**
```powershell
# Basic diagnostic
.\Test-MDINameResolution.ps1

# With firewall analysis and remote target tests
.\Test-MDINameResolution.ps1 -CheckRemoteTargets @("10.0.0.1", "10.0.0.2") -IncludeFirewall

# With exported sensor logs
.\Test-MDINameResolution.ps1 -SensorLogPath "C:\ExportedLogs\DC71"
```

## Typical Workflow

For sensors showing multiple alerts, the recommended order is:

1. **Export logs** from the DC: copy `C:\Program Files\Azure Advanced Threat Protection Sensor\<version>\Logs\` to your desktop
2. **Run the log parser** to identify root causes:
   ```powershell
   .\Parse-MDISensorLog.ps1 -LogPath ".\ExportedLogs\DC71" -SensorName "DC71" -OutputPath ".\DC71-report.txt"
   ```
3. **If gMSA failures found** — run on the DC:
   ```powershell
   .\Test-MDIGmsaHealth.ps1 -GmsaAccountName "YourMDIgMSA"
   ```
4. **If auditing alerts** — run on the DC:
   ```powershell
   .\Test-MDIAdvancedAudit.ps1 -ExportPath ".\audit-dump.csv"
   ```
5. **If name resolution alerts** — run on the DC:
   ```powershell
   .\Test-MDINameResolution.ps1 -IncludeFirewall
   ```

## Requirements

- **Parse-MDISensorLog.ps1**: PowerShell 5.1+ (runs on any Windows machine)
- **Test-MDIAdvancedAudit.ps1**: Run as Administrator on the DC
- **Test-MDIGmsaHealth.ps1**: ActiveDirectory PowerShell module (`Install-WindowsFeature RSAT-AD-PowerShell`), run on the DC
- **Test-MDINameResolution.ps1**: Run on the DC (DnsServer module optional for reverse zone checks)
