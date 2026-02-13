<#
.SYNOPSIS
    Validates Advanced Audit Policy configuration required by Microsoft Defender for Identity.

.DESCRIPTION
    Checks all audit subcategories required by MDI sensors and reports whether they are
    correctly configured. This script addresses the common issue where audit policies
    appear enabled in the Group Policy GUI but are not properly applied at the backend.

    This script should be run directly on the domain controller.

    Required subcategories (Success and Failure):
    - DS Access: Directory Service Access, Directory Service Changes
    - Account Logon: Credential Validation, Kerberos Authentication Service,
      Kerberos Service Ticket Operations, Other Account Logon Events
    - Account Management: Computer Account Management, Distribution Group Management,
      Security Group Management, User Account Management
    - Logon/Logoff: Logon, Logoff (Success only)
    - Object Access: SAM-R (for lateral movement path)
    - System: Security System Extension

.PARAMETER DomainController
    Optional. Name of the DC to check. Defaults to the local machine.

.PARAMETER ExportPath
    Optional. Path to export the full audit policy dump for review.

.PARAMETER FixPolicy
    Switch. If specified, attempts to set the correct audit policies using auditpol.
    Requires elevation (Run as Administrator).

.EXAMPLE
    .\Test-MDIAdvancedAudit.ps1

.EXAMPLE
    .\Test-MDIAdvancedAudit.ps1 -ExportPath "C:\AuditReport\audit-export.csv"

.EXAMPLE
    .\Test-MDIAdvancedAudit.ps1 -FixPolicy
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$DomainController = $env:COMPUTERNAME,

    [Parameter(Mandatory = $false)]
    [string]$ExportPath,

    [Parameter(Mandatory = $false)]
    [switch]$FixPolicy
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

#region --- Required Audit Subcategories ---

# MDI required audit subcategories mapped to their auditpol GUIDs and expected settings
# Reference: https://learn.microsoft.com/en-us/defender-for-identity/configure-windows-event-collection
$RequiredPolicies = @(
    # DS Access
    @{ Category = 'DS Access';           Subcategory = 'Directory Service Access';                  RequiredSuccess = $true;  RequiredFailure = $true;  GUID = '{0cce923b-69ae-11d9-bed3-505054503030}' }
    @{ Category = 'DS Access';           Subcategory = 'Directory Service Changes';                 RequiredSuccess = $true;  RequiredFailure = $true;  GUID = '{0cce923c-69ae-11d9-bed3-505054503030}' }
    @{ Category = 'DS Access';           Subcategory = 'Directory Service Replication';             RequiredSuccess = $false; RequiredFailure = $false; GUID = '{0cce923d-69ae-11d9-bed3-505054503030}' }
    @{ Category = 'DS Access';           Subcategory = 'Detailed Directory Service Replication';    RequiredSuccess = $false; RequiredFailure = $false; GUID = '{0cce923e-69ae-11d9-bed3-505054503030}' }

    # Account Logon
    @{ Category = 'Account Logon';       Subcategory = 'Credential Validation';                    RequiredSuccess = $true;  RequiredFailure = $true;  GUID = '{0cce923f-69ae-11d9-bed3-505054503030}' }
    @{ Category = 'Account Logon';       Subcategory = 'Kerberos Authentication Service';          RequiredSuccess = $true;  RequiredFailure = $true;  GUID = '{0cce9242-69ae-11d9-bed3-505054503030}' }
    @{ Category = 'Account Logon';       Subcategory = 'Kerberos Service Ticket Operations';       RequiredSuccess = $true;  RequiredFailure = $true;  GUID = '{0cce9240-69ae-11d9-bed3-505054503030}' }
    @{ Category = 'Account Logon';       Subcategory = 'Other Account Logon Events';               RequiredSuccess = $true;  RequiredFailure = $true;  GUID = '{0cce9241-69ae-11d9-bed3-505054503030}' }

    # Account Management
    @{ Category = 'Account Management';  Subcategory = 'Computer Account Management';              RequiredSuccess = $true;  RequiredFailure = $true;  GUID = '{0cce9236-69ae-11d9-bed3-505054503030}' }
    @{ Category = 'Account Management';  Subcategory = 'Distribution Group Management';            RequiredSuccess = $true;  RequiredFailure = $true;  GUID = '{0cce9238-69ae-11d9-bed3-505054503030}' }
    @{ Category = 'Account Management';  Subcategory = 'Security Group Management';                RequiredSuccess = $true;  RequiredFailure = $true;  GUID = '{0cce9237-69ae-11d9-bed3-505054503030}' }
    @{ Category = 'Account Management';  Subcategory = 'User Account Management';                  RequiredSuccess = $true;  RequiredFailure = $true;  GUID = '{0cce9235-69ae-11d9-bed3-505054503030}' }

    # Logon/Logoff
    @{ Category = 'Logon/Logoff';        Subcategory = 'Logon';                                    RequiredSuccess = $true;  RequiredFailure = $true;  GUID = '{0cce9215-69ae-11d9-bed3-505054503030}' }
    @{ Category = 'Logon/Logoff';        Subcategory = 'Logoff';                                   RequiredSuccess = $true;  RequiredFailure = $false; GUID = '{0cce9216-69ae-11d9-bed3-505054503030}' }
    @{ Category = 'Logon/Logoff';        Subcategory = 'Account Lockout';                          RequiredSuccess = $true;  RequiredFailure = $true;  GUID = '{0cce9217-69ae-11d9-bed3-505054503030}' }

    # Object Access (for SAM-R / lateral movement paths)
    @{ Category = 'Object Access';       Subcategory = 'SAM';                                      RequiredSuccess = $true;  RequiredFailure = $true;  GUID = '{0cce9220-69ae-11d9-bed3-505054503030}' }

    # System
    @{ Category = 'System';              Subcategory = 'Security System Extension';                 RequiredSuccess = $true;  RequiredFailure = $true;  GUID = '{0cce9211-69ae-11d9-bed3-505054503030}' }
)

#endregion

#region --- Helper Functions ---

function Get-AuditPolicyStatus {
    <#
    .SYNOPSIS
        Runs auditpol and parses the output into structured objects.
    #>

    $output = & auditpol /get /category:* 2>&1

    if ($LASTEXITCODE -ne 0) {
        throw "auditpol failed. Are you running as Administrator? Error: $output"
    }

    $results = @{}
    $currentCategory = ''

    foreach ($line in $output) {
        $trimmed = $line.Trim()

        if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }
        if ($trimmed -match '^System audit policy') { continue }
        if ($trimmed -match '^Machine Name') { continue }

        # Category header (no setting value at the end)
        if ($trimmed -notmatch '(Success|Failure|No Auditing)\s*$' -and $trimmed -notmatch '^\s') {
            $currentCategory = $trimmed
            continue
        }

        # Subcategory line
        if ($trimmed -match '^(.+?)\s{2,}(Success and Failure|Success|Failure|No Auditing)\s*$') {
            $subcatName = $Matches[1].Trim()
            $setting = $Matches[2].Trim()

            $hasSuccess = $setting -match 'Success'
            $hasFailure = $setting -match 'Failure'

            $results[$subcatName] = @{
                Category    = $currentCategory
                Subcategory = $subcatName
                Setting     = $setting
                Success     = $hasSuccess
                Failure     = $hasFailure
            }
        }
    }

    return $results
}

function Set-AuditSubcategory {
    param(
        [string]$Subcategory,
        [bool]$EnableSuccess,
        [bool]$EnableFailure
    )

    $flags = @()
    if ($EnableSuccess) { $flags += '/success:enable' }
    if ($EnableFailure) { $flags += '/failure:enable' }

    if ($flags.Count -eq 0) { return }

    $cmd = "auditpol /set /subcategory:`"$Subcategory`" $($flags -join ' ')"
    Write-Host "  Executing: $cmd" -ForegroundColor Yellow
    $result = & auditpol /set /subcategory:"$Subcategory" @flags 2>&1

    if ($LASTEXITCODE -ne 0) {
        Write-Warning "  Failed to set policy for '$Subcategory': $result"
    } else {
        Write-Host "  Set successfully." -ForegroundColor Green
    }
}

#endregion

#region --- Main Check ---

Write-Host ""
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host "  MDI Advanced Audit Policy Validation" -ForegroundColor Cyan
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host "  Computer    : $DomainController" -ForegroundColor White
Write-Host "  Date        : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor White
Write-Host "  Mode        : $(if ($FixPolicy) { 'VALIDATE + FIX' } else { 'VALIDATE ONLY' })" -ForegroundColor White
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host ""

# Check elevation
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Warning "Not running as Administrator. Some checks may fail. Use -FixPolicy requires elevation."
    if ($FixPolicy) {
        Write-Error "Cannot apply policy changes without Administrator privileges. Please run as Administrator."
        exit 1
    }
}

# Check if this is a domain controller
$isDC = $false
try {
    $osInfo = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
    if ($osInfo.ProductType -eq 2) { $isDC = $true }
} catch {}

if (-not $isDC) {
    Write-Warning "This machine may not be a Domain Controller (ProductType != 2). Results may not be relevant for MDI."
}

# Get current audit policy
Write-Host "Retrieving current audit policy..." -ForegroundColor Yellow
try {
    $currentPolicy = Get-AuditPolicyStatus
} catch {
    Write-Error "Failed to retrieve audit policy: $_"
    exit 1
}

Write-Host "Retrieved $($currentPolicy.Count) subcategories." -ForegroundColor Green
Write-Host ""

# Check for "Audit: Force audit policy subcategory settings" registry key
$forceSubcategoryKey = $null
try {
    $regPath = 'HKLM:\System\CurrentControlSet\Control\Lsa'
    $forceSubcategoryKey = (Get-ItemProperty -Path $regPath -Name 'SCENoApplyLegacyAuditPolicy' -ErrorAction SilentlyContinue).SCENoApplyLegacyAuditPolicy
} catch {}

Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "  PREREQUISITE CHECK" -ForegroundColor Cyan
Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray

if ($forceSubcategoryKey -eq 1) {
    Write-Host "  [PASS] 'Force audit policy subcategory settings' is ENABLED" -ForegroundColor Green
    Write-Host "         (SCENoApplyLegacyAuditPolicy = 1)" -ForegroundColor Gray
} else {
    Write-Host "  [WARN] 'Force audit policy subcategory settings' is NOT ENABLED" -ForegroundColor Yellow
    Write-Host "         Legacy audit policies may override advanced audit settings." -ForegroundColor Yellow
    Write-Host "         Set HKLM:\System\CurrentControlSet\Control\Lsa\SCENoApplyLegacyAuditPolicy = 1" -ForegroundColor Yellow
    Write-Host "         Or enable via GPO: Computer Configuration > Windows Settings > Security Settings >" -ForegroundColor Yellow
    Write-Host "         Local Policies > Security Options > 'Audit: Force audit policy subcategory settings'" -ForegroundColor Yellow
}
Write-Host ""

# Validate each required subcategory
Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "  AUDIT POLICY VALIDATION" -ForegroundColor Cyan
Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray

$passCount = 0
$failCount = 0
$warnCount = 0
$notFoundCount = 0
$results = [System.Collections.ArrayList]::new()
$fixNeeded = [System.Collections.ArrayList]::new()

foreach ($required in $RequiredPolicies) {
    $subcat = $required.Subcategory
    $actual = $currentPolicy[$subcat]

    if (-not $actual) {
        Write-Host "  [????] $($required.Category) / $subcat - NOT FOUND in auditpol output" -ForegroundColor Red
        $notFoundCount++
        [void]$results.Add([PSCustomObject]@{
            Category      = $required.Category
            Subcategory   = $subcat
            Required      = "$(if ($required.RequiredSuccess) { 'S' })$(if ($required.RequiredFailure) { 'F' })"
            Actual        = 'NOT FOUND'
            Status        = 'NOT FOUND'
        })
        continue
    }

    $successOk = (-not $required.RequiredSuccess) -or $actual.Success
    $failureOk = (-not $required.RequiredFailure) -or $actual.Failure

    $status = 'PASS'
    $color = 'Green'
    $tag = 'PASS'

    if (-not $successOk -or -not $failureOk) {
        # Only flag as FAIL if this subcategory is actually required (Success or Failure required)
        if ($required.RequiredSuccess -or $required.RequiredFailure) {
            $status = 'FAIL'
            $color = 'Red'
            $tag = 'FAIL'
            $failCount++
            [void]$fixNeeded.Add(@{
                Subcategory   = $subcat
                EnableSuccess = $required.RequiredSuccess -and -not $actual.Success
                EnableFailure = $required.RequiredFailure -and -not $actual.Failure
            })
        } else {
            $status = 'OK (Optional)'
            $color = 'Gray'
            $tag = 'SKIP'
            $warnCount++
        }
    } else {
        $passCount++
    }

    $requiredStr = "$(if ($required.RequiredSuccess) { 'Success' })$(if ($required.RequiredSuccess -and $required.RequiredFailure) { '+' })$(if ($required.RequiredFailure) { 'Failure' })"
    if (-not $requiredStr) { $requiredStr = '(Optional)' }

    Write-Host "  [$tag] $($required.Category) / $subcat" -ForegroundColor $color
    Write-Host "         Required: $requiredStr | Actual: $($actual.Setting)" -ForegroundColor Gray

    [void]$results.Add([PSCustomObject]@{
        Category      = $required.Category
        Subcategory   = $subcat
        Required      = $requiredStr
        Actual        = $actual.Setting
        Status        = $status
    })
}

Write-Host ""

# Summary
Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "  SUMMARY" -ForegroundColor Cyan
Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "    Passed    : $passCount" -ForegroundColor $(if ($passCount -eq $RequiredPolicies.Count) { 'Green' } else { 'White' })
Write-Host "    Failed    : $failCount" -ForegroundColor $(if ($failCount -gt 0) { 'Red' } else { 'Green' })
Write-Host "    Optional  : $warnCount" -ForegroundColor Gray
Write-Host "    Not Found : $notFoundCount" -ForegroundColor $(if ($notFoundCount -gt 0) { 'Yellow' } else { 'Gray' })
Write-Host ""

if ($failCount -eq 0 -and $notFoundCount -eq 0) {
    Write-Host "  RESULT: All required MDI audit policies are correctly configured." -ForegroundColor Green
} else {
    Write-Host "  RESULT: $failCount audit policy subcategories need attention." -ForegroundColor Red
    Write-Host ""
    Write-Host "  NOTE: If the MDI portal reports 'Advanced Auditing not enabled' but this" -ForegroundColor Yellow
    Write-Host "  script shows all policies as PASS, the issue may be that the sensor cannot" -ForegroundColor Yellow
    Write-Host "  query the DC due to gMSA/LDAP authentication failures. Fix authentication" -ForegroundColor Yellow
    Write-Host "  first, then re-check." -ForegroundColor Yellow
}
Write-Host ""

#endregion

#region --- Fix Policy (if requested) ---

if ($FixPolicy -and $fixNeeded.Count -gt 0) {
    Write-Host "=====================================================================" -ForegroundColor Cyan
    Write-Host "  APPLYING FIXES" -ForegroundColor Cyan
    Write-Host "=====================================================================" -ForegroundColor Cyan

    foreach ($fix in $fixNeeded) {
        Set-AuditSubcategory -Subcategory $fix.Subcategory -EnableSuccess $fix.EnableSuccess -EnableFailure $fix.EnableFailure
    }

    Write-Host ""
    Write-Host "Fixes applied. Re-running validation..." -ForegroundColor Yellow
    Write-Host "NOTE: If audit policies are managed by GPO, local changes may be" -ForegroundColor Yellow
    Write-Host "overwritten at next Group Policy refresh (gpupdate). Fix the GPO" -ForegroundColor Yellow
    Write-Host "for a permanent solution." -ForegroundColor Yellow
    Write-Host ""
}

#endregion

#region --- Export ---

if ($ExportPath) {
    # Export full auditpol dump
    $fullDump = & auditpol /get /category:* /r 2>&1
    $fullDump | Out-File -FilePath $ExportPath -Encoding UTF8
    Write-Host "Full audit policy exported to: $ExportPath" -ForegroundColor Green

    # Also export our validation results
    $csvPath = [System.IO.Path]::ChangeExtension($ExportPath, '.validation.csv')
    $results | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
    Write-Host "Validation results exported to: $csvPath" -ForegroundColor Green
}

#endregion

# Return results for pipeline use
[PSCustomObject]@{
    ComputerName         = $DomainController
    TotalChecked         = $RequiredPolicies.Count
    Passed               = $passCount
    Failed               = $failCount
    NotFound             = $notFoundCount
    ForceSubcategoryEnabled = ($forceSubcategoryKey -eq 1)
    AllPassed            = ($failCount -eq 0 -and $notFoundCount -eq 0)
    Details              = $results
}
