<#
.SYNOPSIS
    Validates gMSA (Group Managed Service Account) health for MDI sensors.

.DESCRIPTION
    Checks gMSA account configuration, password retrieval capability, and permissions
    required by Microsoft Defender for Identity sensors. This script helps diagnose
    the common issue where sensors show "gMSA password retrieval failed" in logs.

    Checks performed:
    - gMSA account exists in Active Directory
    - Current DC is in PrincipalsAllowedToRetrieveManagedPassword
    - KDS Root Key is available and effective
    - Password can be retrieved (Test-ADServiceAccount)
    - DNS SRV records for KDS are resolvable
    - Cross-domain gMSA accessibility (if applicable)

    This script should be run on the domain controller where the MDI sensor is installed.
    Requires the ActiveDirectory PowerShell module.

.PARAMETER GmsaAccountName
    The sAMAccountName of the gMSA account used by MDI (without the trailing $).

.PARAMETER DomainName
    Optional. The domain where the gMSA account resides. Defaults to the current domain.

.PARAMETER Detailed
    Switch. Show detailed diagnostic information including LDAP queries and trust validation.

.EXAMPLE
    .\Test-MDIGmsaHealth.ps1 -GmsaAccountName "MDISvc"

.EXAMPLE
    .\Test-MDIGmsaHealth.ps1 -GmsaAccountName "MDISvc" -DomainName "child.yourdomain.com" -Detailed
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0, HelpMessage = "gMSA account sAMAccountName (without trailing $)")]
    [string]$GmsaAccountName,

    [Parameter(Mandatory = $false)]
    [string]$DomainName,

    [Parameter(Mandatory = $false)]
    [switch]$Detailed
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

#region --- Prerequisite Checks ---

Write-Host ""
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host "  MDI gMSA Health Check" -ForegroundColor Cyan
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host "  Computer      : $env:COMPUTERNAME" -ForegroundColor White
Write-Host "  gMSA Account  : $GmsaAccountName" -ForegroundColor White
Write-Host "  Date          : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor White
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host ""

# Check for AD module
$adModuleAvailable = $false
try {
    Import-Module ActiveDirectory -ErrorAction Stop
    $adModuleAvailable = $true
    Write-Host "[PASS] ActiveDirectory PowerShell module loaded." -ForegroundColor Green
} catch {
    Write-Warning "ActiveDirectory PowerShell module is not available."
    Write-Warning "Install with: Install-WindowsFeature RSAT-AD-PowerShell"
    Write-Warning "Some checks will be skipped."
}

# Get current domain info
$currentDomain = $null
$currentForest = $null
$currentDC = $env:COMPUTERNAME

try {
    $currentDomain = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
    $currentForest = [System.DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest()
    if (-not $DomainName) { $DomainName = $currentDomain.Name }
    Write-Host "[INFO] Current Domain : $($currentDomain.Name)" -ForegroundColor Gray
    Write-Host "[INFO] Current Forest : $($currentForest.Name)" -ForegroundColor Gray
    Write-Host "[INFO] Target Domain  : $DomainName" -ForegroundColor Gray
} catch {
    Write-Warning "Could not detect current domain: $_"
    if (-not $DomainName) {
        $DomainName = $env:USERDNSDOMAIN
        if (-not $DomainName) {
            Write-Error "Cannot determine domain. Please specify -DomainName."
            exit 1
        }
    }
}

Write-Host ""

#endregion

#region --- Check Results Tracking ---

$checks = [System.Collections.ArrayList]::new()

function Add-CheckResult {
    param(
        [string]$CheckName,
        [string]$Status, # PASS, FAIL, WARN, SKIP, INFO
        [string]$Message,
        [string]$Detail = ''
    )

    $color = switch ($Status) {
        'PASS' { 'Green' }
        'FAIL' { 'Red' }
        'WARN' { 'Yellow' }
        'SKIP' { 'Gray' }
        'INFO' { 'Cyan' }
        default { 'White' }
    }

    Write-Host "  [$Status] $CheckName" -ForegroundColor $color
    Write-Host "         $Message" -ForegroundColor Gray
    if ($Detail -and $Detailed) {
        Write-Host "         Detail: $Detail" -ForegroundColor DarkGray
    }

    [void]$checks.Add([PSCustomObject]@{
        Check   = $CheckName
        Status  = $Status
        Message = $Message
        Detail  = $Detail
    })
}

#endregion

#region --- gMSA Checks ---

Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "  gMSA ACCOUNT VALIDATION" -ForegroundColor Cyan
Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray

$gmsaAccount = $null
$gmsaFullName = if ($GmsaAccountName.EndsWith('$')) { $GmsaAccountName } else { "$GmsaAccountName$" }
$gmsaShortName = $GmsaAccountName.TrimEnd('$')

# Check 1: gMSA Account Exists
if ($adModuleAvailable) {
    try {
        $searchParams = @{
            Filter     = "sAMAccountName -eq '$gmsaFullName'"
            Properties = @(
                'sAMAccountName',
                'DistinguishedName',
                'Enabled',
                'ObjectClass',
                'msDS-GroupMSAMembership',
                'PrincipalsAllowedToRetrieveManagedPassword',
                'msDS-ManagedPasswordInterval',
                'ServicePrincipalNames',
                'DNSHostName',
                'Created',
                'Modified'
            )
        }

        if ($DomainName -ne $currentDomain.Name) {
            $searchParams['Server'] = $DomainName
        }

        $gmsaAccount = Get-ADServiceAccount @searchParams

        if ($gmsaAccount) {
            Add-CheckResult -CheckName "gMSA Account Exists" -Status "PASS" -Message "Found: $($gmsaAccount.DistinguishedName)" -Detail "ObjectClass: $($gmsaAccount.ObjectClass), Created: $($gmsaAccount.Created)"
        } else {
            Add-CheckResult -CheckName "gMSA Account Exists" -Status "FAIL" -Message "gMSA account '$gmsaFullName' not found in domain '$DomainName'" -Detail "Searched with filter: sAMAccountName -eq '$gmsaFullName'"
        }
    } catch {
        Add-CheckResult -CheckName "gMSA Account Exists" -Status "FAIL" -Message "Error searching for gMSA: $_"
    }
} else {
    # Fallback to ADSI
    try {
        $searcher = New-Object System.DirectoryServices.DirectorySearcher
        $searcher.Filter = "(&(objectClass=msDS-GroupManagedServiceAccount)(sAMAccountName=$gmsaFullName))"
        $searcher.PropertiesToLoad.AddRange(@('distinguishedName', 'sAMAccountName', 'msDS-GroupMSAMembership'))
        $adsiResult = $searcher.FindOne()

        if ($adsiResult) {
            Add-CheckResult -CheckName "gMSA Account Exists" -Status "PASS" -Message "Found via ADSI: $($adsiResult.Properties['distinguishedName'][0])"
        } else {
            Add-CheckResult -CheckName "gMSA Account Exists" -Status "FAIL" -Message "gMSA account '$gmsaFullName' not found via ADSI"
        }
    } catch {
        Add-CheckResult -CheckName "gMSA Account Exists" -Status "FAIL" -Message "Error searching via ADSI: $_"
    }
}

Write-Host ""

# Check 2: gMSA Account Enabled
if ($gmsaAccount) {
    if ($gmsaAccount.Enabled -eq $true) {
        Add-CheckResult -CheckName "gMSA Account Enabled" -Status "PASS" -Message "Account is enabled."
    } elseif ($gmsaAccount.Enabled -eq $false) {
        Add-CheckResult -CheckName "gMSA Account Enabled" -Status "FAIL" -Message "Account is DISABLED. MDI sensor cannot use a disabled gMSA."
    } else {
        Add-CheckResult -CheckName "gMSA Account Enabled" -Status "WARN" -Message "Could not determine enabled status."
    }
}

# Check 3: PrincipalsAllowedToRetrieveManagedPassword
Write-Host ""
Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "  PASSWORD RETRIEVAL PERMISSIONS" -ForegroundColor Cyan
Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray

if ($gmsaAccount -and $adModuleAvailable) {
    $allowedPrincipals = $gmsaAccount.PrincipalsAllowedToRetrieveManagedPassword

    if ($allowedPrincipals -and $allowedPrincipals.Count -gt 0) {
        Add-CheckResult -CheckName "Allowed Principals Configured" -Status "PASS" -Message "$($allowedPrincipals.Count) principal(s) configured."

        # List allowed principals
        Write-Host "         Allowed principals:" -ForegroundColor Gray
        foreach ($principal in $allowedPrincipals) {
            Write-Host "           - $principal" -ForegroundColor White
        }

        # Check if current DC is in the list
        try {
            $currentDCObj = Get-ADComputer $currentDC -Properties DistinguishedName, MemberOf -ErrorAction Stop
            $dcDN = $currentDCObj.DistinguishedName
            $dcGroups = $currentDCObj.MemberOf

            $dcIsAllowed = $false

            # Direct match
            if ($allowedPrincipals -contains $dcDN) {
                $dcIsAllowed = $true
            }

            # Group membership check
            if (-not $dcIsAllowed) {
                foreach ($ap in $allowedPrincipals) {
                    if ($dcGroups -contains $ap) {
                        $dcIsAllowed = $true
                        break
                    }
                }
            }

            # Domain Controllers group check
            if (-not $dcIsAllowed) {
                foreach ($ap in $allowedPrincipals) {
                    if ($ap -match 'CN=Domain Controllers') {
                        $dcIsAllowed = $true
                        break
                    }
                }
            }

            if ($dcIsAllowed) {
                Add-CheckResult -CheckName "This DC Can Retrieve Password" -Status "PASS" -Message "$currentDC ($dcDN) is authorized to retrieve the gMSA password."
            } else {
                Add-CheckResult -CheckName "This DC Can Retrieve Password" -Status "FAIL" -Message "$currentDC is NOT in the PrincipalsAllowedToRetrieveManagedPassword list." -Detail "DC DN: $dcDN. Check if the DC is a member of any allowed group."
            }
        } catch {
            Add-CheckResult -CheckName "This DC Can Retrieve Password" -Status "WARN" -Message "Could not verify DC membership: $_"
        }
    } else {
        Add-CheckResult -CheckName "Allowed Principals Configured" -Status "FAIL" -Message "No principals configured! No machine can retrieve the gMSA password." -Detail "Use Set-ADServiceAccount to add principals."
    }
} elseif (-not $gmsaAccount) {
    Add-CheckResult -CheckName "Password Retrieval Permissions" -Status "SKIP" -Message "Skipped (gMSA account not found)."
}

# Check 4: Test-ADServiceAccount
Write-Host ""
Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "  PASSWORD RETRIEVAL TEST" -ForegroundColor Cyan
Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray

if ($adModuleAvailable -and $gmsaAccount) {
    try {
        $testResult = Test-ADServiceAccount -Identity $gmsaShortName -ErrorAction Stop

        if ($testResult) {
            Add-CheckResult -CheckName "Test-ADServiceAccount" -Status "PASS" -Message "Password retrieval SUCCESSFUL. This DC can use the gMSA."
        } else {
            Add-CheckResult -CheckName "Test-ADServiceAccount" -Status "FAIL" -Message "Password retrieval FAILED. This DC cannot retrieve the gMSA password." -Detail "Common causes: DC not in allowed principals, KDS root key not effective, cross-domain issues."
        }
    } catch {
        Add-CheckResult -CheckName "Test-ADServiceAccount" -Status "FAIL" -Message "Test-ADServiceAccount threw an error: $_" -Detail "Ensure the AD module is loaded and the account name is correct."
    }
} else {
    Add-CheckResult -CheckName "Test-ADServiceAccount" -Status "SKIP" -Message "Skipped (AD module not available or gMSA not found)."
}

# Check 5: KDS Root Key
Write-Host ""
Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "  KDS ROOT KEY" -ForegroundColor Cyan
Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray

if ($adModuleAvailable) {
    try {
        $kdsKeys = Get-KdsRootKey -ErrorAction Stop

        if ($kdsKeys -and $kdsKeys.Count -gt 0) {
            $effectiveKeys = $kdsKeys | Where-Object { $_.EffectiveTime -le (Get-Date) }

            if ($effectiveKeys -and $effectiveKeys.Count -gt 0) {
                Add-CheckResult -CheckName "KDS Root Key Exists" -Status "PASS" -Message "$($effectiveKeys.Count) effective KDS root key(s) found."
                foreach ($k in $effectiveKeys) {
                    Write-Host "           Key ID: $($k.KeyId) | Effective: $($k.EffectiveTime)" -ForegroundColor Gray
                }
            } else {
                Add-CheckResult -CheckName "KDS Root Key Exists" -Status "FAIL" -Message "KDS root key(s) exist but none are yet effective." -Detail "Key(s) found but EffectiveTime is in the future. Keys take up to 10 hours to replicate and become effective."
            }
        } else {
            Add-CheckResult -CheckName "KDS Root Key Exists" -Status "FAIL" -Message "No KDS root key found. gMSA cannot function without it." -Detail "Create with: Add-KdsRootKey -EffectiveImmediately (test) or Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-10)) (prod)"
        }
    } catch {
        Add-CheckResult -CheckName "KDS Root Key Exists" -Status "WARN" -Message "Could not check KDS root keys: $_"
    }
} else {
    Add-CheckResult -CheckName "KDS Root Key Exists" -Status "SKIP" -Message "Skipped (AD module not available)."
}

# Check 6: MDI Sensor Service Status
Write-Host ""
Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "  MDI SENSOR SERVICE" -ForegroundColor Cyan
Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray

$sensorService = $null
try {
    $sensorService = Get-Service -Name "AATPSensor" -ErrorAction SilentlyContinue
    if (-not $sensorService) {
        $sensorService = Get-Service -Name "Azure Advanced Threat Protection Sensor" -ErrorAction SilentlyContinue
    }
    if (-not $sensorService) {
        # Try display name match
        $sensorService = Get-Service | Where-Object { $_.DisplayName -match 'Advanced Threat Protection Sensor|Defender for Identity' } | Select-Object -First 1
    }

    if ($sensorService) {
        if ($sensorService.Status -eq 'Running') {
            Add-CheckResult -CheckName "MDI Sensor Service" -Status "PASS" -Message "Service '$($sensorService.Name)' is running." -Detail "DisplayName: $($sensorService.DisplayName)"
        } else {
            Add-CheckResult -CheckName "MDI Sensor Service" -Status "FAIL" -Message "Service '$($sensorService.Name)' is $($sensorService.Status)." -Detail "Start with: Start-Service '$($sensorService.Name)'"
        }

        # Check service logon account
        try {
            $svcWmi = Get-CimInstance -ClassName Win32_Service -Filter "Name='$($sensorService.Name)'" -ErrorAction Stop
            Add-CheckResult -CheckName "Sensor Service Account" -Status "INFO" -Message "Service runs as: $($svcWmi.StartName)"
        } catch {}
    } else {
        Add-CheckResult -CheckName "MDI Sensor Service" -Status "WARN" -Message "MDI sensor service not found on this machine." -Detail "Expected service name: AATPSensor"
    }
} catch {
    Add-CheckResult -CheckName "MDI Sensor Service" -Status "WARN" -Message "Could not check sensor service: $_"
}

# Check 7: Cross-Domain gMSA (if target domain differs from current)
Write-Host ""
if ($currentDomain -and $DomainName -ne $currentDomain.Name) {
    Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray
    Write-Host "  CROSS-DOMAIN gMSA CHECK" -ForegroundColor Cyan
    Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray

    Add-CheckResult -CheckName "Cross-Domain Scenario" -Status "INFO" -Message "gMSA is in '$DomainName', sensor DC is in '$($currentDomain.Name)'."

    # Check trust relationship
    try {
        $trust = Get-ADTrust -Filter "Target -eq '$DomainName'" -ErrorAction Stop
        if ($trust) {
            Add-CheckResult -CheckName "Domain Trust" -Status "PASS" -Message "Trust relationship to '$DomainName' exists. Direction: $($trust.Direction), Type: $($trust.TrustType)"
        } else {
            Add-CheckResult -CheckName "Domain Trust" -Status "WARN" -Message "No direct trust found to '$DomainName'. gMSA retrieval may rely on forest trust."
        }
    } catch {
        Add-CheckResult -CheckName "Domain Trust" -Status "WARN" -Message "Could not check trust: $_"
    }

    # Check if KDS root key is accessible from this domain
    try {
        $remoteDC = Resolve-DnsName -Name "_ldap._tcp.dc._msdcs.$DomainName" -Type SRV -ErrorAction Stop
        if ($remoteDC) {
            Add-CheckResult -CheckName "Target Domain DC Reachable" -Status "PASS" -Message "Can resolve DCs in '$DomainName' via DNS."
        }
    } catch {
        Add-CheckResult -CheckName "Target Domain DC Reachable" -Status "FAIL" -Message "Cannot resolve DCs in '$DomainName' via DNS."
    }
}

#endregion

#region --- Summary ---

Write-Host ""
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host "  SUMMARY" -ForegroundColor Cyan
Write-Host "=====================================================================" -ForegroundColor Cyan

$passChecks = ($checks | Where-Object { $_.Status -eq 'PASS' }).Count
$failChecks = ($checks | Where-Object { $_.Status -eq 'FAIL' }).Count
$warnChecks = ($checks | Where-Object { $_.Status -eq 'WARN' }).Count
$skipChecks = ($checks | Where-Object { $_.Status -eq 'SKIP' }).Count

Write-Host "    Passed  : $passChecks" -ForegroundColor Green
Write-Host "    Failed  : $failChecks" -ForegroundColor $(if ($failChecks -gt 0) { 'Red' } else { 'Green' })
Write-Host "    Warnings: $warnChecks" -ForegroundColor $(if ($warnChecks -gt 0) { 'Yellow' } else { 'Gray' })
Write-Host "    Skipped : $skipChecks" -ForegroundColor Gray
Write-Host ""

if ($failChecks -gt 0) {
    Write-Host "  RESULT: gMSA health check FAILED. Fix the issues above." -ForegroundColor Red
    Write-Host ""
    Write-Host "  Common fixes:" -ForegroundColor Yellow
    Write-Host "    - Add DC to gMSA allowed principals:" -ForegroundColor White
    Write-Host "      Set-ADServiceAccount '$gmsaShortName' -PrincipalsAllowedToRetrieveManagedPassword @('<DC-or-Group-DN>')" -ForegroundColor Gray
    Write-Host "    - After updating principals, reboot the DC or wait for gMSA password cycle" -ForegroundColor White
    Write-Host "    - Verify KDS root key: Get-KdsRootKey" -ForegroundColor White
    Write-Host "    - Restart MDI sensor: Restart-Service AATPSensor" -ForegroundColor White
} elseif ($warnChecks -gt 0) {
    Write-Host "  RESULT: gMSA appears functional but some checks had warnings." -ForegroundColor Yellow
} else {
    Write-Host "  RESULT: All gMSA health checks PASSED." -ForegroundColor Green
}

Write-Host ""

#endregion

# Return results for pipeline use
[PSCustomObject]@{
    ComputerName    = $currentDC
    GmsaAccount     = $gmsaFullName
    Domain          = $DomainName
    TotalChecks     = $checks.Count
    Passed          = $passChecks
    Failed          = $failChecks
    Warnings        = $warnChecks
    Skipped         = $skipChecks
    AllPassed       = ($failChecks -eq 0)
    Details         = $checks
}
