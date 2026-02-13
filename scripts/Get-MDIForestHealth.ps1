<#
.SYNOPSIS
    Forest-wide MDI sensor health report. Discovers all DCs and checks sensor status remotely.

.DESCRIPTION
    Enumerates all domain controllers across the Active Directory forest (or specified domains),
    then remotely checks each DC for MDI sensor health using WinRM/PSRemoting.

    Per DC, it checks:
    - Connectivity (WinRM reachable)
    - MDI sensor service installed and running
    - Sensor version
    - gMSA password retrieval capability
    - Advanced audit policy (required MDI subcategories)
    - Sensor domain vs actual domain mismatch indicators

    Prompts for the gMSA account name if not provided. All checks are read-only and safe
    to run in production.

    Requires:
    - ActiveDirectory PowerShell module
    - WinRM/PSRemoting enabled on target DCs
    - Credentials with admin access to the DCs (Domain Admin or equivalent)

.PARAMETER GmsaAccountName
    The sAMAccountName of the gMSA used by MDI (without trailing $).
    If not provided, the script will prompt for it.

.PARAMETER TargetDomains
    Optional. Array of domain FQDNs to check. If omitted, discovers all domains in the forest.

.PARAMETER TargetDCs
    Optional. Array of specific DC hostnames to check. If omitted, discovers all DCs in target domains.

.PARAMETER OutputPath
    Optional. Path to export the results as a CSV file.

.PARAMETER Credential
    Optional. Credential to use for PSRemoting. If omitted, uses current user credentials.

.PARAMETER SkipRemoting
    Switch. If specified, only checks connectivity and skips PSRemoting-based checks.
    Useful if WinRM is not configured but you want a quick reachability report.

.EXAMPLE
    .\Get-MDIForestHealth.ps1

.EXAMPLE
    .\Get-MDIForestHealth.ps1 -GmsaAccountName "MDISvc" -OutputPath ".\ForestHealth.csv"

.EXAMPLE
    .\Get-MDIForestHealth.ps1 -TargetDomains @("yourdomain.com", "child.yourdomain.com")

.EXAMPLE
    .\Get-MDIForestHealth.ps1 -TargetDCs @("DC01", "DC02", "DC03") -GmsaAccountName "MDISvc"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$GmsaAccountName,

    [Parameter(Mandatory = $false)]
    [string[]]$TargetDomains,

    [Parameter(Mandatory = $false)]
    [string[]]$TargetDCs,

    [Parameter(Mandatory = $false)]
    [string]$OutputPath,

    [Parameter(Mandatory = $false)]
    [PSCredential]$Credential,

    [Parameter(Mandatory = $false)]
    [switch]$SkipRemoting
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

#region --- Startup and Discovery ---

Write-Host ""
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host "  MDI Forest-Wide Sensor Health Report" -ForegroundColor Cyan
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host "  Run From  : $env:COMPUTERNAME" -ForegroundColor White
Write-Host "  Date       : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor White
Write-Host "  User       : $env:USERDOMAIN\$env:USERNAME" -ForegroundColor White
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host ""

# Check for AD module
try {
    Import-Module ActiveDirectory -ErrorAction Stop
    Write-Host "[OK] ActiveDirectory module loaded." -ForegroundColor Green
} catch {
    Write-Error "ActiveDirectory PowerShell module is required. Install with: Install-WindowsFeature RSAT-AD-PowerShell"
    exit 1
}

# Prompt for gMSA if not provided
if (-not $GmsaAccountName) {
    $GmsaAccountName = Read-Host -Prompt "Enter the MDI gMSA account name (sAMAccountName without trailing $)"
    if ([string]::IsNullOrWhiteSpace($GmsaAccountName)) {
        Write-Error "gMSA account name is required."
        exit 1
    }
}

$gmsaFullName = if ($GmsaAccountName.EndsWith('$')) { $GmsaAccountName } else { "$GmsaAccountName$" }
$gmsaShortName = $GmsaAccountName.TrimEnd('$')
Write-Host "[OK] gMSA account: $gmsaShortName" -ForegroundColor Green
Write-Host ""

# Discover forest info
$forest = $null
$allDomains = @()
try {
    $forest = Get-ADForest -ErrorAction Stop
    Write-Host "  Forest         : $($forest.Name)" -ForegroundColor White
    Write-Host "  Forest Root    : $($forest.RootDomain)" -ForegroundColor White
    Write-Host "  Forest Domains : $($forest.Domains -join ', ')" -ForegroundColor White
    Write-Host ""
} catch {
    Write-Warning "Could not retrieve forest info: $_"
}

# Determine target domains
if ($TargetDomains -and $TargetDomains.Count -gt 0) {
    $allDomains = $TargetDomains
    Write-Host "Using specified target domains: $($allDomains -join ', ')" -ForegroundColor Yellow
} elseif ($forest) {
    $allDomains = $forest.Domains
    Write-Host "Auto-discovered $($allDomains.Count) domain(s) in the forest." -ForegroundColor Green
} else {
    $allDomains = @($env:USERDNSDOMAIN)
    Write-Host "Falling back to current domain: $($allDomains[0])" -ForegroundColor Yellow
}

Write-Host ""

# Discover DCs
$dcList = [System.Collections.ArrayList]::new()

if ($TargetDCs -and $TargetDCs.Count -gt 0) {
    # Use specified DCs
    foreach ($dc in $TargetDCs) {
        [void]$dcList.Add([PSCustomObject]@{
            HostName = $dc
            Domain   = '(specified)'
            Site     = '(unknown)'
            IPv4     = '(unknown)'
        })
    }
    Write-Host "Using $($dcList.Count) specified DC(s)." -ForegroundColor Yellow
} else {
    # Discover DCs from all target domains
    foreach ($domain in $allDomains) {
        Write-Host "Discovering DCs in: $domain..." -ForegroundColor Yellow -NoNewline
        try {
            $dcs = Get-ADDomainController -Filter * -Server $domain -ErrorAction Stop
            foreach ($dc in $dcs) {
                [void]$dcList.Add([PSCustomObject]@{
                    HostName = $dc.HostName
                    Domain   = $dc.Domain
                    Site     = $dc.Site
                    IPv4     = ($dc.IPv4Address -join ', ')
                })
            }
            Write-Host " Found $($dcs.Count)" -ForegroundColor Green
        } catch {
            Write-Host " FAILED: $_" -ForegroundColor Red
            # Try alternate discovery via DNS
            try {
                $srvRecords = Resolve-DnsName -Name "_ldap._tcp.dc._msdcs.$domain" -Type SRV -ErrorAction Stop
                foreach ($srv in $srvRecords) {
                    if ($srv.NameTarget) {
                        [void]$dcList.Add([PSCustomObject]@{
                            HostName = $srv.NameTarget
                            Domain   = $domain
                            Site     = '(DNS discovery)'
                            IPv4     = '(unknown)'
                        })
                    }
                }
                Write-Host "  Fallback DNS discovery found $($srvRecords.Count) DC(s)" -ForegroundColor Yellow
            } catch {
                Write-Warning "  DNS fallback also failed for $domain"
            }
        }
    }
}

if ($dcList.Count -eq 0) {
    Write-Error "No domain controllers found. Check AD connectivity and domain names."
    exit 1
}

Write-Host ""
Write-Host "Total DCs to check: $($dcList.Count)" -ForegroundColor Cyan
Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray
foreach ($dc in $dcList) {
    Write-Host "  $($dc.HostName) | Domain: $($dc.Domain) | Site: $($dc.Site)" -ForegroundColor Gray
}
Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host ""

#endregion

#region --- Remote Check Script Block ---

# This script block runs on each remote DC via Invoke-Command
$remoteCheckScript = {
    param([string]$GmsaShortName, [string]$GmsaFullName)

    $result = @{
        ComputerName           = $env:COMPUTERNAME
        SensorInstalled        = $false
        SensorRunning          = $false
        SensorServiceName      = ''
        SensorVersion          = ''
        SensorExePath          = ''
        GmsaTestResult         = 'Not Tested'
        GmsaTestError          = ''
        AuditPolicyStatus      = 'Not Tested'
        AuditFailedSubcats     = ''
        AuditTotalRequired     = 0
        AuditTotalPassed       = 0
        ForceSubcategoryEnabled = $false
        ActualDomain           = ''
        OSVersion              = ''
        Errors                 = [System.Collections.ArrayList]::new()
    }

    # OS and domain info
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $result.OSVersion = $os.Caption
    } catch {}

    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $result.ActualDomain = $cs.Domain
    } catch {
        $result.ActualDomain = $env:USERDNSDOMAIN
    }

    # --- Sensor Service Check ---
    $sensorSvc = $null
    try {
        $sensorSvc = Get-Service -Name "AATPSensor" -ErrorAction SilentlyContinue
        if (-not $sensorSvc) {
            $sensorSvc = Get-Service | Where-Object { $_.DisplayName -match 'Advanced Threat Protection Sensor|Defender for Identity' } | Select-Object -First 1
        }

        if ($sensorSvc) {
            $result.SensorInstalled = $true
            $result.SensorServiceName = $sensorSvc.Name
            $result.SensorRunning = ($sensorSvc.Status -eq 'Running')

            # Get sensor version from install path
            try {
                $svcWmi = Get-CimInstance -ClassName Win32_Service -Filter "Name='$($sensorSvc.Name)'" -ErrorAction Stop
                $result.SensorExePath = $svcWmi.PathName
                if ($svcWmi.PathName -match '(\d+\.\d+\.\d+\.\d+)') {
                    $result.SensorVersion = $Matches[1]
                }
            } catch {}
        }
    } catch {
        [void]$result.Errors.Add("Sensor service check failed: $_")
    }

    # --- gMSA Test ---
    try {
        $adModule = Get-Module -ListAvailable -Name ActiveDirectory -ErrorAction SilentlyContinue
        if ($adModule) {
            Import-Module ActiveDirectory -ErrorAction Stop
            $testResult = Test-ADServiceAccount -Identity $GmsaShortName -ErrorAction Stop
            $result.GmsaTestResult = if ($testResult) { 'PASS' } else { 'FAIL' }
        } else {
            $result.GmsaTestResult = 'AD Module Not Available'
        }
    } catch {
        $result.GmsaTestResult = 'ERROR'
        $result.GmsaTestError = $_.Exception.Message
    }

    # --- Audit Policy Check ---
    try {
        $auditOutput = & auditpol /get /category:* 2>&1

        if ($LASTEXITCODE -eq 0) {
            # Required subcategories for MDI
            $requiredSubcats = @(
                @{ Name = 'Directory Service Access';     NeedSuccess = $true;  NeedFailure = $true }
                @{ Name = 'Directory Service Changes';    NeedSuccess = $true;  NeedFailure = $true }
                @{ Name = 'Credential Validation';        NeedSuccess = $true;  NeedFailure = $true }
                @{ Name = 'Kerberos Authentication Service'; NeedSuccess = $true;  NeedFailure = $true }
                @{ Name = 'Kerberos Service Ticket Operations'; NeedSuccess = $true;  NeedFailure = $true }
                @{ Name = 'Computer Account Management';  NeedSuccess = $true;  NeedFailure = $true }
                @{ Name = 'Security Group Management';    NeedSuccess = $true;  NeedFailure = $true }
                @{ Name = 'User Account Management';      NeedSuccess = $true;  NeedFailure = $true }
                @{ Name = 'Logon';                        NeedSuccess = $true;  NeedFailure = $true }
                @{ Name = 'Security System Extension';    NeedSuccess = $true;  NeedFailure = $true }
            )

            $result.AuditTotalRequired = $requiredSubcats.Count
            $failedSubcats = [System.Collections.ArrayList]::new()

            foreach ($req in $requiredSubcats) {
                $line = $auditOutput | Where-Object { $_ -match "^\s*$([regex]::Escape($req.Name))\s+" } | Select-Object -First 1

                if ($line) {
                    $passed = $true
                    if ($req.NeedSuccess -and $line -notmatch 'Success') { $passed = $false }
                    if ($req.NeedFailure -and $line -notmatch 'Failure') { $passed = $false }

                    if ($passed) {
                        $result.AuditTotalPassed++
                    } else {
                        [void]$failedSubcats.Add($req.Name)
                    }
                } else {
                    [void]$failedSubcats.Add("$($req.Name) (not found)")
                }
            }

            $result.AuditFailedSubcats = $failedSubcats -join '; '
            $result.AuditPolicyStatus = if ($failedSubcats.Count -eq 0) { 'PASS' } else { 'FAIL' }
        } else {
            $result.AuditPolicyStatus = 'auditpol failed (not admin?)'
        }
    } catch {
        $result.AuditPolicyStatus = "ERROR: $_"
    }

    # --- Force Subcategory Registry Check ---
    try {
        $regVal = (Get-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Lsa' -Name 'SCENoApplyLegacyAuditPolicy' -ErrorAction SilentlyContinue).SCENoApplyLegacyAuditPolicy
        $result.ForceSubcategoryEnabled = ($regVal -eq 1)
    } catch {}

    return $result
}

#endregion

#region --- Execute Checks ---

Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host "  RUNNING HEALTH CHECKS" -ForegroundColor Cyan
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host ""

$allResults = [System.Collections.ArrayList]::new()
$dcCount = $dcList.Count
$dcNum = 0

foreach ($dc in $dcList) {
    $dcNum++
    $dcName = $dc.HostName
    Write-Host "[$dcNum/$dcCount] Checking: $dcName" -ForegroundColor Yellow -NoNewline

    $dcResult = [PSCustomObject]@{
        DCHostName             = $dcName
        Domain                 = $dc.Domain
        Site                   = $dc.Site
        Reachable              = $false
        SensorInstalled        = $false
        SensorRunning          = $false
        SensorVersion          = ''
        GmsaTestResult         = 'Not Tested'
        GmsaTestError          = ''
        AuditPolicyStatus      = 'Not Tested'
        AuditFailedSubcats     = ''
        AuditPassed            = ''
        ForceSubcategoryEnabled = ''
        ActualDomain           = ''
        OSVersion              = ''
        OverallStatus          = 'UNKNOWN'
        Errors                 = ''
    }

    # Test connectivity
    $reachable = $false
    try {
        $testConn = Test-WSMan -ComputerName $dcName -ErrorAction Stop
        $reachable = $true
        $dcResult.Reachable = $true
    } catch {
        # Fall back to ping
        try {
            $ping = Test-Connection -ComputerName $dcName -Count 1 -Quiet -ErrorAction Stop
            if ($ping) {
                Write-Host " (Ping OK, WinRM failed)" -ForegroundColor Yellow -NoNewline
                $dcResult.Reachable = $false
                $dcResult.Errors = "WinRM not reachable: $_"
            } else {
                Write-Host " UNREACHABLE" -ForegroundColor Red
                $dcResult.Errors = "Host unreachable (ping and WinRM failed)"
                $dcResult.OverallStatus = 'UNREACHABLE'
                [void]$allResults.Add($dcResult)
                Write-Host ""
                continue
            }
        } catch {
            Write-Host " UNREACHABLE" -ForegroundColor Red
            $dcResult.Errors = "Host unreachable"
            $dcResult.OverallStatus = 'UNREACHABLE'
            [void]$allResults.Add($dcResult)
            Write-Host ""
            continue
        }
    }

    if ($SkipRemoting -or -not $reachable) {
        Write-Host " (Skipping remote checks)" -ForegroundColor Gray
        $dcResult.OverallStatus = if ($reachable) { 'REACHABLE (not checked)' } else { 'WINRM FAILED' }
        [void]$allResults.Add($dcResult)
        Write-Host ""
        continue
    }

    # Run remote checks
    try {
        $invokeParams = @{
            ComputerName = $dcName
            ScriptBlock  = $remoteCheckScript
            ArgumentList = @($gmsaShortName, $gmsaFullName)
            ErrorAction  = 'Stop'
        }
        if ($Credential) {
            $invokeParams['Credential'] = $Credential
        }

        $remoteResult = Invoke-Command @invokeParams

        $dcResult.SensorInstalled        = $remoteResult.SensorInstalled
        $dcResult.SensorRunning          = $remoteResult.SensorRunning
        $dcResult.SensorVersion          = $remoteResult.SensorVersion
        $dcResult.GmsaTestResult         = $remoteResult.GmsaTestResult
        $dcResult.GmsaTestError          = $remoteResult.GmsaTestError
        $dcResult.AuditPolicyStatus      = $remoteResult.AuditPolicyStatus
        $dcResult.AuditFailedSubcats     = $remoteResult.AuditFailedSubcats
        $dcResult.AuditPassed            = "$($remoteResult.AuditTotalPassed)/$($remoteResult.AuditTotalRequired)"
        $dcResult.ForceSubcategoryEnabled = $remoteResult.ForceSubcategoryEnabled
        $dcResult.ActualDomain           = $remoteResult.ActualDomain
        $dcResult.OSVersion              = $remoteResult.OSVersion
        if ($remoteResult.Errors -and $remoteResult.Errors.Count -gt 0) {
            $dcResult.Errors = $remoteResult.Errors -join '; '
        }

        # Determine overall status
        if (-not $remoteResult.SensorInstalled) {
            $dcResult.OverallStatus = 'NO SENSOR'
        } elseif (-not $remoteResult.SensorRunning) {
            $dcResult.OverallStatus = 'SENSOR STOPPED'
        } elseif ($remoteResult.GmsaTestResult -eq 'FAIL') {
            $dcResult.OverallStatus = 'CRITICAL - gMSA FAIL'
        } elseif ($remoteResult.AuditPolicyStatus -eq 'FAIL' -and $remoteResult.GmsaTestResult -eq 'FAIL') {
            $dcResult.OverallStatus = 'CRITICAL'
        } elseif ($remoteResult.GmsaTestResult -eq 'ERROR') {
            $dcResult.OverallStatus = 'WARNING - gMSA ERROR'
        } elseif ($remoteResult.AuditPolicyStatus -eq 'FAIL') {
            $dcResult.OverallStatus = 'WARNING - AUDIT'
        } elseif ($remoteResult.GmsaTestResult -eq 'PASS' -and $remoteResult.AuditPolicyStatus -eq 'PASS' -and $remoteResult.SensorRunning) {
            $dcResult.OverallStatus = 'HEALTHY'
        } else {
            $dcResult.OverallStatus = 'CHECK DETAILS'
        }

        $statusColor = switch -Wildcard ($dcResult.OverallStatus) {
            'HEALTHY'    { 'Green' }
            'CRITICAL*'  { 'Red' }
            'WARNING*'   { 'Yellow' }
            'NO SENSOR'  { 'Red' }
            'SENSOR STOPPED' { 'Red' }
            default      { 'Gray' }
        }

        Write-Host " $($dcResult.OverallStatus)" -ForegroundColor $statusColor

    } catch {
        Write-Host " REMOTE ERROR: $_" -ForegroundColor Red
        $dcResult.OverallStatus = 'REMOTE ERROR'
        $dcResult.Errors = "$_"
    }

    [void]$allResults.Add($dcResult)
}

Write-Host ""

#endregion

#region --- Summary Report ---

Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host "  FOREST HEALTH SUMMARY" -ForegroundColor Cyan
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host ""

# Count statuses
$healthy       = ($allResults | Where-Object { $_.OverallStatus -eq 'HEALTHY' }).Count
$critical      = ($allResults | Where-Object { $_.OverallStatus -match 'CRITICAL' }).Count
$warning       = ($allResults | Where-Object { $_.OverallStatus -match 'WARNING' }).Count
$noSensor      = ($allResults | Where-Object { $_.OverallStatus -eq 'NO SENSOR' }).Count
$stopped       = ($allResults | Where-Object { $_.OverallStatus -eq 'SENSOR STOPPED' }).Count
$unreachable   = ($allResults | Where-Object { $_.OverallStatus -eq 'UNREACHABLE' }).Count
$remoteError   = ($allResults | Where-Object { $_.OverallStatus -eq 'REMOTE ERROR' }).Count
$other         = $allResults.Count - $healthy - $critical - $warning - $noSensor - $stopped - $unreachable - $remoteError

Write-Host "  Total DCs Checked  : $($allResults.Count)" -ForegroundColor White
Write-Host ""
Write-Host "  Healthy            : $healthy" -ForegroundColor $(if ($healthy -gt 0) { 'Green' } else { 'Gray' })
Write-Host "  Critical           : $critical" -ForegroundColor $(if ($critical -gt 0) { 'Red' } else { 'Gray' })
Write-Host "  Warning            : $warning" -ForegroundColor $(if ($warning -gt 0) { 'Yellow' } else { 'Gray' })
Write-Host "  No Sensor          : $noSensor" -ForegroundColor $(if ($noSensor -gt 0) { 'Red' } else { 'Gray' })
Write-Host "  Sensor Stopped     : $stopped" -ForegroundColor $(if ($stopped -gt 0) { 'Red' } else { 'Gray' })
Write-Host "  Unreachable        : $unreachable" -ForegroundColor $(if ($unreachable -gt 0) { 'Red' } else { 'Gray' })
Write-Host "  Remote Error       : $remoteError" -ForegroundColor $(if ($remoteError -gt 0) { 'Yellow' } else { 'Gray' })
if ($other -gt 0) {
    Write-Host "  Other              : $other" -ForegroundColor Gray
}
Write-Host ""

# Detailed table
Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "  DETAILED RESULTS" -ForegroundColor Cyan
Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host ""

# Sort: critical/errors first, then healthy
$statusOrder = @{
    'CRITICAL - gMSA FAIL' = 0
    'CRITICAL'             = 1
    'SENSOR STOPPED'       = 2
    'NO SENSOR'            = 3
    'WARNING - gMSA ERROR' = 4
    'WARNING - AUDIT'      = 5
    'UNREACHABLE'          = 6
    'REMOTE ERROR'         = 7
    'CHECK DETAILS'        = 8
    'HEALTHY'              = 9
}

$sortedResults = $allResults | Sort-Object {
    $order = $statusOrder[$_.OverallStatus]
    if ($null -eq $order) { 8 } else { $order }
}

foreach ($r in $sortedResults) {
    $statusColor = switch -Wildcard ($r.OverallStatus) {
        'HEALTHY'        { 'Green' }
        'CRITICAL*'      { 'Red' }
        'WARNING*'       { 'Yellow' }
        'NO SENSOR'      { 'Red' }
        'SENSOR STOPPED' { 'Red' }
        'UNREACHABLE'    { 'Red' }
        default          { 'Gray' }
    }

    Write-Host "  $($r.DCHostName)" -ForegroundColor White -NoNewline
    Write-Host "  [$($r.OverallStatus)]" -ForegroundColor $statusColor
    Write-Host "    Domain          : $($r.Domain)" -ForegroundColor Gray

    if ($r.ActualDomain -and $r.ActualDomain -ne $r.Domain -and $r.ActualDomain -ne '(specified)') {
        Write-Host "    Actual Domain   : $($r.ActualDomain)" -ForegroundColor Yellow
        if ($r.Domain -ne '(specified)' -and $r.Domain -ne $r.ActualDomain) {
            Write-Host "    ** DOMAIN MISMATCH — expected '$($r.Domain)', DC reports '$($r.ActualDomain)' **" -ForegroundColor Red
        }
    }

    if ($r.Reachable -or $r.SensorInstalled) {
        Write-Host "    Sensor          : $(if ($r.SensorInstalled) { 'Installed' } else { 'NOT INSTALLED' }) | $(if ($r.SensorRunning) { 'Running' } else { 'NOT Running' })" -ForegroundColor $(if ($r.SensorRunning) { 'Gray' } else { 'Yellow' })
        if ($r.SensorVersion) {
            Write-Host "    Sensor Version  : $($r.SensorVersion)" -ForegroundColor Gray
        }
        Write-Host "    gMSA Test       : $($r.GmsaTestResult)" -ForegroundColor $(switch ($r.GmsaTestResult) { 'PASS' { 'Green' } 'FAIL' { 'Red' } default { 'Yellow' } })
        if ($r.GmsaTestError) {
            Write-Host "    gMSA Error      : $($r.GmsaTestError)" -ForegroundColor Red
        }
        Write-Host "    Audit Policy    : $($r.AuditPolicyStatus) ($($r.AuditPassed) passed)" -ForegroundColor $(switch ($r.AuditPolicyStatus) { 'PASS' { 'Green' } 'FAIL' { 'Red' } default { 'Yellow' } })
        if ($r.AuditFailedSubcats) {
            Write-Host "    Audit Failures  : $($r.AuditFailedSubcats)" -ForegroundColor Red
        }
        Write-Host "    Force Subcategory: $($r.ForceSubcategoryEnabled)" -ForegroundColor $(if ($r.ForceSubcategoryEnabled) { 'Green' } else { 'Yellow' })
    }

    if ($r.Errors) {
        Write-Host "    Errors          : $($r.Errors)" -ForegroundColor Red
    }
    Write-Host ""
}

# Recommendations
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host "  RECOMMENDATIONS" -ForegroundColor Cyan
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host ""

$gmsaFailDCs = $allResults | Where-Object { $_.GmsaTestResult -eq 'FAIL' }
$auditFailDCs = $allResults | Where-Object { $_.AuditPolicyStatus -eq 'FAIL' }
$noSensorDCs = $allResults | Where-Object { $_.OverallStatus -eq 'NO SENSOR' }
$stoppedDCs = $allResults | Where-Object { $_.OverallStatus -eq 'SENSOR STOPPED' }
$unreachDCs = $allResults | Where-Object { $_.OverallStatus -eq 'UNREACHABLE' }

if ($gmsaFailDCs.Count -gt 0) {
    Write-Host "  [PRIORITY] gMSA password retrieval is failing on $($gmsaFailDCs.Count) DC(s):" -ForegroundColor Red
    foreach ($dc in $gmsaFailDCs) {
        Write-Host "    - $($dc.DCHostName) ($($dc.Domain))" -ForegroundColor White
    }
    Write-Host "  Fix: Verify PrincipalsAllowedToRetrieveManagedPassword for '$gmsaShortName'" -ForegroundColor Yellow
    Write-Host "  Run Test-MDIGmsaHealth.ps1 on each affected DC for detailed diagnostics." -ForegroundColor Yellow
    Write-Host ""
}

if ($auditFailDCs.Count -gt 0) {
    Write-Host "  [ACTION] Audit policy is misconfigured on $($auditFailDCs.Count) DC(s):" -ForegroundColor Yellow
    foreach ($dc in $auditFailDCs) {
        Write-Host "    - $($dc.DCHostName): $($dc.AuditFailedSubcats)" -ForegroundColor White
    }
    Write-Host "  Fix: Run Test-MDIAdvancedAudit.ps1 -FixPolicy on each affected DC," -ForegroundColor Yellow
    Write-Host "  or update the GPO for a permanent fix." -ForegroundColor Yellow
    Write-Host "  Note: If gMSA is also failing, fix gMSA first — the portal may report" -ForegroundColor Yellow
    Write-Host "  auditing as disabled simply because it cannot query the DC." -ForegroundColor Yellow
    Write-Host ""
}

if ($noSensorDCs.Count -gt 0) {
    Write-Host "  [ACTION] MDI sensor is not installed on $($noSensorDCs.Count) DC(s):" -ForegroundColor Red
    foreach ($dc in $noSensorDCs) {
        Write-Host "    - $($dc.DCHostName) ($($dc.Domain))" -ForegroundColor White
    }
    Write-Host ""
}

if ($stoppedDCs.Count -gt 0) {
    Write-Host "  [ACTION] MDI sensor is stopped on $($stoppedDCs.Count) DC(s):" -ForegroundColor Red
    foreach ($dc in $stoppedDCs) {
        Write-Host "    - $($dc.DCHostName) ($($dc.Domain))" -ForegroundColor White
    }
    Write-Host "  Fix: Start-Service AATPSensor on the affected DCs." -ForegroundColor Yellow
    Write-Host ""
}

if ($unreachDCs.Count -gt 0) {
    Write-Host "  [INFO] $($unreachDCs.Count) DC(s) were unreachable:" -ForegroundColor Yellow
    foreach ($dc in $unreachDCs) {
        Write-Host "    - $($dc.DCHostName)" -ForegroundColor White
    }
    Write-Host "  Check network connectivity and WinRM configuration." -ForegroundColor Yellow
    Write-Host ""
}

# Version comparison
$versions = $allResults | Where-Object { $_.SensorVersion } | Select-Object -ExpandProperty SensorVersion -Unique
if ($versions.Count -gt 1) {
    Write-Host "  [INFO] Multiple sensor versions detected across the forest:" -ForegroundColor Yellow
    foreach ($v in $versions) {
        $dcsWith = ($allResults | Where-Object { $_.SensorVersion -eq $v }).DCHostName -join ', '
        Write-Host "    - $v : $dcsWith" -ForegroundColor White
    }
    Write-Host "  Consider updating all sensors to the same version." -ForegroundColor Yellow
    Write-Host ""
}

if ($healthy -eq $allResults.Count) {
    Write-Host "  All $($allResults.Count) DCs are HEALTHY. No action needed." -ForegroundColor Green
    Write-Host ""
}

Write-Host "=====================================================================" -ForegroundColor Cyan

#endregion

#region --- Export ---

if ($OutputPath) {
    $exportData = $allResults | Select-Object `
        DCHostName, Domain, ActualDomain, Site, Reachable, OverallStatus,
        SensorInstalled, SensorRunning, SensorVersion,
        GmsaTestResult, GmsaTestError,
        AuditPolicyStatus, AuditPassed, AuditFailedSubcats, ForceSubcategoryEnabled,
        OSVersion, Errors

    $exportData | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8
    Write-Host ""
    Write-Host "Results exported to: $OutputPath" -ForegroundColor Green
}

#endregion

# Return results for pipeline use
$allResults
