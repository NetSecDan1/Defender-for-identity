<#
.SYNOPSIS
    Diagnoses MDI Network Name Resolution (NNR) issues on a domain controller.

.DESCRIPTION
    MDI sensors use multiple methods for Network Name Resolution (NNR) to correlate
    IP addresses to computer identities. When legacy protocols are disabled as part
    of DC hardening, NNR success rates can drop, triggering portal alerts.

    This script checks:
    - DNS reverse lookup zone configuration
    - NTLM availability (often disabled in hardened DCs)
    - NetBIOS over TCP/IP status
    - LLMNR configuration
    - SMBv1 protocol status
    - RDP listener status (used for NNR via RDP)
    - DNS client configuration
    - MDI sensor NNR-related log entries
    - Windows Firewall rules affecting NNR

    Run this on the domain controller where the MDI sensor is installed.

.PARAMETER CheckRemoteTargets
    Optional. Array of IP addresses to test name resolution against.

.PARAMETER SensorLogPath
    Optional. Path to MDI sensor logs for NNR-specific log analysis.
    Default: "C:\Program Files\Azure Advanced Threat Protection Sensor\*\Logs"

.PARAMETER IncludeFirewall
    Switch. Include Windows Firewall rule analysis for NNR-related ports.

.EXAMPLE
    .\Test-MDINameResolution.ps1

.EXAMPLE
    .\Test-MDINameResolution.ps1 -CheckRemoteTargets @("10.0.0.1", "10.0.0.2") -IncludeFirewall

.EXAMPLE
    .\Test-MDINameResolution.ps1 -SensorLogPath "C:\ExportedLogs\MySensor"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string[]]$CheckRemoteTargets,

    [Parameter(Mandatory = $false)]
    [string]$SensorLogPath = "C:\Program Files\Azure Advanced Threat Protection Sensor\*\Logs",

    [Parameter(Mandatory = $false)]
    [switch]$IncludeFirewall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

#region --- Helper ---

$checks = [System.Collections.ArrayList]::new()

function Add-Check {
    param(
        [string]$Name,
        [string]$Status,
        [string]$Message,
        [string]$Impact = '',
        [string]$Remediation = ''
    )

    $color = switch ($Status) {
        'PASS'     { 'Green' }
        'FAIL'     { 'Red' }
        'WARN'     { 'Yellow' }
        'INFO'     { 'Cyan' }
        'EXPECTED' { 'DarkYellow' }
        default    { 'White' }
    }

    Write-Host "  [$Status] $Name" -ForegroundColor $color
    Write-Host "         $Message" -ForegroundColor Gray
    if ($Impact) {
        Write-Host "         Impact: $Impact" -ForegroundColor DarkGray
    }
    if ($Remediation -and $Status -in @('FAIL', 'WARN')) {
        Write-Host "         Fix: $Remediation" -ForegroundColor Yellow
    }

    [void]$checks.Add([PSCustomObject]@{
        Check       = $Name
        Status      = $Status
        Message     = $Message
        Impact      = $Impact
        Remediation = $Remediation
    })
}

#endregion

#region --- Header ---

Write-Host ""
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host "  MDI Name Resolution (NNR) Diagnostic" -ForegroundColor Cyan
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host "  Computer : $env:COMPUTERNAME" -ForegroundColor White
Write-Host "  Date     : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor White
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host ""

#endregion

#region --- DNS Checks ---

Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "  DNS CONFIGURATION" -ForegroundColor Cyan
Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray

# Check DNS server role
try {
    $dnsService = Get-Service -Name 'DNS' -ErrorAction SilentlyContinue
    if ($dnsService -and $dnsService.Status -eq 'Running') {
        Add-Check -Name "DNS Server Role" -Status "PASS" -Message "DNS Server service is running on this DC."
    } elseif ($dnsService) {
        Add-Check -Name "DNS Server Role" -Status "FAIL" -Message "DNS Server service exists but is $($dnsService.Status)." -Remediation "Start the DNS Server service."
    } else {
        Add-Check -Name "DNS Server Role" -Status "INFO" -Message "DNS Server role is not installed on this DC."
    }
} catch {
    Add-Check -Name "DNS Server Role" -Status "WARN" -Message "Could not check DNS Server service: $_"
}

# Check reverse lookup zones
try {
    $dnsServerModule = Get-Module -ListAvailable -Name DnsServer -ErrorAction SilentlyContinue
    if ($dnsServerModule) {
        Import-Module DnsServer -ErrorAction Stop
        $reverseZones = Get-DnsServerZone -ErrorAction Stop | Where-Object { $_.IsReverseLookupZone -eq $true -and $_.ZoneName -ne '0.in-addr.arpa' -and $_.ZoneName -ne '127.in-addr.arpa' -and $_.ZoneName -ne '255.in-addr.arpa' }

        if ($reverseZones -and $reverseZones.Count -gt 0) {
            Add-Check -Name "DNS Reverse Lookup Zones" -Status "PASS" -Message "$($reverseZones.Count) reverse lookup zone(s) configured."
            foreach ($rz in $reverseZones) {
                Write-Host "           - $($rz.ZoneName) (Type: $($rz.ZoneType))" -ForegroundColor Gray
            }
        } else {
            Add-Check -Name "DNS Reverse Lookup Zones" -Status "WARN" -Message "No reverse lookup zones found (excluding localhost)." -Impact "MDI NNR relies heavily on reverse DNS. Without reverse zones, IP-to-name resolution will fail for DNS method." -Remediation "Create reverse lookup zones for your IP subnets in DNS Manager."
        }
    } else {
        Add-Check -Name "DNS Reverse Lookup Zones" -Status "INFO" -Message "DnsServer module not available. Cannot check reverse zones."
    }
} catch {
    Add-Check -Name "DNS Reverse Lookup Zones" -Status "WARN" -Message "Could not check reverse lookup zones: $_"
}

# Test reverse DNS for this DC
try {
    $dcIPs = [System.Net.Dns]::GetHostAddresses($env:COMPUTERNAME) | Where-Object { $_.AddressFamily -eq 'InterNetwork' }
    foreach ($ip in $dcIPs) {
        try {
            $ptrResult = Resolve-DnsName -Name $ip.IPAddressToString -Type PTR -ErrorAction Stop
            if ($ptrResult) {
                Add-Check -Name "Reverse DNS ($($ip.IPAddressToString))" -Status "PASS" -Message "Resolves to: $($ptrResult.NameHost)"
            }
        } catch {
            Add-Check -Name "Reverse DNS ($($ip.IPAddressToString))" -Status "WARN" -Message "No PTR record for this DC IP." -Impact "Other sensors may not be able to resolve this DC via reverse DNS." -Remediation "Add a PTR record for $($ip.IPAddressToString) in the appropriate reverse lookup zone."
        }
    }
} catch {
    Add-Check -Name "Reverse DNS (Self)" -Status "WARN" -Message "Could not test reverse DNS for this DC: $_"
}

Write-Host ""

#endregion

#region --- Protocol Checks (NNR Methods) ---

Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "  NNR PROTOCOL AVAILABILITY" -ForegroundColor Cyan
Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host ""
Write-Host "  MDI uses these methods for name resolution (in order):" -ForegroundColor White
Write-Host "    1. NTLM over RPC" -ForegroundColor Gray
Write-Host "    2. NetBIOS" -ForegroundColor Gray
Write-Host "    3. RDP (passive)" -ForegroundColor Gray
Write-Host "    4. DNS reverse lookup" -ForegroundColor Gray
Write-Host ""

# NTLM Authentication
try {
    $ntlmKey = Get-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Lsa' -Name 'LmCompatibilityLevel' -ErrorAction SilentlyContinue
    $ntlmLevel = if ($ntlmKey) { $ntlmKey.LmCompatibilityLevel } else { $null }

    $restrictNtlm = Get-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Lsa\MSV1_0' -Name 'RestrictReceivingNTLMTraffic' -ErrorAction SilentlyContinue
    $ntlmRestriction = if ($restrictNtlm) { $restrictNtlm.RestrictReceivingNTLMTraffic } else { $null }

    if ($ntlmRestriction -ge 2) {
        Add-Check -Name "NTLM (RPC)" -Status "WARN" -Message "Incoming NTLM traffic is restricted (RestrictReceivingNTLMTraffic=$ntlmRestriction). LmCompatibilityLevel=$ntlmLevel" -Impact "NTLM-based NNR will not work. This is common in hardened environments." -Remediation "If intentionally hardened, this is expected. MDI will rely on other NNR methods."
    } elseif ($ntlmLevel -ge 5) {
        Add-Check -Name "NTLM (RPC)" -Status "WARN" -Message "LmCompatibilityLevel=$ntlmLevel (NTLMv2 only, refuse LM & NTLM). NTLM may be limited." -Impact "Some NTLM-based NNR may not work depending on client compatibility."
    } else {
        $ntlmMsg = "NTLM appears available."
        if ($ntlmLevel) { $ntlmMsg += " LmCompatibilityLevel=$ntlmLevel" }
        Add-Check -Name "NTLM (RPC)" -Status "PASS" -Message $ntlmMsg
    }
} catch {
    Add-Check -Name "NTLM (RPC)" -Status "WARN" -Message "Could not check NTLM configuration: $_"
}

# NetBIOS over TCP/IP
try {
    $adapters = Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter "IPEnabled=true" -ErrorAction Stop
    $netbiosDisabledCount = 0
    $netbiosEnabledCount = 0

    foreach ($adapter in $adapters) {
        # TcpipNetbiosOptions: 0=default, 1=enabled, 2=disabled
        if ($adapter.TcpipNetbiosOptions -eq 2) {
            $netbiosDisabledCount++
        } else {
            $netbiosEnabledCount++
        }
    }

    if ($netbiosDisabledCount -gt 0 -and $netbiosEnabledCount -eq 0) {
        Add-Check -Name "NetBIOS over TCP/IP" -Status "WARN" -Message "NetBIOS is DISABLED on all adapters." -Impact "NetBIOS-based NNR will not work." -Remediation "If intentionally disabled for hardening, this is expected. Ensure other NNR methods compensate."
    } elseif ($netbiosDisabledCount -gt 0) {
        Add-Check -Name "NetBIOS over TCP/IP" -Status "WARN" -Message "NetBIOS is disabled on $netbiosDisabledCount adapter(s), enabled on $netbiosEnabledCount."
    } else {
        Add-Check -Name "NetBIOS over TCP/IP" -Status "PASS" -Message "NetBIOS is enabled on all $netbiosEnabledCount adapter(s)."
    }
} catch {
    Add-Check -Name "NetBIOS over TCP/IP" -Status "WARN" -Message "Could not check NetBIOS status: $_"
}

# LLMNR
try {
    $llmnrKey = Get-ItemProperty -Path 'HKLM:\Software\Policies\Microsoft\Windows NT\DNSClient' -Name 'EnableMulticast' -ErrorAction SilentlyContinue
    if ($llmnrKey -and $llmnrKey.EnableMulticast -eq 0) {
        Add-Check -Name "LLMNR" -Status "WARN" -Message "LLMNR is DISABLED via policy." -Impact "LLMNR-based name resolution unavailable. Common in hardened environments." -Remediation "Expected if DC hardening is in place. Not a primary NNR method for MDI."
    } else {
        Add-Check -Name "LLMNR" -Status "PASS" -Message "LLMNR is not disabled by policy."
    }
} catch {
    Add-Check -Name "LLMNR" -Status "INFO" -Message "Could not check LLMNR policy: $_"
}

# SMBv1
try {
    $smb1Feature = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction SilentlyContinue
    if ($smb1Feature) {
        if ($smb1Feature.State -eq 'Disabled') {
            Add-Check -Name "SMBv1 Protocol" -Status "INFO" -Message "SMBv1 is DISABLED (Windows Feature)." -Impact "SMBv1 is not used directly by MDI NNR but its absence may affect NetBIOS name resolution."
        } else {
            Add-Check -Name "SMBv1 Protocol" -Status "PASS" -Message "SMBv1 is enabled."
        }
    } else {
        # Try registry check
        $smb1Reg = Get-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Services\LanmanServer\Parameters' -Name 'SMB1' -ErrorAction SilentlyContinue
        if ($smb1Reg -and $smb1Reg.SMB1 -eq 0) {
            Add-Check -Name "SMBv1 Protocol" -Status "INFO" -Message "SMBv1 is DISABLED (registry)." -Impact "SMBv1 is not used directly by MDI NNR."
        } else {
            Add-Check -Name "SMBv1 Protocol" -Status "INFO" -Message "SMBv1 status could not be conclusively determined."
        }
    }
} catch {
    Add-Check -Name "SMBv1 Protocol" -Status "INFO" -Message "Could not check SMBv1 status: $_"
}

# RDP Listener
try {
    $rdpListener = Get-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -ErrorAction SilentlyContinue
    $rdpService = Get-Service -Name 'TermService' -ErrorAction SilentlyContinue

    if ($rdpListener -and $rdpListener.fDenyTSConnections -eq 1) {
        Add-Check -Name "RDP Listener" -Status "WARN" -Message "RDP connections are DENIED (fDenyTSConnections=1)." -Impact "RDP-based passive NNR will not work." -Remediation "If RDP is intentionally disabled, this is expected. Ensure DNS reverse lookup is configured as fallback."
    } elseif ($rdpService -and $rdpService.Status -eq 'Running') {
        Add-Check -Name "RDP Listener" -Status "PASS" -Message "RDP service is running and connections are allowed."
    } else {
        Add-Check -Name "RDP Listener" -Status "INFO" -Message "RDP service status: $(if ($rdpService) { $rdpService.Status } else { 'Not found' })"
    }
} catch {
    Add-Check -Name "RDP Listener" -Status "INFO" -Message "Could not check RDP status: $_"
}

Write-Host ""

#endregion

#region --- Remote Target Resolution Tests ---

if ($CheckRemoteTargets -and $CheckRemoteTargets.Count -gt 0) {
    Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray
    Write-Host "  REMOTE TARGET RESOLUTION TESTS" -ForegroundColor Cyan
    Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray

    foreach ($target in $CheckRemoteTargets) {
        Write-Host ""
        Write-Host "  Testing: $target" -ForegroundColor White

        # DNS reverse lookup
        try {
            $dnsResult = Resolve-DnsName -Name $target -Type PTR -ErrorAction Stop
            Add-Check -Name "DNS PTR ($target)" -Status "PASS" -Message "Resolved to: $($dnsResult.NameHost)"
        } catch {
            Add-Check -Name "DNS PTR ($target)" -Status "FAIL" -Message "DNS reverse lookup failed." -Remediation "Add PTR record for $target in reverse lookup zone."
        }

        # NetBIOS name query (nbtstat)
        try {
            $nbtResult = & nbtstat -A $target 2>&1
            if ($nbtResult -match '<00>\s+UNIQUE') {
                $nbName = ($nbtResult | Select-String '<00>\s+UNIQUE' | Select-Object -First 1).ToString().Trim().Split(' ')[0]
                Add-Check -Name "NetBIOS ($target)" -Status "PASS" -Message "NetBIOS name: $nbName"
            } else {
                Add-Check -Name "NetBIOS ($target)" -Status "WARN" -Message "No NetBIOS name response."
            }
        } catch {
            Add-Check -Name "NetBIOS ($target)" -Status "WARN" -Message "NetBIOS query failed: $_"
        }

        # Basic connectivity
        try {
            $pingResult = Test-Connection -ComputerName $target -Count 1 -Quiet -ErrorAction Stop
            Add-Check -Name "Connectivity ($target)" -Status $(if ($pingResult) { 'PASS' } else { 'WARN' }) -Message $(if ($pingResult) { 'Host is reachable.' } else { 'Host did not respond to ping (may be blocked by firewall).' })
        } catch {
            Add-Check -Name "Connectivity ($target)" -Status "WARN" -Message "Connectivity test failed: $_"
        }
    }

    Write-Host ""
}

#endregion

#region --- Firewall Checks ---

if ($IncludeFirewall) {
    Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray
    Write-Host "  FIREWALL RULES (NNR-Related)" -ForegroundColor Cyan
    Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray

    # NNR-related ports
    $nrPorts = @(
        @{ Port = 135;  Protocol = 'TCP'; Service = 'RPC Endpoint Mapper (NTLM NNR)' }
        @{ Port = 137;  Protocol = 'UDP'; Service = 'NetBIOS Name Service' }
        @{ Port = 139;  Protocol = 'TCP'; Service = 'NetBIOS Session Service' }
        @{ Port = 445;  Protocol = 'TCP'; Service = 'SMB' }
        @{ Port = 3389; Protocol = 'TCP'; Service = 'RDP' }
    )

    try {
        $fwRules = Get-NetFirewallRule -Enabled True -Direction Inbound -ErrorAction Stop

        foreach ($portInfo in $nrPorts) {
            $matchingRules = $fwRules | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue |
                Where-Object { ($_.LocalPort -eq $portInfo.Port -or $_.LocalPort -eq 'Any') -and ($_.Protocol -eq $portInfo.Protocol -or $_.Protocol -eq 'Any') }

            $allowRules = $matchingRules | ForEach-Object {
                $ruleId = $_.InstanceID
                $fwRules | Where-Object { $_.InstanceID -eq $ruleId -and $_.Action -eq 'Allow' }
            }

            if ($allowRules -and $allowRules.Count -gt 0) {
                Add-Check -Name "Firewall: $($portInfo.Service)" -Status "PASS" -Message "Port $($portInfo.Port)/$($portInfo.Protocol) is allowed inbound."
            } else {
                $blockRules = $matchingRules | ForEach-Object {
                    $ruleId = $_.InstanceID
                    $fwRules | Where-Object { $_.InstanceID -eq $ruleId -and $_.Action -eq 'Block' }
                }
                if ($blockRules) {
                    Add-Check -Name "Firewall: $($portInfo.Service)" -Status "WARN" -Message "Port $($portInfo.Port)/$($portInfo.Protocol) has explicit BLOCK rules." -Impact "$($portInfo.Service) NNR method may be blocked." -Remediation "Review firewall rules if this NNR method is needed."
                } else {
                    Add-Check -Name "Firewall: $($portInfo.Service)" -Status "INFO" -Message "No explicit allow/block rule found for port $($portInfo.Port)/$($portInfo.Protocol). Default profile action applies."
                }
            }
        }
    } catch {
        Add-Check -Name "Firewall Analysis" -Status "WARN" -Message "Could not analyze firewall rules: $_"
    }

    Write-Host ""
}

#endregion

#region --- Sensor Log NNR Analysis ---

Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "  SENSOR LOG NNR ANALYSIS" -ForegroundColor Cyan
Write-Host "---------------------------------------------------------------------" -ForegroundColor DarkGray

$nrLogPatterns = @(
    @{ Name = 'NNR Success';    Pattern = 'NameResolution.*success|NNR.*resolved|ActiveNameResolution.*success' }
    @{ Name = 'NNR Failure';    Pattern = 'NameResolution.*fail|NNR.*fail|ActiveNameResolution.*fail' }
    @{ Name = 'NNR Rate';       Pattern = 'success.*rate|NNR.*rate|resolution.*rate' }
    @{ Name = 'NNR Method';     Pattern = 'NTLM.*resolution|NetBIOS.*resolution|RDP.*resolution|DNS.*reverse' }
    @{ Name = 'NNR Disabled';   Pattern = 'NTLM.*not available|NetBIOS.*disabled|RDP.*disabled|resolution.*method.*unavailable' }
)

$logFilesFound = $false
try {
    $sensorLogs = Get-Item $SensorLogPath -ErrorAction SilentlyContinue |
        Get-ChildItem -Filter "Microsoft.Tri.Sensor*.log" -Recurse -ErrorAction SilentlyContinue

    if ($sensorLogs -and $sensorLogs.Count -gt 0) {
        $logFilesFound = $true
        Write-Host "  Found $($sensorLogs.Count) sensor log file(s)." -ForegroundColor Gray

        foreach ($patInfo in $nrLogPatterns) {
            $matchCount = 0
            $lastMatch = $null

            foreach ($logFile in $sensorLogs) {
                try {
                    $matches = Select-String -Path $logFile.FullName -Pattern $patInfo.Pattern -ErrorAction SilentlyContinue
                    if ($matches) {
                        $matchCount += $matches.Count
                        $lastMatch = $matches[-1].Line
                    }
                } catch {}
            }

            if ($matchCount -gt 0) {
                $status = if ($patInfo.Name -match 'Failure|Disabled') { 'WARN' } else { 'INFO' }
                $sample = if ($lastMatch -and $lastMatch.Length -gt 150) { $lastMatch.Substring(0, 150) + '...' } else { $lastMatch }
                Add-Check -Name "Log: $($patInfo.Name)" -Status $status -Message "$matchCount occurrence(s). Last: $sample"
            } else {
                Add-Check -Name "Log: $($patInfo.Name)" -Status "INFO" -Message "No matches found in sensor logs."
            }
        }
    }
} catch {}

if (-not $logFilesFound) {
    Add-Check -Name "Sensor Log Analysis" -Status "INFO" -Message "No sensor logs found at '$SensorLogPath'. Provide -SensorLogPath to analyze exported logs."
}

Write-Host ""

#endregion

#region --- Summary and Recommendations ---

Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host "  SUMMARY" -ForegroundColor Cyan
Write-Host "=====================================================================" -ForegroundColor Cyan

$passChecks = ($checks | Where-Object { $_.Status -eq 'PASS' }).Count
$failChecks = ($checks | Where-Object { $_.Status -eq 'FAIL' }).Count
$warnChecks = ($checks | Where-Object { $_.Status -eq 'WARN' }).Count

Write-Host "    Passed  : $passChecks" -ForegroundColor Green
Write-Host "    Failed  : $failChecks" -ForegroundColor $(if ($failChecks -gt 0) { 'Red' } else { 'Green' })
Write-Host "    Warnings: $warnChecks" -ForegroundColor $(if ($warnChecks -gt 0) { 'Yellow' } else { 'Gray' })
Write-Host ""

# Determine NNR health assessment
$nrrMethodsAvailable = 0
$nrrMethodsBlocked = 0
$ntlmStatus = ($checks | Where-Object { $_.Check -eq 'NTLM (RPC)' }).Status
$netbiosStatus = ($checks | Where-Object { $_.Check -eq 'NetBIOS over TCP/IP' }).Status
$rdpStatus = ($checks | Where-Object { $_.Check -eq 'RDP Listener' }).Status
$dnsRevStatus = ($checks | Where-Object { $_.Check -match 'Reverse Lookup Zones' }).Status

if ($ntlmStatus -eq 'PASS') { $nrrMethodsAvailable++ } else { $nrrMethodsBlocked++ }
if ($netbiosStatus -eq 'PASS') { $nrrMethodsAvailable++ } else { $nrrMethodsBlocked++ }
if ($rdpStatus -eq 'PASS') { $nrrMethodsAvailable++ } else { $nrrMethodsBlocked++ }
if ($dnsRevStatus -eq 'PASS') { $nrrMethodsAvailable++ } else { $nrrMethodsBlocked++ }

Write-Host "  NNR Methods Available : $nrrMethodsAvailable / 4" -ForegroundColor $(if ($nrrMethodsAvailable -ge 2) { 'Green' } elseif ($nrrMethodsAvailable -ge 1) { 'Yellow' } else { 'Red' })
Write-Host "  NNR Methods Blocked   : $nrrMethodsBlocked / 4" -ForegroundColor $(if ($nrrMethodsBlocked -le 1) { 'Gray' } else { 'Yellow' })
Write-Host ""

if ($nrrMethodsBlocked -ge 3) {
    Write-Host "  ASSESSMENT: Most NNR methods are unavailable." -ForegroundColor Red
    Write-Host "  The 'Low success rate of active name resolution' alert is likely caused" -ForegroundColor White
    Write-Host "  by DC hardening (NTLM, NetBIOS, LLMNR disabled). This may be EXPECTED" -ForegroundColor White
    Write-Host "  behavior in your environment." -ForegroundColor White
    Write-Host ""
    Write-Host "  Options:" -ForegroundColor Yellow
    Write-Host "    1. Accept the alert if hardening is intentional and security posture" -ForegroundColor White
    Write-Host "       is more important than NNR coverage." -ForegroundColor White
    Write-Host "    2. Ensure DNS reverse lookup zones are comprehensive to compensate" -ForegroundColor White
    Write-Host "       for disabled protocols." -ForegroundColor White
    Write-Host "    3. Consider enabling RDP (read-only, passive NNR) if acceptable." -ForegroundColor White
} elseif ($nrrMethodsBlocked -ge 2) {
    Write-Host "  ASSESSMENT: Some NNR methods are unavailable. NNR success rate may" -ForegroundColor Yellow
    Write-Host "  be reduced but should function with available methods." -ForegroundColor Yellow
} else {
    Write-Host "  ASSESSMENT: NNR methods look healthy. If still seeing low success rate," -ForegroundColor Green
    Write-Host "  check if the issue is related to gMSA/LDAP authentication failures" -ForegroundColor Green
    Write-Host "  preventing the sensor from performing NNR queries." -ForegroundColor Green
}

Write-Host ""
Write-Host "=====================================================================" -ForegroundColor Cyan

#endregion

# Return results for pipeline
[PSCustomObject]@{
    ComputerName        = $env:COMPUTERNAME
    NrrMethodsAvailable = $nrrMethodsAvailable
    NrrMethodsBlocked   = $nrrMethodsBlocked
    TotalChecks         = $checks.Count
    Passed              = $passChecks
    Failed              = $failChecks
    Warnings            = $warnChecks
    Details             = $checks
}
